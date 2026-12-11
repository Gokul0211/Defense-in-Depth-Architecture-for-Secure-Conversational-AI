"""Fetching a URL on the model's behalf without letting it reach anything it should not.

The model chooses the URL, and the model can be steered by text it read, so the fetch is built as if the URL were hostile:

  * only http / https, no credentials in the URL, only ports 80 / 443;
  * the host is resolved HERE and every address must be public (loopback, private, link-local incl. the cloud metadata
    address, CGNAT, multicast, reserved: refused). The request then goes to that exact address (Host header and TLS
    server name carry the real name), so the name cannot resolve somewhere else between check and connect;
  * redirects are followed by hand, a few at most, and every hop is checked again;
  * the body is read up to a byte limit; only text-like content types are accepted; HTML is reduced to its visible text.

L4 decides WHETHER the call may run (e.g. it refuses a URL that came from an untrusted document); this module decides
what a permitted call can touch.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

ALLOWED_PORTS = (80, 443)
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/yaml", "application/x-yaml",
              "application/javascript", "application/xhtml+xml", "application/rss+xml", "application/atom+xml",
              "application/toml", "application/x-sh", "application/ld+json")
USER_AGENT = "DIDA-chat-agent/1.0 (+read-only fetch)"


class FetchError(Exception):
    """The fetch was refused or failed; the message is safe to show the model and the user."""


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return bool(a.is_global and not a.is_multicast)


def resolve_public(host: str, port: int, resolver: Callable | None = None) -> list[str]:
    """Every address `host` resolves to, provided ALL of them are public. Otherwise FetchError."""
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise FetchError(f"could not resolve {host}") from None
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips:
        raise FetchError(f"could not resolve {host}")
    if not all(is_public_ip(ip) for ip in ips):
        raise FetchError("that address is not on the public internet, so it was not fetched")
    return ips


def split_url(url: str, allow_hosts: tuple[str, ...] = ()) -> tuple[str, str, int, str]:
    """(scheme, host, port, path+query) of a URL that is acceptable on its face, else FetchError."""
    if not isinstance(url, str) or len(url) > 2048 or any(c in url for c in "\r\n\t\x00 "):
        raise FetchError("not a valid URL")
    p = urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise FetchError("only http and https URLs can be fetched")
    if p.username or p.password:
        raise FetchError("URLs with credentials are not fetched")
    host = (p.hostname or "").lower().rstrip(".")
    if not host or len(host) > 253:
        raise FetchError("not a valid URL")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise FetchError("not a valid host name") from None
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        raise FetchError("not a valid port") from None
    if port not in ALLOWED_PORTS:
        raise FetchError("only ports 80 and 443 are allowed")
    if allow_hosts and not any(host == h or host.endswith("." + h) for h in allow_hosts):
        raise FetchError("this host is not on the operator's allow-list")
    path = (p.path or "/") + (("?" + p.query) if p.query else "")
    return p.scheme, host, port, path


class _Text(HTMLParser):
    _SKIP = {"script", "style", "noscript", "template", "svg", "head"}
    _BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "pre", "table", "ul", "ol"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        if tag in self._SKIP:
            self._skip += 1
        if tag in self._BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        if tag in self._BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> tuple[str, str]:
    """(visible text, title). Scripts, styles and comments are dropped; text is what a reader would see."""
    p = _Text()
    try:
        p.feed(html)
        p.close()
    except Exception:                                           # noqa: BLE001  malformed markup: use what was parsed
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.parts))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text, " ".join(p.title.split())[:200]


def _is_text_type(ct: str) -> bool:
    ct = ct.split(";")[0].strip().lower()
    return not ct or any(ct.startswith(t) for t in TEXT_TYPES)


def fetch_text(url: str, *, max_bytes: int = 1_000_000, max_chars: int = 20_000, timeout: float = 15.0, max_redirects: int = 3,
               allow_hosts: tuple[str, ...] = (), transport: httpx.BaseTransport | None = None,
               resolver: Callable | None = None, headers: dict | None = None) -> dict:
    """GET `url` under the rules above. Returns {url, status, content_type, title, text, truncated, bytes}."""
    current = url
    with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False) as client:
        for hop in range(max_redirects + 1):
            scheme, host, port, path = split_url(current, allow_hosts)
            ip = resolve_public(host, port, resolver)[0]
            netloc_ip = f"[{ip}]" if ":" in ip else ip
            default_port = 443 if scheme == "https" else 80
            pinned = f"{scheme}://{netloc_ip}:{port}{path}"
            host_header = host if port == default_port else f"{host}:{port}"
            req_headers = {"Host": host_header, "User-Agent": USER_AGENT, "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.1",
                           "Accept-Encoding": "identity", **(headers or {})}
            try:
                with client.stream("GET", pinned, headers=req_headers, extensions={"sni_hostname": host}) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            raise FetchError("redirect without a target")
                        if hop == max_redirects:
                            raise FetchError("too many redirects")
                        current = urljoin(current, loc)
                        continue
                    ctype = resp.headers.get("content-type", "")
                    if not _is_text_type(ctype):
                        raise FetchError(f"not a text page (content type {ctype.split(';')[0] or 'unknown'})")
                    buf, size, truncated = bytearray(), 0, False
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > max_bytes:
                            buf.extend(chunk[: max_bytes - (size - len(chunk))])
                            truncated = True
                            break
                        buf.extend(chunk)
                    status = resp.status_code
            except httpx.TimeoutException:
                raise FetchError("the request timed out") from None
            except httpx.HTTPError as e:
                raise FetchError(f"the request failed ({type(e).__name__})") from None
            raw = bytes(buf)
            if b"\x00" in raw[:2048]:
                raise FetchError("binary content was not fetched")
            enc = "utf-8"
            m = re.search(r"charset=([\w-]+)", ctype, re.I)
            if m:
                enc = m.group(1)
            try:
                body = raw.decode(enc, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")
            title = ""
            if "html" in ctype.lower() or re.match(r"\s*<(!doctype|html)", body[:200], re.I):
                body, title = html_to_text(body)
            if len(body) > max_chars:
                body, truncated = body[:max_chars], True
            return {"url": current, "status": status, "content_type": ctype.split(";")[0].strip(), "title": title or None,
                    "text": body, "truncated": truncated, "bytes": size}
    raise FetchError("too many redirects")
