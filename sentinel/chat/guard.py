"""Access control for the chat endpoints: an optional shared key and a per-client rate limit.

Every chat turn spends the operator's Groq quota, so an open endpoint is a way for anyone to burn it. This is deliberately
small: a single optional key (`DIDA_CHAT_API_KEY`) and a sliding-window request limit per client. It is NOT user
authentication: a key that ships in a browser bundle is a speed bump, not a secret. For a public deployment put the API
behind a reverse proxy / gateway that authenticates users, and keep the rate limit as the second line.
"""
from __future__ import annotations

import hmac
import time
from collections import OrderedDict, deque

from fastapi import HTTPException, Request


class SlidingWindowLimiter:
    """At most `limit` hits per `window_s` seconds per key; memory bounded by `max_keys` (oldest keys evicted)."""

    def __init__(self, limit: int, window_s: float = 60.0, max_keys: int = 10_000, clock=time.monotonic):
        self.limit, self.window_s, self.max_keys, self._clock = limit, window_s, max_keys, clock
        self._hits: "OrderedDict[str, deque]" = OrderedDict()

    def hit(self, key: str) -> tuple[bool, float]:
        """Record one request. Returns (allowed, seconds until the oldest hit leaves the window)."""
        if self.limit <= 0:
            return True, 0.0
        now = self._clock()
        q = self._hits.get(key)
        if q is None:
            q = self._hits[key] = deque()
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
        else:
            self._hits.move_to_end(key)
        while q and now - q[0] >= self.window_s:
            q.popleft()
        if len(q) >= self.limit:
            return False, max(0.0, self.window_s - (now - q[0]))
        q.append(now)
        return True, 0.0

    def reset(self) -> None:
        self._hits.clear()


_limiter: SlidingWindowLimiter | None = None


def limiter(cfg) -> SlidingWindowLimiter:
    global _limiter
    if _limiter is None or _limiter.limit != cfg.CHAT_RATE_LIMIT_PER_MIN:
        _limiter = SlidingWindowLimiter(cfg.CHAT_RATE_LIMIT_PER_MIN, 60.0)
    return _limiter


def reset_limiter() -> None:
    if _limiter is not None:
        _limiter.reset()


def client_id(request: Request, trust_proxy: bool) -> str:
    """The rate-limit key. X-Forwarded-For is honoured only when the operator says a proxy sets it: otherwise any client
    could pick its own identity (and its own limit) by sending the header."""
    if trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        first = fwd.split(",")[0].strip()
        if first:
            return f"ip:{first}"
    return f"ip:{request.client.host if request.client else 'unknown'}"


def check_request(request: Request, cfg) -> None:
    """Raise 401 / 429 for a chat request that may not proceed. Runs before the body is read or any layer runs."""
    key = (cfg.DIDA_CHAT_API_KEY or "").strip()
    if key:
        given = request.headers.get("x-dida-key", "")
        if not hmac.compare_digest(key.encode(), given.encode()):
            raise HTTPException(status_code=401, detail="A valid X-DIDA-Key header is required.")
    ok, retry = limiter(cfg).hit(client_id(request, cfg.DIDA_TRUST_PROXY))
    if not ok:
        raise HTTPException(status_code=429, detail="Too many requests. Slow down and try again shortly.",
                            headers={"Retry-After": str(int(retry) + 1)})
