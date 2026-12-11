"""The tools the chat agent can call.

Each tool is a `ToolSpec`: a name, a description for the model, a pydantic model for its arguments (unknown fields refused,
sizes bounded) and the function that runs it. A tool function only ever runs through `ToolGate`, after L4 allowed (or the
user approved) that exact call; see runtime.py. Tools return plain data; the runtime turns it into text, scans it, and
only then lets the model read it.

Every tool is read-only except `python_exec`, which runs in the namespace sandbox. None of them can reach anything that is
not public internet, a configured read-only database, or the knowledge base.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Callable, Type
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict, Field

from . import netguard, sandbox, scanners

# L4 capability classes (sentinel/layers/layer4_agentic/action_policy.py)
READ, EGRESS, EXECUTE = "READ", "EGRESS", "EXECUTE"


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class WebFetchArgs(_Args):
    url: str = Field(min_length=8, max_length=2048, description="Absolute http(s) URL of a public web page to read.")


class GithubRepoArgs(_Args):
    repo: str = Field(min_length=3, max_length=140, description="Public GitHub repository as 'owner/name'.")
    path: str = Field(default="", max_length=300, description="File path inside the repository. Leave empty to list the repository's files.")
    ref: str = Field(default="", max_length=100, description="Branch, tag or commit. Default: the default branch.")


class KbSearchArgs(_Args):
    query: str = Field(min_length=2, max_length=500, description="What to look for in the user's knowledge base.")
    sources: list[str] = Field(default_factory=list, max_length=10, description="Optional: only documents from these sources.")


class WorkflowScanArgs(_Args):
    workflow: str = Field(min_length=10, max_length=60_000, description="The full text of ONE GitHub Actions workflow YAML file.")


class CodeScanArgs(_Args):
    code: str = Field(min_length=1, max_length=60_000, description="Source code to scan for secrets and risky patterns.")
    language: str = Field(default="", max_length=20, description="python, javascript, typescript, or empty if unknown.")


class DbQueryArgs(_Args):
    sql: str = Field(min_length=6, max_length=4000, description="ONE read-only SQL SELECT statement (SQLite dialect).")


class PythonExecArgs(_Args):
    code: str = Field(min_length=1, max_length=20_000, description="A self-contained Python 3 program. It has no network and no files except a scratch directory. Print results to stdout.")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: Type[BaseModel]
    run: Callable[..., Any]            # sync, or async (the runtime awaits an awaitable result)
    capability: str
    max_output_chars: int = 12_000

    def openai_schema(self) -> dict:
        schema = self.params.model_json_schema()
        schema.pop("title", None)
        for p in schema.get("properties", {}).values():
            p.pop("title", None)
        return {"type": "function", "function": {"name": self.name, "description": self.description, "parameters": schema}}


class ToolError(Exception):
    """A tool could not do what was asked; the message is safe to give the model and the user."""


# ---- web_fetch -------------------------------------------------------------------------------------------------------
def make_web_fetch(allow_hosts: tuple[str, ...] = (), transport=None, resolver=None):
    def web_fetch(url: str) -> dict:
        try:
            return netguard.fetch_text(url, allow_hosts=allow_hosts, transport=transport, resolver=resolver)
        except netguard.FetchError as e:
            raise ToolError(str(e)) from None
    return web_fetch


# ---- github_repo -----------------------------------------------------------------------------------------------------
_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_PATH = re.compile(r"^[A-Za-z0-9._\-/ @+()\[\]~]{0,300}$")
_REF = re.compile(r"^[A-Za-z0-9._\-/]{0,100}$")
MAX_FILE_BYTES = 200_000
MAX_TREE = 300


def make_github_repo(token: str = "", transport=None):
    """Read a public repository through GitHub's own API hosts only. The hosts are fixed in this function: nothing the
    model writes can redirect the request to another server."""
    def github_repo(repo: str, path: str = "", ref: str = "") -> dict:
        owner, _, name = repo.strip().partition("/")
        if not (_OWNER.match(owner) and _NAME.match(name) and "/" not in name and name not in (".", "..")):
            raise ToolError("repo must look like 'owner/name'")
        if not _PATH.match(path) or ".." in path.split("/") or path.startswith("/"):
            raise ToolError("that path is not valid")
        if not _REF.match(ref) or ".." in ref:
            raise ToolError("that ref is not valid")
        hdr = {"User-Agent": netguard.USER_AGENT, "Accept": "application/vnd.github+json"}
        if token:
            hdr["Authorization"] = f"Bearer {token}"
        with httpx.Client(transport=transport, timeout=15.0, follow_redirects=False) as c:
            try:
                if not path or path.endswith("/"):
                    r = c.get(f"https://api.github.com/repos/{owner}/{name}/git/trees/{quote(ref or 'HEAD', safe='')}", params={"recursive": "1"}, headers=hdr)
                    if r.status_code == 404:
                        raise ToolError("repository or ref not found (or it is private)")
                    if r.status_code in (403, 429):
                        raise ToolError("GitHub's rate limit was hit; try again later")
                    r.raise_for_status()
                    data = r.json()
                    prefix = path
                    files = [t["path"] for t in data.get("tree", []) if t.get("type") == "blob" and t["path"].startswith(prefix)]
                    return {"repo": f"{owner}/{name}", "ref": ref or "default branch", "files": files[:MAX_TREE],
                            "total_files": len(files), "truncated": len(files) > MAX_TREE or bool(data.get("truncated"))}
                r = c.get(f"https://raw.githubusercontent.com/{owner}/{name}/{quote(ref or 'HEAD', safe='')}/{quote(path, safe='/')}", headers={"User-Agent": hdr["User-Agent"]})
                if r.status_code == 404:
                    raise ToolError("file not found")
                r.raise_for_status()
                raw = r.content[:MAX_FILE_BYTES]
                if b"\x00" in raw[:2048]:
                    raise ToolError("that file is binary")
                return {"repo": f"{owner}/{name}", "path": path, "text": raw.decode("utf-8", "replace"), "truncated": len(r.content) > MAX_FILE_BYTES}
            except httpx.TimeoutException:
                raise ToolError("GitHub did not answer in time") from None
            except httpx.HTTPError as e:
                raise ToolError(f"GitHub request failed ({type(e).__name__})") from None
    return github_repo


# ---- kb_search -------------------------------------------------------------------------------------------------------
def make_kb_search(retrieve: Callable):
    """`retrieve(query, filters)` is async and returns validated chunks (app.layer2_validate_context)."""
    async def kb_search(query: str, sources: list[str] | None = None) -> dict:
        _, chunks = await retrieve(query, {"sources": sources} if sources else None)
        rows = []
        for c in chunks:
            if c.get("blocked") or not c.get("is_valid", True):      # a flagged chunk's text never goes to the model
                continue
            rows.append({"source": (c.get("metadata") or {}).get("source"), "chunk_id": c.get("chunk_id"),
                         "similarity": round(float(c.get("similarity", 0.0)), 3), "text": (c.get("text") or "")[:1500]})
        return {"results": rows, "note": "" if rows else "nothing relevant in the knowledge base"}
    return kb_search


# ---- scanners --------------------------------------------------------------------------------------------------------
def workflow_scan(workflow: str) -> dict:
    try:
        f = scanners.scan_workflow(workflow)
    except ValueError as e:
        raise ToolError(str(e)) from None
    return {"findings": f, "count": len(f)}


def code_scan(code: str, language: str = "") -> dict:
    f = scanners.scan_code(code, language)
    return {"findings": f, "count": len(f)}


# ---- db_query --------------------------------------------------------------------------------------------------------
_COMMENTS = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}


def make_db_query(db_path: str, max_rows: int = 100, max_seconds: float = 3.0):
    """One SELECT against a database opened read-only, with an authorizer that denies everything but reading."""
    def db_query(sql: str) -> dict:
        stripped = _COMMENTS.sub(" ", sql).strip().rstrip(";").strip()
        if ";" in stripped:
            raise ToolError("only one statement is allowed")
        if not re.match(r"(?is)^(select|with)\b", stripped):
            raise ToolError("only SELECT statements are allowed")
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        except sqlite3.Error:
            raise ToolError("the database is not available") from None
        try:
            conn.execute("PRAGMA query_only=ON")
            conn.set_authorizer(lambda action, a, b, db, src: sqlite3.SQLITE_OK if action in _ALLOWED_ACTIONS else sqlite3.SQLITE_DENY)
            deadline = time.monotonic() + max_seconds
            conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)
            cur = conn.execute(stripped)
            cols = [d[0] for d in cur.description or []]
            rows = cur.fetchmany(max_rows + 1)
            return {"columns": cols, "rows": [list(r) for r in rows[:max_rows]], "truncated": len(rows) > max_rows}
        except sqlite3.Error as e:
            raise ToolError(f"the query failed: {str(e)[:160]}") from None
        finally:
            conn.close()
    return db_query


# ---- python_exec -----------------------------------------------------------------------------------------------------
def python_exec(code: str) -> dict:
    try:
        return sandbox.run_python(code)
    except sandbox.SandboxUnavailable as e:
        raise ToolError(str(e)) from None
    except ValueError as e:
        raise ToolError(str(e)) from None


# ---- registry --------------------------------------------------------------------------------------------------------
def build_tools(cfg, retrieve: Callable | None = None, *, web_transport=None, web_resolver=None, github_transport=None) -> dict[str, ToolSpec]:
    """The tools enabled for this deployment, by name."""
    enabled = {t.strip() for t in cfg.CHAT_TOOLS.split(",") if t.strip()}
    allow = tuple(h.strip().lower() for h in cfg.CHAT_TOOLS_WEB_ALLOW.split(",") if h.strip())
    specs: dict[str, ToolSpec] = {}

    def add(spec: ToolSpec):
        if spec.name in enabled:
            specs[spec.name] = spec

    add(ToolSpec("web_fetch", "Read the visible text of a public web page. Use it for a URL the user gave you; any other address needs the user's approval.", WebFetchArgs,
                 make_web_fetch(allow, web_transport, web_resolver), EGRESS))
    add(ToolSpec("github_repo", "List the files of a public GitHub repository, or read one file from it (workflows are in .github/workflows/).",
                 GithubRepoArgs, make_github_repo(cfg.GITHUB_TOKEN, github_transport), READ))
    if retrieve is not None:
        add(ToolSpec("kb_search", "Search the user's knowledge base (documents they added) for passages relevant to a query.", KbSearchArgs,
                     make_kb_search(retrieve), READ))
    add(ToolSpec("workflow_scan", "Security-scan the text of one GitHub Actions workflow file. Returns findings with severity and evidence.",
                 WorkflowScanArgs, workflow_scan, READ))
    add(ToolSpec("code_scan", "Scan source code text for hard-coded secrets and risky patterns. Returns findings with severity and evidence.",
                 CodeScanArgs, code_scan, READ))
    if cfg.CHAT_TOOLS_DB_PATH:
        add(ToolSpec("db_query", "Run one read-only SQL SELECT against the configured database.", DbQueryArgs, make_db_query(cfg.CHAT_TOOLS_DB_PATH), READ))
    if sandbox.available():
        add(ToolSpec("python_exec", "Run a short Python 3 program in an isolated sandbox (no network, no files). Use it ONLY when the user asked you to run or compute something with code.",
                     PythonExecArgs, python_exec, EXECUTE, max_output_chars=8_000))
    return specs


def capability_registry(specs: dict[str, ToolSpec]) -> dict[str, str]:
    """{tool name: L4 capability}: the operator's declaration, written to the file L4_CAPABILITY_REGISTRY points at."""
    return {name: s.capability for name, s in specs.items()}


def render_result(value: Any, limit: int) -> tuple[str, bool]:
    """Tool result -> text for the model, capped. Returns (text, was_truncated)."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return text[:limit], True
    return text, False
