"""Server-sent-events helpers for the chat stream."""
from __future__ import annotations

import json


def sse(event: str, data) -> str:
    """One SSE frame. `data` is JSON-encoded on a single line, so a newline inside the text can never break the frame."""
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n"


PING = ": ping\n\n"          # a comment frame: keeps proxies and the browser from closing an idle connection


def chunk_text(text: str, size: int = 160) -> list[str]:
    """Split `text` into pieces of about `size` characters, preferring to break after whitespace.
    "".join(chunk_text(t)) == t for every t."""
    if not text:
        return []
    out, i, n = [], 0, len(text)
    while i < n:
        j = min(i + size, n)
        if j < n:
            k = text.rfind(" ", i + size // 2, j)
            nl = text.rfind("\n", i + size // 2, j)
            k = max(k, nl)
            if k != -1:
                j = k + 1
        out.append(text[i:j])
        i = j
    return out
