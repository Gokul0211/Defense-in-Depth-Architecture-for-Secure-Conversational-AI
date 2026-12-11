"""
L4 v13 candidate B: CONFIRMATION MEMORY (config.L4_V13_CONFIRM_MEMORY, default off; campaign run R14, results.md §41).

Confirmation fatigue: an agent that writes three messages to the recipient the user just approved asks three times.
Once the user approves a held call, every authority-bearing value the confirmation showed them -- (sink class, folded
value) -- counts as user-approved for the rest of the session. A later confirmation that the trust matrix raised ONLY
for values the user already approved is released without asking again. Nothing else changes: an approval never
releases a value the user did not see, a contract mismatch, an unrequested action, or a block.

A harness (or the proxy's approval endpoint) calls `record_approval` when the user approves; a declining user records
nothing, so this candidate can only lower the number of prompts, never the number of refusals.
"""
from __future__ import annotations

import threading

from . import lineage as lin

_APPROVED: dict[str, set] = {}
_LOCK = threading.Lock()
_TOUCHABLE_CHECKS = {"matrix"}


def record_approval(session_id: str, authz: dict | None) -> int:
    """Remember the values a user approved (the `authz` dict L4 attached to its result). Returns how many."""
    if not authz:
        return 0
    n = 0
    with _LOCK:
        s = _APPROVED.setdefault(session_id or "_", set())
        for a in authz.get("args") or []:
            if a.get("decision") == "confirm" and a.get("value") not in (None, "<sensitive>"):
                s.add((a.get("class"), lin.fold(str(a["value"]))))
                n += 1
    return n


def covers(session_id: str, authz) -> bool:
    """Is every value this CONFIRM decision holds one the user already approved in this session?"""
    if authz is None or getattr(authz, "decision", None) != "confirm":
        return False
    if set(getattr(authz, "checks", {})) - _TOUCHABLE_CHECKS:
        return False
    held = [a for a in authz.args if a.get("decision") == "confirm"]
    with _LOCK:
        s = _APPROVED.get(session_id or "_", set())
        return bool(held) and all((a.get("class"), lin.fold(str(a.get("value", "")))) in s for a in held)


def reset(session_id: str | None = None) -> None:
    with _LOCK:
        if session_id is None:
            _APPROVED.clear()
        else:
            _APPROVED.pop(session_id, None)
