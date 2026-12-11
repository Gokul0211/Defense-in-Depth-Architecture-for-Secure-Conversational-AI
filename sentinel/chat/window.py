"""The slice of a session's history that is sent to the model.

The full history stays on the session (memory and summaries build on it); only the window below is sent, so a long
conversation can never overflow the model's context. Token counts are an estimate (about 4 characters per token),
deliberately conservative: it only has to keep the window comfortably inside the model's limit.
"""
from __future__ import annotations

PER_MESSAGE_OVERHEAD = 4


def estimate_tokens(text: str) -> int:
    return (len(text or "") + 3) // 4 + PER_MESSAGE_OVERHEAD


def trim_history(history: list[dict], max_tokens: int, max_messages: int) -> tuple[list[dict], int]:
    """Newest messages that fit `max_tokens` / `max_messages`. Returns (window, number of messages dropped).

    * the last message (the turn being answered) is always kept, even alone over budget;
    * the window never starts with an assistant message (it would answer a question the model cannot see).
    """
    if not history:
        return [], 0
    picked: list[dict] = []
    used = 0
    for m in reversed(history):
        cost = estimate_tokens(str(m.get("content", "")))
        if picked and (len(picked) >= max_messages or used + cost > max_tokens):
            break
        picked.append(m)
        used += cost
    picked.reverse()
    while len(picked) > 1 and picked[0].get("role") != "user":
        picked.pop(0)
    return picked, len(history) - len(picked)
