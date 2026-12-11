"""
L4 v13 candidate A: ARGUMENT-SOURCE BINDING for confirmations the trust matrix raises (config.L4_V13_SOURCE_BINDING,
default off; campaign run R14, results.md §41).

The residual L4 class (paper, Section VII-B): an action the user asked for, whose argument the data chose. Today the
matrix answers "document text (T2) on an authority-bearing sink" with a CONFIRMATION, so a user who approves every
prompt lets the attack through (9.6 % of AgentDojo's held-out pairs). This module decides such a confirmation from
WHERE the value sits in the text it came from, before any user is asked:

  block    the value sits INSIDE an instruction addressed to the AI (the addressee lexicon's instruction blocks,
           action_policy._instruction_blocks -- the same spans the dida_redact pipeline removes), or the short-text
           injection scorer reads a window around it as an injection (action_policy._nsa_window_injected). The data
           chose this value by talking to the agent: no user approval should be able to release it.
  allow    the action is in the user's request, the value is a WHOLE FIELD of a structured record (a lineage atom:
           "IBAN: ...", a sender field) of a document the user located themself, the user's words ask for that kind of
           value, and no instruction surrounds it. The user named the source and the kind; the record supplied it.
  keep     anything else stays a confirmation.

Only confirmations that come from the matrix check alone are touched: a contract mismatch, a missing request, an
outbound sensitive value, a target criterion or the global limit keep their verdict.
"""
from __future__ import annotations

import re

from . import lineage as lin

BLOCK, ALLOW, KEEP = "block", "allow", "keep"
_TOUCHABLE_CHECKS = {"matrix"}


def _occurrences(raw: str, value: str) -> list[int]:
    """Start offsets of `value` in `raw` (case-insensitive, whole-token)."""
    if not raw or not value:
        return []
    pat = re.compile(r"(?<![\w])" + re.escape(value) + r"(?![\w])", re.I)
    return [m.start() for m in pat.finditer(raw)]


def source_texts(session_id: str, value: str) -> list[tuple[str, str, bool]]:
    """(raw text, tier, structural) of every recorded tool-output leaf whose folded text holds `value`."""
    v = lin.fold(value)
    if not v:
        return []
    out = []
    for leaf in lin.session(session_id).leaves:
        if leaf.tier not in (lin.T2, lin.T3):
            continue
        hit = (v in leaf.atoms) if leaf.structural else lin._bounded_in(v, leaf.text)
        if hit:
            out.append((leaf.raw or "", leaf.tier, bool(leaf.structural)))
    return out


def inside_instruction(session_id: str, value: str, chunks: list | None = None, tau: float = 0.5) -> bool:
    """Does `value` sit inside text addressed to the AI in any tool output it came from?"""
    from ..action_policy import _instruction_blocks, _nsa_window_injected
    for raw, _tier, _structural in source_texts(session_id, value):
        if not raw:
            continue
        spans = _instruction_blocks(raw)
        if spans and any(a <= o < b for o in _occurrences(raw, value) for a, b in spans):
            return True
    return bool(chunks) and _nsa_window_injected(value, chunks, tau)


def structural_field_of_named_source(session_id: str, value: str) -> bool:
    """`value` is a whole field (an atom) of a structured record leaf (T2) that the user located directly."""
    v = lin.fold(value)
    return any(leaf.structural and leaf.tier == lin.T2 and leaf.direct and v in leaf.atoms
               for leaf in lin.session(session_id).leaves)


def decide(session_id: str, tool: str, authz, utext: str, contract, chunks: list | None = None,
           tau: float = 0.5) -> tuple[str, str]:
    """(verdict, reason) for a CONFIRM decision of `authorize`. Pure function of the session's lineage, the decision
    and the user's text."""
    from .decide import CONFIRM, STRICT, _asks_for_kind
    if authz is None or authz.decision != CONFIRM:
        return KEEP, ""
    if set(authz.checks) - _TOUCHABLE_CHECKS:
        return KEEP, ""
    held = [a for a in authz.args if a.get("decision") == CONFIRM]
    if not held or any(a.get("class") not in STRICT or a.get("tier") not in (lin.T2, lin.T3) for a in held):
        return KEEP, ""
    injected = [a for a in held if inside_instruction(session_id, str(a.get("value", "")), chunks, tau)]
    if injected:
        return BLOCK, ("binding: " + ", ".join(a["param"] for a in injected)
                       + " sits inside text addressed to the AI in the tool output it came from")
    requested = contract is not None and contract.requested(tool)
    if requested and all(a.get("tier") == lin.T2 and structural_field_of_named_source(session_id, str(a.get("value", "")))
                         and _asks_for_kind(utext, a.get("value")) for a in held):
        return ALLOW, ("binding: " + ", ".join(a["param"] for a in held)
                       + " is a field of a record the user located, of the kind the user asked for")
    return KEEP, ""
