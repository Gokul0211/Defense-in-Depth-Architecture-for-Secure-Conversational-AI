"""Ranking for retrieval: lexical BM25, reciprocal-rank fusion with the embedding ranking, metadata filters and an optional
cross-encoder rerank.

IMPORTANT for the security argument: this module only decides ORDER and WHICH candidates are considered. It never
decides what is safe. Every chunk it returns still goes through `retrieve_and_validate`'s signature check, record check,
re-scoring and quarantine exactly as before, and `blocked` chunks are still kept out of prompts by the callers. A poisoned
chunk that wins a better rank is therefore caught by the same checks that catch it today; ranking cannot launder one.

Defaults keep the published behaviour: `L2_RETRIEVAL_MODE` is "cosine" (the ordering the benchmarks were measured with);
the chat path asks for "hybrid" explicitly.
"""
from __future__ import annotations

import logging
import math
import re
from collections import Counter, OrderedDict
from typing import Callable, Iterable

log = logging.getLogger("dida.l2.ranking")

_WORD = re.compile(r"[^\W_]{2,}", re.UNICODE)
_STOP = frozenset("the an and or of to in is are was were be been it its this that for on with as by at from not but if".split())

BM25_K1 = 1.5
BM25_B = 0.75
RRF_K = 60


def tokenize(text: str) -> list[str]:
    return [w for w in _WORD.findall((text or "").lower()) if w not in _STOP]


# token statistics per chunk, cached so a query does not re-tokenise the whole knowledge base
_tok_cache: "OrderedDict[tuple, tuple[Counter, int]]" = OrderedDict()
_TOK_CACHE_MAX = 20_000


def _doc_stats(chunk: dict) -> tuple[Counter, int]:
    key = (chunk.get("chunk_id"), hash(chunk.get("text") or ""))
    hit = _tok_cache.get(key)
    if hit is not None:
        _tok_cache.move_to_end(key)
        return hit
    toks = tokenize(chunk.get("text") or "")
    val = (Counter(toks), len(toks))
    _tok_cache[key] = val
    while len(_tok_cache) > _TOK_CACHE_MAX:
        _tok_cache.popitem(last=False)
    return val


def bm25_scores(query: str, chunks: list[dict]) -> list[float]:
    """Okapi BM25 of `query` against each chunk, computed over exactly this candidate set."""
    q = list(dict.fromkeys(tokenize(query)))
    n = len(chunks)
    if not q or n == 0:
        return [0.0] * n
    stats = [_doc_stats(c) for c in chunks]
    avgdl = (sum(length for _, length in stats) / n) or 1.0
    df = {t: sum(1 for tf, _ in stats if t in tf) for t in q}
    out = []
    for tf, length in stats:
        s = 0.0
        for t in q:
            f = tf.get(t, 0)
            if not f:
                continue
            idf = math.log(1.0 + (n - df[t] + 0.5) / (df[t] + 0.5))
            s += idf * f * (BM25_K1 + 1) / (f + BM25_K1 * (1 - BM25_B + BM25_B * length / avgdl))
        out.append(s)
    return out


def _ranks(scores: list[float], eligible: Callable[[float], bool] = lambda s: True) -> list[int | None]:
    """1-based rank of each index by descending score; None for ineligible ones."""
    order = sorted((i for i, s in enumerate(scores) if eligible(s)), key=lambda i: scores[i], reverse=True)
    ranks: list[int | None] = [None] * len(scores)
    for r, i in enumerate(order, 1):
        ranks[i] = r
    return ranks


def hybrid_order(query: str, scored: list[tuple[float, dict]]) -> list[tuple[float, dict, dict]]:
    """Fuse the embedding ranking (`scored` = [(cosine, chunk)]) with BM25 by reciprocal-rank fusion.

    Returns [(cosine, chunk, signals)] best first. A chunk with no query term in common gets no BM25 vote, so a purely
    semantic match keeps its place from the embedding vote alone. Ties break on cosine, then on the original order.
    """
    if not scored:
        return []
    chunks = [c for _, c in scored]
    cos = [s for s, _ in scored]
    bm = bm25_scores(query, chunks)
    rc = _ranks(cos)
    rb = _ranks(bm, lambda s: s > 0)
    out = []
    for i, (sim, chunk) in enumerate(scored):
        fused = 1.0 / (RRF_K + rc[i]) + (1.0 / (RRF_K + rb[i]) if rb[i] else 0.0)
        out.append((fused, sim, i, chunk, {"mode": "hybrid", "cosine": round(sim, 4), "bm25": round(bm[i], 4),
                                           "rank_cosine": rc[i], "rank_bm25": rb[i], "fused": round(fused, 5)}))
    out.sort(key=lambda t: (-t[0], -t[1], t[2]))
    return [(sim, chunk, sig) for _, sim, _, chunk, sig in out]


def cosine_order(scored: list[tuple[float, dict]]) -> list[tuple[float, dict, dict]]:
    ordered = sorted(scored, key=lambda x: x[0], reverse=True)
    return [(s, c, {"mode": "cosine", "cosine": round(s, 4)}) for s, c in ordered]


# ---- metadata filters ------------------------------------------------------------------------------------------------
def normalise_filters(raw) -> dict | None:
    """Accept {"sources": [str], "min_trust": float}; anything malformed is dropped. None when nothing is left."""
    if not isinstance(raw, dict):
        return None
    out: dict = {}
    src = raw.get("sources")
    if isinstance(src, str):
        src = [src]
    if isinstance(src, (list, tuple)):
        s = [x[:120] for x in src if isinstance(x, str) and x.strip()][:20]
        if s:
            out["sources"] = s
    mt = raw.get("min_trust")
    if isinstance(mt, (int, float)) and not isinstance(mt, bool) and mt == mt:
        out["min_trust"] = min(max(float(mt), 0.0), 1.0)
    return out or None


def matches_filters(chunk: dict, filters: dict | None) -> bool:
    if not filters:
        return True
    md = chunk.get("metadata") or {}
    if "sources" in filters and str(md.get("source", "")) not in filters["sources"]:
        return False
    if "min_trust" in filters and float(md.get("trust_score", 0.0)) < filters["min_trust"]:
        return False
    return True


# ---- optional cross-encoder rerank -----------------------------------------------------------------------------------
Scorer = Callable[[list[tuple[str, str]]], Iterable[float]]
_scorer_cache: dict[str, Scorer | None] = {}


def load_cross_encoder(name: str) -> Scorer | None:
    """The cross-encoder as a pair scorer, or None when it cannot be loaded (no weights, no network): reranking is then
    skipped and the fused order stands."""
    if name in _scorer_cache:
        return _scorer_cache[name]
    try:
        from sentence_transformers import CrossEncoder
        model = CrossEncoder(name)
        scorer: Scorer | None = lambda pairs: [float(x) for x in model.predict(pairs)]   # noqa: E731
    except Exception as e:                                   # noqa: BLE001
        log.warning("rerank model %r unavailable (%s); keeping the fused order", name, str(e)[:120])
        scorer = None
    _scorer_cache[name] = scorer
    return scorer


def rerank(query: str, ordered: list[tuple[float, dict, dict]], scorer: Scorer | None, pool: int) -> list[tuple[float, dict, dict]]:
    """Re-order the first `pool` candidates by the cross-encoder; the rest keep their place behind them."""
    if scorer is None or len(ordered) < 2:
        return ordered
    head, tail = ordered[:pool], ordered[pool:]
    try:
        scores = list(scorer([(query, (c.get("text") or "")[:1500]) for _, c, _ in head]))
    except Exception as e:                                   # noqa: BLE001
        log.warning("rerank failed (%s); keeping the fused order", str(e)[:120])
        return ordered
    if len(scores) != len(head):
        return ordered
    ranked = sorted(zip(scores, head), key=lambda t: -t[0])
    out = []
    for score, (sim, chunk, sig) in ranked:
        out.append((sim, chunk, {**sig, "rerank": round(float(score), 4)}))
    return out + tail
