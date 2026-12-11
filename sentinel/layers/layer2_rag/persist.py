"""Keep the shared knowledge base across restarts, without trusting the file.

`chunk_store` holds the knowledge base in memory only, and its chunks are signed with a per-process key, so a restart used
to lose both. This module saves the three tiers (retrievable, held for review, quarantined) to SQLite and loads them back
through the SAME integrity checks retrieval uses:

  * the signing key becomes stable (DIDA_PROVENANCE_KEY, else a random key kept beside the database, mode 0600);
  * on load every chunk must pass `verify_chunk` (text) and, when it has one, `verify_record` (verdict, source, embedding).
    A chunk that fails goes to the QUARANTINE tier, whatever tier it was saved in: editing the file can demote a document
    but never promote one into retrieval;
  * session-scoped content (tool outputs) is never saved.

The library path (evaluations, benchmarks) never calls this; only the served app does, so measured behaviour is unchanged.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading

import numpy as np

from . import chunk_store as cs
from . import provenance

log = logging.getLogger("dida.l2.persist")

TIERS = (("kb", cs.collection), ("review", cs.review_store), ("quarantine", cs.quarantine_store))


def _json_default(o):
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, np.generic):
        return o.item()
    return str(o)


def install_stable_key(db_path: str) -> bytes:
    """Make the provenance signing key survive restarts. An explicit DIDA_PROVENANCE_KEY is left alone."""
    if os.getenv("DIDA_PROVENANCE_KEY"):
        return provenance.PROVENANCE_SECRET
    kp = os.path.join(os.path.dirname(os.path.abspath(db_path)) or ".", ".provenance_key")
    key = b""
    if os.path.exists(kp):
        with open(kp, "rb") as f:
            key = f.read().strip()
    if len(key) < 32:
        os.makedirs(os.path.dirname(kp), mode=0o700, exist_ok=True)
        key = os.urandom(32).hex().encode()
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    provenance.PROVENANCE_SECRET = key
    return key


class KbPersistence:
    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", mode=0o700, exist_ok=True)   # a new data folder is private
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if path != ":memory:":
            try:
                os.chmod(path, 0o600)           # conversations and documents: readable by this user only
            except OSError:
                pass                            # e.g. Windows: permissions work differently there
        self._lock = threading.RLock()
        self._last: tuple | None = None
        with self._lock:
            self._db.executescript("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS kb ("
                                   "chunk_id TEXT PRIMARY KEY, tier TEXT NOT NULL, body TEXT NOT NULL);")

    @staticmethod
    def _fingerprint() -> tuple:
        return tuple(sorted((tier, cid) for tier, store in TIERS for cid in store.keys()))

    def sync(self) -> bool:
        """Write the stores if which chunks are in which tier changed since the last write. True when it wrote."""
        fp = self._fingerprint()
        with self._lock:
            if fp == self._last:
                return False
            rows = [(cid, tier, json.dumps(chunk, default=_json_default, ensure_ascii=False))
                    for tier, store in TIERS for cid, chunk in list(store.items())]
            self._db.execute("BEGIN")
            try:
                self._db.execute("DELETE FROM kb")
                self._db.executemany("INSERT INTO kb VALUES (?,?,?)", rows)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            self._last = fp
            return True

    def load(self) -> dict:
        """Put saved chunks back. Returns counts: loaded per tier, `demoted` (failed verification -> quarantine)."""
        stats = {"kb": 0, "review": 0, "quarantine": 0, "demoted": 0, "unreadable": 0}
        with self._lock:
            rows = self._db.execute("SELECT chunk_id, tier, body FROM kb").fetchall()
        stores = dict(TIERS)
        for cid, tier, body in rows:
            try:
                chunk = json.loads(body)
                text, md = chunk["text"], chunk.get("metadata") or {}
                ok = provenance.verify_chunk(cid, text, md.get("signature", ""))
                if ok and md.get("record_signature"):
                    ok = provenance.verify_record(cid, text, md, chunk.get("embedding"), md["record_signature"])
                if tier not in stores or chunk.get("chunk_id") != cid:
                    raise ValueError("bad tier or id")
            except Exception:                                          # noqa: BLE001
                stats["unreadable"] += 1
                log.warning("knowledge-base row %s could not be read and was skipped", cid)
                continue
            if not ok:
                chunk["quarantined"] = True
                chunk["reason"] = "Quarantined on reload: the stored document failed its integrity check (edited outside DIDA?)"
                cs.quarantine_store[cid] = chunk
                stats["demoted"] += 1
                log.warning("knowledge-base chunk %s failed verification on reload and was quarantined", cid)
                continue
            stores[tier][cid] = chunk
            stats[tier] += 1
            if tier in ("kb", "review"):
                cs._kb_digests[cs._norm_digest(text)] = cid
        self._last = self._fingerprint()
        return stats

    def close(self) -> None:
        with self._lock:
            self._db.close()
