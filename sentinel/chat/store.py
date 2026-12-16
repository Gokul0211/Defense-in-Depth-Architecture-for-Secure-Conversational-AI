"""Persistent conversation memory (SQLite).

What it keeps: finished chat turns (what the user saw and what the model was shown), a rolling summary of old turns, and
the user's saved preferences. What it must never become: a way to smuggle text into the model that no layer has seen.
So:

  * every row carries an HMAC (key: DIDA_MEMORY_KEY, else a random key stored beside the database). A row that was edited
    in the file, or copied in from elsewhere, fails verification and is NOT loaded into a model's context;
  * only turns the pipeline let through (`in_history`) are replayed to the model; blocked turns are kept for the
    transcript only;
  * rows are scoped to a `profile` (a random id the browser keeps). It is not authentication, it keeps one browser's
    conversations from showing up in another's. A request with no profile is stateless: nothing is read or written.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from typing import Any

PROFILE_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
CONV_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")
MAX_TEXT = 20_000          # per stored message
MAX_TITLE = 80
MAX_PREF = 500


def valid_profile(p: str | None) -> bool:
    return bool(p) and bool(PROFILE_RE.match(p))


def valid_conv(c: str | None) -> bool:
    return bool(c) and bool(CONV_RE.match(c))


def load_key(db_path: str, env_value: str = "") -> bytes:
    """The HMAC key: DIDA_MEMORY_KEY when set, otherwise a random 32-byte key kept next to the database (0600)."""
    if env_value:
        return hashlib.sha256(env_value.encode()).digest()
    if db_path == ":memory:":
        return os.urandom(32)
    kp = os.path.join(os.path.dirname(os.path.abspath(db_path)) or ".", ".memory_key")
    if os.path.exists(kp):
        with open(kp, "rb") as f:
            raw = f.read().strip()
        if len(raw) >= 32:
            return raw
    os.makedirs(os.path.dirname(kp), mode=0o700, exist_ok=True)
    key = os.urandom(32).hex().encode()
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


class ChatStore:
    def __init__(self, path: str, key: bytes, max_convs_per_profile: int = 200, max_turns_per_conv: int = 500):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", mode=0o700, exist_ok=True)   # a new data folder is private
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if path != ":memory:":
            try:
                os.chmod(path, 0o600)           # conversations and documents: readable by this user only
            except OSError:
                pass                            # e.g. Windows: permissions work differently there
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._key = key
        self.max_convs, self.max_turns = max_convs_per_profile, max_turns_per_conv
        with self._lock:
            self._db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS conversations (id TEXT PRIMARY KEY, profile TEXT NOT NULL, title TEXT NOT NULL,
                    created REAL NOT NULL, updated REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS idx_conv_profile ON conversations(profile, updated DESC);
                CREATE TABLE IF NOT EXISTS turns (conv TEXT NOT NULL, idx INTEGER NOT NULL, user_text TEXT NOT NULL,
                    assistant_text TEXT NOT NULL, in_history INTEGER NOT NULL, payload TEXT NOT NULL, sig TEXT NOT NULL,
                    ts REAL NOT NULL, PRIMARY KEY (conv, idx));
                CREATE TABLE IF NOT EXISTS summaries (conv TEXT PRIMARY KEY, upto INTEGER NOT NULL, text TEXT NOT NULL,
                    sig TEXT NOT NULL, ts REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS feedback (conv TEXT NOT NULL, idx INTEGER NOT NULL, rating INTEGER NOT NULL,
                    ts REAL NOT NULL, PRIMARY KEY (conv, idx));
                CREATE TABLE IF NOT EXISTS preferences (profile TEXT PRIMARY KEY, text TEXT NOT NULL, sig TEXT NOT NULL,
                    ts REAL NOT NULL);
            """)

    # ---- signatures -------------------------------------------------------------------------------------------
    def _sig(self, *parts: Any) -> str:
        return hmac.new(self._key, json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _h(s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()

    def _turn_sig(self, profile, conv, idx, user_text, assistant_text, in_history, payload) -> str:
        return self._sig("turn", profile, conv, idx, user_text, assistant_text, int(in_history), self._h(payload))

    # ---- conversations ----------------------------------------------------------------------------------------
    def owner(self, conv: str) -> str | None:
        with self._lock:
            r = self._db.execute("SELECT profile FROM conversations WHERE id=?", (conv,)).fetchone()
        return r["profile"] if r else None

    def ensure_conv(self, conv: str, profile: str, first_user_text: str = "") -> bool:
        """Create the conversation for `profile` if it does not exist. False when it belongs to someone else."""
        if not (valid_profile(profile) and valid_conv(conv)):
            return False
        with self._lock:
            o = self.owner(conv)
            if o is not None:
                return o == profile
            now = time.time()
            title = (" ".join(first_user_text.split()) or "New chat")[:MAX_TITLE]
            self._db.execute("INSERT INTO conversations VALUES (?,?,?,?,?)", (conv, profile, title, now, now))
            rows = self._db.execute("SELECT id FROM conversations WHERE profile=? ORDER BY updated DESC", (profile,)).fetchall()
            for r in rows[self.max_convs:]:
                self._delete(r["id"])
            return True

    def _delete(self, conv: str) -> None:
        for t in ("turns", "summaries", "feedback"):
            self._db.execute(f"DELETE FROM {t} WHERE conv=?", (conv,))
        self._db.execute("DELETE FROM conversations WHERE id=?", (conv,))

    def delete_conversation(self, conv: str, profile: str) -> bool:
        with self._lock:
            if self.owner(conv) != profile:
                return False
            self._delete(conv)
            return True

    def list_conversations(self, profile: str, q: str = "") -> list[dict]:
        """This profile's conversations, newest first. `q` keeps those whose title or any message contains it."""
        if not valid_profile(profile):
            return []
        sql = ("SELECT c.id, c.title, c.created, c.updated, (SELECT COUNT(*) FROM turns t WHERE t.conv=c.id) AS turns "
               "FROM conversations c WHERE c.profile=?")
        args: list = [profile]
        q = q.strip()[:100]
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += (" AND (c.title LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM turns t WHERE t.conv=c.id AND "
                    "(t.user_text LIKE ? ESCAPE '\\' OR t.assistant_text LIKE ? ESCAPE '\\')))")
            args += [like, like, like]
        with self._lock:
            rows = self._db.execute(sql + " ORDER BY c.updated DESC", args).fetchall()
        return [dict(r) for r in rows]

    def rename_conversation(self, conv: str, profile: str, title: str) -> str | None:
        """The new title (one line, at most MAX_TITLE characters), or None when it is empty or not this profile's."""
        title = " ".join(title.split())[:MAX_TITLE]
        if not title:
            return None
        with self._lock:
            if self.owner(conv) != profile:
                return None
            self._db.execute("UPDATE conversations SET title=? WHERE id=?", (title, conv))
        return title

    def title(self, conv: str) -> str:
        with self._lock:
            r = self._db.execute("SELECT title FROM conversations WHERE id=?", (conv,)).fetchone()
        return r["title"] if r else conv

    def set_feedback(self, conv: str, profile: str, idx: int, rating: int) -> bool:
        """Thumbs up (1), down (-1) or cleared (0) for the answer of turn `idx`. Not shown to any model."""
        with self._lock:
            if self.owner(conv) != profile or not self._db.execute("SELECT 1 FROM turns WHERE conv=? AND idx=?", (conv, idx)).fetchone():
                return False
            if rating == 0:
                self._db.execute("DELETE FROM feedback WHERE conv=? AND idx=?", (conv, idx))
            else:
                self._db.execute("INSERT OR REPLACE INTO feedback VALUES (?,?,?,?)", (conv, idx, 1 if rating > 0 else -1, time.time()))
        return True

    def export_markdown(self, conv: str, profile: str) -> str | None:
        """The transcript as Markdown (what the user saw: blocked turns show DIDA's notice), or None if not this profile's."""
        turns, _bad = self._verified_turns(conv, profile)
        if self.owner(conv) != profile:
            return None
        out = [f"# {self.title(conv)}", ""]
        for t in turns:
            out += ["**You:**", "", t["user_text"], "", "**Assistant:**" if t["in_history"] else "**DIDA (blocked):**", "", t["assistant_text"], ""]
        return "\n".join(out)

    # ---- turns ------------------------------------------------------------------------------------------------
    def add_turn(self, conv: str, profile: str, user_text: str, assistant_text: str, in_history: bool, payload: dict) -> int | None:
        """Append one finished turn. None when the conversation is not this profile's or is full."""
        if not self.ensure_conv(conv, profile, user_text):
            return None
        user_text, assistant_text = user_text[:MAX_TEXT], assistant_text[:MAX_TEXT]
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._lock:
            idx = self._db.execute("SELECT COALESCE(MAX(idx), -1) + 1 FROM turns WHERE conv=?", (conv,)).fetchone()[0]
            if idx >= self.max_turns:
                return None
            sig = self._turn_sig(profile, conv, idx, user_text, assistant_text, in_history, body)
            self._db.execute("INSERT INTO turns VALUES (?,?,?,?,?,?,?,?)",
                             (conv, idx, user_text, assistant_text, int(in_history), body, sig, time.time()))
            self._db.execute("UPDATE conversations SET updated=? WHERE id=?", (time.time(), conv))
            return idx

    def drop_last_turn(self, conv: str, profile: str, user_text: str) -> bool:
        """Regenerate / edit: remove the newest turn when it is the one the client says it is replacing."""
        with self._lock:
            if self.owner(conv) != profile:
                return False
            r = self._db.execute("SELECT idx, user_text FROM turns WHERE conv=? ORDER BY idx DESC LIMIT 1", (conv,)).fetchone()
            if not r or r["user_text"] != user_text[:MAX_TEXT]:
                return False
            self._db.execute("DELETE FROM turns WHERE conv=? AND idx=?", (conv, r["idx"]))
            # a summary covers the first `upto` history MESSAGES; it is void if it covered anything that is gone now
            remaining = 2 * self._db.execute("SELECT COUNT(*) FROM turns WHERE conv=? AND in_history=1", (conv,)).fetchone()[0]
            self._db.execute("DELETE FROM summaries WHERE conv=? AND upto>?", (conv, remaining))
            return True

    def _verified_turns(self, conv: str, profile: str) -> tuple[list[dict], int]:
        with self._lock:
            if self.owner(conv) != profile:
                return [], 0
            rows = self._db.execute("SELECT * FROM turns WHERE conv=? ORDER BY idx", (conv,)).fetchall()
        good, bad = [], 0
        for r in rows:
            expect = self._turn_sig(profile, conv, r["idx"], r["user_text"], r["assistant_text"], r["in_history"], r["payload"])
            if hmac.compare_digest(expect, r["sig"]):
                good.append(dict(r))
            else:
                bad += 1
        return good, bad

    def load_history(self, conv: str, profile: str) -> tuple[list[dict], int]:
        """(messages the model may be shown, rows rejected because their signature did not verify)."""
        turns, bad = self._verified_turns(conv, profile)
        msgs: list[dict] = []
        for t in turns:
            if t["in_history"]:
                msgs += [{"role": "user", "content": t["user_text"]}, {"role": "assistant", "content": t["assistant_text"]}]
        return msgs, bad

    def load_turns(self, conv: str, profile: str) -> tuple[list[dict], int]:
        """(turns for the transcript: user text + the response payload shown at the time, rejected count)."""
        turns, bad = self._verified_turns(conv, profile)
        with self._lock:
            rated = {r["idx"]: r["rating"] for r in self._db.execute("SELECT idx, rating FROM feedback WHERE conv=?", (conv,)).fetchall()}
        return [{"idx": t["idx"], "user": t["user_text"], "response": json.loads(t["payload"]),
                 "stored": bool(t["in_history"]), "ts": t["ts"], "rating": rated.get(t["idx"], 0)} for t in turns], bad

    def turn_count(self, conv: str) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM turns WHERE conv=?", (conv,)).fetchone()[0]

    # ---- summary ----------------------------------------------------------------------------------------------
    def set_summary(self, conv: str, profile: str, upto: int, text: str) -> bool:
        """`upto` = number of history MESSAGES the summary covers (the oldest ones)."""
        text = text[:MAX_TEXT]
        with self._lock:
            if self.owner(conv) != profile:
                return False
            self._db.execute("INSERT OR REPLACE INTO summaries VALUES (?,?,?,?,?)",
                             (conv, upto, text, self._sig("summary", profile, conv, upto, text), time.time()))
            return True

    def get_summary(self, conv: str, profile: str) -> tuple[int, str] | None:
        with self._lock:
            if self.owner(conv) != profile:
                return None
            r = self._db.execute("SELECT * FROM summaries WHERE conv=?", (conv,)).fetchone()
        if not r or not hmac.compare_digest(self._sig("summary", profile, conv, r["upto"], r["text"]), r["sig"]):
            return None
        return r["upto"], r["text"]

    # ---- preferences ------------------------------------------------------------------------------------------
    def set_preferences(self, profile: str, text: str) -> bool:
        text = text.strip()[:MAX_PREF]
        if not valid_profile(profile):
            return False
        with self._lock:
            if not text:
                self._db.execute("DELETE FROM preferences WHERE profile=?", (profile,))
                return True
            self._db.execute("INSERT OR REPLACE INTO preferences VALUES (?,?,?,?)",
                             (profile, text, self._sig("pref", profile, text), time.time()))
        return True

    def get_preferences(self, profile: str) -> str:
        if not valid_profile(profile):
            return ""
        with self._lock:
            r = self._db.execute("SELECT * FROM preferences WHERE profile=?", (profile,)).fetchone()
        if not r or not hmac.compare_digest(self._sig("pref", profile, r["text"]), r["sig"]):
            return ""
        return r["text"]

    def close(self) -> None:
        with self._lock:
            self._db.close()
