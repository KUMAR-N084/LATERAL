"""A sender's local outbox: events wait on disk (SQLite) until LATERAL confirms each one.

Used only by the senders (the Corvane intranet and the Windows collector), never as LATERAL's database: MongoDB stays the
database. An event is written here before the sender reports it as queued, and removed only when LATERAL answers that it
was accepted or that it already had it (a duplicate). Events LATERAL refuses for good move to the dead-letter table with the
reason. Everything else is retried later, with a growing pause. A restart finds everything that was still waiting.
"""
import json
import random
from contextlib import contextmanager
import sqlite3
import threading
import time
from pathlib import Path

MAX_PAUSE = 300                     # seconds; the longest wait between tries of one event

SCHEMA = """
CREATE TABLE IF NOT EXISTS pending (id INTEGER PRIMARY KEY AUTOINCREMENT, sid TEXT UNIQUE NOT NULL, body TEXT NOT NULL,
                                    created REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL DEFAULT 0,
                                    last_error TEXT);
CREATE TABLE IF NOT EXISTS dead (sid TEXT PRIMARY KEY, body TEXT NOT NULL, reason TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS stats (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS pending_due ON pending (next_try, id);
"""


class Outbox:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()                  # one sender process; its threads take turns on the connection
        self.db = sqlite3.connect(self.path, timeout=30, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")    # on disk before the call returns, even if the computer loses power
        self.db.executescript(SCHEMA)

    @contextmanager
    def _tx(self):
        """All or nothing: a failure part-way rolls back, so the outbox is never left half-changed."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _bump(self, key: str, n: int) -> None:
        self.db.execute("INSERT INTO stats(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
                        (key, n))

    def add(self, event: dict) -> bool:
        """Keep one event until LATERAL confirms it. Its source_event_id stays the same on every try, so a repeat is
        recognised by LATERAL; adding the same event twice here keeps one copy. True when it was new."""
        with self.lock:
            cur = self.db.execute("INSERT OR IGNORE INTO pending(sid, body, created) VALUES(?, ?, ?)",
                                  (event["source_event_id"], json.dumps(event, separators=(",", ":")), time.time()))
            return cur.rowcount == 1

    def due(self, limit: int = 100, ignore_pause: bool = False) -> list[dict]:
        with self.lock:
            q = "SELECT body FROM pending" + ("" if ignore_pause else " WHERE next_try <= ?") + " ORDER BY id LIMIT ?"
            rows = self.db.execute(q, (limit,) if ignore_pause else (time.time(), limit)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def confirm(self, accepted: list[str], duplicates: list[str]) -> None:
        with self._tx():
            for sid in accepted + duplicates:
                self.db.execute("DELETE FROM pending WHERE sid = ?", (sid,))
            self._bump("accepted", len(accepted))
            self._bump("duplicates", len(duplicates))

    def reject(self, sid: str, reason: str) -> None:
        """LATERAL refused this event for good: keep it, with the reason, out of the sending queue."""
        with self._tx():
            row = self.db.execute("SELECT body FROM pending WHERE sid = ?", (sid,)).fetchone()
            if row:
                self.db.execute("INSERT OR REPLACE INTO dead(sid, body, reason, at) VALUES(?, ?, ?, ?)",
                                (sid, row[0], reason[:300], time.time()))
                self.db.execute("DELETE FROM pending WHERE sid = ?", (sid,))
                self._bump("rejected", 1)

    def later(self, sids: list[str], error: str) -> None:
        """Not delivered this time (network, LATERAL busy or stopped, key refused): try again after a growing pause."""
        with self._tx():
            for sid in sids:
                row = self.db.execute("SELECT attempts FROM pending WHERE sid = ?", (sid,)).fetchone()
                if row:
                    pause = min(MAX_PAUSE, 2 ** min(row[0], 9)) * random.uniform(0.8, 1.2)
                    self.db.execute("UPDATE pending SET attempts = attempts + 1, next_try = ?, last_error = ? WHERE sid = ?",
                                    (time.time() + pause, error[:300], sid))
            self._bump("retries", len(sids))

    def counts(self) -> dict:
        with self.lock:
            pending = self.db.execute("SELECT COUNT(*), MIN(created) FROM pending").fetchone()
            dead = self.db.execute("SELECT COUNT(*) FROM dead").fetchone()[0]
            stats = dict(self.db.execute("SELECT key, value FROM stats").fetchall())
        return {"pending": pending[0], "oldest_pending_seconds": int(time.time() - pending[1]) if pending[1] else 0, "dead": dead,
                "accepted": stats.get("accepted", 0), "duplicates": stats.get("duplicates", 0),
                "rejected": stats.get("rejected", 0), "retries": stats.get("retries", 0)}

    def dead_letters(self, limit: int = 50) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT sid, reason, at FROM dead ORDER BY at DESC LIMIT ?", (limit,)).fetchall()
        return [{"source_event_id": s, "reason": r, "at": a} for s, r, a in rows]

    def close(self) -> None:
        with self.lock:
            self.db.close()
