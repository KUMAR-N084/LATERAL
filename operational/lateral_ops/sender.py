"""Sends events to LATERAL from a source (the Corvane intranet, the Windows collector) without slowing the source down
and without losing events.

emit() writes the event into the sender's outbox on disk (a small SQLite file, see outbox.py) and returns. A background
thread, or the collector's own loop, sends what is due in batches and reads LATERAL's answer for every single event:

  accepted, or duplicate (LATERAL already had it)   delivered: removed from the outbox
  rejected                                          kept in the dead-letter table with LATERAL's reason, never resent,
                                                    never counted as delivered

When the whole request fails:

  network error, LATERAL stopped (5xx), too busy (429),     everything stays in the outbox and is tried again later,
  source key refused or source disabled (401, 403)          with a growing pause (up to 5 minutes)
  too large (413) or not a valid batch (422)                split in halves and sent again, so one bad event cannot
                                                            hold the others back; a single event refused this way is
                                                            dead-lettered with the reason

Events left in a spool file by the previous version of the sender are moved into the outbox at start.
"""
import json
import random
import logging
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from .outbox import MAX_PAUSE, Outbox

log = logging.getLogger("lateral.sender")
BATCH = 100
HEARTBEAT_SECONDS = 60          # so a quiet source still shows as online in the console


class Emitter:
    def __init__(self, api_url: str, source_key: str, outbox_dir: Path, send=None, start: bool = True, name: str = "portal",
                 version: str = "corvane-1", channels: dict | None = None, legacy_spool: Path | None = None):
        self.url = api_url.rstrip("/") + "/api/v1/events/batch"
        self.beat_url = api_url.rstrip("/") + "/api/v1/sources/heartbeat"
        self.key = source_key
        self.box = Outbox(Path(outbox_dir) / f"{name}.sqlite3")
        self.version = version
        self.channels = channels if channels is not None else {"intranet": "running"}   # shown on the console's Sources page
        self.collection = None                     # the Windows collector's last read, error and gaps (see collector.agent)
        self.last_error = None
        self.last_success = None
        self.http = httpx.Client(timeout=10)       # one connection pool for events and heartbeats (tests swap it)
        self.send = send or self._post             # tests pass their own sender; it returns the HTTP response
        self._wake, self._stop = threading.Event(), threading.Event()
        self._fails, self._hold_until = 0, 0.0     # the whole sender waits after LATERAL was busy or out of reach
        if legacy_spool:
            self._import_spool(Path(legacy_spool))
        self.thread = None
        if start:
            self.thread = threading.Thread(target=self._run, name=f"lateral-{name}-sender", daemon=True)
            self.thread.start()

    # ---------------------------------------------------------------- called by the source
    def emit(self, event: dict) -> None:
        """On disk before this returns; sent soon after."""
        self.box.add(event)
        self._wake.set()

    def send_due(self) -> int:
        """Send what is due now (respecting pauses after failures); returns how many events were handled."""
        handled = 0
        while True:
            if time.time() < self._hold_until:     # LATERAL was busy or out of reach: no batch at all until the pause ends
                return handled
            batch = self.box.due(BATCH)
            if not batch:
                return handled
            before = self.box.counts()["pending"]
            self._deliver(batch)
            done = before - self.box.counts()["pending"]
            handled += done
            if done == 0:                          # nothing went through: wait for the pause, do not hammer LATERAL
                return handled

    def flush(self) -> None:
        """Try everything now, even events still in a pause (tests and shutdown). Stops when nothing goes through."""
        while True:
            batch = self.box.due(BATCH, ignore_pause=True)
            if not batch:
                return
            before = self.box.counts()["pending"]
            self._deliver(batch)
            if self.box.counts()["pending"] >= before:
                return

    def close(self) -> None:
        self._stop.set()
        self._wake.set()
        if self.thread:
            self.thread.join(timeout=5)
        self.flush()
        self.box.close()

    def status(self) -> dict:
        c = self.box.counts()
        return c | {"last_error": self.last_error,
                    "last_success": datetime.fromtimestamp(self.last_success, timezone.utc).isoformat() if self.last_success else None}

    def heartbeat(self) -> None:
        """Tell LATERAL the source is up, with honest delivery figures. Failures are only logged."""
        st = self.box.counts()
        try:
            self.http.post(self.beat_url, headers={"X-Source-Key": self.key},
                           json={"version": self.version, "host": socket.gethostname()[:128], "sent_total": st["accepted"],
                                 "channels": {k[:40]: str(v)[:120] for k, v in self.channels.items()},
                                 "last_error": (self.last_error or None) and str(self.last_error)[:300],
                                 "pending": st["pending"], "rejected_total": st["rejected"], "duplicate_total": st["duplicates"],
                                 "last_success": self.status()["last_success"],
                                 **({"collection": self.collection} if self.collection is not None else {})})
        except httpx.HTTPError as e:
            log.info("heartbeat not delivered (%s)", type(e).__name__)

    # ---------------------------------------------------------------- background thread
    def _run(self) -> None:
        last_beat = 0.0
        while not self._stop.is_set():
            if time.monotonic() - last_beat > HEARTBEAT_SECONDS:
                last_beat = time.monotonic()
                self.heartbeat()
            try:
                if self.send_due() == 0:
                    self._wake.wait(1)
                    self._wake.clear()
            except Exception as e:                 # keep sending; say what went wrong
                self.last_error = f"{type(e).__name__}: {e}"
                log.exception("sending failed")
                time.sleep(2)

    def _post(self, events: list[dict]):
        return self.http.post(self.url, json={"events": events}, headers={"X-Source-Key": self.key})

    def _deliver(self, batch: list[dict]) -> None:
        sids = [e["source_event_id"] for e in batch]
        try:
            r = self.send(batch)
        except Exception as e:                     # network down, LATERAL stopped
            self._later(sids, f"LATERAL not reachable ({type(e).__name__})")
            self._hold()
            return
        code = r.status_code
        if code == 200:
            self._fails, self._hold_until = 0, 0.0
            self._settle(sids, r)
            return
        if code in (413, 422) and len(batch) > 1:
            half = len(batch) // 2
            self._deliver(batch[:half])
            self._deliver(batch[half:])
            return
        message = _message(r)
        if code in (413, 422):
            self.box.reject(sids[0], f"refused by LATERAL ({code}): {message}")
            self.last_error = f"event {sids[0]} refused: {message}"
            log.error("LATERAL refused event %s (%s): %s", sids[0], code, message)
            return
        self._later(sids, f"LATERAL answered {code}: {message}")
        self._hold(r.headers.get("Retry-After") if code == 429 else None)

    def _hold(self, retry_after=None) -> None:
        """Pause the whole sender, not only the batch that failed (9 Dec 2026: with thousands of events waiting, each
        refused batch waited but the next untried batch went out a second later, so LATERAL's "slow down" was ignored).
        The pause doubles with each failure in a row, up to MAX_PAUSE; LATERAL's Retry-After is honoured when it says more."""
        self._fails += 1
        pause = min(MAX_PAUSE, 2 ** min(self._fails, 9)) * random.uniform(0.8, 1.2)
        try:
            pause = max(pause, min(MAX_PAUSE, float(retry_after)))
        except (TypeError, ValueError):
            pass
        self._hold_until = time.time() + pause

    def _settle(self, sids: list[str], r) -> None:
        try:
            data = r.json()["data"]
        except (ValueError, KeyError, TypeError):
            self._later(sids, "LATERAL's answer could not be read")
            return
        results = data.get("results")
        if results is None:                        # an older LATERAL: refusals are listed, the rest were stored
            rej = {x["source_event_id"]: x["reason"] for x in data.get("rejected", [])}
            acc, dup = [s for s in sids if s not in rej], []
        else:
            acc = [x["source_event_id"] for x in results if x["status"] == "accepted"]
            dup = [x["source_event_id"] for x in results if x["status"] == "duplicate"]
            rej = {x["source_event_id"]: x.get("reason", "refused") for x in results if x["status"] == "rejected"}
        self.box.confirm([s for s in acc if s in sids], [s for s in dup if s in sids])
        for sid, reason in rej.items():
            if sid in sids:
                self.box.reject(sid, reason)
                log.warning("LATERAL refused event %s: %s", sid, reason)
        missing = set(sids) - set(acc) - set(dup) - set(rej)
        if missing:                                # not mentioned in the answer: keep and try again
            self._later(sorted(missing), "LATERAL did not report these events")
        self.last_success = time.time()
        self.last_error = f"{len(rej)} event(s) refused: {next(iter(rej.values()))}" if rej else None

    def _later(self, sids: list[str], error: str) -> None:
        self.box.later(sids, error)
        self.last_error = error
        log.warning("%s; %d event(s) kept in the outbox", error, len(sids))

    def _import_spool(self, spool: Path) -> None:
        """Move events that the previous version left in its spool file into the outbox, then keep the file renamed."""
        if not spool.exists() or spool.stat().st_size == 0:
            return
        n = 0
        for line in spool.read_text(encoding="utf-8").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict) and ev.get("source_event_id"):
                n += self.box.add(ev)
        spool.rename(spool.with_suffix(".imported"))
        log.info("moved %d event(s) from %s into the outbox", n, spool.name)


def _message(r) -> str:
    try:
        return str(r.json()["error"]["message"])[:200]
    except (ValueError, KeyError, TypeError):
        return f"HTTP {r.status_code}"
