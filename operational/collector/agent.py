"""The collector loop: read new records from each log, turn them into events, send them, remember where it stopped.

The checkpoint (per log: the last record number read, and the oldest record the log held) moves only after the events
are in the sender's outbox on disk, so stopping the collector, a crash or LATERAL being down loses nothing; the outbox
sends them when it can.

What cannot be read is written down, never skipped in silence. The checkpoint keeps a list of gaps: the collector was
not running, a log could not be read, polling failed, a full log overwrote records before they were read, a log was
cleared, or the checkpoint itself was damaged. The list goes to LATERAL with every heartbeat and is shown on the
console's Devices and sources page.

Only one collector may use a checkpoint at a time: a second one refuses to start instead of moving the same checkpoint.
"""
import json
import logging
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .mapping import SECURITY, SYSMON, parse_xml, to_event

KIND_SETTING = {"process.start": "COLLECT_PROCESSES", "network.connection": "COLLECT_NETWORK", "dns.query": "COLLECT_DNS"}


def collection_settings() -> dict:
    """What this collector may read (requirement 23), from operational/.env. Read each time, so tests can change it."""
    from lateral_ops import config
    return {k: bool(getattr(config, k)) for k in ("COLLECT_PROCESSES", "COLLECT_NETWORK", "COLLECT_DNS", "COLLECT_COMMAND_LINES")}


def restrict(ev: dict, settings: dict) -> dict | None:
    """The event as the settings allow it: None for a kind that is switched off, and no command line when those are off.
    A kind switched off never leaves this computer."""
    flag = KIND_SETTING.get(ev["event_type"])
    if flag and not settings[flag]:
        return None
    if not settings["COLLECT_COMMAND_LINES"] and (ev.get("details") or {}).get("command_line") is not None:
        ev = {**ev, "details": {**ev["details"], "command_line": "[not collected]"}}
    return ev

log = logging.getLogger("lateral.collector")
PLAN = {SYSMON: [1, 3, 22], SECURITY: [4624, 4625, 4688]}     # Sysmon first: when it runs, 4688 is not needed
LABEL = {SYSMON: "Sysmon", SECURITY: "Security log"}
VERSION = 2
KEEP_GAPS = 50                 # in the checkpoint file
SEND_GAPS = 20                 # with each heartbeat
STOPPED_AFTER = 60             # seconds without a successful read, across a restart, that count as "not running"
SAVE_EVERY = 30                # seconds: the last-read time is saved at least this often


class AlreadyRunning(RuntimeError):
    pass


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat(timespec="seconds")


def _lock(path: Path):
    """Hold an exclusive lock on `path` for as long as the returned file stays open."""
    path.parent.mkdir(parents=True, exist_ok=True)
    f = open(path, "a+")
    try:
        if sys.platform == "win32":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise AlreadyRunning(f"another collector is already using {path.with_suffix('.json').name}") from None
    return f


def _valid(state) -> bool:
    if not isinstance(state, dict) or state.get("version") != VERSION or not isinstance(state.get("channels"), dict):
        return False
    for cp in state["channels"].values():
        if not isinstance(cp, dict) or type(cp.get("record")) is not int or cp["record"] < 0:
            return False
        if cp.get("oldest") is not None and (type(cp["oldest"]) is not int or cp["oldest"] < 0):
            return False
    if not isinstance(state.get("gaps", []), list):
        return False
    for k in ("last_collected", "stop_noted_until"):
        if state.get(k) is not None:
            try:
                datetime.fromisoformat(state[k])
            except (TypeError, ValueError):
                return False
    return True


class Collector:
    def __init__(self, emitter, checkpoint: Path, reader, clock=None):
        self.em, self.reader, self.path = emitter, reader, Path(checkpoint)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lockfile = _lock(self.path.with_suffix(".lock"))
        self.status = {LABEL[c]: "starting" for c in PLAN}
        self.process_events = 0
        self.error: str | None = None
        self._saved_at = self.clock()
        self.state = self._load()
        last = max(filter(None, (self.state.get("last_collected"), self.state.get("stop_noted_until"))), default=None)
        if last and (self.clock() - datetime.fromisoformat(last)).total_seconds() > STOPPED_AFTER:
            self._gap("all", "not running", start=last, end=_iso(self.clock()),
                      detail="The collector was not running. Records written meanwhile are read now, unless the log "
                             "overwrote them first (that would show as its own gap).")
            self.state["stop_noted_until"] = _iso(self.clock())     # a restart before the next read does not count it twice
            self._save()
        self.em.collection = self.report()

    # ---------------------------------------------------------------- the checkpoint file
    def _load(self) -> dict:
        fresh = {"version": VERSION, "channels": {}, "last_collected": None, "gaps": []}
        if not self.path.exists():
            return fresh
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(state, dict) and "version" not in state and all(type(v) is int and v >= 0 for v in state.values()):
                state = {**fresh, "channels": {ch: {"record": v, "oldest": None} for ch, v in state.items()}}   # first format
            if _valid(state):
                return state
            problem = "it does not have the expected fields"
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            problem = f"it could not be read ({type(e).__name__})"
        kept = self.path.with_name(f"{self.path.stem}.damaged-{self.clock():%Y%m%d-%H%M%S}{self.path.suffix}")
        os.replace(self.path, kept)
        log.warning("checkpoint %s is damaged (%s); kept as %s; reading starts from the newest records", self.path, problem, kept.name)
        self.state = fresh
        self._gap("all", "checkpoint damaged", end=_iso(self.clock()),
                  detail=f"The checkpoint was damaged ({problem}) and was kept as {kept.name}. Reading starts from the newest "
                         "records, so records written while the collector was stopped may not have been read.")
        self._save()                                      # the gap is on record even if the collector stops at once
        return self.state

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(json.dumps(self.state))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)                        # never a half-written checkpoint
        self._saved_at = self.clock()

    def close(self) -> None:
        """A clean stop: save the last-read time (so a restart can tell how long it was stopped), then free the checkpoint."""
        self._save()
        self._lockfile.close()

    # ---------------------------------------------------------------- gaps
    def _gap(self, channel: str, kind: str, start: str | None = None, end: str | None = None,
             records: int | None = None, detail: str = "") -> None:
        g = {"channel": LABEL.get(channel, channel), "kind": kind, "start": start, "end": end, "records": records, "detail": detail}
        self.state["gaps"] = (self.state.get("gaps") or [])[-(KEEP_GAPS - 1):] + [g]
        log.warning("collection gap: %s", g)

    def _open_gap(self, channel: str, kind: str, detail: str) -> None:
        """Start a gap that lasts until the problem clears; one open gap per log and kind."""
        name = LABEL.get(channel, channel)
        if not any(g["channel"] == name and g["kind"] == kind and g["end"] is None for g in self.state["gaps"]):
            self._gap(channel, kind, start=_iso(self.clock()), detail=detail)
            self._save()

    def _close_gaps(self, channel: str, kind: str) -> None:
        name, changed = LABEL.get(channel, channel), False
        for g in self.state["gaps"]:
            if g["channel"] == name and g["kind"] == kind and g["end"] is None:
                g["end"], changed = _iso(self.clock()), True
        if changed:
            self._save()

    def _check_log(self, channel: str, cp: dict) -> None:
        """Before reading: was the log cleared or recreated, or did it overwrite records not yet read?"""
        oldest, latest = self.reader.oldest_record(channel), self.reader.latest_record(channel)
        was = cp["record"]
        if latest < was or (oldest and cp.get("oldest") and oldest < cp["oldest"]):     # record numbers never go back
            self._gap(channel, "log cleared", end=_iso(self.clock()),
                      detail=f"The log was cleared or recreated. It had been read up to record {was}; it now holds records "
                             f"{oldest} to {latest}. Records written after the last read and before the clearing were lost.")
            cp["record"] = max(oldest - 1, 0)
        elif oldest > was + 1:
            self._gap(channel, "overwritten", end=_iso(self.clock()), records=oldest - was - 1,
                      detail=f"Log records {was + 1} to {oldest - 1} were overwritten before they were read: the log is "
                             "full and wraps around. A larger maximum log size avoids this.")
            cp["record"] = oldest - 1
        if cp["record"] != was or cp.get("oldest") != oldest:
            cp["oldest"] = oldest
            self._save()

    # ---------------------------------------------------------------- the loop
    def poll_once(self, limit: int = 500) -> int:
        """Read and send what is new; returns how many records were read (a full batch means: call again at once)."""
        read, readable = 0, 0
        channels = self.state["channels"]
        for channel, ids in PLAN.items():
            if channel == SECURITY and self.status[LABEL[SYSMON]] == "reading":
                ids = [4624, 4625]                        # Sysmon already reports process starts, with more detail
            try:
                if channel not in channels:              # first start: begin now, do not read years of history
                    channels[channel] = {"record": self.reader.latest_record(channel), "oldest": self.reader.oldest_record(channel)}
                    self._save()
                else:
                    self._check_log(channel, channels[channel])
                xmls = self.reader.read_after(channel, ids, channels[channel]["record"], limit)
            except self.reader.Unavailable as e:
                self.status[LABEL[channel]] = e.state
                if channel in channels:                  # it was being read: collection from it has stopped
                    self._open_gap(channel, "unreadable", f"The log could not be read: {e.state}.")
                continue
            self._close_gaps(channel, "unreadable")
            last, events = channels[channel]["record"], []
            settings = collection_settings()
            for x in xmls:
                try:
                    rec = parse_xml(x)
                except (ET.ParseError, ValueError, AttributeError, TypeError) as e:
                    log.warning("could not read one record from %s (%s); skipped", channel, type(e).__name__)
                    continue
                last = max(last, rec["record"])
                ev = to_event(rec)
                ev = restrict(ev, settings) if ev else None
                if ev:
                    events.append(ev)
                    self.process_events += ev["event_type"] == "process.start"
            for ev in events:
                self.em.emit(ev)                          # on disk in the outbox before the checkpoint moves
            if last != channels[channel]["record"]:
                channels[channel]["record"] = last
                self._save()
            self.status[LABEL[channel]] = "reading"
            read += len(xmls)
            readable += 1
        off = [n for n, k in (("process starts", "COLLECT_PROCESSES"), ("connections", "COLLECT_NETWORK"), ("DNS lookups", "COLLECT_DNS"),
                              ("command lines", "COLLECT_COMMAND_LINES")) if not collection_settings()[k]]
        self.status["Not collected"] = ", ".join(off) if off else "nothing switched off"
        sysmon = self.status[LABEL[SYSMON]] == "reading"
        self.status["Process starts"] = ("from Sysmon" if sysmon else "from Security 4688" if self.process_events
                                         else "none seen yet (Windows may not be auditing process creation)")
        if readable:
            first = not self.state.get("last_collected")
            self.state["last_collected"] = _iso(self.clock())
            self.error = None
            self._close_gaps("all", "failing")
            if first or (self.clock() - self._saved_at).total_seconds() >= SAVE_EVERY:
                self._save()
        self.em.channels = dict(self.status)
        self.em.collection = self.report()
        self.em.send_due()                                # best effort: what cannot go now waits in the outbox
        return read

    def failed(self, e: Exception) -> None:
        """A poll raised: say so on the console, and keep a gap open until a poll works again."""
        self.error = f"{_iso(self.clock())} {type(e).__name__}: {e}"[:300]
        self._open_gap("all", "failing", f"Reading the logs failed: {type(e).__name__}: {e}"[:300])
        self.em.collection = self.report()

    def report(self) -> dict:
        """What the heartbeat tells LATERAL about collection."""
        return {"last_collected": self.state.get("last_collected"), "error": self.error,
                "gaps": [dict(g) for g in self.state["gaps"][-SEND_GAPS:]]}
