"""The background worker: takes stored events one by one, runs the detection rules, and writes alerts, incidents and
notifications. It runs as its own process, so detection goes on while no console is open.

  python -m lateral_ops.worker           (from the operational folder; start.bat runs it)

Queue: an event waits with status "pending". The worker claims it with one atomic update (status "processing", a
lease of LEASE_SECONDS), so two workers never take the same event. If the worker stops mid-way, the lease runs out and
the event is claimed again; the alert step adds evidence to an existing alert instead of creating a second one, so a
repeat does no harm. An event that fails MAX_ATTEMPTS times is set aside as "failed" with the error text.
"""
import logging
import os
import signal
import socket
import time
from datetime import timedelta
from logging.handlers import RotatingFileHandler

from pymongo import ReturnDocument
from pymongo.errors import PyMongoError

from . import behaviour, config, paths
from .cases import LIVE_ONLY, OPEN_STATES, attach_to_incident, backfill_open_keys, notify, record_alert
from .db import audit, get_db, now
from .rules import FAIL_TYPES, SUCCESS_TYPES, evaluate, load_rules, seed_rules

LEASE_SECONDS = 60
MAX_ATTEMPTS = 3
IDLE_SLEEP = 0.2                     # an idle worker looks for new events five times a second
RULES_REFRESH_SECONDS = 10
SCORE_SECONDS = 5                    # the behaviour model scores the hours that changed at most this often

log = logging.getLogger("lateral.worker")
log.setLevel(logging.INFO)


def _log_to_file() -> None:
    """The worker's own log file, opened by the running worker only. Importing this module (the tests do) writes nothing
    to operational/logs, so a test that breaks a rule on purpose no longer shows up in the real worker.log (9 Dec 2026)."""
    if any(isinstance(h, RotatingFileHandler) for h in log.handlers):
        return
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    h = RotatingFileHandler(config.LOG_DIR / "worker.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)


def claim(db, worker_id: str) -> dict | None:
    t = now()
    return db.security_events.find_one_and_update(
        {"$or": [{"status": "pending"}, {"status": "processing", "lease_until": {"$lt": t}}]},
        {"$set": {"status": "processing", "worker_id": worker_id, "lease_until": t + timedelta(seconds=LEASE_SECONDS)},
         "$inc": {"attempts": 1}},
        sort=[("priority", 1), ("received_at", 1)], return_document=ReturnDocument.AFTER)   # bulk telemetry last


def backfill_priority(db) -> None:
    """Events stored before 9 Dec 2026 have no priority: give the waiting ones theirs, so they sort as new ones do."""
    from .events import BULK_TYPES
    q = {"status": "pending", "priority": {"$exists": False}}
    db.security_events.update_many({**q, "event_type": {"$in": sorted(BULK_TYPES)}}, {"$set": {"priority": 1}})
    db.security_events.update_many(q, {"$set": {"priority": 0}})


# Late and out-of-order events (requirement 15). After an event is checked, the events of the same account (or the same
# computer, for DNS and connections) that happened after it, within the rules' windows, but were checked before it
# arrived, are checked again; a result counts only if the late event changes it.
ACCOUNT_TYPES = FAIL_TYPES + SUCCESS_TYPES + ["resource.denied", "file.download"]
HOST_FAMILIES = {"dns.query": "DNS-", "network.connection": "NET-"}
RECHECK_MAX = 200


def _window(rules: dict, prefixes: tuple[str, ...]) -> int:
    return max([r["params"].get("window_minutes", 0) for k, r in rules.items() if k.startswith(prefixes)] or [0])


def later_events(db, ev: dict, rules: dict) -> list[dict]:
    """Events checked before this one arrived although they happened after it (and could include it)."""
    base = {"provenance": ev["provenance"], "status": "done", "received_at": {"$lt": ev["received_at"]}}
    if ev["event_type"] in ACCOUNT_TYPES and ev.get("account"):
        minutes = _window(rules, ("AUTH-", "ACCESS-", "DOWNLOAD-"))
        q, limit = {**base, "account": ev["account"], "event_type": {"$in": ACCOUNT_TYPES}}, RECHECK_MAX
    elif ev["event_type"] in HOST_FAMILIES and ev.get("host"):
        minutes = _window(rules, (HOST_FAMILIES[ev["event_type"]],))
        q, limit = {**base, "host": ev["host"], "event_type": ev["event_type"]}, 1     # counts: the newest one sees the whole window
    else:
        return []
    if not minutes:
        return []
    q["ts"] = {"$gt": ev["ts"], "$lte": ev["ts"] + timedelta(minutes=minutes)}
    found = db.security_events.find(q).sort("ts", -1 if limit == 1 else 1).limit(limit)
    return [e for e in found if e["event_id"] != ev["event_id"]]


def _affected(hit: dict, late: dict, later: dict) -> bool:
    """Does the late event take part in this result: cited as evidence, or inside the window the rule counted?"""
    if late["event_id"] in {e["event_id"] for e in hit["evidence"]}:
        return True
    wm = hit["rule"]["params"].get("window_minutes")
    return bool(wm) and later["ts"] - timedelta(minutes=wm) <= late["ts"] <= later["ts"]


def _store(db, hit: dict, ev: dict, late: dict | None = None) -> str | None:
    alert = record_alert(db, hit, ev)
    inc = attach_to_incident(db, alert)
    if late and not alert.get("_unchanged"):
        delay = int((late["received_at"] - late["ts"]).total_seconds() // 60)
        db.alerts.update_one({"alert_id": alert["alert_id"]}, {"$set": {"late_evidence": True, "corrected_at": now()}})
        if inc:
            db.analyst_actions.insert_one({"incident_id": inc["incident_id"], "at": now(), "actor": "LATERAL worker", "type": "late",
                                           "text": f"A {late['event_type']} event from {late['ts']:%d %b %H:%M:%S} UTC arrived "
                                                   f"{delay} minute(s) after it happened, after later events had been checked; "
                                                   f"{alert['rule_id']} was checked again and {alert['alert_id']} now includes it."})
    if inc and (alert.get("_new") or alert.get("_raised")):
        try:
            paths.link(db, inc["incident_id"])        # join it to incidents it meets through a computer (attack paths)
        except Exception as exc:                      # a path is extra context: it never stops detection
            log.warning("attack path for %s not updated: %s", inc["incident_id"], type(exc).__name__)
    if alert.get("_new") or alert.get("_raised"):
        notify(db, "alert", alert["severity"], alert["title"] + (f" ({alert['entity']})" if alert.get("entity") else ""),
               alert["reason"], alert["alert_id"], inc["incident_id"] if inc else None,
               f"alert|{alert['alert_id']}|{alert['severity']}", since=ev["received_at"])
    return None if alert.get("_unchanged") and late else alert["alert_id"]


def process(db, ev: dict, rules: dict) -> list[str]:
    """Detection for one event, then a re-check of later events it may change. Returns the ids of the alerts it created
    or extended."""
    out = [_store(db, hit, ev) for hit in evaluate(db, ev, rules)]
    behaviour.mark(db, ev)                       # its hour is scored by the behaviour model in the next scoring pass
    for later in later_events(db, ev, rules):
        for hit in evaluate(db, later, rules):
            if _affected(hit, ev, later):
                out.append(_store(db, hit, later, late=ev))
    return list(dict.fromkeys(a for a in out if a))


def finish(db, ev: dict, alert_ids: list[str]) -> None:
    t = now()
    db.security_events.update_one({"_id": ev["_id"], "worker_id": ev["worker_id"]},
                                  {"$set": {"status": "done", "processed_at": t, "alert_ids": alert_ids,
                                            "processing_ms": int((t - ev["received_at"]).total_seconds() * 1000)},
                                   "$unset": {"lease_until": ""}})


def fail(db, ev: dict, exc: Exception) -> None:
    final = ev.get("attempts", 1) >= MAX_ATTEMPTS
    db.security_events.update_one({"_id": ev["_id"]}, {"$set": {"status": "failed" if final else "pending",
                                                                "last_error": f"{type(exc).__name__}: {str(exc)[:200]}"},
                                                       "$unset": {"lease_until": ""}})
    log.warning("event %s attempt %s failed: %s", ev.get("event_id"), ev.get("attempts"), type(exc).__name__)


def run_once(db, worker_id: str, rules: dict, limit: int = 1000) -> int:
    """Process up to `limit` waiting events; returns how many. Used by the loop and by the tests."""
    n = 0
    while n < limit:
        ev = claim(db, worker_id)
        if ev is None:
            break
        try:
            finish(db, ev, process(db, ev, rules))
        except Exception as exc:          # one bad event must not stop the worker; it is retried, then set aside
            fail(db, ev, exc)
        n += 1
    return n


_ME = None


def resources() -> dict:
    """This process's CPU and memory and the computer's (requirement 25), via psutil; empty if psutil is missing."""
    try:
        import psutil
    except ImportError:
        return {}
    global _ME
    if _ME is None:                  # one handle for the life of the process: psutil measures CPU between two calls on the
        _ME = psutil.Process()       # same handle, and a new handle's first call always says 0.0 (found 9 Dec 2026)
        _ME.cpu_percent(interval=None)
    me = _ME
    return {"cpu_percent": me.cpu_percent(interval=None), "memory_mb": round(me.memory_info().rss / 1_048_576, 1),
            "system_cpu_percent": psutil.cpu_percent(interval=None), "system_memory_percent": psutil.virtual_memory().percent}


def beat(db, worker_id: str, processed: int, started) -> None:
    db.worker_status.update_one({"worker_id": worker_id}, {"$set": {
        "worker_id": worker_id, "host": socket.gethostname(), "pid": os.getpid(), "last_beat": now(), "started_at": started,
        "processed_total": processed, "pending": db.security_events.count_documents({"status": "pending"}),
        "failed": db.security_events.count_documents({"status": "failed"}), **resources()}}, upsert=True)


def purge_old(db, chunk: int = 1000) -> dict:
    """Retention (requirement 7). Events older than RETENTION_DAYS leave the live table, except evidence:
    - evidence of an incident still under investigation (new, open, investigating) is kept where it is;
    - other evidence (cited by an alert of a decided incident, or by an alert without one) is first copied to
      evidence_archive with the alerts and incidents that cite it, then removed; alerts keep their event_ids and
      record how many of their events were archived, so incidents and their reports read the same afterwards;
    - events no alert cites are removed.
    The archive is never cleaned up automatically. Each run is recorded in system_settings and the audit log."""
    t = now()
    cutoff = t - timedelta(days=config.RETENTION_DAYS)
    open_inc = {i["incident_id"] for i in db.incidents.find({"status": {"$in": OPEN_STATES}}, {"incident_id": 1})}
    old = [e["event_id"] for e in db.security_events.find({"status": "done", "received_at": {"$lt": cutoff}}, {"event_id": 1})]
    done = {"deleted": 0, "archived": 0, "kept_for_open_incidents": 0}
    for i in range(0, len(old), chunk):
        ids = old[i:i + chunk]
        cites = {}                                   # event_id -> the alerts citing it
        for a in db.alerts.find({"event_ids": {"$in": ids}}, {"alert_id": 1, "incident_id": 1, "event_ids": 1}):
            for e in set(a["event_ids"]).intersection(ids):
                cites.setdefault(e, []).append(a)
        keep = {e for e, al in cites.items() if any(a.get("incident_id") in open_inc for a in al)}
        archive = [e for e in cites if e not in keep]
        if archive:
            for ev in db.security_events.find({"event_id": {"$in": archive}}):
                al = cites[ev["event_id"]]
                doc = {k: v for k, v in ev.items() if k not in LIVE_ONLY} | {
                    "archived_at": t, "archive_reason": f"retention ({config.RETENTION_DAYS} days)",
                    "alert_ids": sorted(a["alert_id"] for a in al),
                    "incident_ids": sorted({a["incident_id"] for a in al if a.get("incident_id")})}
                db.evidence_archive.replace_one({"event_id": ev["event_id"]}, doc, upsert=True)   # copied before removal
            per_alert = {}
            for e in archive:
                for a in cites[e]:
                    per_alert[a["alert_id"]] = per_alert.get(a["alert_id"], 0) + 1
            for alert_id, n in per_alert.items():
                db.alerts.update_one({"alert_id": alert_id}, {"$inc": {"evidence_archived": n}, "$set": {"evidence_archived_at": t}})
        gone = [e for e in ids if e not in keep]
        r = db.security_events.delete_many({"event_id": {"$in": gone}, "status": "done"})
        done["archived"] += len(archive)
        done["deleted"] += r.deleted_count - len(archive)
        done["kept_for_open_incidents"] += len(keep)
    run = {"at": t, "cutoff": cutoff, "retention_days": config.RETENTION_DAYS, **done}
    db.system_settings.update_one({"key": "retention_last_run"}, {"$set": {"value": run}}, upsert=True)
    if old:
        audit(db, "LATERAL worker", "retention.run", "", done)
    return done


def main() -> None:
    _log_to_file()
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(now=True))
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, lambda *_: stop.update(now=True))      # Ctrl+Break and stop.bat on Windows
    db, started, total, last_rules, last_purge, last_score, rules = None, now(), 0, 0.0, 0.0, 0.0, {}
    print(f"LATERAL worker {worker_id} started; log in {config.LOG_DIR / 'worker.log'}")
    log.info("worker %s started", worker_id)
    while not stop["now"]:
        try:
            if db is None:
                db = get_db()
                db.command("ping")
                seed_rules(db)
                behaviour.get_model(db)                  # trained once from app_data (a few seconds), then loaded
                backfill_open_keys(db)
                backfill_priority(db)
            if time.monotonic() - last_rules > RULES_REFRESH_SECONDS:      # rule changes in the console apply within seconds
                rules, last_rules = load_rules(db), time.monotonic()
            n = run_once(db, worker_id, rules, limit=200)
            total += n
            if n == 0 or time.monotonic() - last_score > SCORE_SECONDS:
                res = behaviour.score_dirty(db, rules, _store)
                last_score = time.monotonic()
                if res["alerts"]:
                    log.info("behaviour model: %s hours scored, %s alerts", res["hours"], res["alerts"])
            beat(db, worker_id, total, started)
            if time.monotonic() - last_purge > 3600:
                res = purge_old(db)
                last_purge = time.monotonic()
                if any(res.values()):
                    log.info("retention (%s days): %s removed, %s evidence events archived, %s kept for open incidents",
                             config.RETENTION_DAYS, res["deleted"], res["archived"], res["kept_for_open_incidents"])
            if n == 0:
                time.sleep(IDLE_SLEEP)
        except PyMongoError as exc:       # database down: wait and reconnect, do not exit
            log.error("database unavailable (%s); retrying in 5 s", type(exc).__name__)
            print("MongoDB is not reachable; retrying in 5 seconds ...")
            db = None
            time.sleep(5)
    log.info("worker %s stopped after %s events", worker_id, total)
    print("LATERAL worker stopped.")


if __name__ == "__main__":
    main()
