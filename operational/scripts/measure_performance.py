"""Requirement 36: measure LATERAL's actual performance on this computer, against the running stack (start.bat first).

  python scripts\\measure_performance.py --key <test source key> --user admin --events 5000

It sends test events (provenance "test-fixture", never mixed with live results) and measures, with the real API, worker
and MongoDB:
  - ingestion throughput (events stored per second by the API) and processing throughput (checked per second by the worker);
  - processing, detection and warning delays (event received to checked, to alert, to notification), for this run's own
    events, the alerts they raised and those alerts' notifications, read from MongoDB;
  - duplicate handling (the same batch again: how many stored twice, and how long it took);
  - CPU and memory of the API and the worker while it ran (psutil, from the health page's figures);
  - MongoDB query times for the queries the console and the rules use most;
  - concurrent console users: several sign-ins reading the alert list at once.
Results go to operational/logs/performance-<time>.md and .json. Every number in them was measured in that run; nothing is
estimated. Create the source key in the console (Sources page, kind "test"); the password is asked for, never stored.
"""
import argparse
import getpass
import json
import statistics
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

OPS = Path(__file__).resolve().parents[1]


def _events(n: int, run: str, accounts: int = 50) -> list[dict]:
    now = datetime.now(timezone.utc)
    out = []
    for i in range(n):                                    # a realistic mix: mostly ordinary, some failed sign-ins in bursts
        kind = ("auth.login.failure", "failure") if i % 10 < 2 else ("resource.access", "success")
        out.append({"source_event_id": f"perf-{run}-{i}", "event_type": kind[0], "outcome": kind[1],
                    "account": f"perf.user{i % accounts}", "src_ip": f"10.9.{i % 200 // 100}.{i % 100 + 1}",
                    "resource": "/documents" if kind[1] == "success" else "/login",
                    "ts": (now - timedelta(seconds=(n - i) * 0.05)).isoformat()})
    return out


def _pct(values, q):
    v = sorted(values)
    return v[min(len(v) - 1, int(q * len(v)))] if v else None


def _stats(values):
    v = sorted(x for x in values if x is not None)
    return {"count": len(v), "median_ms": int(statistics.median(v)), "p95_ms": int(_pct(v, 0.95)), "max_ms": int(v[-1])} if v else None


def _delays(db, run: str) -> dict:
    """The three delays for this run only. The health page's figures cover the newest records of any origin, so they are
    not used. Alerts and notifications count only if they were made for this run's events, after its first one arrived."""
    events = list(db.security_events.find({"source_event_id": {"$regex": f"^perf-{run}-"}},
                                          {"event_id": 1, "received_at": 1, "processing_ms": 1, "_id": 0}))
    if not events:
        return {"processing_latency": None, "detection_latency": None, "warning_latency": None}
    start = min(e["received_at"] for e in events)
    alerts = list(db.alerts.find({"event_ids": {"$in": [e["event_id"] for e in events]}, "created_at": {"$gte": start}},
                                 {"alert_id": 1, "detection_latency_ms": 1, "_id": 0}))
    notes = db.notifications.find({"alert_id": {"$in": [a["alert_id"] for a in alerts]}, "created_at": {"$gte": start}},
                                  {"latency_ms": 1, "_id": 0})
    return {"processing_latency": _stats(e.get("processing_ms") for e in events),
            "detection_latency": _stats(a.get("detection_latency_ms") for a in alerts),
            "warning_latency": _stats(n.get("latency_ms") for n in notes)}


def measure(http, key: str, token: str, n: int = 5000, batch: int = 500, users: int = 5, wait: float = 300.0,
            drain=None, db=None) -> dict:
    """Run every measurement; `http` is an httpx-style client already pointing at the API. `drain` (tests only) runs the
    worker in-process; on a real stack the worker process does that by itself."""
    run = datetime.now().strftime("%Y%m%d%H%M%S")
    auth, src = {"Authorization": f"Bearer {token}"}, {"X-Source-Key": key}
    res = {"run": run, "events": n, "batch": batch, "measured_at": datetime.now().isoformat(timespec="seconds")}
    evs = _events(n, run)
    before = http.get("/api/v1/metrics", headers=auth).json()["data"]

    t0 = time.perf_counter()
    stored = 0
    for i in range(0, n, batch):
        r = http.post("/api/v1/events/batch", headers=src, json={"events": evs[i:i + batch]})
        r.raise_for_status()
        stored += r.json()["data"]["accepted"]
    ingest_s = time.perf_counter() - t0
    res["ingestion"] = {"stored": stored, "seconds": round(ingest_s, 2), "events_per_second": round(stored / ingest_s, 1)}

    t1, peak = time.perf_counter(), {"api": [], "worker": []}
    while True:                                          # until the worker has checked everything
        if drain:
            drain()
        h = http.get("/api/v1/health/details", headers=auth).json()["data"]
        peak["api"].append(h.get("api_resources") or {})
        for w in h.get("workers", []):
            peak["worker"].append({k: w.get(k) for k in ("cpu_percent", "memory_mb")})
        left = h["queue"]["pending"] + h["queue"]["processing"]
        if left == 0 or time.perf_counter() - t1 > wait:
            break
        time.sleep(0.5)
    proc_s = time.perf_counter() - t1 + ingest_s         # the worker starts while events are still arriving
    res["processing"] = {"left_unprocessed": left, "seconds_from_first_event": round(proc_s, 2),
                         "events_per_second": round(stored / proc_s, 1) if proc_s else None}

    res.update(_delays(db, run) if db is not None else
               {"processing_latency": None, "detection_latency": None, "warning_latency": None})

    t2 = time.perf_counter()
    r = http.post("/api/v1/events/batch", headers=src, json={"events": evs[:batch]}).json()["data"]
    res["duplicates"] = {"sent_again": min(batch, n), "stored_again": r["accepted"], "reported_duplicate": r["duplicates"],
                         "seconds": round(time.perf_counter() - t2, 3)}

    def top(rows, k):
        vals = [x.get(k) for x in rows if x.get(k) is not None]
        return max(vals) if vals else None
    res["resources"] = {"api_cpu_percent_max": top(peak["api"], "cpu_percent"), "api_memory_mb_max": top(peak["api"], "memory_mb"),
                        "worker_cpu_percent_max": top(peak["worker"], "cpu_percent"),
                        "worker_memory_mb_max": top(peak["worker"], "memory_mb"),
                        "computer_memory_percent": top(peak["api"], "system_memory_percent")}

    if db is not None:                                   # query times straight against MongoDB
        q = {}
        for name, fn in (("alerts newest 200", lambda: list(db.alerts.find({}).sort("last_seen", -1).limit(200))),
                         ("open incidents", lambda: list(db.incidents.find({"status": {"$in": ["new", "open", "investigating"]}}))),
                         ("one account's events, last hour", lambda: list(db.security_events.find(
                             {"account": "perf.user1", "ts": {"$gte": datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1)}}))),
                         ("queue length", lambda: db.security_events.count_documents({"status": "pending"}))):
            times = []
            for _ in range(5):
                s = time.perf_counter()
                fn()
                times.append((time.perf_counter() - s) * 1000)
            q[name] = {"median_ms": round(statistics.median(times), 2), "max_ms": round(max(times), 2)}
        res["mongodb_queries"] = q

    lat, errors = [], []

    def reader():
        for _ in range(10):
            s = time.perf_counter()
            r = http.get("/api/v1/alerts", headers=auth, params={"page_size": 50})
            lat.append((time.perf_counter() - s) * 1000)
            if r.status_code != 200:
                errors.append(r.status_code)
    threads = [threading.Thread(target=reader) for _ in range(users)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    res["concurrent_users"] = {"users": users, "requests": len(lat), "errors": len(errors),
                               "median_ms": round(statistics.median(lat), 1) if lat else None,
                               "p95_ms": round(_pct(lat, 0.95), 1) if lat else None}
    res["events_before"] = before.get("events_total")
    return res


def report(res: dict, where: str) -> str:
    def ms(v):
        return f"median {v['median_ms']} ms, 95% within {v['p95_ms']} ms ({v['count']} measured)" if v else "not measured"
    lines = [f"# LATERAL performance, measured {res['measured_at']}", "", f"Where: {where}.",
             f"Load: {res['events']:,} test events in batches of {res['batch']} (provenance test-fixture).", "",
             "| Measurement | Result |", "|---|---|",
             f"| Ingestion | {res['ingestion']['stored']:,} stored in {res['ingestion']['seconds']} s: {res['ingestion']['events_per_second']} events/s |",
             f"| Processing (worker) | {res['processing']['events_per_second']} events/s; {res['processing']['left_unprocessed']} left when it stopped waiting |",
             f"| Event received to checked | {ms(res.get('processing_latency'))} |",
             f"| Event received to alert | {ms(res.get('detection_latency'))} |",
             f"| Event received to warning | {ms(res.get('warning_latency'))} |",
             f"| Same batch sent again | {res['duplicates']['stored_again']} stored again, {res['duplicates']['reported_duplicate']} reported as duplicates, {res['duplicates']['seconds']} s |",
             f"| API CPU / memory (highest seen) | {res['resources']['api_cpu_percent_max']}% / {res['resources']['api_memory_mb_max']} MB |",
             f"| Worker CPU / memory (highest seen) | {res['resources']['worker_cpu_percent_max']}% / {res['resources']['worker_memory_mb_max']} MB |",
             f"| {res['concurrent_users']['users']} console users at once | {res['concurrent_users']['requests']} requests, {res['concurrent_users']['errors']} errors, median {res['concurrent_users']['median_ms']} ms, 95% within {res['concurrent_users']['p95_ms']} ms |"]
    for name, v in (res.get("mongodb_queries") or {}).items():
        lines.append(f"| MongoDB: {name} | median {v['median_ms']} ms, max {v['max_ms']} ms |")
    lines += ["", "These figures hold for this computer and this load only. They do not show how LATERAL would behave on other "
              "hardware or with many more sources."]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--key", required=True, help="a test source's key (Sources page, kind 'test')")
    ap.add_argument("--user", required=True, help="a console account (its password is asked for)")
    ap.add_argument("--events", type=int, default=5000)
    ap.add_argument("--users", type=int, default=5)
    a = ap.parse_args()
    sys.path.insert(0, str(OPS))
    import httpx
    from lateral_ops import config
    from lateral_ops.db import get_db
    with httpx.Client(base_url=config.API_URL, timeout=60) as http:
        r = http.post("/api/v1/auth/login", json={"username": a.user, "password": getpass.getpass("Console password: ")})
        if r.status_code != 200:
            print("Sign-in failed:", r.json().get("error", {}).get("message"))
            return 1
        res = measure(http, a.key, r.json()["data"]["token"], n=a.events, users=a.users, db=get_db())
    import platform
    where = f"{platform.node()} ({platform.system()} {platform.release()}, Python {platform.python_version()}), MongoDB at {config.MONGO_URI}"
    out = config.LOG_DIR / f"performance-{datetime.now():%Y%m%d-%H%M%S}"
    out.with_suffix(".json").write_text(json.dumps({**res, "where": where}, indent=1, default=str), encoding="utf-8")
    out.with_suffix(".md").write_text(report(res, where), encoding="utf-8")
    print(report(res, where))
    print(f"Saved to {out}.md and .json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
