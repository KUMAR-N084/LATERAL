"""The live part tested on LANL (13 Dec 2026): every event of a sample of LANL users is sent through the live API,
checked by the live worker (all live rules, the behaviour model and the attack paths), and the results are graded
against LANL's red-team file afterwards. The rules and the model never read the labels.

Who is replayed. Every user in LANL's red-team file, and NORMAL random other person accounts (fixed seed), the same way the
research's main experiment put every red-team user into its sample: so the share of attacked users here is far higher
than on the real network, and detection rates are per attacked user or hour, false alarms per normal user and day.

What is replayed, from the project's hourly tables (interim/, the same tables the research features come from):
  - sign-ins (auth_edges): per user, hour, source and destination computer, one failed sign-in event per failure (at
    most 20) and one successful sign-in event carrying the number of successes; network sign-ins are marked as such;
  - program starts (proc_procs): one event per user, hour and program, carrying the count, on the user's computer that hour;
  - DNS lookups and connections (dns_edges, flows_pairs): from the computers the sampled users were active on that hour,
    without an account (LANL does not record one); connections are combined per computer and hour to at most
    FLOW_DESTS destinations (the busiest ones), each carrying its count.
Times inside an hour are spread at fixed offsets, because the tables keep hours, not seconds. HISTORY_DAYS days before the
test days give the rules and the model their history; only the test days are graded.

Grading (test days only): an attack hour is a (user, hour) with a red-team sign-in. An alert covers the user-hours of the
events it cites. Reported: attack hours and attacked users covered (by rules, by the model, by either), alerts and incidents
per normal user per day, the share of alerts that cover an attack hour, how many red-team sign-ins appear as steps of the
attack paths of the incidents that hold them, and how many incidents with attack hours were joined with others.

Run on the laptop with MongoDB running (several hours: the full run of 13 Dec 2026 took about 5 hours with 3 workers; the
console and the live data are not touched: everything goes into a separate database, LATERAL_TEST_DB, default
lateral_replaytest, which is emptied first):
  python scripts\\replay_test.py                      (from the operational folder; run_replay_test.bat does this)
  python scripts\\replay_test.py --normal 20 --history-days 2 --test-days 12-12     (a quick try)
  python scripts\\replay_test.py --grade-only       (grade the finished replay database again, in a minute or two:
                                                    nothing is stored or checked again; 15 Dec 2026)
Results: results/live_replay_report.md and results/live_replay_metrics.json in the project folder.
"""
import argparse
import hashlib
import json
import multiprocessing as mp
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

OPS = Path(__file__).resolve().parents[1]
ROOT = OPS.parent
sys.path.insert(0, str(OPS))

FLOW_DESTS = 50
FAIL_MAX = 20
ANCHOR = datetime(2026, 11, 1, tzinfo=timezone.utc)        # LANL second 0 is placed here (a Sunday at midnight UTC)


def _offset(*parts, span: int = 3540) -> int:
    """A fixed second inside the hour for one record, so reruns send the same times."""
    return int(hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:8], 16) % span


def choose_users(interim: Path, red, normal: int, seed: int, days: tuple[int, int]) -> tuple[list[str], list[str]]:
    import numpy as np
    import pandas as pd
    ae = pd.read_parquet(interim / "auth_edges.parquet", columns=["user", "window"])
    act = ae[(ae["window"] // 24).between(days[0], days[1])]["user"].unique()
    rt = sorted(set(red["user"]))
    pool = sorted(u for u in act if str(u).startswith("U") and u not in set(rt))
    rng = np.random.default_rng(seed)
    return rt, sorted(rng.choice(pool, size=min(normal, len(pool)), replace=False).tolist())


def build_events(interim: Path, users: set[str], red, first_day: int, last_day: int, host_telemetry: bool = True) -> list[dict]:
    """The replay's events, oldest first, as the API accepts them."""
    import pandas as pd
    lo, hi = first_day * 24, (last_day + 1) * 24
    rd = lambda n: pd.read_parquet(interim / f"{n}.parquet")
    inwin = lambda d: d[(d["window"] >= lo) & (d["window"] < hi)]
    red_keys = set(map(tuple, red[["user", "window", "src_host", "dst_host"]].astype(str).to_numpy()))
    out = []

    def add(window: int, sec: int, ev: dict):
        out.append((window * 3600 + sec, ev))

    ae = inwin(rd("auth_edges"))
    ae = ae[ae["user"].isin(users)]
    for r in ae.itertuples(index=False):
        w, u, s, d = int(r.window), str(r.user), str(r.src_host), str(r.dst_host)
        label = "red team" if (u, str(w), s, d) in red_keys else "background"
        base = {"account": u, "host": d, "details": {"src_host": s, "lanl_window": w, "label": label, "replay": "LANL Cyber1"}}
        net = int(r.n_net) > 0
        nf = min(int(r.n_fail), FAIL_MAX)
        for k in range(nf):
            add(w, _offset(u, w, s, d, "f", k), {**base, "event_type": "windows.logon.failure", "outcome": "failure",
                                                 "source_event_id": f"f{w}-{u}-{s}-{d}-{k}",
                                                 "details": {**base["details"], "logon_kind": "network" if net else "other"}})
        ok = int(r.n) - int(r.n_fail)
        if ok > 0:
            add(w, _offset(u, w, s, d, "s"), {**base, "event_type": "windows.logon.success", "outcome": "success",
                                              "source_event_id": f"s{w}-{u}-{s}-{d}",
                                              "details": {**base["details"], "count": ok, "logon_kind": "network" if net else "other"}})
    ph = inwin(rd("proc_hosts"))
    ph = ph[ph["user"].isin(users)].sort_values(["user", "window", "n"], ascending=[True, True, False])
    host_of = ph.drop_duplicates(["user", "window"]).set_index(["user", "window"])["host"].to_dict()
    pp = inwin(rd("proc_procs"))
    pp = pp[pp["user"].isin(users)]
    for r in pp.itertuples(index=False):
        w, u = int(r.window), str(r.user)
        add(w, _offset(u, w, r.process, "p"), {"event_type": "process.start", "account": u, "host": host_of.get((r.user, r.window)),
                                               "process": str(r.process), "source_event_id": f"p{w}-{u}-{r.process}",
                                               "details": {"count": int(r.n), "lanl_window": w, "label": "background",
                                                           "replay": "LANL Cyber1"}})
    if not host_telemetry:                          # quick tries only: sign-ins and programs
        out.sort(key=lambda x: (x[0], x[1]["source_event_id"]))
        return [{**ev, "ts": (ANCHOR + timedelta(seconds=t)).isoformat()} for t, ev in out]
    uh = inwin(rd("user_hosts"))
    hosts = uh[uh["user"].isin(users)][["window", "host"]].drop_duplicates().rename(columns={"host": "src_host"})
    dns = inwin(rd("dns_edges")).merge(hosts, on=["window", "src_host"])
    for r in dns.itertuples(index=False):
        w = int(r.window)
        add(w, _offset(r.src_host, w, r.resolved_host, "d"), {"event_type": "dns.query", "host": str(r.src_host),
                                                               "dest": str(r.resolved_host), "source_event_id": f"d{w}-{r.src_host}-{r.resolved_host}",
                                                               "details": {"count": int(r.n), "lanl_window": w, "label": "background",
                                                                           "replay": "LANL Cyber1"}})
    fl = inwin(rd("flows_pairs")).merge(hosts, on=["window", "src_host"])
    fl = fl.sort_values(["window", "src_host", "n"], ascending=[True, True, False])
    fl = fl.groupby(["window", "src_host"], sort=False).head(FLOW_DESTS)
    for r in fl.itertuples(index=False):
        w = int(r.window)
        add(w, _offset(r.src_host, w, r.dst_host, "c"), {"event_type": "network.connection", "host": str(r.src_host),
                                                          "dest": str(r.dst_host), "source_event_id": f"c{w}-{r.src_host}-{r.dst_host}",
                                                          "details": {"count": int(r.n), "lanl_window": w, "label": "background",
                                                                      "replay": "LANL Cyber1"}})
    out.sort(key=lambda x: (x[0], x[1]["source_event_id"]))
    return [{**ev, "source_event_id": ev["source_event_id"][:128].replace(" ", "_"),
             "ts": (ANCHOR + timedelta(seconds=t)).isoformat()} for t, ev in out]


def _clean_id(e: dict) -> dict:
    import re
    e["source_event_id"] = re.sub(r"[^A-Za-z0-9._:-]", "_", e["source_event_id"])[:128]
    for k in ("account", "host", "dest", "process"):
        if e.get(k) is not None:
            e[k] = str(e[k])[:250]
    return e


def _worker(uri: str, dbname: str, n: int) -> None:
    from pymongo import MongoClient
    from lateral_ops import worker, rules as R
    db = MongoClient(uri)[dbname]
    rules = R.load_rules(db)
    while worker.run_once(db, f"replay-test-{n}", rules, limit=500):
        pass


def grade(db, red, rt_users: list[str], normal_users: list[str], test: tuple[int, int]) -> dict:
    """Everything the report says, from the database after the run."""
    from collections import defaultdict
    from lateral_ops import paths
    lo, hi = test[0] * 24, (test[1] + 1) * 24
    rt_test = red[(red["window"] >= lo) & (red["window"] < hi)]
    attack_hours = set(zip(rt_test["user"].astype(str), rt_test["window"].astype(int)))
    attacked_users = sorted({u for u, _ in attack_hours})
    test_days = test[1] - test[0] + 1
    cov = {"rule": set(), "model": set()}
    alerts = {"rule": 0, "model": 0}
    alerts_attack = {"rule": 0, "model": 0}
    normal_alerts = {"rule": 0, "model": 0}
    normal_set = set(normal_users)
    inc_hours = defaultdict(set)
    for a in db.alerts.find({"provenance": "replay-lanl"}, {"event_ids": 1, "detection_method": 1, "incident_id": 1, "severity": 1,
                                                            "entity": 1, "entity_type": 1}):
        evs = list(db.security_events.find({"event_id": {"$in": a["event_ids"]}}, {"account": 1, "details.lanl_window": 1, "_id": 0}))
        wins = [(e.get("account"), (e.get("details") or {}).get("lanl_window")) for e in evs]
        wins = [(u, w) for u, w in wins if w is not None and lo <= w < hi]
        if not wins:
            continue
        m = a.get("detection_method", "rule")
        alerts[m] += 1
        uh = {(u, w) for u, w in wins if u}
        hit = uh & attack_hours
        cov[m] |= hit
        if hit:
            alerts_attack[m] += 1
        users = {u for u, _ in uh} or ({a["entity"]} if a.get("entity_type") == "account" else set())
        if users and users <= normal_set:
            normal_alerts[m] += 1
        if a.get("incident_id"):
            inc_hours[a["incident_id"]] |= uh
    both = cov["rule"] | cov["model"]
    incs = list(db.incidents.find({"provenance": "replay-lanl"}))
    inc_attack = [i for i in incs if inc_hours.get(i["incident_id"], set()) & attack_hours]
    inc_normal = [i for i in incs if inc_hours.get(i["incident_id"]) and {u for u, _ in inc_hours[i["incident_id"]]} <= normal_set]
    red_edges = set(zip(rt_test["user"].astype(str), rt_test["window"].astype(int), rt_test["src_host"].astype(str),
                        rt_test["dst_host"].astype(str)))
    found_edges, hop_total, hop_red = set(), 0, 0
    for i in inc_attack:
        for s in paths.incident_path(db, i)["steps"]:
            evs = db.security_events.find({"event_id": {"$in": s["event_ids"]}}, {"details.lanl_window": 1, "_id": 0})
            ws = {(e.get("details") or {}).get("lanl_window") for e in evs}
            keys = {(s["account"], w, s["from"], s["to"]) for w in ws if w is not None}
            hop_total += 1
            if keys & red_edges:
                hop_red += 1
                found_edges |= keys & red_edges
    camps = list(db.campaigns.find({"provenance": "replay-lanl"}))
    att_ids = {i["incident_id"] for i in inc_attack}
    joined_attack = sum(1 for c in camps if len(set(c["incident_ids"]) & att_ids) >= 2)
    pct = lambda a, b: round(100.0 * a / b, 1) if b else None
    per_user_day = lambda n: round(n / (len(normal_users) * test_days), 3) if normal_users else None
    return {
        "sample": {"red_team_users": len(rt_users), "normal_users": len(normal_users), "test_days": list(test),
                   "attack_hours": len(attack_hours), "attacked_users": len(attacked_users)},
        "attack_hours_covered": {"rules": len(cov["rule"]), "model": len(cov["model"]), "either": len(both),
                                 "rules_pct": pct(len(cov["rule"]), len(attack_hours)), "model_pct": pct(len(cov["model"]), len(attack_hours)),
                                 "either_pct": pct(len(both), len(attack_hours)),
                                 "model_only": len(cov["model"] - cov["rule"])},
        "attacked_users_covered": {"rules": len({u for u, _ in cov["rule"]}), "model": len({u for u, _ in cov["model"]}),
                                   "either": len({u for u, _ in both}),
                                   "either_pct": pct(len({u for u, _ in both}), len(attacked_users))},
        "alerts_test_days": {"rules": alerts["rule"], "model": alerts["model"],
                             "covering_an_attack_hour": {"rules": alerts_attack["rule"], "model": alerts_attack["model"]},
                             "precision_pct": {"rules": pct(alerts_attack["rule"], alerts["rule"]), "model": pct(alerts_attack["model"], alerts["model"])},
                             "on_normal_users_per_user_day": {"rules": per_user_day(normal_alerts["rule"]), "model": per_user_day(normal_alerts["model"])}},
        "incidents_test_days": {"total": len(incs), "with_attack_hours": len(inc_attack), "normal_users_only": len(inc_normal),
                                "normal_per_user_day": per_user_day(len(inc_normal))},
        "attack_paths": {"red_team_signins_test_days": len(red_edges), "found_as_path_steps": len(found_edges),
                         "found_pct": pct(len(found_edges), len(red_edges)), "steps_in_attack_incidents": hop_total,
                         "steps_that_are_red_team": hop_red, "red_team_share_of_steps_pct": pct(hop_red, hop_total),
                         "joined_paths": len(camps), "joined_paths_with_two_or_more_attack_incidents": joined_attack}}


def _when(t) -> str:
    return f"{t:%d %b %Y %H:%M} UTC" if isinstance(t, datetime) else str(t)


def report(res: dict, meta: dict) -> str:
    s, a, u, al, i, p = (res["sample"], res["attack_hours_covered"], res["attacked_users_covered"], res["alerts_test_days"],
                         res["incidents_test_days"], res["attack_paths"])
    L = ["# Live part on LANL: replay through the live pipeline", "",
         f"Run {_when(meta['finished'])}, {meta['events']:,} events, {meta['minutes']} minutes "
         f"({meta['workers']} workers). Database {meta['db']} (separate from the live data)."
         + (f" Graded again {_when(meta['graded_again'])}, without storing or checking anything again." if meta.get("graded_again") else ""), "",
         "## What was replayed", "",
         f"- {s['red_team_users']} users from LANL's red-team file and {s['normal_users']} other person accounts drawn at random "
         f"(seed {meta['seed']}), days {meta['first_day']} to {meta['last_day']}: days {meta['first_day']} to {s['test_days'][0] - 1} give "
         f"history, days {s['test_days'][0]} to {s['test_days'][1]} are graded.",
         ("- Sign-ins, program starts, DNS lookups and connections from the project's hourly tables; times inside an hour are fixed "
          f"offsets; connections combined per computer and hour to at most {FLOW_DESTS} destinations." if meta.get("host_telemetry", True)
          else "- Sign-ins and program starts only (a quick try: DNS lookups and connections left out), from the project's hourly "
               "tables; times inside an hour are fixed offsets."),
         "- All live rules except OFF-HOURS (LANL times carry no real clock, so working hours mean nothing there), the behaviour "
         "model and the attack paths, exactly as in the live part. No rule or model reads the labels.", "",
         "## Results (test days)", "",
         f"| | Rules | Behaviour model | Either |", "|---|---|---|---|",
         f"| Attack hours covered (of {s['attack_hours']}) | {a['rules']} ({a['rules_pct']}%) | {a['model']} ({a['model_pct']}%) | "
         f"{a['either']} ({a['either_pct']}%) |",
         f"| Attacked users covered (of {s['attacked_users']}) | {u['rules']} | {u['model']} | {u['either']} ({u['either_pct']}%) |",
         f"| Alerts | {al['rules']:,} | {al['model']:,} | |",
         f"| Alerts that cover an attack hour | {al['covering_an_attack_hour']['rules']:,} ({al['precision_pct']['rules']}%) | "
         f"{al['covering_an_attack_hour']['model']:,} ({al['precision_pct']['model']}%) | |",
         f"| Alerts on normal users, per user per day | {al['on_normal_users_per_user_day']['rules']} | "
         f"{al['on_normal_users_per_user_day']['model']} | |", "",
         f"The model added {a['model_only']} attack hours that no rule covered.", "",
         f"Incidents: {i['total']:,} in all, {i['with_attack_hours']} holding attack hours, {i['normal_users_only']:,} about normal "
         f"users only ({i['normal_per_user_day']} per normal user per day).", "",
         "## Attack paths", "",
         f"- Red-team sign-ins in the test days: {p['red_team_signins_test_days']}; shown as steps of the attack paths of the "
         f"incidents that hold them: {p['found_as_path_steps']} ({p['found_pct']}%).",
         f"- Steps in those paths: {p['steps_in_attack_incidents']:,}, of which {p['steps_that_are_red_team']} are red-team sign-ins "
         f"({p['red_team_share_of_steps_pct']}%): a path is a candidate for an analyst, not a confirmed attack.",
         f"- Joined paths: {p['joined_paths']}; with two or more incidents holding attack hours: "
         f"{p['joined_paths_with_two_or_more_attack_incidents']}.", "",
         "## How to read this", "",
         "- Every red-team user is in the sample (as in the research's main experiment), so attacked users are far more common "
         "here than on the real network. Detection is per attacked hour or user; false alarms are per normal user and day.",
         "- The hourly tables keep counts, not single events: repeated sign-ins of one pair in an hour are one event with a count "
         "(failures are sent one by one, up to 20), so rules that count events see fewer repeats than the raw log had.",
         "- Only red-team sign-ins are labelled; other suspicious activity in LANL counts as a false alarm here.", ""]
    return "\n".join(L)


def grade_only(a, red, config) -> int:
    """Grade an earlier full run again from its database (15 Dec 2026). The sample is read from the run's record; a run
    from before that record existed gets its sample rebuilt from the same options, which pick the same users (fixed seed)."""
    dbname = a.db or config.get("LATERAL_TEST_DB", "lateral_replaytest")
    if dbname == config.MONGO_DB:
        print(f"Refusing to use the live database ({dbname}). Pick another with --db.")
        return 1
    if a.mongomock:                                  # the tests: the in-memory database of the run before
        import mongomock
        db = mongomock.MongoClient()[dbname]
    else:
        from pymongo import MongoClient
        db = MongoClient(config.MONGO_URI)[dbname]
    if not db.security_events.count_documents({}, limit=1):
        print(f"{dbname} holds no replay: run the full replay test first.")
        return 1
    pending = db.security_events.count_documents({"status": {"$ne": "done"}})
    if pending:
        print(f"{pending:,} events in {dbname} are not checked yet: the full run did not finish. Run it again.")
        return 1
    run = db.replay_runs.find_one(sort=[("finished", -1)])
    if run:
        rt, normal, (t1, t2) = run["red_team_users"], run["normal_users"], run["test_days"]
        meta = {k: run.get(k) for k in ("events", "minutes", "workers", "seed", "first_day", "host_telemetry")}
    else:
        t1, t2 = (int(x) for x in a.test_days.split("-"))
        first_day = max(0, t1 - a.history_days)
        rt, normal = choose_users(Path(a.interim), red, a.normal, a.seed, (first_day, t2))
        if a.red_team_users:
            active = set(red[(red["window"] // 24).between(t1, t2)]["user"])
            rt = [u for u in rt if u in active][:a.red_team_users]
        print("This replay has no record of its sample (it ran before 15 Dec 2026): rebuilt from the options given, which must be "
              "the ones the full run used.")
        tele = db.security_events.find_one({"event_type": {"$in": ["dns.query", "network.connection"]}}) is not None
        meta = {"events": db.security_events.count_documents({}), "minutes": "not recorded", "workers": "not recorded",
                "seed": a.seed, "first_day": first_day, "host_telemetry": tele}
        before = Path(a.out) / "live_replay_metrics.json"                # the full run's own figures, if this is its file
        try:
            pm = json.loads(before.read_text())["meta"]
        except (OSError, ValueError, KeyError):
            pm = {}
        if pm.get("db") == dbname and str(pm.get("events")) == str(meta["events"]) and pm.get("finished") not in (None, "not recorded"):
            meta.update(minutes=pm.get("minutes"), workers=pm.get("workers"),
                        finished=datetime.fromisoformat(pm["finished"]))
    seen = set(db.security_events.distinct("account"))
    missing = [u for u in rt + normal if str(u)[:250] not in seen]
    if missing:
        print(f"{len(missing)} sampled users have no events in {dbname} (e.g. {missing[:3]}): the options do not match the run.")
        return 1
    red = red[red["user"].isin(rt)]
    res = grade(db, red, rt, normal, (t1, t2))
    meta = {"finished": run["finished"].replace(tzinfo=timezone.utc) if run else meta.pop("finished", "not recorded"), "graded_again": datetime.now(timezone.utc), "db": dbname,
            "last_day": t2, **meta}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "live_replay_metrics.json").write_text(json.dumps({"meta": {k: str(v) for k, v in meta.items()}, **res}, indent=2))
    (out / "live_replay_report.md").write_text(report(res, meta), encoding="utf-8")
    print(report(res, meta))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--normal", type=int, default=150, help="random normal person accounts (default 150)")
    ap.add_argument("--history-days", type=int, default=6)
    ap.add_argument("--test-days", default="12-15", help="graded LANL days, e.g. 12-15")
    ap.add_argument("--red-team-users", type=int, default=0, help="only the first N red-team users active in the test days (quick tries)")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--db", default=None, help="database for the test (default LATERAL_TEST_DB or lateral_replaytest)")
    ap.add_argument("--interim", default=str(ROOT / "interim"))
    ap.add_argument("--dry-run", action="store_true", help="only count the events")
    ap.add_argument("--no-host-telemetry", action="store_true", help="leave out DNS and connections (quick tries only)")
    ap.add_argument("--mongomock", action="store_true", help="in-memory database, one worker (for the tests)")
    ap.add_argument("--out", default=str(ROOT / "results"))
    ap.add_argument("--grade-only", action="store_true",
                    help="grade the replay database of an earlier full run again, without storing or checking anything")
    a = ap.parse_args()
    import pandas as pd
    from lateral_ops import config
    t1, t2 = (int(x) for x in a.test_days.split("-"))
    first_day = max(0, t1 - a.history_days)
    red = pd.read_parquet(ROOT / "app_data" / "redteam_edges.parquet")
    red = red.assign(user=red["user"].astype(str), src_host=red["src_host"].astype(str), dst_host=red["dst_host"].astype(str))
    if a.grade_only:
        return grade_only(a, red, config)
    interim = Path(a.interim)
    rt, normal = choose_users(interim, red, a.normal, a.seed, (first_day, t2))
    if a.red_team_users:
        active = set(red[(red["window"] // 24).between(t1, t2)]["user"])
        rt = [u for u in rt if u in active][:a.red_team_users]
        red = red[red["user"].isin(rt)]
    t0 = time.time()
    events = [_clean_id(e) for e in build_events(interim, set(rt) | set(normal), red, first_day, t2,
                                                 host_telemetry=not a.no_host_telemetry)]
    print(f"{len(events):,} events for {len(rt)} red-team users and {len(normal)} normal users, LANL days {first_day} to {t2} "
          f"(built in {time.time() - t0:.0f} s)")
    if a.dry_run:
        return 0
    dbname = a.db or config.get("LATERAL_TEST_DB", "lateral_replaytest")
    if dbname == config.MONGO_DB:
        print(f"Refusing to use the live database ({dbname}). Pick another with --db.")
        return 1
    from fastapi.testclient import TestClient
    from lateral_ops import behaviour, db as dbm, rules as R, security, worker
    from lateral_ops.api import app
    if a.mongomock:
        import mongomock
        db = mongomock.MongoClient()[dbname]
        a.workers = 1
    else:
        from pymongo import MongoClient
        cl = MongoClient(config.MONGO_URI)
        cl.drop_database(dbname)
        db = cl[dbname]
    dbm.set_db(db)
    dbm.init_db(db)
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    db.users.insert_one({"username": "replaytest", "password_hash": security.hash_password("Replay-test-2026!"), "role": "admin",
                         "disabled": False, "display_name": "Replay test", "created_at": dbm.now()})
    behaviour.get_model(db)
    client = TestClient(app)
    tok = client.post("/api/v1/auth/login", json={"username": "replaytest", "password": "Replay-test-2026!"}).json()["data"]["token"]
    r = client.post("/api/v1/sources", headers={"Authorization": f"Bearer {tok}"},
                    json={"source_id": "lanl-replay-test", "kind": "replay", "name": "LANL replay test"})
    assert r.status_code == 201, r.text
    from lateral_ops import api as api_mod         # the API's own storing step (validation, checks, provenance), without the
    rate_ok, api_mod._rate_ok = api_mod._rate_ok, (lambda *_: True)   # per-source rate limit meant for live senders, off
    _ingest = api_mod._ingest                                           # only while the replay is stored (15 Dec 2026: and
    src = db.monitored_sources.find_one({"source_id": "lanl-replay-test"})   # switched back on afterwards)
    started = time.time()
    stored = 0
    try:
        for i in range(0, len(events), 500):
            res = _ingest(events[i:i + 500], src, db)
            stored += res["accepted"]
            if res["rejected"]:
                print("refused:", res["rejected"][:3])
            if i % 50_000 == 0:
                print(f"  stored {stored:,} of {len(events):,}", flush=True)
    finally:
        api_mod._rate_ok = rate_ok
    print(f"stored {stored:,} events in {time.time() - started:.0f} s; checking them ...", flush=True)
    if a.workers > 1:
        procs = [mp.Process(target=_worker, args=(config.MONGO_URI, dbname, n)) for n in range(a.workers)]
        for p in procs:
            p.start()
        while any(p.is_alive() for p in procs):
            time.sleep(30)
            print(f"  {db.security_events.count_documents({'status': 'done'}):,} checked", flush=True)
        for p in procs:
            p.join()
    else:
        rules = R.load_rules(db)
        while worker.run_once(db, "replay-test-0", rules, limit=1000):
            pass
    print(f"rules done after {time.time() - started:.0f} s; behaviour model scoring ...", flush=True)
    rules = R.load_rules(db)
    while db.behaviour_dirty.count_documents({}):
        behaviour.score_dirty(db, rules, worker._store, limit=2000)
    minutes = round((time.time() - started) / 60, 1)
    res = grade(db, red, rt, normal, (t1, t2))
    db.replay_runs.insert_one({"finished": datetime.now(timezone.utc), "red_team_users": rt, "normal_users": normal,
                               "test_days": [t1, t2], "first_day": first_day, "events": stored, "minutes": minutes,
                               "workers": a.workers, "seed": a.seed, "host_telemetry": not a.no_host_telemetry})
    meta = {"finished": datetime.now(timezone.utc), "events": stored, "minutes": minutes, "workers": a.workers, "db": dbname,
            "seed": a.seed, "first_day": first_day, "last_day": t2, "host_telemetry": not a.no_host_telemetry}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "live_replay_metrics.json").write_text(json.dumps({"meta": {k: str(v) for k, v in meta.items()}, **res}, indent=2))
    (out / "live_replay_report.md").write_text(report(res, meta), encoding="utf-8")
    print(report(res, meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
