"""Attack paths: multi-step reconstruction in the live part (requirement 18), the same idea as the research
(src/ifbaseline/reconstruct/graph.py), on live events.

A hop is a sign-in by an account from one computer to another (the source computer is the sign-in's src_host, the
Windows workstation name or the source address; the destination is the computer signed in to). A hop is "new" when that
account had never signed in from that source to that destination before (within HISTORY_DAYS), and "failed" when it did
not succeed (an attempt, not a move).

1. An incident's path: the hops of its accounts while it was active (an hour either side), in time order, with the alerts
   raised on each computer. This shows an account moving from computer to computer.
2. Joined paths (campaigns): two incidents join one attack path when one of them reaches a computer X through a new,
   successful hop and the other leaves X through a new, successful hop at most GAP_HOURS later, or when the other is the
   incident of computer X itself (a DNS or connection incident) and was active in those hours. Busy computers (signed in
   to by more than HUB_USERS accounts in the history days, such as domain controllers and file servers) never join two
   incidents: otherwise every incident would meet every other one there.
Paths are candidates for an analyst, not confirmed attacks: every page that shows one says so. Each join records why.
"""
import secrets
from datetime import timedelta

from .db import now
from .identity import ENVIRONMENT, environment

GAP_HOURS = 6
HUB_USERS = 50
HISTORY_DAYS = 14
SIGNIN = ["windows.logon.success", "windows.logon.failure", "auth.login.success", "auth.login.failure"]
NOTE = ("A candidate attack path built from recorded sign-ins between computers: who went from which computer to which, "
        "when, and whether it was the first time. It does not prove that an attacker moved; an analyst decides that.")


def provenances(prov: str) -> list[str]:
    env = environment(prov)
    return [p for p in ENVIRONMENT if environment(p) == env] if env != "other" else [prov]


def source_of(e: dict) -> str | None:
    d = e.get("details") or {}
    return d.get("src_host") or d.get("workstation") or e.get("src_ip")


def _src_query(src: str) -> dict:
    return {"$or": [{"details.src_host": src}, {"details.workstation": src}, {"src_ip": src}]}


def is_new_pair(db, provs: list[str], account: str, src: str, dst: str, before) -> bool:
    q = {"provenance": {"$in": provs}, "account": account, "host": dst, "outcome": "success", "event_type": {"$in": SIGNIN},
         "ts": {"$lt": before, "$gte": before - timedelta(days=HISTORY_DAYS)}, **_src_query(src)}
    return db.security_events.find_one(q, {"_id": 1}) is None


_HUBS: dict = {}


def is_hub(db, provs: list[str], host: str, before) -> bool:
    key = (tuple(provs), host, before.date())
    if key not in _HUBS:
        users = db.security_events.distinct("account", {"provenance": {"$in": provs}, "host": host, "event_type": {"$in": SIGNIN},
                                                        "ts": {"$lt": before, "$gte": before - timedelta(days=HISTORY_DAYS)}})
        _HUBS[key] = len(users) > HUB_USERS
        if len(_HUBS) > 5000:
            _HUBS.clear()
    return _HUBS[key]


def hops(db, provs: list[str], account: str, t0, t1, limit: int = 2000) -> list[dict]:
    """The account's sign-ins between two different computers in [t0, t1], one hop per source, destination and outcome,
    at its first time."""
    out = {}
    for e in db.security_events.find({"provenance": {"$in": provs}, "account": account, "event_type": {"$in": SIGNIN},
                                      "ts": {"$gte": t0, "$lte": t1}}).sort("ts", 1).limit(limit):
        src, dst = source_of(e), e.get("host")
        if not src or not dst or src == dst:
            continue
        ok = e.get("outcome") == "success"
        k = (src, dst, ok)
        if k in out:
            out[k]["count"] += 1
            out[k]["event_ids"].append(e["event_id"])
            continue
        out[k] = {"account": account, "src": src, "dst": dst, "success": ok, "first_ts": e["ts"], "count": 1,
                  "event_ids": [e["event_id"]], "new": is_new_pair(db, provs, account, src, dst, e["ts"]),
                  "label": (e.get("details") or {}).get("label")}
    return sorted(out.values(), key=lambda h: (h["first_ts"], h["src"], h["dst"]))


def _accounts(inc: dict) -> list[str]:
    acc = set(inc.get("accounts") or [])
    if inc.get("entity_type") == "account" and inc.get("entity"):
        acc.add(inc["entity"])
    return sorted(acc)


def incident_path(db, inc: dict) -> dict:
    """The incident's own hops, in time order, with the alerts raised on each computer, and its joined path if any."""
    provs = provenances(inc["provenance"])
    t0, t1 = inc["first_seen"] - timedelta(hours=1), inc["last_seen"] + timedelta(hours=1)
    hs = [h for a in _accounts(inc) for h in hops(db, provs, a, t0, t1)]
    hs.sort(key=lambda h: (h["first_ts"], h["account"]))
    alerts_on = {}
    for a in db.alerts.find({"alert_id": {"$in": inc.get("alert_ids") or []}}, {"alert_id": 1, "host": 1, "rule_id": 1, "_id": 0}):
        if a.get("host"):
            alerts_on.setdefault(a["host"], []).append(f"{a['alert_id']} ({a['rule_id']})")
    order = []
    for h in hs:
        for c in (h["src"], h["dst"]):
            if c not in order:
                order.append(c)
    steps = []
    for i, h in enumerate(hs, 1):
        steps.append({"step": i, "time": h["first_ts"], "account": h["account"], "from": h["src"], "to": h["dst"],
                      "outcome": "succeeded" if h["success"] else "failed", "first_time": h["new"], "count": h["count"],
                      "alerts_on_destination": alerts_on.get(h["dst"], []), "event_ids": h["event_ids"][:20]})
    camp = db.campaigns.find_one({"incident_ids": inc["incident_id"]}, {"_id": 0})
    return {"incident_id": inc["incident_id"], "computers": order, "steps": steps,
            "new_successful_hops": sum(1 for s in steps if s["first_time"] and s["outcome"] == "succeeded"),
            "campaign": camp, "note": NOTE}


def _overlapping(db, provs, account: str | None, host: str | None, t0, t1, exclude: str) -> list[dict]:
    q = {"provenance": {"$in": provs}, "incident_id": {"$ne": exclude}, "last_seen": {"$gte": t0}, "first_seen": {"$lte": t1}}
    if account:
        q["$or"] = [{"accounts": account}, {"entity_type": "account", "entity": account}]
    else:
        q["entity_type"] = "host"
        q["entity"] = host
    return list(db.incidents.find(q, {"incident_id": 1, "entity": 1, "_id": 0}).limit(20))


def link(db, incident_id: str) -> dict | None:
    """Join this incident to others it is connected with through a computer; returns its campaign or None."""
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None:
        return None
    provs = provenances(inc["provenance"])
    gap = timedelta(hours=GAP_HOURS)
    t0, t1 = inc["first_seen"] - gap, inc["last_seen"] + gap
    joins = []
    for acct in _accounts(inc):
        for h in hops(db, provs, acct, inc["first_seen"] - timedelta(hours=1), inc["last_seen"] + timedelta(hours=1)):
            if not (h["new"] and h["success"]):
                continue
            t = h["first_ts"]
            if not is_hub(db, provs, h["dst"], t):        # forward: someone else leaves the computer this account reached
                for e in db.security_events.find({"provenance": {"$in": provs}, "event_type": "windows.logon.success",
                                                  "account": {"$ne": acct}, "ts": {"$gt": t, "$lte": t + gap},
                                                  **_src_query(h["dst"])}, {"account": 1, "host": 1, "ts": 1, "details": 1,
                                                                            "src_ip": 1, "_id": 0}).limit(200):
                    if e.get("host") == h["dst"] or not is_new_pair(db, provs, e["account"], h["dst"], e["host"], e["ts"]):
                        continue
                    for o in _overlapping(db, provs, e["account"], None, t, t + gap, incident_id):
                        joins.append((o["incident_id"], f"{acct} reached {h['dst']} from {h['src']} for the first time at "
                                                        f"{t:%d %b %H:%M}; {e['account']} left {h['dst']} for {e['host']} for the "
                                                        f"first time at {e['ts']:%d %b %H:%M}", h["dst"], t))
                for o in _overlapping(db, provs, None, h["dst"], t, t + gap, incident_id):
                    joins.append((o["incident_id"], f"{acct} reached {h['dst']} from {h['src']} for the first time at {t:%d %b %H:%M}; "
                                                    f"the computer's own incident was active within {GAP_HOURS} hours", h["dst"], t))
            if not is_hub(db, provs, h["src"], t):        # backward: someone else reached the computer this account left
                for e in db.security_events.find({"provenance": {"$in": provs}, "event_type": "windows.logon.success",
                                                  "account": {"$ne": acct}, "host": h["src"], "ts": {"$gte": t - gap, "$lt": t}},
                                                 {"account": 1, "host": 1, "ts": 1, "details": 1, "src_ip": 1, "_id": 0}).limit(200):
                    s = source_of(e)
                    if not s or s == h["src"] or not is_new_pair(db, provs, e["account"], s, h["src"], e["ts"]):
                        continue
                    for o in _overlapping(db, provs, e["account"], None, t - gap, t, incident_id):
                        joins.append((o["incident_id"], f"{e['account']} reached {h['src']} from {s} for the first time at "
                                                        f"{e['ts']:%d %b %H:%M}; {acct} left {h['src']} for {h['dst']} for the "
                                                        f"first time at {t:%d %b %H:%M}", h["src"], t))
    if not joins:
        return db.campaigns.find_one({"incident_ids": incident_id}, {"_id": 0})
    return _merge(db, inc, joins)


def _merge(db, inc: dict, joins: list[tuple]) -> dict:
    ids = sorted({inc["incident_id"]} | {j[0] for j in joins})
    found = list(db.campaigns.find({"incident_ids": {"$in": ids}}).sort("created_at", 1))
    t = now()
    if found:
        keep = found[0]
        for other in found[1:]:
            ids = sorted(set(ids) | set(other["incident_ids"]))
            db.campaigns.delete_one({"_id": other["_id"]})
        ids = sorted(set(ids) | set(keep["incident_ids"]))
        cid, joins_old, created = keep["campaign_id"], keep.get("joins") or [], keep["created_at"]
        for other in found[1:]:
            joins_old += other.get("joins") or []
    else:
        cid, joins_old, created = f"PATH-{t:%Y%m%d}-{secrets.token_hex(3).upper()}", [], t
    seen = {(j["a"], j["b"], j["why"]) for j in joins_old}
    for b, why, comp, at in joins:
        if (inc["incident_id"], b, why) not in seen:
            joins_old.append({"a": inc["incident_id"], "b": b, "why": why, "computer": comp, "at": at})
            seen.add((inc["incident_id"], b, why))
    incs = list(db.incidents.find({"incident_id": {"$in": ids}}, {"accounts": 1, "hosts": 1, "first_seen": 1, "last_seen": 1,
                                                                  "severity": 1, "_id": 0}))
    doc = {"campaign_id": cid, "provenance": inc["provenance"], "incident_ids": ids, "joins": joins_old[-200:],
           "accounts": sorted({a for i in incs for a in i.get("accounts") or []}),
           "computers": sorted({j["computer"] for j in joins_old} | {h for i in incs for h in i.get("hosts") or []}),
           "first_seen": min(i["first_seen"] for i in incs), "last_seen": max(i["last_seen"] for i in incs),
           "created_at": created, "updated_at": t, "note": NOTE}
    db.campaigns.update_one({"campaign_id": cid}, {"$set": doc}, upsert=True)
    db.incidents.update_many({"incident_id": {"$in": ids}}, {"$set": {"campaign_id": cid}})
    return doc


def campaign_view(db, cid: str) -> dict | None:
    """A joined path for the console: its incidents in time order, each with its own hops, and why they were joined."""
    c = db.campaigns.find_one({"campaign_id": cid}, {"_id": 0})
    if c is None:
        return None
    incs = sorted(db.incidents.find({"incident_id": {"$in": c["incident_ids"]}}, {"_id": 0}), key=lambda i: i["first_seen"])
    c["incidents"] = [{"incident_id": i["incident_id"], "title": i["title"], "severity": i["severity"], "status": i["status"],
                       "accounts": i.get("accounts") or [], "first_seen": i["first_seen"], "last_seen": i["last_seen"],
                       "steps": incident_path(db, i)["steps"]} for i in incs]
    return c
