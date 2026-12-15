"""The live behaviour model (requirement 10): an Isolation Forest that scores each account's hour of activity.

What it scores. Every hour in which a person's account was active becomes one row of 27 numbers, built the same way as
the research features (src/ifbaseline/features/build.py), from the events the live sources send:
  sign-ins   how many, how many failed, computers signed in to and from, computers new to the account, share of network
             sign-ins, how mixed the sign-in kinds were, sign-ins at an hour the account is not usually active;
  programs   starts, different programs, programs rare in this environment, programs new to the account, computers used;
  DNS        lookups, different names, rare names, most lookups from one computer;
  connections how many, different addresses, different ports, share to rare addresses, share to addresses never seen;
  plus one flag per kind of source that had data in the hour.
The research also used bytes and packets of each flow; Windows (Sysmon) does not record them, so the live model leaves
those three features out and is trained without them. DNS and connection events that carry no account (the LANL replay)
count for every account active on that computer in that hour, as in the research.

How it is trained. On the LANL Cyber1 training days (days 0 to 7) of the project's 2,500-user sample, person accounts
only, from app_data/features.parquet. The red-team file is not used: no attack label decides which hours it learns from.
The trained model is kept in operational/run/behaviour_model.pkl and its description in the model_versions collection.

How a score reads. -log10 of the share of training hours that scored at least as high: 3 means "rarer than 1 in 1,000
normal hours", 4 "rarer than 1 in 10,000". The rule AI-BEHAVIOUR turns a score into an alert: medium from `rarer_than`,
high from `high_rarer_than` (both chosen on the LANL validation days 8 to 11, never on the test days). The reason names
the features that are furthest from normal, in words.

History. "New", "rare", "never seen" and "usual hours" need a memory of what happened before. It is kept per environment
(live, historical replay and tests are never mixed) in behaviour_seen and behaviour_hours, filled as hours are scored.
Until an environment has `min_history_hours` hours of activity, those features stay 0 and no alert is raised (warming up),
so a new installation does not call everything new.

Learning from this environment. Off by default (system setting behaviour_learn_locally). When an administrator turns it
on, and an environment has at least LOCAL_MIN_HOURS scored hours older than a day, a second forest is trained on that
environment's own hours and used for it instead; it is trained again once a day. The live activity it learns from never
leaves this computer.
"""
import logging
import math
import pickle
from datetime import datetime, timedelta, timezone

import numpy as np

from . import config
from .db import now
from .identity import ENVIRONMENT, environment

log = logging.getLogger("lateral.behaviour")

RULE_ID = "AI-BEHAVIOUR"
MODEL_VERSION = "lanl-human-v1"
FEATURES = ["auth_total", "auth_fail_cnt", "auth_fail_ratio", "auth_dst_hosts", "auth_src_hosts", "auth_new_dst_hosts",
            "auth_net_logon_ratio", "auth_logon_type_entropy", "auth_off_hours",
            "proc_start_cnt", "proc_distinct", "proc_rare_cnt", "proc_new_cnt", "proc_hosts",
            "dns_query_cnt", "dns_distinct_resolved", "dns_rare_cnt", "dns_per_host_max",
            "flow_cnt", "flow_dst_hosts", "flow_dst_ports", "flow_rare_dst_ratio", "flow_unseen_dst_ratio",
            "has_auth", "has_proc", "has_dns", "has_flow"]
NO_LOG = {"auth_fail_ratio", "auth_net_logon_ratio", "auth_logon_type_entropy", "flow_rare_dst_ratio", "flow_unseen_dst_ratio"}
WORDS = {"auth_total": "sign-ins", "auth_fail_cnt": "failed sign-ins", "auth_fail_ratio": "share of sign-ins that failed",
         "auth_dst_hosts": "computers signed in to", "auth_src_hosts": "computers signed in from",
         "auth_new_dst_hosts": "computers new to this account", "auth_net_logon_ratio": "share of network sign-ins",
         "auth_logon_type_entropy": "mix of sign-in kinds", "auth_off_hours": "sign-ins at an unusual hour for this account",
         "proc_start_cnt": "programs started", "proc_distinct": "different programs", "proc_rare_cnt": "starts of rare programs",
         "proc_new_cnt": "starts of programs new to this account", "proc_hosts": "computers running its programs",
         "dns_query_cnt": "DNS lookups", "dns_distinct_resolved": "different names looked up", "dns_rare_cnt": "lookups of rare names",
         "dns_per_host_max": "lookups from one computer", "flow_cnt": "network connections", "flow_dst_hosts": "different addresses",
         "flow_dst_ports": "different ports", "flow_rare_dst_ratio": "share of connections to rare addresses",
         "flow_unseen_dst_ratio": "share of connections to addresses never seen"}
SIGNIN = ["windows.logon.success", "windows.logon.failure", "auth.login.success", "auth.login.failure"]
ACCOUNT_TYPES = SIGNIN + ["process.start", "dns.query", "network.connection", "resource.access", "resource.denied", "file.download"]
RARE_SHARE = 0.01                 # as the research: a value seen in under 1% of the hours is rare
USUAL_HOUR_MIN = 2                # an hour of the day is usual for an account active at it in at least 2 earlier hours
LOCAL_MIN_HOURS = 500
EVIDENCE_MAX = 200
SERVICE_NAMES = {"system", "local service", "network service", "anonymous logon"}

RULE = dict(rule_id=RULE_ID, version=1, enabled=True, severity="medium", title="Behaviour unlike normal hours (behaviour model)",
            description="The behaviour model (an Isolation Forest trained on normal LANL activity, without attack labels) scores each "
                        "hour of an account's activity on 27 features: sign-ins, programs, DNS lookups and connections, and how new "
                        "or rare they are for this account and this environment. An hour that scores rarer than the setting raises "
                        "this alert; the reason names the features furthest from normal.",
            params={"rarer_than": 3000, "high_rarer_than": 10000, "min_events": 3, "min_history_hours": 24},
            action="Read the features in the reason and compare them with the account's usual work; look at the other alerts of the "
                   "same incident and at the events of that hour.")
LIMITS = {"rarer_than": (10, 200000), "high_rarer_than": (20, 200000), "min_events": (1, 10000), "min_history_hours": (1, 2000)}
HELP = {"rarer_than": "Raise the alert when an hour is rarer than 1 in this many normal hours (3000 is about 0.03%).",
        "high_rarer_than": "From this rarity the alert is high. Must be above rarer than.",
        "min_events": "Events an hour needs before it is scored for an alert.",
        "min_history_hours": "Hours of activity an environment needs before anything counts as new or rare (warming up)."}


# ---------------------------------------------------------------- the model

class Model:
    """A fitted forest with its scaler and the sorted training scores that turn a raw score into a rarity."""

    def __init__(self, forest, mean, scale, train_scores, meta):
        self.forest, self.mean, self.scale, self.train_scores, self.meta = forest, mean, scale, train_scores, meta

    @staticmethod
    def transform(X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=float).copy()
        for i, c in enumerate(FEATURES):
            if not c.startswith("has_") and c not in NO_LOG:
                X[:, i] = np.log1p(np.maximum(X[:, i], 0))
        return X

    def z(self, X) -> np.ndarray:
        return (self.transform(X) - self.mean) / self.scale

    def score(self, X) -> tuple[np.ndarray, np.ndarray]:
        Z = self.z(X)
        raw = -self.forest.score_samples(Z)
        n = len(self.train_scores)
        exceed = 1.0 - np.searchsorted(self.train_scores, raw, side="left") / n
        return -np.log10(np.maximum(exceed, 1.0 / (n + 1))), Z

    @property
    def ceiling(self) -> float:
        return math.log10(len(self.train_scores) + 1)


def fit(X: np.ndarray, meta: dict, seed: int = 42) -> Model:
    from sklearn.ensemble import IsolationForest
    T = Model.transform(X)
    mean, scale = T.mean(axis=0), T.std(axis=0)
    scale[scale == 0] = 1.0
    Z = (T - mean) / scale
    forest = IsolationForest(n_estimators=200, max_samples=min(1024, len(Z)), contamination="auto", random_state=seed,
                             n_jobs=1).fit(Z)
    return Model(forest, mean, scale, np.sort(-forest.score_samples(Z)), {**meta, "rows": int(len(X)), "features": FEATURES})


def train_lanl(path=None) -> Model:
    """The shipped model: LANL person accounts, training days only, every training hour (no attack label is read)."""
    import pandas as pd
    import sklearn
    path = path or config.ROOT / "app_data" / "features.parquet"
    df = pd.read_parquet(path, columns=["account_type", "split", "day"] + FEATURES)
    tr = df[(df["account_type"] == "human") & (df["split"] == "train")]
    days = f"{int(tr['day'].min())} to {int(tr['day'].max())}"
    return fit(tr[FEATURES].to_numpy(dtype=float), {
        "version": MODEL_VERSION, "kind": "Isolation Forest (200 trees, 1,024 hours per tree)",
        "trained_on": f"LANL Cyber1, person accounts of the 2,500-user sample, days {days} (training days), no attack labels",
        "trained_at": now(), "sklearn": sklearn.__version__, "environment": "all"})


_CACHE: dict = {}


def model_path():
    return config.RUN_DIR / "behaviour_model.pkl"


def get_model(db=None) -> Model | None:
    """The LANL model: loaded from operational/run, or trained once (a few seconds) and saved there. None if scikit-learn
    or the training table is missing; then the rule raises nothing and the console says why."""
    if "lanl" in _CACHE:
        return _CACHE["lanl"]
    m = None
    p = model_path()
    try:
        import sklearn
        if p.exists():
            with open(p, "rb") as f:
                cand = pickle.load(f)                      # our own file, written below; never one from elsewhere
            if cand.meta.get("version") == MODEL_VERSION and cand.meta.get("sklearn") == sklearn.__version__:
                m = cand
        if m is None:
            m = train_lanl()
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "wb") as f:
                pickle.dump(m, f)
            log.info("behaviour model trained: %s rows", m.meta["rows"])
    except Exception as exc:                               # no scikit-learn, no table: the model is simply unavailable
        log.warning("behaviour model unavailable: %s: %s", type(exc).__name__, str(exc)[:200])
        _CACHE["lanl_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        return None
    _CACHE["lanl"] = m
    if db is not None:
        db.model_versions.update_one({"version": MODEL_VERSION}, {"$set": {
            "version": MODEL_VERSION, **{k: v for k, v in m.meta.items() if k not in ("version",)},
            "rarity_ceiling": round(m.ceiling, 2), "loaded_at": now()}}, upsert=True)
    return m


def learn_locally(db) -> bool:
    return bool((db.system_settings.find_one({"key": "behaviour_learn_locally"}) or {}).get("value"))


def model_for(db, env: str) -> Model | None:
    """The environment's own model when local learning is on and it has enough hours, otherwise the LANL model."""
    base = get_model(db)
    if not learn_locally(db) or env == "test-fixture":
        return base
    key = f"local:{env}"
    cur = _CACHE.get(key)
    if cur and cur.meta["trained_at"] > now() - timedelta(days=1):
        return cur
    cutoff = int((now() - timedelta(days=1)).timestamp() // 3600)
    rows = list(db.behaviour_scores.find({"env": env, "hour": {"$lt": cutoff}}, {"features": 1, "_id": 0}).limit(200_000))
    if len(rows) < LOCAL_MIN_HOURS:
        return base
    X = np.array([[r["features"].get(c, 0.0) for c in FEATURES] for r in rows], dtype=float)
    try:
        import sklearn
        m = fit(X, {"version": f"local-{env}", "kind": "Isolation Forest (200 trees)", "environment": env, "sklearn": sklearn.__version__,
                    "trained_on": f"this environment's own {len(rows):,} scored hours older than a day", "trained_at": now()})
    except Exception as exc:
        log.warning("local behaviour model not trained: %s", type(exc).__name__)
        return base
    _CACHE[key] = m
    db.model_versions.update_one({"version": m.meta["version"]}, {"$set": {**m.meta, "rarity_ceiling": round(m.ceiling, 2)}}, upsert=True)
    return m


# ---------------------------------------------------------------- what changed since the last scoring pass

def hour_of(ts) -> int:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return int(ts.timestamp() // 3600)


def hour_start(h: int) -> datetime:
    return datetime.fromtimestamp(h * 3600, tz=timezone.utc).replace(tzinfo=None)


def _env(prov: str) -> str:
    return prov if environment(prov) == "other" else environment(prov)


def _provenances(env: str) -> list[str]:
    provs = [p for p in ENVIRONMENT if environment(p) == env]
    return provs or [env]


def is_person(account: str | None) -> bool:
    a = (account or "").strip().lower()
    return bool(a) and not a.endswith("$") and a not in SERVICE_NAMES and not a.startswith(("dwm-", "umfd-"))


def mark(db, ev: dict) -> None:
    """Note that this event's hour must be scored (again). Account events mark the account's hour; DNS and connection
    events without an account mark the computer's hour, which counts for the accounts active on it then."""
    if ev["event_type"] not in ACCOUNT_TYPES:
        return
    env, h = _env(ev["provenance"]), hour_of(ev["ts"])
    if ev.get("account") and is_person(ev["account"]):
        key = {"env": env, "kind": "account", "key": ev["account"], "hour": h}
    elif ev.get("host") and ev["event_type"] in ("dns.query", "network.connection"):
        key = {"env": env, "kind": "host", "key": ev["host"], "hour": h}
    else:
        return
    db.behaviour_dirty.update_one(key, {"$set": {**key, "marked_at": now()}}, upsert=True)


# ---------------------------------------------------------------- features of one account-hour

def _src(e: dict) -> str | None:
    d = e.get("details") or {}
    return d.get("src_host") or d.get("workstation") or e.get("src_ip")


def _dst(e: dict) -> str:
    return e.get("host") or (f"intranet:{e['source_id']}" if e.get("source_id") else "intranet")


def _prog(path: str | None) -> str | None:
    return (path or "").replace("/", "\\").split("\\")[-1].lower() or None


def _count(e: dict) -> int:
    c = (e.get("details") or {}).get("count")
    return int(c) if isinstance(c, (int, float)) and c >= 1 else 1


def _addr(dest: str | None) -> tuple[str | None, str | None]:
    if not dest:
        return None, None
    if dest.count(":") == 1:
        a, p = dest.rsplit(":", 1)
        return a, p
    return dest, None


def _seen(db, env: str, kind: str, scope: str, values) -> dict:
    vals = list(set(v for v in values if v))
    if not vals:
        return {}
    return {d["value"]: d for d in db.behaviour_seen.find({"env": env, "kind": kind, "scope": scope, "value": {"$in": vals}})}


def env_hours(db, env: str, before: int) -> int:
    return db.behaviour_hours.count_documents({"env": env, "hour": {"$lt": before}})


def _hours_before(rec: dict | None, h: int) -> int:
    """Hours a value was seen in before hour h (its count, less this hour if this hour was already counted)."""
    if not rec:
        return 0
    return max(0, rec.get("hours", 0) - (1 if rec.get("last_hour") == h else 0))


def _new(rec: dict | None, h: int) -> bool:
    return rec is None or rec.get("first_hour", h) >= h


def hour_events(db, env: str, account: str, h: int) -> tuple[list[dict], list[dict]]:
    """The account's own events in the hour, and the account-less DNS and connection events of the computers it was
    active on in that hour."""
    provs, t0, t1 = _provenances(env), hour_start(h), hour_start(h + 1)
    own = list(db.security_events.find({"provenance": {"$in": provs}, "account": account, "ts": {"$gte": t0, "$lt": t1},
                                        "event_type": {"$in": ACCOUNT_TYPES}, "status": {"$ne": "failed"}}))
    hosts = active_hosts(own)
    shared = list(db.security_events.find({"provenance": {"$in": provs}, "host": {"$in": sorted(hosts)}, "account": None,
                                           "event_type": {"$in": ["dns.query", "network.connection"]},
                                           "ts": {"$gte": t0, "$lt": t1}, "status": {"$ne": "failed"}})) if hosts else []
    return own, shared


def active_hosts(own: list[dict]) -> set[str]:
    """Computers the account was active on: where its sign-ins came from (or the computer itself for a local sign-in),
    where its programs ran, and where its own DNS lookups and connections came from."""
    out = set()
    for e in own:
        t = e["event_type"]
        if t in SIGNIN:
            s = _src(e)
            if s and not _looks_ip(s):
                out.add(s)
            elif e.get("host") and (not s or s in ("127.0.0.1", "::1")):
                out.add(e["host"])
        elif t in ("process.start", "dns.query", "network.connection") and e.get("host"):
            out.add(e["host"])
    return out


def _looks_ip(s: str) -> bool:
    return s.replace(".", "").isdigit() or ":" in s


def features(db, env: str, account: str, h: int, warm: bool) -> tuple[dict, dict, list[dict]]:
    """(features, values to remember for later hours, the account's own events in the hour)."""
    own, shared = hour_events(db, env, account, h)
    sign = [e for e in own if e["event_type"] in SIGNIN]
    procs = [e for e in own if e["event_type"] == "process.start"]
    dns = [e for e in own + shared if e["event_type"] == "dns.query"]
    net = [e for e in own + shared if e["event_type"] == "network.connection"]
    f = {c: 0.0 for c in FEATURES}
    remember = {"acct_dst": set(), "acct_proc": set(), "acct_hod": set(), "proc": set(), "dns": set(), "dest": set()}
    n_env = env_hours(db, env, h)

    if sign:
        w = [_count(e) for e in sign]
        f["auth_total"] = float(sum(w))
        f["auth_fail_cnt"] = float(sum(c for e, c in zip(sign, w) if e.get("outcome") == "failure"))
        f["auth_fail_ratio"] = f["auth_fail_cnt"] / f["auth_total"]
        dsts = {_dst(e) for e in sign}
        f["auth_dst_hosts"] = float(len(dsts))
        f["auth_src_hosts"] = float(len({_src(e) or _dst(e) for e in sign}))
        kinds = {}
        for e, c in zip(sign, w):
            d = e.get("details") or {}
            k = str(d.get("logon_kind") or d.get("logon_type") or ("intranet" if e["event_type"].startswith("auth.") else "other")).lower()
            kinds[k] = kinds.get(k, 0) + c
        f["auth_net_logon_ratio"] = sum(c for k, c in kinds.items() if k.startswith("network") or k == "3") / f["auth_total"]
        p = np.array(list(kinds.values()), dtype=float) / f["auth_total"]
        f["auth_logon_type_entropy"] = float(-(p * np.log2(p)).sum()) if len(p) > 1 else 0.0
        f["has_auth"] = 1.0
        remember["acct_dst"] = dsts
        hod = str(h % 24)
        remember["acct_hod"] = {hod}
        if warm:
            seen = _seen(db, env, "acct_dst", account, dsts)
            f["auth_new_dst_hosts"] = float(sum(_new(seen.get(d), h) for d in dsts))
            usual = _seen(db, env, "acct_hod", account, [str(x) for x in range(24)])
            has_hist = any(_hours_before(r, h) >= USUAL_HOUR_MIN for r in usual.values())
            if has_hist and _hours_before(usual.get(hod), h) < USUAL_HOUR_MIN:
                f["auth_off_hours"] = f["auth_total"]
    if procs:
        names = [_prog(e.get("process")) or "unknown" for e in procs]
        w = [_count(e) for e in procs]
        f["proc_start_cnt"] = float(sum(w))
        f["proc_distinct"] = float(len(set(names)))
        f["proc_hosts"] = float(len({e.get("host") for e in procs if e.get("host")}))
        f["has_proc"] = 1.0
        remember["acct_proc"] = remember["proc"] = set(names)
        if warm:
            mine, everyone = _seen(db, env, "acct_proc", account, names), _seen(db, env, "proc", "", names)
            f["proc_new_cnt"] = float(sum(c for n, c in zip(names, w) if _new(mine.get(n), h)))
            f["proc_rare_cnt"] = float(sum(c for n, c in zip(names, w) if _hours_before(everyone.get(n), h) < RARE_SHARE * n_env))
    if dns:
        per_host, names = {}, []
        for e in dns:
            name = (e.get("dest") or "").lower() or None
            per_host.setdefault(e.get("host") or "?", []).append((name, _count(e)))
            names.append(name)
        f["dns_query_cnt"] = float(sum(c for v in per_host.values() for _, c in v))
        f["dns_distinct_resolved"] = float(sum(len({n for n, _ in v if n}) for v in per_host.values()))
        f["dns_per_host_max"] = float(max(sum(c for _, c in v) for v in per_host.values()))
        f["has_dns"] = 1.0
        remember["dns"] = {n for n in names if n}
        if warm:
            everyone = _seen(db, env, "dns", "", names)
            f["dns_rare_cnt"] = float(sum(c for v in per_host.values() for n, c in v
                                          if n and _hours_before(everyone.get(n), h) < RARE_SHARE * n_env))
    if net:
        per_host, addrs = {}, []
        for e in net:
            a, p = _addr(e.get("dest"))
            per_host.setdefault(e.get("host") or "?", []).append((a, p, _count(e)))
            addrs.append(a)
        total = float(sum(c for v in per_host.values() for _, _, c in v))
        f["flow_cnt"] = total
        f["flow_dst_hosts"] = float(sum(len({a for a, _, _ in v if a}) for v in per_host.values()))
        f["flow_dst_ports"] = float(sum(len({p for _, p, _ in v if p}) for v in per_host.values()))
        f["has_flow"] = 1.0
        remember["dest"] = {a for a in addrs if a}
        if warm:
            everyone = _seen(db, env, "dest", "", addrs)
            rare = sum(c for v in per_host.values() for a, _, c in v if a and _hours_before(everyone.get(a), h) < RARE_SHARE * n_env)
            unseen = sum(c for v in per_host.values() for a, _, c in v if a and _new(everyone.get(a), h))
            f["flow_rare_dst_ratio"] = rare / total
            f["flow_unseen_dst_ratio"] = unseen / total
    return f, remember, own


def _remember(db, env: str, account: str, h: int, remember: dict) -> None:
    """Values of this hour, for later hours: first hour seen, and in how many hours (each hour counted once). Sent as one
    batch of writes, in order: the first write of a value creates it, the second counts the hour."""
    from pymongo import UpdateOne
    db.behaviour_hours.update_one({"env": env, "hour": h}, {"$setOnInsert": {"env": env, "hour": h}}, upsert=True)
    pairs = []
    for kind, vals in remember.items():
        scope = account if kind.startswith("acct_") else ""
        for v in sorted(vals):
            q = {"env": env, "kind": kind, "scope": scope, "value": v}
            pairs.append((q, {"$setOnInsert": q, "$min": {"first_hour": h}}, True))
            pairs.append(({**q, "$or": [{"last_hour": {"$lt": h}}, {"last_hour": {"$exists": False}}]},
                          {"$set": {"last_hour": h}, "$inc": {"hours": 1}}, False))
    if not pairs:
        return
    try:
        db.behaviour_seen.bulk_write([UpdateOne(f, u, upsert=up) for f, u, up in pairs], ordered=True)
    except (TypeError, NotImplementedError):          # the in-memory test database cannot take this batch: one by one
        for f, u, up in pairs:
            db.behaviour_seen.update_one(f, u, upsert=up)


def explain(model: Model, x: np.ndarray, z: np.ndarray, top: int = 3) -> list[dict]:
    """The features furthest above normal (in standard deviations of the training hours), largest first."""
    order = np.argsort(-z)
    out = []
    for i in order:
        c = FEATURES[i]
        if c.startswith("has_") or z[i] <= 0.5:
            continue
        val = x[i]
        out.append({"feature": c, "words": WORDS[c], "value": round(float(val), 3), "sd": round(float(z[i]), 1)})
        if len(out) == top:
            break
    return out


def _reason(score: float, top: list[dict], ceiling: float) -> str:
    if score >= ceiling - 1e-9:
        rar = f"higher than every one of the {10 ** ceiling - 1:,.0f} normal hours the model learned from"
    else:
        rar = f"rarer than 1 in {10 ** score:,.0f} normal hours"
    parts = []
    for t in top:
        v = t["value"]
        shown = f"{v:.0%}" if t["feature"] in NO_LOG and t["feature"] != "auth_logon_type_entropy" else f"{v:g}"
        how = "far above normal hours" if t["sd"] >= 10 else f"{t['sd']:+.1f} sd above normal hours"
        parts.append(f"{t['words']} {shown} ({how})")
    return f"behaviour score {score:.2f}, {rar}" + (": " + "; ".join(parts) if parts else "")


# ---------------------------------------------------------------- the scoring pass

def score_hour(db, env: str, account: str, h: int, rule: dict | None) -> tuple[dict | None, dict | None, dict | None]:
    """Score one account-hour and remember its values. Returns (score record, alert hit or None, event for the hit)."""
    p = (rule or RULE)["params"]
    warm = env_hours(db, env, h) >= p["min_history_hours"]
    f, remember, own = features(db, env, account, h, warm)
    if not own:
        return None, None, None
    model = model_for(db, env)
    _remember(db, env, account, h, remember)
    if model is None:
        return None, None, None
    x = np.array([[f[c] for c in FEATURES]], dtype=float)
    s, Z = model.score(x)
    score = float(s[0])
    top = explain(model, x[0], Z[0])
    n_events = len(own)
    rec = {"env": env, "account": account, "hour": h, "hour_start": hour_start(h), "score": round(score, 3), "features": f,
           "top": top, "events": n_events, "warm": warm, "model": model.meta["version"], "scored_at": now()}
    db.behaviour_scores.update_one({"env": env, "account": account, "hour": h}, {"$set": rec}, upsert=True)
    if rule is None or not rule.get("enabled", True) or not warm or n_events < p["min_events"]:
        return rec, None, None
    if score < math.log10(p["rarer_than"]):
        return rec, None, None
    sev = "high" if score >= math.log10(p["high_rarer_than"]) else rule["severity"]
    ev = max(own, key=lambda e: (e["ts"], e.get("received_at") or e["ts"]))
    evidence = [{"event_id": e["event_id"], "ts": e["ts"]} for e in sorted(own, key=lambda e: e["ts"])
                if e["event_type"] in SIGNIN + ["process.start"]][:EVIDENCE_MAX] or \
               [{"event_id": e["event_id"], "ts": e["ts"]} for e in sorted(own, key=lambda e: e["ts"])][:EVIDENCE_MAX]
    hit = {"rule": rule, "severity": sev, "evidence": evidence, "reason": _reason(score, top, model.ceiling), "entity_field": "account",
           "entity": account, "method": "model",
           "extra": {"model": {"score": round(score, 3), "hour_start": hour_start(h), "top": top, "version": model.meta["version"],
                               "features": {k: round(v, 4) for k, v in f.items()}}}}
    return rec, hit, ev


def _accounts_on_host(db, env: str, host: str, h: int) -> list[str]:
    provs, t0, t1 = _provenances(env), hour_start(h), hour_start(h + 1)
    found = set()
    for e in db.security_events.find({"provenance": {"$in": provs}, "ts": {"$gte": t0, "$lt": t1},
                                      "event_type": {"$in": SIGNIN + ["process.start"]},
                                      "$or": [{"host": host}, {"details.src_host": host}, {"details.workstation": host}]},
                                     {"account": 1, "_id": 0}):
        if is_person(e.get("account")):
            found.add(e["account"])
    return sorted(found)


def score_dirty(db, rules: dict, store, limit: int = 500) -> dict:
    """One scoring pass: every marked hour, oldest first. `store(db, hit, ev)` records an alert (worker._store).
    Returns counts for the worker's log and the tests."""
    rule = rules.get(RULE_ID)
    done = {"hours": 0, "alerts": 0}
    marks = list(db.behaviour_dirty.find().sort([("hour", 1), ("marked_at", 1)]).limit(limit))
    if not marks:
        return done
    todo = []
    for m in marks:
        if m["kind"] == "account":
            todo.append((m["env"], m["key"], m["hour"]))
        else:
            todo += [(m["env"], a, m["hour"]) for a in _accounts_on_host(db, m["env"], m["key"], m["hour"])]
        db.behaviour_dirty.delete_one({"_id": m["_id"], "marked_at": m["marked_at"]})   # a newer mark stays for the next pass
    for env, account, h in sorted(set(todo), key=lambda t: (t[2], t[0], t[1])):
        rec, hit, ev = score_hour(db, env, account, h, rule)
        if rec:
            done["hours"] += 1
        if hit:
            store(db, hit, ev)
            done["alerts"] += 1
    return done


def status(db) -> dict:
    """What the console shows about the model."""
    m = get_model(db)
    rule = db.detection_rules.find_one({"rule_id": RULE_ID}, {"_id": 0}) or {}
    by_env = {}
    for env in sorted(set(db.behaviour_scores.distinct("env"))):
        q = {"env": env}
        by_env[env] = {"scored_hours": db.behaviour_scores.count_documents(q),
                       "active_hours": db.behaviour_hours.count_documents(q),
                       "accounts": len(db.behaviour_scores.distinct("account", q)),
                       "last_scored": (db.behaviour_scores.find_one(q, sort=[("scored_at", -1)]) or {}).get("scored_at")}
    return {"available": m is not None, "error": _CACHE.get("lanl_error"),
            "model": {k: v for k, v in (m.meta if m else {}).items() if k != "features"} | ({"rarity_ceiling": round(m.ceiling, 2)} if m else {}),
            "features": FEATURES, "feature_words": WORDS, "learn_locally": learn_locally(db),
            "rule": {k: rule.get(k) for k in ("enabled", "severity", "params")}, "environments": by_env,
            "pending_hours": db.behaviour_dirty.count_documents({})}
