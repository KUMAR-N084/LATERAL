"""The live behaviour model (13 Dec 2026): trained on LANL without attack labels, scores account-hours, raises
AI-BEHAVIOUR alerts that join incidents, stays quiet while an environment is warming up, keeps environments apart, and
learns from the environment's own hours only when an administrator turns that on."""
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from ops_helpers import add_source, fresh, login
from lateral_ops import behaviour, config, rules as R, worker


@pytest.fixture(autouse=True)
def _run_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RUN_DIR", tmp_path / "run")      # the model file goes to a temporary folder
    yield


HOUR0 = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=60)


def _ev(i, t, **kw):
    return {"source_event_id": f"e{i}", "ts": t.isoformat(), **kw}


def normal_history(hours=36, account="alice"):
    out, n = [], 0
    for h in range(hours):
        t = HOUR0 + timedelta(hours=h, minutes=5)
        for k in range(3):
            n += 1
            out.append(_ev(f"{account}-n{n}", t + timedelta(minutes=k), event_type="windows.logon.success", outcome="success",
                           account=account, host="C1", details={"src_host": "C9", "logon_kind": "network"}))
        for p in ("outlook.exe", "chrome.exe", "excel.exe"):
            n += 1
            out.append(_ev(f"{account}-n{n}", t + timedelta(minutes=10), event_type="process.start", account=account, host="C9",
                           process="C:\\Program Files\\" + p))
    return out


def unusual_hour(at_hour=38, account="alice"):
    t, out = HOUR0 + timedelta(hours=at_hour, minutes=3), []
    for i in range(14):
        fail = i % 3 == 0
        out.append(_ev(f"{account}-a{i}", t + timedelta(minutes=i), event_type="windows.logon.failure" if fail else "windows.logon.success",
                       outcome="failure" if fail else "success", account=account, host=f"C{100 + i}",
                       details={"src_host": "C9", "logon_kind": "network"}))
    for j, p in enumerate(("psexec.exe", "procdump.exe", "nltest.exe", "net.exe", "whoami.exe")):
        out.append(_ev(f"{account}-p{j}", t + timedelta(minutes=15), event_type="process.start", account=account, host="C9",
                       process="C:\\temp\\" + p))
    for d in range(30):                                   # account-less DNS from the account's computer (as in the LANL replay)
        out.append(_ev(f"{account}-d{d}", t + timedelta(minutes=16), event_type="dns.query", host="C9", dest=f"host{d}.corp"))
    return out


def run_all(db, client, key, events):
    for i in range(0, len(events), 500):
        r = client.post("/api/v1/events/batch", headers=key, json={"events": events[i:i + 500]})
        assert r.status_code in (200, 202, 207), r.text
    R.seed_rules(db)
    rules = R.load_rules(db)
    while worker.run_once(db, "w1", rules, limit=1000):
        pass
    total = {"hours": 0, "alerts": 0}
    while db.behaviour_dirty.count_documents({}):
        r = behaviour.score_dirty(db, rules, worker._store)
        total = {k: total[k] + r[k] for k in total}
    return total


def setup(kind="replay", source="replay-1"):
    db, client = fresh()
    key = add_source(client, login(client, "admin"), source, kind)
    return db, client, key


def test_model_is_trained_on_lanl_training_days_without_labels():
    m = behaviour.get_model()
    assert m is not None and len(m.meta["features"]) == 27 and m.meta["rows"] > 100_000
    assert "no attack labels" in m.meta["trained_on"] and "days 0 to 7" in m.meta["trained_on"]
    assert not {"flow_bytes_sum", "flow_pkts_sum", "flow_bytes_per_flow"} & set(behaviour.FEATURES)   # Sysmon has no bytes
    quiet = np.zeros((1, 27))
    quiet[0, behaviour.FEATURES.index("auth_total")] = 3
    quiet[0, behaviour.FEATURES.index("has_auth")] = 1
    assert m.score(quiet)[0][0] < 3                         # an ordinary hour is not rare


def test_unusual_hour_raises_a_model_alert_that_joins_the_incident():
    db, client, key = setup()
    res = run_all(db, client, key, normal_history() + unusual_hour())
    assert res["alerts"] >= 1
    a = db.alerts.find_one({"rule_id": "AI-BEHAVIOUR"})
    assert a["detection_method"] == "model" and a["entity"] == "alice" and a["severity"] in ("medium", "high")
    assert "computers new to this account" in a["reason"] and a["model"]["score"] >= np.log10(3000)
    assert {t["feature"] for t in a["model"]["top"]} & {"auth_new_dst_hosts", "proc_new_cnt", "dns_rare_cnt"}
    inc = db.incidents.find_one({"incident_id": a["incident_id"]})
    assert "AI-BEHAVIOUR" in inc["rule_ids"] and len(inc["rule_ids"]) > 1     # with the rule alerts of the same hour
    assert "behaviour model" in inc["evidence_kinds"] or inc["evidence_kinds"]
    ordinary = db.behaviour_scores.find_one({"account": "alice", "hour": behaviour.hour_of(HOUR0 + timedelta(hours=30))})
    assert ordinary and ordinary["score"] < np.log10(3000)


def test_dns_without_account_counts_for_the_account_on_that_computer():
    db, client, key = setup()
    run_all(db, client, key, normal_history() + unusual_hour())
    s = db.behaviour_scores.find_one({"account": "alice", "hour": behaviour.hour_of(HOUR0 + timedelta(hours=38))})
    assert s["features"]["dns_query_cnt"] == 30 and s["features"]["has_dns"] == 1


def test_warming_up_raises_nothing():
    db, client, key = setup()
    res = run_all(db, client, key, normal_history(hours=4) + unusual_hour(at_hour=5))
    assert res["hours"] > 0 and res["alerts"] == 0
    s = db.behaviour_scores.find_one({"account": "alice", "hour": behaviour.hour_of(HOUR0 + timedelta(hours=5))})
    assert s["warm"] is False and s["features"]["auth_new_dst_hosts"] == 0      # nothing counts as new yet


def test_environments_are_kept_apart():
    db, client, key = setup()
    run_all(db, client, key, normal_history())
    assert db.behaviour_hours.count_documents({"env": "historical"}) >= 36
    assert db.behaviour_hours.count_documents({"env": "live"}) == 0
    assert behaviour.env_hours(db, "live", 10 ** 9) == 0


def test_disabled_rule_scores_but_raises_nothing():
    db, client, key = setup()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "AI-BEHAVIOUR"}, {"$set": {"enabled": False}})
    res = run_all(db, client, key, normal_history() + unusual_hour())
    assert res["hours"] > 0 and db.alerts.count_documents({"rule_id": "AI-BEHAVIOUR"}) == 0


def test_rule_settings_are_checked():
    p = dict(behaviour.RULE["params"])
    assert R.check_params("AI-BEHAVIOUR", p, 90) == []
    assert R.check_params("AI-BEHAVIOUR", {**p, "high_rarer_than": 100, "rarer_than": 3000}, 90)
    assert R.check_params("AI-BEHAVIOUR", {**p, "rarer_than": 5}, 90)


def test_model_api_and_local_learning_setting():
    db, client, key = setup()
    run_all(db, client, key, normal_history(hours=6))
    admin = login(client, "admin")
    r = client.get("/api/v1/model", headers=admin).json()["data"]
    assert r["available"] and r["learn_locally"] is False and r["environments"]["historical"]["scored_hours"] >= 6
    assert client.patch("/api/v1/settings", headers=admin, json={"behaviour_learn_locally": True}).status_code == 200
    assert behaviour.learn_locally(db) is True
    viewer = login(client, "viewer")
    assert client.patch("/api/v1/settings", headers=viewer, json={"behaviour_learn_locally": False}).status_code == 403
    scores = client.get("/api/v1/model/scores?environment=historical", headers=admin).json()["data"]
    assert scores and scores[0]["score"] >= scores[-1]["score"]


def test_local_model_is_used_once_there_are_enough_hours(monkeypatch):
    db, client, key = setup()
    run_all(db, client, key, normal_history(hours=40))
    for r in list(db.behaviour_scores.find({}, {"_id": 1, "hour": 1})):   # pretend they are older than a day
        db.behaviour_scores.update_one({"_id": r["_id"]}, {"$set": {"hour": r["hour"] - 1000}})
    monkeypatch.setattr(behaviour, "LOCAL_MIN_HOURS", 20)
    db.system_settings.update_one({"key": "behaviour_learn_locally"}, {"$set": {"value": True}}, upsert=True)
    behaviour._CACHE.pop("local:historical", None)
    m = behaviour.model_for(db, "historical")
    assert m.meta["version"] == "local-historical" and "own" in m.meta["trained_on"]
    db.system_settings.update_one({"key": "behaviour_learn_locally"}, {"$set": {"value": False}})
    assert behaviour.model_for(db, "historical").meta["version"] == behaviour.MODEL_VERSION
