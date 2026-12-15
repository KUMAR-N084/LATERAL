"""Attack paths in the live part (13 Dec 2026): an incident's hops from computer to computer, and incidents joined when
one account reaches a computer for the first time and another leaves it for the first time soon after."""
from datetime import datetime, timedelta, timezone

from ops_helpers import add_source, fresh, login
from lateral_ops import paths, rules as R, worker

T0 = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=10)


def sign(i, account, src, dst, minutes, ok=True):
    return {"source_event_id": f"s{i}", "event_type": "windows.logon.success" if ok else "windows.logon.failure",
            "outcome": "success" if ok else "failure", "ts": (T0 + timedelta(minutes=minutes)).isoformat(), "account": account,
            "host": dst, "details": {"src_host": src, "logon_kind": "network"}}


def run(events):
    db, client = fresh()
    admin = login(client, "admin")
    key = add_source(client, admin, "replay-1", "replay")
    assert client.post("/api/v1/events/batch", headers=key, json={"events": events}).status_code in (200, 202, 207)
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})   # the clock of the test run must not matter
    rules = R.load_rules(db)
    while worker.run_once(db, "w1", rules, limit=1000):
        pass
    return db, client, admin


def scenario():
    ev, i = [], 0
    for m in range(-300, -260, 10):                  # history, hours earlier: alice always C9 -> C1, bob always C5 -> C6
        i += 1; ev.append(sign(i, "alice", "C9", "C1", m))
        i += 1; ev.append(sign(i, "bob", "C5", "C6", m))
    for k in range(6):                               # alice fails, then reaches C5 and C7 for the first time
        i += 1; ev.append(sign(i, "alice", "C9", "C5", 60 + k, ok=False))
    i += 1; ev.append(sign(i, "alice", "C9", "C5", 70))
    i += 1; ev.append(sign(i, "alice", "C5", "C7", 75))
    for k in range(6):                               # bob, already on C5, leaves it for C8 for the first time and fails a lot
        i += 1; ev.append(sign(i, "bob", "C5", "C8", 110 + k, ok=False))
    i += 1; ev.append(sign(i, "bob", "C5", "C8", 120))
    return ev


def test_incident_path_lists_hops_in_order():
    db, client, admin = run(scenario())
    inc = db.incidents.find_one({"entity": "alice"})
    p = paths.incident_path(db, inc)
    hops = [(s["from"], s["to"], s["outcome"], s["first_time"]) for s in p["steps"]]
    assert ("C9", "C5", "failed", True) in hops and ("C9", "C5", "succeeded", True) in hops and ("C5", "C7", "succeeded", True) in hops
    assert p["computers"][:2] == ["C9", "C5"] and p["new_successful_hops"] >= 2
    assert "does not prove" in p["note"]
    r = client.get(f"/api/v1/incidents/{inc['incident_id']}/path", headers=admin).json()["data"]
    assert r["steps"][0]["time"].endswith("Z")
    assert client.get(f"/api/v1/incidents/{inc['incident_id']}", headers=admin).json()["data"]["path"]["steps"]


def test_two_incidents_meet_at_a_computer_and_join_one_path():
    db, client, admin = run(scenario())
    a = db.incidents.find_one({"entity": "alice"})
    b = db.incidents.find_one({"entity": "bob"})
    assert a and b
    c = db.campaigns.find_one({"incident_ids": {"$all": [a["incident_id"], b["incident_id"]]}})
    assert c, "alice reached C5 for the first time and bob left C5 for the first time within six hours"
    assert any("C5" in j["why"] and j["computer"] == "C5" for j in c["joins"])
    assert db.incidents.find_one({"incident_id": a["incident_id"]})["campaign_id"] == c["campaign_id"]
    lst = client.get("/api/v1/paths", headers=admin).json()
    assert lst["meta"]["total"] == 1 and lst["data"][0]["incident_count"] == 2
    view = client.get(f"/api/v1/paths/{c['campaign_id']}", headers=admin).json()["data"]
    assert [i["incident_id"] for i in view["incidents"]] == sorted([a["incident_id"], b["incident_id"]],
                                                                    key=lambda x: db.incidents.find_one({"incident_id": x})["first_seen"])
    assert all(i["steps"] for i in view["incidents"])


def test_known_moves_and_busy_computers_do_not_join(monkeypatch):
    ev, i = [], 0
    for m in range(-300, -260, 10):                  # alice has used C9 -> C5 before: reaching C5 again is not new
        i += 1; ev.append(sign(i, "alice", "C9", "C5", m))
        i += 1; ev.append(sign(i, "bob", "C5", "C6", m))
    for k in range(6):
        i += 1; ev.append(sign(i, "alice", "C9", "C5", 60 + k, ok=False))
    i += 1; ev.append(sign(i, "alice", "C9", "C5", 70))
    for k in range(6):
        i += 1; ev.append(sign(i, "bob", "C5", "C8", 110 + k, ok=False))
    i += 1; ev.append(sign(i, "bob", "C5", "C8", 120))
    db, _, _ = run(ev)
    assert db.campaigns.count_documents({}) == 0
    monkeypatch.setattr(paths, "HUB_USERS", 0)       # every computer counts as busy: nothing may join through one
    paths._HUBS.clear()
    db2, _, _ = run(scenario())
    assert db2.campaigns.count_documents({}) == 0


def test_paths_need_a_signed_in_user():
    db, client, admin = run(scenario())
    assert client.get("/api/v1/paths").status_code == 401
    assert client.get("/api/v1/paths/PATH-NONE", headers=admin).status_code == 404
