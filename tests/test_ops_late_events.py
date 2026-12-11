"""Requirement 15: events that arrive late or out of order. Rules count by when events happened, and when an event
arrives after later ones were already checked, those are checked again; the result counts only if the late event
changes it, alerts are extended rather than repeated, and the incident says what was corrected."""
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.cases import candidate_sequence, evidence_events
from lateral_ops.worker import later_events, run_once


def setup():
    db, c = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    admin = login(c, "admin")
    return db, c, admin, add_source(c, admin)


def send(db, c, key, events):
    r = c.post("/api/v1/events/batch", headers=key, json={"events": events})
    assert r.json()["data"]["accepted"] == len(events), r.text
    run_once(db, "w", R.load_rules(db))


def t(m):
    return iso(minutes_ago=m)


def test_failures_that_arrive_after_their_success_are_still_a_guessed_password():
    db, c, admin, key = setup()
    send(db, c, key, [event(1, event_type="auth.login.success", outcome="success", ts=t(5))])
    assert db.alerts.count_documents({}) == 0                              # alone, a sign-in is nothing
    send(db, c, key, [event(10 + i, ts=t(8 - i * 0.5)) for i in range(4)])  # the failures before it, delivered late
    (a,) = list(db.alerts.find({"rule_id": "AUTH-SUCCESS-AFTER-FAIL"}))
    assert a["late_evidence"] is True and a["severity"] == "high" and len(a["event_ids"]) == 5
    inc = db.incidents.find_one({"incident_id": a["incident_id"]})
    note = db.analyst_actions.find_one({"incident_id": inc["incident_id"], "type": "late"})
    assert note and "auth.login.failure event from" in note["text"] and "AUTH-SUCCESS-AFTER-FAIL was checked again" in note["text"]
    timeline = evidence_events(db, a["event_ids"])
    assert [e["event_type"] for e in timeline] == ["auth.login.failure"] * 4 + ["auth.login.success"]   # by when it happened
    assert inc["first_seen"] == timeline[0]["ts"]


def test_a_burst_delivered_backwards_makes_one_alert_not_six():
    db, c, admin, key = setup()
    for i in range(6):                                                     # newest first, one delivery at a time
        send(db, c, key, [event(20 + i, ts=t(1 + i * 0.4))])
    (a,) = list(db.alerts.find({"rule_id": "AUTH-FAIL-BURST"}))
    assert len(a["event_ids"]) == 6 and db.incidents.count_documents({}) == 1
    assert db.notifications.count_documents({"alert_id": a["alert_id"]}) == 1


def test_checking_again_with_nothing_new_changes_nothing():
    db, c, admin, key = setup()
    send(db, c, key, [event(30 + i, ts=t(4 - i * 0.3)) for i in range(5)])
    (a,) = list(db.alerts.find())
    before = (a["occurrences"], len(a["reasons"]), a["updated_at"])
    db.security_events.update_many({}, {"$set": {"status": "pending"}})   # as if the worker had stopped before finishing
    run_once(db, "w2", R.load_rules(db))
    (b,) = list(db.alerts.find())
    assert (b["occurrences"], len(b["reasons"]), b["updated_at"]) == before and db.notifications.count_documents({}) == 1


def test_a_late_event_outside_every_window_changes_nothing():
    db, c, admin, key = setup()
    send(db, c, key, [event(1, event_type="auth.login.success", outcome="success", ts=t(5))])
    send(db, c, key, [event(10 + i, ts=t(40 - i * 0.5)) for i in range(4)])  # 35 minutes earlier: outside the 10-minute rule
    assert db.alerts.count_documents({"rule_id": "AUTH-SUCCESS-AFTER-FAIL"}) == 0


def test_a_late_event_joins_the_sequence_in_the_order_things_happened():
    db, c, admin, key = setup()
    send(db, c, key, [event(1, event_type="auth.login.success", outcome="success", ts=t(5)),
                      event(2, event_type="resource.denied", outcome="denied", resource="/admin", ts=t(4))])
    send(db, c, key, [event(10 + i, ts=t(9 - i * 0.5)) for i in range(5)])
    inc = db.incidents.find_one()
    steps = [s["rule_id"] for s in candidate_sequence(db, inc["incident_id"])]
    assert steps.index("AUTH-FAIL-BURST") < steps.index("ACCESS-DENIED")
    assert db.alerts.count_documents({"rule_id": "AUTH-SUCCESS-AFTER-FAIL"}) == 1


def test_for_dns_only_the_newest_later_lookup_is_checked_again():
    db, c, admin, key = setup()
    wkey = add_source(c, admin, "win-a", "windows")
    evs = [{"source_event_id": f"d{i}", "event_type": "dns.query", "outcome": "info", "host": "LAPTOP-A", "account": "asha",
            "dest": f"n{i}.example", "ts": t(3 - i * 0.5)} for i in range(4)]
    assert c.post("/api/v1/events/batch", headers=wkey, json={"events": evs}).json()["data"]["accepted"] == 4
    run_once(db, "w", R.load_rules(db))
    late = {"source_event_id": "late", "event_type": "dns.query", "outcome": "info", "host": "LAPTOP-A", "account": "asha",
            "dest": "late.example", "ts": t(4)}
    assert c.post("/api/v1/events/batch", headers=wkey, json={"events": [late]}).json()["data"]["accepted"] == 1
    ev = db.security_events.find_one({"source_event_id": "late"})
    found = later_events(db, ev, R.load_rules(db))
    assert len(found) == 1 and found[0]["dest"] == "n3.example"
