"""Requirement 8: a decided incident is never changed by new activity; new activity opens a related incident; reopening
is a separate step for administrators, with a reason, and every decision and status change is kept."""
import pytest
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.cases import _refresh_incident
from lateral_ops.worker import run_once


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"))
    send(db, api, key, range(6), minutes_ago=6)
    inc = db.incidents.find_one()
    return db, api, key, inc["incident_id"]


def send(db, api, key, numbers, minutes_ago):
    evs = [event(i, ts=iso(minutes_ago=minutes_ago)) for i in numbers]
    assert api.post("/api/v1/events/batch", headers=key, json={"events": evs}).status_code == 200
    run_once(db, "w", R.load_rules(db))


def patch(api, role, inc, **body):
    return api.patch(f"/api/v1/incidents/{inc}", headers=login(api, role), json=body)


def snapshot(db, inc):
    i = db.incidents.find_one({"incident_id": inc}, {"_id": 0})
    a = db.alerts.find_one({"alert_id": i["alert_ids"][0]}, {"_id": 0})
    return i, a


def test_new_activity_never_changes_a_decided_incident_and_opens_a_related_one(stack):
    db, api, key, inc = stack
    assert patch(api, "analyst", inc, status="dismissed", decision="Alice mistyped her password").status_code == 200
    before_inc, before_alert = snapshot(db, inc)
    send(db, api, key, range(10, 22), minutes_ago=1)                     # 12 more failures: more than the high level
    after_inc, after_alert = snapshot(db, inc)
    assert after_inc == before_inc and after_alert == before_alert          # not one field changed
    new = db.incidents.find_one({"incident_id": {"$ne": inc}})
    assert new and new["related_incidents"] == [inc] and new["status"] == "new" and new["severity"] == "high"
    assert db.alerts.count_documents({}) == 2                                 # the evidence went into a new alert
    lines = [a["text"] for a in db.analyst_actions.find({"incident_id": inc, "type": "related"})]
    assert lines == [f"New activity for alice after this decision opened {new['incident_id']}. This incident was not changed."]


def test_a_decided_incident_refuses_ordinary_changes_but_keeps_notes_and_decisions(stack):
    db, api, key, inc = stack
    patch(api, "analyst", inc, status="dismissed", decision="first look: a typo")
    r = patch(api, "analyst", inc, status="investigating")
    assert r.status_code == 409 and r.json()["error"]["code"] == "reopen_needed"
    assert patch(api, "analyst", inc, severity="critical").status_code == 409
    assert patch(api, "analyst", inc, assigned_to="analyst").status_code == 409
    assert api.post(f"/api/v1/incidents/{inc}/notes", headers=login(api, "analyst"), json={"text": "called Alice"}).status_code == 201
    assert patch(api, "analyst", inc, status="closed", decision="closed after the call").status_code == 200
    i = db.incidents.find_one({"incident_id": inc})
    assert [d["text"] for d in i["decisions"]] == ["first look: a typo", "closed after the call"]     # both decisions kept
    assert [(h["from"], h["status"]) for h in i["status_history"]] == [(None, "new"), ("new", "dismissed"), ("dismissed", "closed")]


def test_only_an_administrator_reopens_and_only_with_a_reason(stack):
    db, api, key, inc = stack
    patch(api, "analyst", inc, status="confirmed", decision="Alice did not do this")
    url = f"/api/v1/incidents/{inc}/reopen"
    assert api.post(url, headers=login(api, "viewer"), json={"reason": "look again"}).status_code == 403
    assert api.post(url, headers=login(api, "analyst"), json={"reason": "look again"}).status_code == 403
    assert api.post(url, headers=login(api, "admin"), json={"reason": ""}).status_code == 422
    assert db.incidents.find_one({"incident_id": inc})["status"] == "confirmed"
    r = api.post(url, headers=login(api, "admin"), json={"reason": "new information from the account owner"})
    assert r.status_code == 200 and r.json()["data"]["status"] == "investigating"
    i = db.incidents.find_one({"incident_id": inc})
    assert i["decision"] is None and i["reopen_count"] == 1 and i["reopened"]["was"] == "confirmed"
    assert i["decisions"][0]["text"] == "Alice did not do this"                                     # kept
    assert i["status_history"][-1] == {**i["status_history"][-1], "from": "confirmed", "status": "investigating", "by": "admin"}
    note = db.analyst_actions.find_one({"incident_id": inc, "type": "reopened"})["text"]
    assert "was confirmed" in note and "Earlier decision kept: Alice did not do this" in note
    assert db.audit_logs.find_one({"action": "incident.reopen", "target": inc})["details"]["was"] == "confirmed"
    assert api.post(url, headers=login(api, "admin"), json={"reason": "again please"}).status_code == 409       # already open


def test_a_reopened_incident_takes_new_activity_again(stack):
    db, api, key, inc = stack
    patch(api, "analyst", inc, status="dismissed", decision="typo")
    api.post(f"/api/v1/incidents/{inc}/reopen", headers=login(api, "admin"), json={"reason": "it happened again"})
    send(db, api, key, range(30, 42), minutes_ago=1)
    assert db.incidents.count_documents({}) == 1 and db.incidents.find_one()["severity"] == "high"


def test_the_worker_cannot_refresh_a_decided_incident(stack):
    db, api, key, inc = stack
    patch(api, "analyst", inc, status="resolved", decision="password reset")
    db.alerts.update_many({}, {"$set": {"severity": "critical"}})        # even if an alert changed underneath
    before = db.incidents.find_one({"incident_id": inc}, {"_id": 0})
    _refresh_incident(db, inc)
    assert db.incidents.find_one({"incident_id": inc}, {"_id": 0}) == before
