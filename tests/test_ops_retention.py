"""Requirement 7: the retention clean-up never takes away an incident's evidence. Evidence of an incident still under
investigation stays in the live table; other evidence is archived before it is removed, and incidents, alerts and
reports read the same afterwards; events no alert cites are removed as before."""
from datetime import timedelta

import pytest
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import config
from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import purge_old, run_once


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"))
    burst = [event(i, ts=iso(minutes_ago=4)) for i in range(6)]                    # 6 failed sign-ins: an alert and an incident
    noise = [event(100 + i, account=f"user{i}", event_type="resource.access", outcome="success", resource="/documents",
                   ts=iso(minutes_ago=3)) for i in range(4)]
    assert api.post("/api/v1/events/batch", headers=key, json={"events": burst + noise}).status_code == 200
    run_once(db, "w", R.load_rules(db))
    inc = db.incidents.find_one()
    assert inc and db.alerts.count_documents({}) == 1
    return db, api, inc["incident_id"]


def age(db, days):
    """Make every stored event look `days` old to the clean-up."""
    db.security_events.update_many({}, {"$set": {"received_at": now() - timedelta(days=days)}})


def decide(api, incident_id, status="dismissed"):
    r = api.patch(f"/api/v1/incidents/{incident_id}", headers=login(api, "analyst"), json={"status": status, "decision": "a test"})
    assert r.status_code == 200, r.text


def test_evidence_of_an_open_incident_stays_and_the_rest_is_removed(stack):
    db, api, inc = stack
    age(db, config.RETENTION_DAYS + 1)
    res = purge_old(db)
    assert res == {"deleted": 4, "archived": 0, "kept_for_open_incidents": 6}
    assert db.security_events.count_documents({}) == 6 and db.evidence_archive.count_documents({}) == 0


def test_evidence_of_a_decided_incident_is_archived_first_and_reads_the_same(stack):
    db, api, inc = stack
    admin = login(api, "admin")
    decide(api, inc)
    age(db, config.RETENTION_DAYS + 1)
    before = api.get(f"/api/v1/incidents/{inc}", headers=admin).json()["data"]    # same data, read from the live table
    res = purge_old(db)
    assert res == {"deleted": 4, "archived": 6, "kept_for_open_incidents": 0}
    assert db.security_events.count_documents({}) == 0 and db.evidence_archive.count_documents({}) == 6
    arch = db.evidence_archive.find_one()
    alert = db.alerts.find_one()
    assert arch["alert_ids"] == [alert["alert_id"]] and arch["incident_ids"] == [inc] and "retention" in arch["archive_reason"]
    assert alert["evidence_archived"] == 6 and len(alert["event_ids"]) == 6                # the references are kept
    after = api.get(f"/api/v1/incidents/{inc}", headers=admin).json()["data"]
    assert [e["event_id"] for e in after["timeline"]] == [e["event_id"] for e in before["timeline"]]
    assert all(e["archived"] for e in after["timeline"]) and after["evidence"] == {"cited": 6, "shown": 6, "archived": 6}
    assert len(api.get(f"/api/v1/alerts/{alert['alert_id']}", headers=admin).json()["data"]["events"]) == 6
    pdf = api.get(f"/api/v1/incidents/{inc}/report.pdf", headers=admin)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_recent_and_unfinished_events_are_never_touched(stack):
    db, api, inc = stack
    decide(api, inc)
    db.security_events.update_many({"account": "user0"}, {"$set": {"received_at": now() - timedelta(days=config.RETENTION_DAYS + 5),
                                                                    "status": "failed"}})
    assert purge_old(db) == {"deleted": 0, "archived": 0, "kept_for_open_incidents": 0}
    assert db.security_events.count_documents({}) == 10


def test_an_event_cited_by_an_open_incident_is_kept_even_if_a_closed_one_cites_it_too(stack):
    db, api, inc = stack
    ev = db.alerts.find_one()["event_ids"][0]
    db.alerts.insert_one({"alert_id": "ALR-other", "rule_id": "AUTH-FAIL-BURST", "severity": "low", "status": "new", "event_ids": [ev],
                          "incident_id": "INC-9999", "created_at": now()})
    db.incidents.insert_one({"incident_id": "INC-9999", "title": "other", "severity": "low", "status": "closed", "alert_ids": ["ALR-other"],
                             "created_at": now(), "updated_at": now()})
    age(db, config.RETENTION_DAYS + 1)
    assert purge_old(db)["kept_for_open_incidents"] == 6
    assert db.security_events.count_documents({"event_id": ev}) == 1


def test_a_run_stopped_between_archiving_and_removing_is_safe_to_repeat(stack, monkeypatch):
    db, api, inc = stack
    decide(api, inc)
    age(db, config.RETENTION_DAYS + 1)
    real = db.security_events.delete_many

    def crash(*a, **k):
        raise RuntimeError("power cut")
    monkeypatch.setattr(db.security_events, "delete_many", crash)
    with pytest.raises(RuntimeError):
        purge_old(db)
    assert db.evidence_archive.count_documents({}) == 6 and db.security_events.count_documents({}) == 10   # copied, nothing lost
    monkeypatch.setattr(db.security_events, "delete_many", real)
    purge_old(db)
    assert db.evidence_archive.count_documents({}) == 6 and db.security_events.count_documents({}) == 0     # no second copies


def test_each_run_is_recorded(stack):
    db, api, inc = stack
    age(db, config.RETENTION_DAYS + 1)
    purge_old(db)
    run = db.system_settings.find_one({"key": "retention_last_run"})["value"]
    assert run["deleted"] == 4 and run["kept_for_open_incidents"] == 6 and run["retention_days"] == config.RETENTION_DAYS
    a = db.audit_logs.find_one({"action": "retention.run"})
    assert a["actor"] == "LATERAL worker" and a["details"]["deleted"] == 4
    s = api.get("/api/v1/settings", headers=login(api, "viewer")).json()["data"]
    assert s["retention_last_run"]["deleted"] == 4 and s["evidence_archived"] == 0
