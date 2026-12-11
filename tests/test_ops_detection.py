"""Operational edition, day 2: worker, detection rules, alerts, incidents and notifications (in-memory MongoDB)."""
from datetime import datetime, timedelta, timezone

from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.cases import candidate_sequence
from lateral_ops.worker import claim, run_once


def setup():
    db, c = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})   # tests run at any hour; tested apart
    admin = login(c, "admin")
    return db, c, admin, add_source(c, admin)


def work(db):
    return run_once(db, "test-worker", R.load_rules(db))


def send(c, key, events):
    r = c.post("/api/v1/events/batch", headers=key, json={"events": events})
    assert r.status_code == 200, r.text
    return r.json()["data"]


def t(minutes_ago):
    return iso(minutes_ago=minutes_ago)


def test_normal_activity_raises_nothing():
    db, c, admin, key = setup()
    send(c, key, [event(1, event_type="auth.login.success", outcome="success", ts=t(3)),
                  event(2, event_type="resource.access", outcome="success", resource="/documents/handbook.pdf", ts=t(2)),
                  event(3, event_type="file.download", outcome="success", resource="handbook.pdf", ts=t(2)),
                  event(4, event_type="auth.logout", outcome="success", ts=t(1))])
    assert work(db) == 4
    assert db.alerts.count_documents({}) == 0 and db.incidents.count_documents({}) == 0
    assert {e["status"] for e in db.security_events.find()} == {"done"}


def test_repeated_failures_then_success_build_one_escalating_incident():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(5 - i * 0.3)) for i in range(6)])                       # 6 failures in 2 minutes
    work(db)
    alerts = list(db.alerts.find())
    assert len(alerts) == 1 and alerts[0]["rule_id"] == "AUTH-FAIL-BURST"                 # one alert, not one per failure
    assert alerts[0]["severity"] == "medium" and len(alerts[0]["event_ids"]) == 6
    assert "6 failed sign-ins in 5 minutes" in alerts[0]["reason"]
    inc = db.incidents.find_one()
    assert inc["severity"] == "medium" and inc["entity"] == "alice" and inc["status"] == "new"
    assert db.notifications.count_documents({"alert_id": alerts[0]["alert_id"]}) == 1
    send(c, key, [event(10, event_type="auth.login.success", outcome="success", ts=t(1))])
    work(db)
    inc = db.incidents.find_one()
    assert db.incidents.count_documents({}) == 1 and len(inc["alert_ids"]) == 2
    # requirement 14: both alerts rest on the same failed sign-ins, so they are one kind of evidence: high, not critical
    assert inc["severity"] == "high" and inc["multi_activity"] and inc["evidence_kinds"] == ["authentication"]
    assert "Not raised above the strongest alert: only one kind of independent evidence" in inc["severity_factors"][-1]
    assert "a sign-in succeeded right after the failures" in inc["severity_factors"][2]
    seq = candidate_sequence(db, inc["incident_id"])
    assert [s["rule_id"] for s in seq] == ["AUTH-FAIL-BURST", "AUTH-SUCCESS-AFTER-FAIL"]
    assert all(a["detection_latency_ms"] >= 0 for a in db.alerts.find())


def test_denied_requests_escalate_and_downloads_burst():
    db, c, admin, key = setup()
    send(c, key, [event(1, event_type="resource.denied", outcome="denied", account="ravi", resource="/admin/payroll", ts=t(4))])
    work(db)
    a = db.alerts.find_one({"rule_id": "ACCESS-DENIED"})
    assert a["severity"] == "low" and a["assessment"] == "unusual"
    send(c, key, [event(i, event_type="resource.denied", outcome="denied", account="ravi", resource=f"/admin/r{i}", ts=t(3)) for i in (2, 3)])
    work(db)
    a = db.alerts.find_one({"rule_id": "ACCESS-DENIED"})
    assert a["severity"] == "medium" and a["assessment"] == "suspicious" and db.alerts.count_documents({}) == 1
    send(c, key, [event(20 + i, event_type="file.download", outcome="success", account="ravi", resource=f"doc{i}.pdf", ts=t(2))
                  for i in range(8)])
    work(db)
    assert db.alerts.count_documents({"rule_id": "DOWNLOAD-BURST"}) == 1
    inc = db.incidents.find_one({"entity": "ravi"})
    assert set(inc["rule_ids"]) == {"ACCESS-DENIED", "DOWNLOAD-BURST"} and inc["severity"] == "high"


def test_processing_an_event_twice_does_not_duplicate_alerts():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(3)) for i in range(5)])
    work(db)
    before = db.alerts.find_one()
    db.security_events.update_many({}, {"$set": {"status": "pending"}})           # as if the worker crashed before marking them done
    work(db)
    after = db.alerts.find_one()
    assert db.alerts.count_documents({}) == 1 and sorted(after["event_ids"]) == sorted(before["event_ids"])
    assert db.incidents.count_documents({}) == 1


def test_worker_takes_back_an_event_whose_lease_ran_out_and_sets_aside_a_failing_one(monkeypatch):
    db, c, admin, key = setup()
    send(c, key, [event(1, ts=t(1))])
    ev = claim(db, "crashed-worker")                                               # claimed, then the worker died
    assert claim(db, "other") is None                                              # leased: nobody else takes it
    db.security_events.update_one({"_id": ev["_id"]}, {"$set": {"lease_until": datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)}})
    assert work(db) == 1 and db.security_events.find_one()["status"] == "done"
    send(c, key, [event(2, ts=t(1))])
    monkeypatch.setattr("lateral_ops.worker.evaluate", lambda *a: (_ for _ in ()).throw(RuntimeError("broken rule")))
    for _ in range(3):
        work(db)
    bad = db.security_events.find_one({"source_event_id": "ev-2"})
    assert bad["status"] == "failed" and bad["attempts"] == 3 and "broken rule" in bad["last_error"]


def test_live_and_test_events_are_never_counted_together():
    db, c, admin, key = setup()
    test_key = add_source(c, admin, "fixture-1", "test")
    send(c, key, [event(i, ts=t(3)) for i in range(3)])
    send(c, test_key, [event(i, ts=t(3)) for i in range(3)])
    work(db)
    assert db.alerts.count_documents({}) == 0                                       # 3 + 3, but never 6 of one kind


def test_incident_workflow_roles_notes_decision_and_report():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(3)) for i in range(5)])
    work(db)
    inc_id = db.incidents.find_one()["incident_id"]
    viewer, analyst = login(c, "viewer"), login(c, "analyst")
    assert c.get(f"/api/v1/incidents/{inc_id}", headers=viewer).status_code == 200
    assert c.patch(f"/api/v1/incidents/{inc_id}", headers=viewer, json={"status": "investigating"}).status_code == 403
    assert c.post(f"/api/v1/incidents/{inc_id}/notes", headers=viewer, json={"text": "x"}).status_code == 403
    assert c.patch(f"/api/v1/incidents/{inc_id}", headers=analyst, json={"status": "investigating", "assigned_to": "analyst"}).status_code == 200
    assert c.post(f"/api/v1/incidents/{inc_id}/notes", headers=analyst, json={"text": "Called Alice: she forgot her password."}).status_code == 201
    assert c.patch(f"/api/v1/incidents/{inc_id}", headers=analyst, json={"status": "dismissed"}).status_code == 422   # needs a reason
    r = c.patch(f"/api/v1/incidents/{inc_id}", headers=analyst, json={"status": "dismissed", "decision": "Owner confirmed a typo."})
    assert r.status_code == 200 and r.json()["data"]["status"] == "dismissed"
    b = c.get(f"/api/v1/incidents/{inc_id}", headers=viewer).json()["data"]
    assert [a["type"] for a in b["actions"]] == ["created", "update", "note", "update"]
    assert len(b["timeline"]) == 5 and {e["evidence"] for e in b["timeline"]} == {"direct"}
    pdf = c.get(f"/api/v1/incidents/{inc_id}/report.pdf", headers=viewer)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"


def test_notifications_are_per_user_and_can_be_acknowledged():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(3)) for i in range(5)])
    work(db)
    analyst, viewer = login(c, "analyst"), login(c, "viewer")
    r = c.get("/api/v1/notifications", headers=analyst).json()
    assert r["meta"]["unread"] == 1 and r["data"][0]["read"] is False and r["data"][0]["severity"] == "medium"
    alert_id = r["data"][0]["alert_id"]
    assert c.post(f"/api/v1/alerts/{alert_id}/ack", headers=viewer).status_code == 403
    assert c.post(f"/api/v1/alerts/{alert_id}/ack", headers=analyst).status_code == 200
    assert c.get("/api/v1/notifications", headers=analyst).json()["meta"]["unread"] == 0
    assert c.get("/api/v1/notifications", headers=viewer).json()["meta"]["unread"] == 1      # read state is per person


def test_rule_settings_are_changed_by_administrators_only_and_apply():
    db, c, admin, key = setup()
    analyst = login(c, "analyst")
    assert c.patch("/api/v1/rules/AUTH-FAIL-BURST", headers=analyst, json={"params": {"threshold": 3}}).status_code == 403
    assert c.patch("/api/v1/rules/AUTH-FAIL-BURST", headers=admin, json={"params": {"threshold": "3"}}).status_code == 422
    r = c.patch("/api/v1/rules/AUTH-FAIL-BURST", headers=admin, json={"params": {"threshold": 3}})
    assert r.status_code == 200 and r.json()["data"]["version"] == 2
    send(c, key, [event(i, ts=t(2)) for i in range(3)])
    work(db)
    assert db.alerts.find_one()["rule_version"] == 2


def test_off_hours_and_dual_use_process_rules():
    db, c, admin, key = setup()
    rules = {r["rule_id"]: r for r in R.DEFAULT_RULES}
    night = {"event_id": "x", "event_type": "auth.login.success", "account": "alice", "provenance": "live-portal",
             "ts": datetime(2026, 12, 7, 19, 30)}                                    # 01:00 local (UTC+05:30)
    assert [h["rule"]["rule_id"] for h in R.evaluate(db, night, {"OFF-HOURS": rules["OFF-HOURS"]})] == ["OFF-HOURS"]
    day = dict(night, ts=datetime(2026, 12, 7, 5, 30))                               # 11:00 local
    assert R.evaluate(db, day, {"OFF-HOURS": rules["OFF-HOURS"]}) == []
    win = add_source(c, admin, "win-1", "windows")
    send(c, win, [event(1, event_type="process.start", outcome="info", account="alice", host="LAPTOP-1",
                        process=r"C:\Windows\System32\certutil.exe", parent_process="cmd.exe", ts=t(1)),
                  event(2, event_type="process.start", outcome="info", account="alice", host="LAPTOP-1",
                        process=r"C:\Windows\System32\notepad.exe", ts=t(1))])
    work(db)
    a = list(db.alerts.find())
    assert [x["rule_id"] for x in a] == ["PROC-DUAL-USE"] and a[0]["entity_type"] == "host" and a[0]["entity"] == "LAPTOP-1"


def test_metrics_for_the_live_dashboard():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(2)) for i in range(5)])
    work(db)
    m = c.get("/api/v1/metrics", headers=login(c, "viewer")).json()["data"]
    assert m["events_total"] == 5 and m["events_24h_by_provenance"]["live-portal"] == 5
    assert sum(m["events_per_minute_last_30"]) == 5 and m["open_incidents"] == 1
    assert m["open_alerts_by_severity"]["medium"] == 1 and m["detection_latency"]["alerts"] == 1
    kinds = m["events_per_minute_by_kind"]
    assert sum(kinds["failed sign-ins"]) == 5 and [sum(x) for x in zip(*kinds.values())] == m["events_per_minute_last_30"]
    s = m["recent_events"][0]
    assert len(m["recent_events"]) == 5 and set(s) == {"ts", "event_type", "outcome", "account", "where", "what", "origin"}
    assert s["account"] == "alice" and s["origin"] == "live-portal" and 0 <= m["last_event_seconds"] < 60


def test_alert_and_incident_lists_filter_and_hide_internal_fields():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(3)) for i in range(5)] +
         [event(10 + i, event_type="resource.denied", outcome="denied", account="ravi", resource="/admin", ts=t(2)) for i in range(1)])
    work(db)
    viewer = login(c, "viewer")
    a = c.get("/api/v1/alerts", headers=viewer).json()
    assert a["meta"]["total"] == 2 and all("dedupe_key" not in x and "event_ids" not in x and "_id" not in x for x in a["data"])
    assert [x["rule_id"] for x in c.get("/api/v1/alerts?min_severity=medium", headers=viewer).json()["data"]] == ["AUTH-FAIL-BURST"]
    assert c.get("/api/v1/alerts?entity=ravi", headers=viewer).json()["meta"]["total"] == 1
    assert c.get("/api/v1/alerts?provenance=nonsense", headers=viewer).status_code == 422
    assert c.get("/api/v1/alerts?min_severity=huge", headers=viewer).status_code == 422
    one = c.get(f"/api/v1/alerts/{a['data'][0]['alert_id']}", headers=viewer).json()["data"]
    assert len(one["events"]) >= 1 and "dedupe_key" not in one
    assert c.get("/api/v1/alerts/nope", headers=viewer).status_code == 404
    i = c.get("/api/v1/incidents?open_only=true", headers=viewer).json()
    assert i["meta"]["total"] == 2 and {x["entity"] for x in i["data"]} == {"alice", "ravi"}
    assert c.get("/api/v1/incidents?status=bogus", headers=viewer).status_code == 422
    assert c.get("/api/v1/incidents/INC-9999", headers=viewer).status_code == 404


def test_notification_threshold_is_an_administrator_setting():
    db, c, admin, key = setup()
    analyst = login(c, "analyst")
    assert c.get("/api/v1/settings", headers=analyst).json()["data"]["notify_min_severity"]
    assert c.patch("/api/v1/settings", headers=analyst, json={"notify_min_severity": "high"}).status_code == 403
    assert c.patch("/api/v1/settings", headers=admin, json={"notify_min_severity": "loud"}).status_code == 422
    r = c.patch("/api/v1/settings", headers=admin, json={"notify_min_severity": "high"})
    assert r.status_code == 200 and r.json()["data"]["notify_min_severity"] == "high"
    send(c, key, [event(i, ts=t(3)) for i in range(5)])                         # a medium alert: below the new threshold
    work(db)
    assert db.alerts.count_documents({}) == 1 and db.notifications.count_documents({}) == 0
    assert db.audit_logs.count_documents({"action": "settings.update"}) == 1


def test_incident_history_text_prints_in_the_pdf_font():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(3)) for i in range(5)])
    work(db)
    inc_id = db.incidents.find_one()["incident_id"]
    c.patch(f"/api/v1/incidents/{inc_id}", headers=admin, json={"status": "investigating", "severity": "high"})
    for a in db.analyst_actions.find({"incident_id": inc_id}):
        a["text"].encode("cp1252")                                                   # Helvetica in the PDF draws only this set


def test_incident_description_follows_its_alerts():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=t(4)) for i in range(5)])
    work(db)
    assert db.incidents.find_one()["description"].startswith("5 failed sign-ins")
    send(c, key, [event(10 + i, ts=t(3)) for i in range(2)])
    work(db)
    assert db.incidents.find_one()["description"].startswith("7 failed sign-ins")              # not the count at opening time


def test_each_person_keeps_their_own_preferences():
    db, c, admin, key = setup()
    viewer, analyst = login(c, "viewer"), login(c, "analyst")
    assert c.get("/api/v1/me/preferences", headers=viewer).json()["data"] == {"sound": False, "sound_from": "high", "popups": True,
                                                                              "refresh_seconds": 5, "density": "comfortable",
                                                                              "layout": "stacked", "time_range": 1440,
                                                                              "saved_views": [], "panel_rows": 8,   # 9 Dec: display
                                                                              "onboarded": False, "toured": False}   # 10 Dec
    r = c.patch("/api/v1/me/preferences", headers=viewer, json={"sound": True, "sound_from": "critical", "refresh_seconds": 10})
    assert r.status_code == 200 and r.json()["data"]["sound"] is True and r.json()["data"]["refresh_seconds"] == 10
    assert c.get("/api/v1/me/preferences", headers=analyst).json()["data"]["sound"] is False        # not shared between people
    for bad in ({"sound": "yes"}, {"sound_from": "loud"}, {"refresh_seconds": 7}, {"refresh_seconds": 1}, {"colour": "red"}, {}):
        assert c.patch("/api/v1/me/preferences", headers=viewer, json=bad).status_code == 422, bad
    assert db.users.find_one({"username": "viewer"})["preferences"] == {"sound": True, "sound_from": "critical", "refresh_seconds": 10}


def test_importing_the_worker_writes_no_log_file(tmp_path, monkeypatch):
    """9 Dec 2026: the tests imported the worker, which opened operational/logs/worker.log, so a rule broken on purpose in
    a test appeared in the real log as a failing event. Only a running worker opens its log file now."""
    import logging
    from logging.handlers import RotatingFileHandler
    from lateral_ops import worker
    assert not any(isinstance(h, RotatingFileHandler) for h in logging.getLogger("lateral.worker").handlers)
    monkeypatch.setattr(worker.config, "LOG_DIR", tmp_path)
    worker._log_to_file()
    try:
        assert (tmp_path / "worker.log").exists()
    finally:
        lg = logging.getLogger("lateral.worker")
        for h in [h for h in lg.handlers if isinstance(h, RotatingFileHandler)]:
            lg.removeHandler(h); h.close()


def test_cpu_is_measured_between_readings_not_reported_as_zero():
    """9 Dec 2026, from the laptop's performance run: every reading made a new psutil handle, whose first reading is always
    0.0, so the worker and the API reported 0% CPU under any load."""
    import time
    pytest = __import__("pytest")
    pytest.importorskip("psutil")
    from lateral_ops import worker
    worker.resources()
    end = time.perf_counter() + 0.4
    while time.perf_counter() < end:                       # keep this process busy between two readings
        sum(i * i for i in range(2000))
    assert worker.resources()["cpu_percent"] > 0


def test_sign_ins_are_checked_before_a_backlog_of_bulk_telemetry():
    """9 Dec 2026, laptop run with Sysmon: 6,000 connection and DNS events were waiting, and the worker checked strictly in
    arrival order, so a sign-in that came after them waited minutes for its alert. Bulk telemetry now goes last."""
    from lateral_ops.worker import backfill_priority, claim
    from lateral_ops.events import priority_of
    from lateral_ops.db import now
    db, _ = fresh()
    t = now()
    for i in range(5):
        db.security_events.insert_one({"event_id": f"n{i}", "event_type": "network.connection", "status": "pending",
                                       "received_at": t, "priority": priority_of("network.connection")})
    db.security_events.insert_one({"event_id": "old-dns", "event_type": "dns.query", "status": "pending", "received_at": t})
    db.security_events.insert_one({"event_id": "s1", "event_type": "auth.login.failure", "status": "pending",
                                   "received_at": t + timedelta(seconds=5), "priority": priority_of("auth.login.failure")})
    backfill_priority(db)                                    # an event stored before priorities existed gets one
    assert db.security_events.find_one({"event_id": "old-dns"})["priority"] == 1
    assert claim(db, "w")["event_id"] == "s1"                # the later sign-in first
    assert claim(db, "w")["event_id"] == "n0"                # then the backlog, oldest first
