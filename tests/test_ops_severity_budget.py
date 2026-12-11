"""Requirements 14 and 16. Severity comes from evidence (independent kinds, consequences, importance, verified links),
never from how many rules fired, and says why. Warnings follow an operational budget: urgent ones are always shown,
routine ones past the hourly budget are grouped, everything is counted, and no alert is ever dropped."""
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.worker import run_once


def setup():
    db, c = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    admin = login(c, "admin")
    return db, c, admin, add_source(c, admin)


def send(db, c, key, events):
    r = c.post("/api/v1/events/batch", headers=key, json={"events": events})
    assert r.status_code == 200 and r.json()["data"]["accepted"] == len(events), r.text
    run_once(db, "w", R.load_rules(db))


def t(m):
    return iso(minutes_ago=m)


def fails(n, start, account="alice", first=0):
    return [event(first + i, account=account, ts=t(start - i * 0.2)) for i in range(n)]


def incident(db, account="alice"):
    return db.incidents.find_one({"entity": account})


def test_guessing_then_restricted_downloads_is_critical_with_every_reason():
    db, c, admin, key = setup()
    send(db, c, key, fails(6, 9) + [event(50, event_type="auth.login.success", outcome="success", ts=t(7))])
    assert incident(db)["severity"] == "high"
    send(db, c, key, [event(60 + i, event_type="file.download", outcome="success", resource=f"payroll-{i}.txt", ts=t(5),
                            details={"access": "dept"}) for i in range(8)])
    inc = incident(db)
    assert inc["severity"] == "critical" and inc["evidence_kinds"] == ["authentication", "data access"]
    f = " ".join(inc["severity_factors"])
    assert "a sign-in succeeded right after the failures; documents were downloaded" in f
    assert "restricted documents were asked for or opened: payroll-0.txt" in f and "Raised one level, from high to critical" in f
    assert db.analyst_actions.find_one({"incident_id": inc["incident_id"], "text": {"$regex": "^Severity raised from high to critical"}})


def test_two_kinds_of_evidence_without_consequence_or_importance_are_not_raised():
    db, c, admin, key = setup()
    send(db, c, key, fails(6, 9) + [event(70, event_type="resource.denied", outcome="denied", resource="/admin", ts=t(6))])
    inc = incident(db)
    assert inc["severity"] == "medium" and inc["evidence_kinds"] == ["authentication", "resource access"]
    assert "Not raised above the strongest alert: nothing that makes it matter more" in inc["severity_factors"][-1]
    assert "2 alerts from 2 rules do not by themselves make it worse" in inc["severity_factors"][-1]


def test_an_important_account_lets_independent_evidence_raise_the_level():
    db, c, admin, key = setup()
    r = c.patch("/api/v1/settings", headers=admin, json={"important_accounts": ["Alice", " finance.head "]})
    assert r.status_code == 200 and r.json()["data"]["important_accounts"] == ["alice", "finance.head"]
    send(db, c, key, fails(6, 9) + [event(70, event_type="resource.denied", outcome="denied", resource="/admin", ts=t(6))])
    inc = incident(db)
    assert inc["severity"] == "high" and "account alice is on the important-accounts list" in " ".join(inc["severity_factors"])


def test_an_intranet_administrator_counts_as_important():
    db, c, admin, key = setup()
    send(db, c, key, [event(1, event_type="auth.login.success", outcome="success", ts=t(30), details={"role": "admin"})])
    send(db, c, key, fails(6, 9, first=10) + [event(70, event_type="resource.denied", outcome="denied", resource="/x", ts=t(6))])
    assert "account alice is an intranet administrator" in " ".join(incident(db)["severity_factors"])
    assert incident(db)["severity"] == "high"


def test_an_analysts_severity_stands_until_new_evidence_outweighs_it():
    db, c, admin, key = setup()
    analyst = login(c, "analyst")
    send(db, c, key, fails(6, 9))
    inc = incident(db)
    assert inc["severity"] == "medium"
    assert c.patch(f"/api/v1/incidents/{inc['incident_id']}", headers=analyst, json={"severity": "low"}).status_code == 200
    send(db, c, key, fails(3, 6, first=20))                       # more of the same: LATERAL's view is still medium
    inc = incident(db)
    assert inc["severity"] == "low" and inc["severity_computed"] == "medium" and inc["priority"] == "P3"
    send(db, c, key, [event(90, event_type="auth.login.success", outcome="success", ts=t(5))])   # now high: outweighs it
    inc = incident(db)
    assert inc["severity"] == "high" and "severity_by_analyst" not in inc
    note = db.analyst_actions.find_one({"incident_id": inc["incident_id"], "text": {"$regex": "no longer applies"}})
    assert note and "the severity analyst set (low)" in note["text"]


def test_routine_warnings_past_the_budget_are_grouped_and_urgent_ones_never_are():
    db, c, admin, key = setup()
    assert c.patch("/api/v1/settings", headers=admin, json={"notify_routine_per_hour": 3}).status_code == 200
    for i in range(5):                                            # five accounts, one denied request each: five low alerts
        send(db, c, key, [event(100 + i, event_type="resource.denied", outcome="denied", account=f"user{i}", resource="/admin", ts=t(4))])
    assert db.alerts.count_documents({"rule_id": "ACCESS-DENIED"}) == 5          # every alert is kept
    shown = list(db.notifications.find({"kind": {"$ne": "digest"}}))
    digest = db.notifications.find_one({"kind": "digest"})
    assert len(shown) == 3 and digest["grouped"] == 2 and digest["title"] == "2 more routine warning(s) this hour"
    assert len(digest["grouped_alert_ids"]) == 2 and "Every one of them is in the alert queue" in digest["body"]
    send(db, c, key, fails(6, 3, account="bob", first=200) + [event(299, account="bob", event_type="auth.login.success",
                                                                     outcome="success", ts=t(1))])
    urgent = db.notifications.find_one({"severity": "high", "kind": "alert"})
    assert urgent and urgent["urgent"] is True                       # over budget, still shown
    stats = c.get("/api/v1/stats/alerting", headers=login(c, "viewer")).json()["data"]
    assert stats["totals"]["grouped_budget"] >= 3 and stats["totals"]["shown_routine"] == 3 and stats["totals"]["shown_urgent"] >= 1
    assert stats["alerts_created"] == db.alerts.count_documents({}) and stats["routine_budget_per_hour"] == 3


def test_workload_figures_and_priority_order():
    db, c, admin, key = setup()
    analyst = login(c, "analyst")
    send(db, c, key, [event(1, event_type="resource.denied", outcome="denied", account="ravi", resource="/admin", ts=t(8))])
    send(db, c, key, fails(6, 6, account="bob", first=10) + [event(30, account="bob", event_type="auth.login.success",
                                                                    outcome="success", ts=t(4))])
    bob = incident(db, "bob")
    assert c.patch(f"/api/v1/incidents/{bob['incident_id']}", headers=analyst, json={"assigned_to": "analyst"}).status_code == 200
    first = db.alerts.find_one({"rule_id": "ACCESS-DENIED"})
    assert c.post(f"/api/v1/alerts/{first['alert_id']}/ack", headers=analyst).status_code == 200
    w = c.get("/api/v1/stats/workload", headers=analyst).json()["data"]
    assert w["open_incidents"] == 2 and w["open_by_person"] == {"analyst": 1, "unassigned": 1}
    assert w["acknowledged_7d_by_person"] == {"analyst": 1} and w["median_minutes_to_acknowledge_7d"] is not None
    assert w["alerts_waiting"] == db.alerts.count_documents({"status": "new"}) and w["oldest_unassigned_hours"] is not None
    rows = c.get("/api/v1/alerts?order=priority", headers=analyst).json()["data"]
    ranks = [R.SEVERITIES.index(a["severity"]) for a in rows]
    assert ranks == sorted(ranks, reverse=True) and rows[0]["severity"] == "high"


def test_settings_are_checked_and_only_administrators_change_them():
    db, c, admin, key = setup()
    assert c.patch("/api/v1/settings", headers=admin, json={"important_hosts": ["LAPTOP A; drop"]}).status_code == 422
    assert c.patch("/api/v1/settings", headers=admin, json={"notify_routine_per_hour": 0}).status_code == 422
    assert c.patch("/api/v1/settings", headers=admin, json={"notify_routine_per_hour": "5"}).status_code == 422
    assert c.patch("/api/v1/settings", headers=login(c, "analyst"), json={"notify_routine_per_hour": 5}).status_code == 403
    assert c.patch("/api/v1/settings", headers=admin, json={}).status_code == 422
    assert c.patch("/api/v1/settings", headers=admin, json={"important_hosts": ["LAPTOP-A"]}).json()["data"]["important_hosts"] == ["laptop-a"]
    assert db.audit_logs.find_one({"action": "settings.update", "target": "important_hosts"})
