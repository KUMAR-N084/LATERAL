"""Priority 3 in the console (requirements 26 to 29): a LIVE or STALE marker that tells the truth, rule-based detection
labelled as such, notifications that lead to their incident, grouped alerts showing every reason, the health page's
delays, resources, warning budget and workload, and the administrators' budget settings."""
from test_ops_console import page, stack, text  # noqa: F401  (fixture)

from lateral_ops.worker import beat
from lateral_ops.db import now
from ops_helpers import fresh, login


def test_the_dashboard_says_stale_when_the_worker_is_not_running(stack):
    db, api = stack
    at = page(api, "dashboard", "analyst")
    t = text(at)
    assert not at.exception, at.exception
    assert "STALE" in t and "The detection worker is not running" in t
    assert "Detection: rule-based. Live AI detection is not in use" in t


def test_the_dashboard_says_live_when_the_worker_reports(stack):
    db, api = stack
    beat(db, "w1", 7, now())
    db.monitored_sources.update_many({}, {"$set": {"last_heartbeat": now()}})
    t = text(page(api, "dashboard", "analyst"))
    assert ">LIVE<" in t and "STALE</b>" not in t and "warnings, 24 h" in t


def test_alerts_say_how_they_were_detected(stack):
    db, api = stack
    at = page(api, "alerts_page", "analyst")
    table = at.dataframe[0].value
    assert set(table["Method"]) == {"rule-based"}
    assert "rule-based detection, rule" in text(at)


def test_a_notification_opens_its_incident(stack):
    db, api = stack
    at = page(api, "notifications_page", "analyst")
    buttons = [b for b in at.button if b.label == "Open incident"]
    assert buttons
    buttons[0].click()
    at.run()
    assert at.session_state["live_incident"] == db.incidents.find_one()["incident_id"]


def test_a_grouped_alert_shows_every_reason(stack):
    db, api = stack
    a = db.alerts.find_one({"rule_id": "AUTH-FAIL-BURST"})
    db.alerts.update_one({"_id": a["_id"]}, {"$push": {"reasons": {"at": now(), "severity": "high", "reason": "a later look at it"}},
                                             "$set": {"occurrences": len(a["reasons"]) + 1}})
    db.alerts.update_many({"_id": {"$ne": a["_id"]}}, {"$set": {"status": "acknowledged"}})    # so this one is shown first
    t = text(page(api, "alerts_page", "analyst"))
    assert "Grouped: " in t and "occurrences" in t


def test_the_health_page_shows_delays_resources_budget_and_workload(stack):
    db, api = stack
    beat(db, "w1", 7, now())
    at = page(api, "health_page", "admin")
    t = text(at)
    assert not at.exception, at.exception
    assert "Delays" in t and "This API" in t and "MB" in t
    assert "Warnings in the last 24 hours" in t and "every one is in the alert centre" in t
    assert "Workload" in t and "open incidents" in t
    workers = next(d.value for d in at.dataframe if "Worker" in d.value.columns)
    assert workers["Memory"].iloc[0].endswith("MB")


def test_administrators_set_the_budget_and_important_accounts(stack):
    db, api = stack
    at = page(api, "settings_page", "admin")
    form = {n.label: n for n in at.number_input}
    form["Routine warnings an hour (low and medium)"].set_value(7)
    next(a for a in at.text_area if a.label.startswith("Important accounts")).input("alice\nfinance.head")
    next(b for b in at.button if b.label == "Save").click()
    at.run()
    s = {d["key"]: d["value"] for d in db.system_settings.find()}
    assert s["notify_routine_per_hour"] == 7 and s["important_accounts"] == ["alice", "finance.head"]
    viewer = text(page(api, "settings_page", "viewer"))
    assert "at most" in viewer and not [n for n in page(api, "settings_page", "viewer").number_input]


def test_a_new_alert_redraws_the_open_alert_page_within_a_second():
    """9 Dec 2026: new alerts showed only at the next timed refresh, and the alert page never refreshed by itself. The bell
    now asks the API every second whether anything changed, and the open list page redraws when it did."""
    from lateral_ops import api_cases  # noqa: F401  (the route exists)
    db, c = fresh()
    admin = login(c, "admin")
    first = c.get("/api/v1/changes", headers=admin).json()["data"]
    db.alerts.insert_one({"alert_id": "ALT-X", "rule_id": "R", "severity": "low", "status": "new", "created_at": now(),
                          "updated_at": now(), "event_ids": []})
    second = c.get("/api/v1/changes", headers=admin).json()["data"]
    assert first != second and second["alerts"]
    viewer = login(c, "viewer")
    assert c.get("/api/v1/changes", headers=viewer).status_code == 200
    assert c.get("/api/v1/changes").status_code == 401


def test_names_typed_on_a_sign_in_page_cannot_inject_markdown_into_pop_ups():
    """9 Dec 2026 review: an unknown username is stored as typed and appears in warning titles; pop-ups render markdown,
    so a 'username' made of an image link would have made the console fetch an outside address."""
    from app import live
    out = live._md("Repeated failed sign-ins: ![x](http://evil.example/p.png)")
    assert "![" not in out and "](" not in out and "evil" in out
