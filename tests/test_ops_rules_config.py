"""Requirement 6: each rule's settings are checked as a whole, with that rule's own limits and the relationships
between its settings; a refused change leaves the active rule exactly as it was."""
import logging
from datetime import datetime, timezone

import pytest
from ops_helpers import fresh, login

from lateral_ops import config
from lateral_ops import rules as R


@pytest.fixture
def c():
    db, api = fresh()
    R.seed_rules(db)
    return db, api, login(api, "admin")


def patch(api, admin, rule, **body):
    return api.patch(f"/api/v1/rules/{rule}", headers=admin, json=body)


def test_every_default_rule_passes_its_own_checks():
    for r in R.DEFAULT_RULES:
        assert R.check_params(r["rule_id"], r["params"], config.RETENTION_DAYS) == [], r["rule_id"]


@pytest.mark.parametrize("rule, params, says", [
    ("AUTH-FAIL-BURST", {"threshold": 0}, "threshold must be between 2 and 1000"),
    ("AUTH-FAIL-BURST", {"window_minutes": 0}, "window minutes must be between 1 and 1440"),
    ("AUTH-FAIL-BURST", {"window_minutes": 100_000}, "window minutes must be between 1 and 1440"),
    ("AUTH-FAIL-BURST", {"high_at": 5}, "high at (5) must be above the threshold (5)"),
    ("AUTH-FAIL-BURST", {"threshold": 12}, "high at (10) must be above the threshold (12)"),
    ("OFF-HOURS", {"start_hour": 25}, "start hour must be between 0 and 23"),
    ("OFF-HOURS", {"end_hour": 8}, "start hour and end hour must differ"),
    ("OFF-HOURS", {"utc_offset_minutes": 331}, "multiple of 15"),
    ("OFF-HOURS", {"utc_offset_minutes": 900}, "utc offset minutes must be between -720 and 840"),
    ("ACCESS-DENIED", {"medium_at": 1}, "medium at must be between 2 and 1000"),
    ("NEW-DEVICE", {"history_days": 365}, "cannot be longer than events are kept"),
    ("NEW-DEVICE", {"min_history": 0}, "min history must be between 1 and 1000"),
    ("PROC-NEW", {"min_history": 1}, "min history must be between 10 and 100000"),
    ("PROC-DUAL-USE", {"names": []}, "names needs 1 to 100 entries"),
    ("PROC-DUAL-USE", {"names": ["C:\\Windows\\certutil.exe"]}, "no folder in it"),
    ("AUTH-FAIL-BURST", {"threshold": ["3"]}, "threshold must be a whole number"),
    ("PROC-DUAL-USE", {"names": 3}, "names must be a list"),
])
def test_an_invalid_setting_is_refused_and_the_rule_is_left_as_it_was(c, rule, params, says):
    db, api, admin = c
    before = db.detection_rules.find_one({"rule_id": rule}, {"_id": 0})
    r = patch(api, admin, rule, params=params, severity="high")
    assert r.status_code == 422 and says in r.json()["error"]["message"], r.json()
    assert db.detection_rules.find_one({"rule_id": rule}, {"_id": 0}) == before          # severity not changed either
    assert db.audit_log.count_documents({"action": "rule.update"}) == 0


def test_every_problem_is_named_at_once(c):
    db, api, admin = c
    msg = patch(api, admin, "OFF-HOURS", params={"start_hour": 30, "utc_offset_minutes": 2000}).json()["error"]["message"]
    assert "start hour must be between 0 and 23" in msg and "utc offset minutes must be between -720 and 840" in msg


def test_relationships_are_checked_against_the_saved_values_too(c):
    db, api, admin = c
    assert patch(api, admin, "AUTH-FAIL-BURST", params={"high_at": 20}).status_code == 200
    assert patch(api, admin, "AUTH-FAIL-BURST", params={"threshold": 15}).status_code == 200        # 15 < 20: fine
    assert patch(api, admin, "AUTH-FAIL-BURST", params={"threshold": 25}).status_code == 422        # 25 >= 20: refused
    p = db.detection_rules.find_one({"rule_id": "AUTH-FAIL-BURST"})
    assert p["params"] == {"threshold": 15, "window_minutes": 5, "high_at": 20} and p["version"] == 3


def test_unknown_settings_and_text_numbers_are_refused(c):
    db, api, admin = c
    assert patch(api, admin, "AUTH-FAIL-BURST", params={"thresold": 3}).json()["error"]["message"].startswith("Not a setting")
    assert patch(api, admin, "AUTH-FAIL-BURST", params={"threshold": "3"}).status_code == 422


def test_program_names_are_stored_as_the_rule_compares_them(c):
    db, api, admin = c
    r = patch(api, admin, "PROC-DUAL-USE", params={"names": [" CertUtil.EXE ", "certutil.exe", "mshta.exe"]})
    assert r.status_code == 200 and r.json()["data"]["params"]["names"] == ["certutil.exe", "mshta.exe"]
    assert patch(api, admin, "PROC-DUAL-USE", params={"names": ["certutil.exe", "mshta.exe"]}).status_code == 422   # nothing new


def test_working_hours_can_run_past_midnight(c):
    db, api, admin = c
    assert patch(api, admin, "OFF-HOURS", params={"start_hour": 22, "end_hour": 6, "utc_offset_minutes": 0}).status_code == 200
    rules = R.load_rules(db)

    def flagged(hour):
        ev = {"event_id": "e", "event_type": "auth.login.success", "account": "asha", "ts": datetime(2026, 12, 7, hour, 30, tzinfo=timezone.utc),
              "provenance": "live-portal"}
        return any(h["rule"]["rule_id"] == "OFF-HOURS" for h in R.evaluate(db, ev, rules))
    assert not flagged(23) and not flagged(2) and flagged(12) and flagged(6) and not flagged(22)


def test_the_console_gets_each_rules_limits_and_help(c):
    db, api, admin = c
    rows = {r["rule_id"]: r for r in api.get("/api/v1/rules", headers=admin).json()["data"]}
    assert rows["OFF-HOURS"]["limits"]["utc_offset_minutes"] == [-720, 840]
    assert "multiple" not in rows["OFF-HOURS"]["help"]["utc_offset_minutes"] and "15" in rows["OFF-HOURS"]["help"]["utc_offset_minutes"]


def test_a_rule_changed_outside_lateral_is_left_out_without_stopping_detection(c, caplog):
    db, api, admin = c
    db.detection_rules.update_one({"rule_id": "DOWNLOAD-BURST"}, {"$set": {"params.threshold": -1}})
    with caplog.at_level(logging.ERROR, logger="lateral.rules"):
        rules = R.load_rules(db)
    assert "DOWNLOAD-BURST" not in rules and "AUTH-FAIL-BURST" in rules
    assert "rule DOWNLOAD-BURST not used" in caplog.text
