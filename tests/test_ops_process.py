"""Requirement 13: process rules that know each computer's habits. A tool the computer runs regularly from the same
parent is only informational, one started by a document or browser program is raised, administrators can leave out
recurring jobs (and see how much they left out), and no alert ever calls anything malicious."""
from datetime import timedelta

import pytest
from ops_helpers import add_source, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import run_once

HOST = "LAPTOP-A"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"
EXPLORER = "C:\\Windows\\explorer.exe"
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
WMIC = "C:\\Windows\\System32\\wbem\\WMIC.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"), "win-a", "windows")
    return db, api, key


_n = [0]


def history(db, program, parent, count, days_ago=2):
    t0 = now() - timedelta(days=days_ago)
    docs = []
    for i in range(count):
        _n[0] += 1
        docs.append({"event_id": f"h-{_n[0]}", "source_id": "win-a", "provenance": "live-windows", "event_type": "process.start",
                     "ts": t0 + timedelta(minutes=i), "received_at": now(), "status": "done", "host": HOST, "account": "asha",
                     "process": program, "parent_process": parent, "details": {}})
    db.security_events.insert_many(docs)


def run(db, api, key, program, parent, cmd=None, integrity=None):
    _n[0] += 1
    ev = {"source_event_id": f"p-{_n[0]}", "event_type": "process.start", "outcome": "info", "account": "asha", "host": HOST,
          "process": program, "parent_process": parent, "ts": iso(minutes_ago=0.5),
          "details": {k: v for k, v in (("command_line", cmd), ("integrity", integrity)) if v}}
    assert api.post("/api/v1/events/batch", headers=key, json={"events": [ev]}).json()["data"]["accepted"] == 1
    run_once(db, "w", R.load_rules(db))
    return db.security_events.find_one({"source_event_id": ev["source_event_id"]})


def alerts(db, rule):
    return list(db.alerts.find({"rule_id": rule}))


def test_an_unfamiliar_admin_tool_is_low_and_says_why_with_its_command_line(stack):
    db, api, key = stack
    run(db, api, key, WMIC, CMD, cmd="wmic process call create calc.exe", integrity="High")
    (a,) = alerts(db, "PROC-DUAL-USE")
    assert a["severity"] == "low" and a["assessment"] == "unusual"
    assert "wmic.exe started on LAPTOP-A as asha; started by cmd.exe; 0 earlier run(s) by the same parent" in a["reason"]
    assert "integrity High" in a["reason"] and "command line: wmic process call create calc.exe" in a["reason"]


def test_a_tool_this_computer_runs_regularly_from_the_same_parent_is_only_informational(stack):
    db, api, key = stack
    history(db, WMIC, SVCHOST, 6)
    run(db, api, key, WMIC, SVCHOST)
    (a,) = alerts(db, "PROC-DUAL-USE")
    assert a["severity"] == "informational" and "familiar here: svchost.exe started it at least 5 times" in a["reason"]
    assert a["incident_id"] is None and db.incidents.count_documents({}) == 0
    run(db, api, key, WMIC, CMD)                         # the same tool from another parent is not familiar
    assert alerts(db, "PROC-DUAL-USE")[0]["severity"] == "low"


def test_a_tool_started_by_a_document_program_is_raised(stack):
    db, api, key = stack
    history(db, WMIC, WORD, 10)                          # even a habit: Word starting admin tools is never waved through
    run(db, api, key, WMIC, WORD)
    (a,) = alerts(db, "PROC-DUAL-USE")
    assert a["severity"] == "medium" and "started by winword.exe, a program that opens documents or web pages" in a["reason"]


def test_exclusions_leave_out_a_recurring_job_but_count_it_and_keep_the_event(stack):
    db, api, key = stack
    admin = login(api, "admin")
    assert api.patch("/api/v1/rules/PROC-DUAL-USE", headers=admin,
                     json={"params": {"exclude": ["svchost.exe>WMIC.exe"]}}).status_code == 200
    ev = run(db, api, key, WMIC, SVCHOST)
    assert alerts(db, "PROC-DUAL-USE") == [] and ev["status"] == "done"
    run(db, api, key, WMIC, CMD)                         # only that parent was left out
    assert len(alerts(db, "PROC-DUAL-USE")) == 1
    listed = {r["rule_id"]: r for r in api.get("/api/v1/rules", headers=admin).json()["data"]}
    assert listed["PROC-DUAL-USE"]["excluded"] == 1 and listed["PROC-DUAL-USE"]["last_excluded"] == "svchost.exe>wmic.exe"
    assert listed["PROC-DUAL-USE"]["params"]["exclude"] == ["svchost.exe>wmic.exe"]
    bad = api.patch("/api/v1/rules/PROC-DUAL-USE", headers=admin, json={"params": {"exclude": ["C:\\Tools\\backup.exe"]}})
    assert bad.status_code == 422 and "no folder" in str(bad.json())


def test_a_familiar_program_started_by_an_unfamiliar_parent(stack):
    db, api, key = stack
    history(db, CMD, EXPLORER, 25)
    run(db, api, key, CMD, WORD, cmd="cmd /c whoami")
    (a,) = alerts(db, "PROC-NEW-PARENT")
    assert a["severity"] == "low"
    assert "cmd.exe on LAPTOP-A was started by winword.exe, which never started it here" in a["reason"]
    assert "usually by explorer.exe" in a["reason"] and "command line: cmd /c whoami" in a["reason"]
    history(db, "C:\\Windows\\System32\\conhost.exe", CMD, 25)
    run(db, api, key, "C:\\Windows\\System32\\conhost.exe", SVCHOST)
    (grouped,) = alerts(db, "PROC-NEW-PARENT")            # same rule and computer: grouped, each reason kept
    second = [x for x in grouped["reasons"] if "conhost" in x["reason"]]
    assert len(second) == 1 and second[0]["severity"] == "informational" and grouped["severity"] == "low"


def test_too_little_history_is_not_judged(stack):
    db, api, key = stack
    history(db, CMD, EXPLORER, 5)
    run(db, api, key, CMD, WORD)
    assert alerts(db, "PROC-NEW-PARENT") == []


def test_an_upgrade_adds_new_settings_and_keeps_the_administrators_changes(stack):
    db, api, key = stack
    old = {"names": ["certutil.exe", "mytool.exe"], "powershell_flags": ["-enc"]}       # as an older version stored it
    db.detection_rules.update_one({"rule_id": "PROC-DUAL-USE"}, {"$set": {"params": old, "version": 3}})
    db.detection_rules.update_one({"rule_id": "PROC-NEW"}, {"$set": {"params": {"min_history": 80}, "version": 1}})
    assert "PROC-DUAL-USE" not in R.load_rules(db)                 # what the old worker would have done: left the rule out
    R.seed_rules(db)
    r = db.detection_rules.find_one({"rule_id": "PROC-DUAL-USE"})
    assert r["params"]["names"] == ["certutil.exe", "mytool.exe"] and r["params"]["powershell_flags"] == ["-enc"]
    assert r["params"]["familiar_runs"] == 5 and r["params"]["exclude"] == [] and "winword.exe" in r["params"]["document_apps"]
    assert r["version"] == 3
    assert db.detection_rules.find_one({"rule_id": "PROC-NEW"})["params"] == {"min_history": 80, "exclude": []}
    assert {"PROC-DUAL-USE", "PROC-NEW", "PROC-NEW-PARENT"} <= set(R.load_rules(db))


def test_no_process_alert_calls_anything_malicious_or_confirmed(stack):
    db, api, key = stack
    history(db, CMD, EXPLORER, 25)
    for prog, parent in ((WMIC, WORD), (CMD, WORD), ("C:\\Windows\\System32\\certutil.exe", CMD)):
        run(db, api, key, prog, parent)
    found = list(db.alerts.find())
    assert found and all(a["assessment"] in ("unusual", "suspicious") for a in found)
    words = " ".join(a["reason"] + a["title"] + a["description"] for a in found).lower()
    assert "malicious" not in words and "confirmed" not in words
