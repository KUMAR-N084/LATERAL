"""Requirement 11: DNS rules on the Windows collector's lookups. Each compares a computer with its own past, gives its
numbers and examples in the reason, has settings with limits, and never treats one new domain as proof of anything."""
from datetime import timedelta

import pytest
from ops_helpers import add_source, fresh, iso, login

from lateral_ops import config
from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import run_once

HOST = "LAPTOP-A"


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"), "win-a", "windows")
    return db, api, key


_n = [0]


def past_lookups(db, count, *, days=3, hours=10, domains=20, program="C:\\Program Files\\Google\\chrome.exe", host=HOST):
    """`count` earlier lookups spread over `hours` clock hours, `days` days ago (stored as already processed)."""
    t0 = now().replace(minute=0, second=0, microsecond=0) - timedelta(days=days)
    docs = []
    for i in range(count):
        _n[0] += 1
        docs.append({"event_id": f"past-{_n[0]}", "source_id": "win-a", "provenance": "live-windows", "event_type": "dns.query",
                     "ts": t0 + timedelta(hours=i % hours, seconds=(i // hours) % 3600), "received_at": now(), "status": "done", "host": host,
                     "account": "asha", "process": program, "dest": f"site{i % domains}.example"})
    db.security_events.insert_many(docs)


def recent_lookups(db, names, program="C:\\Program Files\\Google\\chrome.exe", minutes_ago=2):
    """Lookups in the last few minutes, already processed: the rules count them when the next one arrives."""
    t = now() - timedelta(minutes=minutes_ago)
    for i, name in enumerate(names):
        _n[0] += 1
        db.security_events.insert_one({"event_id": f"recent-{_n[0]}", "source_id": "win-a", "provenance": "live-windows",
                                       "event_type": "dns.query", "ts": t + timedelta(milliseconds=i), "received_at": now(),
                                       "status": "done", "host": HOST, "account": "asha", "process": program, "dest": name})


def lookup(db, api, key, name, program="C:\\Program Files\\Google\\chrome.exe", n=0):
    ev = {"source_event_id": f"dns-{name}-{n}", "event_type": "dns.query", "outcome": "info", "account": "asha", "host": HOST,
          "process": program, "dest": name, "ts": iso(minutes_ago=0.5)}
    assert api.post("/api/v1/events/batch", headers=key, json={"events": [ev]}).json()["data"]["accepted"] == 1
    run_once(db, "w", R.load_rules(db))


def alerts(db, rule):
    return list(db.alerts.find({"rule_id": rule}))


def test_a_burst_far_above_the_computers_usual_rate_is_flagged_with_its_numbers(stack):
    db, api, key = stack
    past_lookups(db, 600)                                    # 60 an hour: about 5 in 5 minutes
    recent_lookups(db, [f"x{i}.cdn.example" for i in range(330)], program="C:\\Users\\asha\\AppData\\updater.exe")
    lookup(db, api, key, "x-last.cdn.example")
    a = alerts(db, "DNS-BURST")
    assert len(a) == 1 and a[0]["severity"] == "low" and a[0]["entity_type"] == "host"
    assert "331 DNS lookups in 5 minutes on LAPTOP-A" in a[0]["reason"] and "about 5 in 5 minutes" in a[0]["reason"]
    assert "updater.exe (330)" in a[0]["reason"] and len(a[0]["event_ids"]) == R.EVIDENCE_CAP


def test_a_computer_that_is_always_busy_is_not_flagged(stack):
    db, api, key = stack
    past_lookups(db, 6000, hours=5)                          # 1,200 an hour: about 100 in 5 minutes, so 330 is not 4 times that
    recent_lookups(db, [f"y{i}.example" for i in range(330)])
    lookup(db, api, key, "y-last.example")
    assert alerts(db, "DNS-BURST") == []


def test_without_history_a_burst_is_not_judged(stack):
    db, api, key = stack
    recent_lookups(db, [f"z{i}.example" for i in range(400)])
    lookup(db, api, key, "z-last.example")
    assert alerts(db, "DNS-BURST") == []                     # nothing to compare with yet


def test_many_different_domains_in_minutes_are_flagged_with_examples(stack):
    db, api, key = stack
    recent_lookups(db, [f"a{i:03d}.q7x.example" for i in range(160)])
    lookup(db, api, key, "a999.q7x.example")
    a = alerts(db, "DNS-MANY-DOMAINS")
    assert len(a) == 1 and "161 different domains looked up in 10 minutes on LAPTOP-A" in a[0]["reason"]
    assert "a000.q7x.example" in a[0]["reason"] and "and 156 more" in a[0]["reason"]


def test_many_never_seen_domains_are_context_only_and_one_new_domain_is_nothing(stack):
    db, api, key = stack
    past_lookups(db, 600, days=5, domains=20)
    lookup(db, api, key, "brand-new-site.example")           # one new domain: normal
    assert alerts(db, "DNS-NEW-DOMAINS") == []
    recent_lookups(db, [f"new{i}.unseen.example" for i in range(30)])
    lookup(db, api, key, "another-new.example", n=1)
    a = alerts(db, "DNS-NEW-DOMAINS")
    assert len(a) == 1 and a[0]["severity"] == "informational" and a[0]["incident_id"] is None   # never an incident on its own
    assert "32 domains in 10 minutes that LAPTOP-A had not looked up in the previous 30 days" in a[0]["reason"]
    assert "New domains on their own are normal" in a[0]["reason"]


def test_a_misused_program_looking_up_names_for_the_first_time_is_raised(stack):
    db, api, key = stack
    past_lookups(db, 600)
    lookup(db, api, key, "files.example", program="C:\\Program Files\\Notepad++\\notepad++.exe")
    assert [x["severity"] for x in alerts(db, "DNS-NEW-PROCESS")] == ["informational"]                # an ordinary program
    lookup(db, api, key, "payload.example", program="C:\\Windows\\System32\\certutil.exe")
    lookup(db, api, key, "files2.example", program="C:\\Program Files\\Notepad++\\notepad++.exe")   # not new any more
    a = alerts(db, "DNS-NEW-PROCESS")                       # one alert per rule and computer while it is active
    assert len(a) == 1 and len(a[0]["event_ids"]) == 2 and a[0]["severity"] == "low"     # raised by certutil, not notepad++
    assert "certutil.exe looked up payload.example: the first DNS lookup by this program on LAPTOP-A" in a[0]["reason"]
    assert "(a program attackers often misuse)" in a[0]["reason"]


def test_dns_context_joins_the_computers_open_incident(stack):
    db, api, key = stack
    past_lookups(db, 600)
    ev = {"source_event_id": "p1", "event_type": "process.start", "outcome": "info", "account": "asha", "host": HOST,
          "process": "C:\\Windows\\System32\\certutil.exe", "ts": iso(minutes_ago=1)}
    api.post("/api/v1/events/batch", headers=key, json={"events": [ev]})
    run_once(db, "w", R.load_rules(db))
    lookup(db, api, key, "files.example", program="C:\\Program Files\\Notepad++\\notepad++.exe")   # informational context
    inc = db.incidents.find_one()
    assert db.incidents.count_documents({}) == 1
    assert {db.alerts.find_one({"alert_id": a})["rule_id"] for a in inc["alert_ids"]} == {"PROC-DUAL-USE", "DNS-NEW-PROCESS"}


def test_dns_settings_have_limits_and_cannot_look_back_further_than_events_are_kept(stack):
    db, api, key = stack
    admin = login(api, "admin")
    r = api.patch("/api/v1/rules/DNS-BURST", headers=admin, json={"params": {"threshold": 5}})
    assert r.status_code == 422 and "threshold must be between 20 and 100000" in r.json()["error"]["message"]
    r = api.patch("/api/v1/rules/DNS-NEW-DOMAINS", headers=admin, json={"params": {"history_days": 90}})
    assert (r.status_code == 200) == (90 <= config.RETENTION_DAYS)
    assert api.patch("/api/v1/rules/DNS-MANY-DOMAINS", headers=admin, json={"params": {"threshold": 120}}).status_code == 200
