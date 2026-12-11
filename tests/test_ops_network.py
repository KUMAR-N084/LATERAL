"""Requirement 12: rules on outgoing connections from Sysmon event 3. Each compares a computer with its own past, says
what it counted, links the connection to the program's start where one was recorded, and never speaks of bytes or
packets, because Sysmon does not record them."""
from datetime import timedelta

import pytest
from ops_helpers import add_source, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import run_once

HOST = "LAPTOP-A"
CHROME = "C:\\Program Files\\Google\\chrome.exe"


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"), "win-a", "windows")
    return db, api, key


_n = [0]


def _doc(ts, dest, program=CHROME, outgoing=True, status="done", etype="network.connection", **extra):
    _n[0] += 1
    d = {"event_id": f"n-{_n[0]}", "source_id": "win-a", "provenance": "live-windows", "event_type": etype, "ts": ts,
         "received_at": now(), "status": status, "host": HOST, "account": "asha", "process": program, "dest": dest,
         "details": {"outgoing": outgoing, "protocol": "tcp"}}
    d.update(extra)
    return d


def past_conns(db, count, *, days=3, hours=10, dests=20, program=CHROME, port=443):
    """`count` earlier outgoing connections over `hours` clock hours, `days` days ago, to `dests` public addresses."""
    t0 = now().replace(minute=0, second=0, microsecond=0) - timedelta(days=days)
    db.security_events.insert_many([_doc(t0 + timedelta(hours=i % hours, seconds=(i // hours) % 3600),
                                         f"142.250.{i % dests // 250}.{i % dests % 250}:{port}", program) for i in range(count)])


def recent_conns(db, dests, program=CHROME, minutes_ago=2):
    t = now() - timedelta(minutes=minutes_ago)
    db.security_events.insert_many([_doc(t + timedelta(milliseconds=i), d, program) for i, d in enumerate(dests)])


def connect(db, api, key, dest, program=CHROME, outgoing=True, n=0, dest_name=None):
    _n[0] += 1
    ev = {"source_event_id": f"net-{_n[0]}-{n}", "event_type": "network.connection", "outcome": "info", "account": "asha",
          "host": HOST, "process": program, "dest": dest, "ts": iso(minutes_ago=0.5),
          "details": {"outgoing": outgoing, "protocol": "tcp", "dest_name": dest_name}}
    assert api.post("/api/v1/events/batch", headers=key, json={"events": [ev]}).json()["data"]["accepted"] == 1
    run_once(db, "w", R.load_rules(db))


def start(db, api, key, program, parent="C:\\Windows\\System32\\cmd.exe", minutes_ago=1.0):
    _n[0] += 1
    ev = {"source_event_id": f"start-{_n[0]}", "event_type": "process.start", "outcome": "info", "account": "asha",
          "host": HOST, "process": program, "parent_process": parent, "ts": iso(minutes_ago=minutes_ago)}
    assert api.post("/api/v1/events/batch", headers=key, json={"events": [ev]}).json()["data"]["accepted"] == 1
    run_once(db, "w", R.load_rules(db))


def alerts(db, rule):
    return list(db.alerts.find({"rule_id": rule}))


def no_volume_words(text):
    return not any(w in text.lower() for w in ("byte", "packet", "megabyte", "mb "))


def test_a_burst_of_connections_far_above_the_usual_rate_is_flagged_without_volume_claims(stack):
    db, api, key = stack
    past_conns(db, 600)                                      # 60 an hour: about 5 in 5 minutes
    recent_conns(db, [f"20.0.{i // 200}.{i % 200}:443" for i in range(220)], program="C:\\Users\\asha\\sync.exe")
    connect(db, api, key, "20.9.9.9:443", program="C:\\Users\\asha\\sync.exe")
    a = alerts(db, "NET-BURST")
    assert len(a) == 1 and a[0]["severity"] == "low" and a[0]["entity_type"] == "host"
    assert "221 outgoing connections in 5 minutes on LAPTOP-A" in a[0]["reason"] and "about 5 in 5 minutes" in a[0]["reason"]
    assert "sync.exe (221)" in a[0]["reason"] and no_volume_words(a[0]["reason"])


def test_a_computer_that_always_connects_a_lot_is_not_flagged(stack):
    db, api, key = stack
    past_conns(db, 6000, hours=5)                            # 1,200 an hour: about 100 in 5 minutes
    recent_conns(db, [f"20.1.{i // 200}.{i % 200}:443" for i in range(220)])
    connect(db, api, key, "20.1.9.9:443")
    assert alerts(db, "NET-BURST") == []


def test_without_history_nothing_is_judged_and_incoming_connections_are_ignored(stack):
    db, api, key = stack
    recent_conns(db, [f"20.2.{i // 200}.{i % 200}:443" for i in range(250)])
    connect(db, api, key, "20.2.9.9:443")
    assert alerts(db, "NET-BURST") == [] and alerts(db, "NET-NEW-PROCESS") == []
    past_conns(db, 600)
    for i in range(3):
        connect(db, api, key, f"192.168.1.{50 + i}:445", program="C:\\Windows\\System32\\svchost.exe", outgoing=False, n=i)
    assert db.alerts.count_documents({"rule_id": {"$regex": "^NET-"}, "event_ids": {"$size": 1}}) == 0


def test_many_addresses_on_the_local_network_is_a_sweep_and_rises(stack):
    db, api, key = stack
    recent_conns(db, [f"20.3.0.{i}:443" for i in range(80)])
    recent_conns(db, [f"192.168.1.{i}:445" for i in range(10, 40)], program="C:\\Users\\asha\\scan.exe")
    connect(db, api, key, "192.168.1.200:445", program="C:\\Users\\asha\\scan.exe")
    a = alerts(db, "NET-MANY-DESTS")
    assert len(a) == 1 and a[0]["severity"] == "medium"
    assert "111 different addresses in 10 minutes from LAPTOP-A, 31 of them on the local network" in a[0]["reason"]
    assert "ports 445" in a[0]["reason"] and "scan.exe (31)" in a[0]["reason"]


def test_many_public_addresses_alone_stay_low(stack):
    db, api, key = stack
    recent_conns(db, [f"20.4.0.{i}:443" for i in range(120)])
    connect(db, api, key, "20.4.1.1:443")
    a = alerts(db, "NET-MANY-DESTS")
    assert len(a) == 1 and a[0]["severity"] == "low" and "0 of them on the local network" in a[0]["reason"]


def test_new_destinations_are_context_only_and_one_new_address_is_nothing(stack):
    db, api, key = stack
    past_conns(db, 600)
    connect(db, api, key, "8.8.4.4:443")
    assert alerts(db, "NET-NEW-DESTS") == []
    recent_conns(db, [f"31.13.{i}.1:443" for i in range(30)])
    connect(db, api, key, "31.13.99.1:443")
    a = alerts(db, "NET-NEW-DESTS")
    assert len(a) == 1 and a[0]["severity"] == "informational" and a[0]["incident_id"] is None
    assert "32 destinations (address and port)" in a[0]["reason"]      # 30 + this one + 8.8.4.4 a minute ago and db.incidents.count_documents({}) == 0


def test_a_misused_programs_first_connection_names_its_start_as_evidence(stack):
    db, api, key = stack
    past_conns(db, 600)
    start(db, api, key, "C:\\Windows\\System32\\certutil.exe")
    connect(db, api, key, "185.199.108.133:443", program="C:\\Windows\\System32\\certutil.exe", dest_name="raw.example")
    a = alerts(db, "NET-NEW-PROCESS")
    assert len(a) == 1 and a[0]["severity"] == "low"
    assert "certutil.exe connected to 185.199.108.133:443 (raw.example)" in a[0]["reason"]
    assert "started" in a[0]["reason"] and "by cmd.exe as asha" in a[0]["reason"] and "(a program attackers often misuse)" in a[0]["reason"]
    started = db.security_events.find_one({"event_type": "process.start", "host": HOST})
    assert started["event_id"] in a[0]["event_ids"] and len(a[0]["event_ids"]) == 2
    # the process alert and the network alert are about the same computer: one incident holds both
    proc = alerts(db, "PROC-DUAL-USE")[0]
    assert proc["incident_id"] and proc["incident_id"] == a[0]["incident_id"]
    inc = db.incidents.find_one({"incident_id": proc["incident_id"]})
    assert {"PROC-DUAL-USE", "NET-NEW-PROCESS"} <= set(inc["rule_ids"])
    # both alerts rest on the same start event, so they are one observation, not two kinds of evidence (requirement 14)
    assert len(inc["evidence_kinds"]) == 1 and inc["severity"] == "low"


def test_remote_administration_to_another_computer_once_per_program_and_port(stack):
    db, api, key = stack
    past_conns(db, 300)
    connect(db, api, key, "192.168.1.20:445", program="C:\\Tools\\PsExec.exe")
    a = alerts(db, "NET-ADMIN-PORT")
    assert len(a) == 1 and a[0]["severity"] == "medium"
    assert "psexec.exe on LAPTOP-A (account asha) connected to 192.168.1.20:445, file sharing (SMB)" in a[0]["reason"]
    assert "no start of this program was recorded" in a[0]["reason"]
    connect(db, api, key, "192.168.1.21:445", program="C:\\Tools\\PsExec.exe")      # done it before now: not new
    assert len(alerts(db, "NET-ADMIN-PORT")) == 1 and len(alerts(db, "NET-ADMIN-PORT")[0]["event_ids"]) == 1
    connect(db, api, key, "52.1.1.1:3389", program="C:\\Windows\\System32\\mstsc.exe")   # not a local address: not this rule
    assert not [x for x in alerts(db, "NET-ADMIN-PORT") if "mstsc.exe" in x["reason"]]
    connect(db, api, key, "192.168.1.30:5985", program="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    # one alert per rule and computer while it is active: the second program joins it and both reasons are kept
    (grouped,) = alerts(db, "NET-ADMIN-PORT")
    assert grouped["severity"] == "medium" and grouped["occurrences"] == 2 and len(grouped["event_ids"]) == 2
    assert [(x["severity"], x["reason"].split(" on ")[0]) for x in grouped["reasons"]] == [("medium", "psexec.exe"), ("low", "powershell.exe")]
    assert "remote PowerShell" in grouped["reasons"][-1]["reason"]


def test_every_network_reason_stays_off_bytes_and_packets(stack):
    db, api, key = stack
    past_conns(db, 600)
    recent_conns(db, [f"192.168.2.{i}:445" for i in range(1, 120)], program="C:\\Users\\asha\\scan.exe")
    connect(db, api, key, "192.168.2.200:445", program="C:\\Users\\asha\\scan.exe")
    found = list(db.alerts.find({"rule_id": {"$regex": "^NET-"}}))
    assert found and all(no_volume_words(a["reason"]) for a in found)
    assert all("not data volume" in r["description"] or "NET-BURST" != r["rule_id"] for r in R.DEFAULT_RULES)


def test_network_rule_settings_have_limits(stack):
    db, api, key = stack
    admin = login(api, "admin")
    bad = api.patch("/api/v1/rules/NET-ADMIN-PORT", headers=admin, json={"params": {"ports": ["445", "smb"], "min_history": 200}})
    assert bad.status_code == 422 and "port number" in str(bad.json())
    bad = api.patch("/api/v1/rules/NET-BURST", headers=admin, json={"params": {"window_minutes": 600, "threshold": 200, "factor": 4,
                                                                             "history_days": 7, "min_history": 500}})
    assert bad.status_code == 422
    ok = api.patch("/api/v1/rules/NET-MANY-DESTS", headers=admin, json={"params": {"window_minutes": 10, "threshold": 50, "internal_at": 10}})
    assert ok.status_code == 200
    listed = {r["rule_id"]: r for r in api.get("/api/v1/rules", headers=admin).json()["data"]}
    assert {"NET-BURST", "NET-MANY-DESTS", "NET-NEW-DESTS", "NET-NEW-PROCESS", "NET-ADMIN-PORT"} <= set(listed)
    assert "port" in listed["NET-ADMIN-PORT"]["help"]["ports"]
