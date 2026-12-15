"""Requirement 31: historical replay through the live pipeline. Recorded LANL sign-ins go through the same API, worker and
rules as live events, under a replay source: every result says "replay-lanl", never joins a live person, and the
red-team labels travel with the events without the rules reading them. Plus the rule the replay is for: one account
signing in to several computers it never used (AUTH-NEW-HOSTS)."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from ops_helpers import add_source, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import run_once

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "operational" / "scripts"))
import replay_lanl  # noqa: E402

ANCHOR = datetime(2026, 12, 7, 0, 0, tzinfo=timezone.utc)
needs_data = pytest.mark.skipif(not replay_lanl.EDGES.exists(), reason="app_data/incident_edges.parquet not present")


@needs_data
def test_the_replay_is_chronological_labelled_and_keeps_lanl_spacing():
    evs = replay_lanl.build_events(200, 2, ANCHOR)
    ts = [datetime.fromisoformat(e["ts"]) for e in evs]
    assert ts == sorted(ts) and ts[0] >= ANCHOR and ts[-1] < ANCHOR + timedelta(hours=2)
    assert all(e["details"]["replay"] == "LANL Cyber1" for e in evs)
    assert {e["details"]["label"] for e in evs} <= {"flagged hour", "red team"}
    red = [e for e in evs if e["details"]["label"] == "red team"]
    assert red and all(e["details"]["grain"] in ("single sign-in", "hour (exact time not shipped)") for e in red)


@needs_data
def test_without_lanls_own_file_the_shipped_red_team_table_is_used(tmp_path):
    evs = replay_lanl.build_events(200, 2, ANCHOR, redteam_path=tmp_path / "missing.txt")
    red = [e for e in evs if e["details"]["label"] == "red team"]
    assert red and all(e["details"]["grain"] == "hour (exact time not shipped)" for e in red)
    assert all(e["details"]["lanl_time"] % 3600 == 1800 for e in red)
    first = evs[0]
    assert datetime.fromisoformat(first["ts"]) - ANCHOR == timedelta(seconds=first["details"]["lanl_time"] - 200 * 3600)
    assert len({e["source_event_id"] for e in evs}) == len(evs)                        # fixed ids: a second run stores nothing


@needs_data
def test_replayed_events_go_through_the_live_pipeline_but_stay_apart(monkeypatch):
    db, c = fresh()
    R.seed_rules(db)
    admin = login(c, "admin")
    key = add_source(c, admin, "lanl-replay", "replay")
    wkey = add_source(c, admin, "win-a", "windows")
    evs = replay_lanl.build_events(200, 1, datetime.now(timezone.utc) - timedelta(hours=1), limit=600)
    user = evs[0]["account"]
    ident = c.post("/api/v1/identities", headers=admin, json={"name": "Same name, live"}).json()["data"]["identity_id"]
    c.post(f"/api/v1/identities/{ident}/accounts", headers=admin,
           json={"source": "live-windows", "account": user, "evidence": "a live account that happens to share the name"})

    def post(batch):
        r = c.post("/api/v1/events/batch", headers=key, json={"events": batch})
        assert r.status_code == 200, r.text
        return r.json()["data"]
    res = replay_lanl.send(evs, post, batch=200)
    assert res == {"accepted": 600, "duplicates": 0, "rejected": 0}
    assert replay_lanl.send(evs[:50], post) == {"accepted": 0, "duplicates": 50, "rejected": 0}
    run_once(db, "w", R.load_rules(db), limit=5000)
    assert {e["provenance"] for e in db.security_events.find()} == {"replay-lanl"}
    assert db.security_events.count_documents({"status": "done"}) == 600
    for a in db.alerts.find():
        assert a["provenance"] == "replay-lanl"
    for i in db.incidents.find():
        assert i["provenance"] == "replay-lanl" and i["entity_type"] != "identity" and not i["correlation_key"].startswith("identity")
    m = c.get("/api/v1/metrics", headers=admin).json()["data"]
    assert m["events_24h_by_provenance"]["replay-lanl"] == 600 and m["events_24h_by_provenance"]["live-windows"] == 0
    # and a replay key cannot pretend to be live
    assert c.post("/api/v1/events/batch", headers=key, json={"events": [{**evs[0], "source_event_id": "x1", "provenance": "live-windows"}]}
                  ).json()["data"]["rejected"]
    assert wkey


def _logons(db, account, hosts, start, minutes_apart=1.0, provenance="replay-lanl"):
    docs = [{"event_id": f"h-{account}-{h}-{i}-{start.timestamp()}", "source_id": "lanl", "provenance": provenance,
             "event_type": "windows.logon.success", "ts": start + timedelta(minutes=i * minutes_apart), "received_at": now(),
             "status": "done", "account": account, "host": h} for i, h in enumerate(hosts)]
    db.security_events.insert_many(docs)


def _send(c, key, account, host, n):
    ev = {"source_event_id": f"x-{account}-{host}-{n}", "event_type": "windows.logon.success", "outcome": "success",
          "account": account, "host": host, "ts": iso(minutes_ago=0.5)}
    assert c.post("/api/v1/events/batch", headers=key, json={"events": [ev]}).json()["data"]["accepted"] == 1


def test_an_account_signing_in_to_several_new_computers_is_flagged():
    db, c = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(c, login(c, "admin"), "lanl-replay", "replay")
    _logons(db, "U620", ["C1", "C2", "C3"] * 10, now() - timedelta(days=3))            # a habit: three computers
    _logons(db, "U620", ["C305", "C728", "C1173"], now() - timedelta(minutes=20))        # three new ones just now
    _send(c, key, "U620", "C1", 1)                                                       # a familiar one: nothing
    run_once(db, "w", R.load_rules(db))
    assert db.alerts.count_documents({"rule_id": "AUTH-NEW-HOSTS"}) == 0
    _send(c, key, "U620", "C294", 2)                                                     # the fourth new computer
    run_once(db, "w", R.load_rules(db))
    (a,) = list(db.alerts.find({"rule_id": "AUTH-NEW-HOSTS"}))
    assert a["severity"] == "medium" and a["entity"] == "U620" and len(a["event_ids"]) == 4
    assert "U620 signed in to 4 computers in 60 minutes that it had not signed in to in the previous 30 days" in a["reason"]
    assert "C1173, C294, C305, C728" in a["reason"]


def test_without_history_new_computers_say_nothing():
    db, c = fresh()
    R.seed_rules(db)
    key = add_source(c, login(c, "admin"), "lanl-replay", "replay")
    _logons(db, "U9", ["C10", "C11", "C12"], now() - timedelta(minutes=10))
    _send(c, key, "U9", "C13", 1)
    run_once(db, "w", R.load_rules(db))
    assert db.alerts.count_documents({"rule_id": "AUTH-NEW-HOSTS"}) == 0


def test_the_dry_run_counts_without_sending(monkeypatch, capsys):
    if not replay_lanl.EDGES.exists():
        pytest.skip("no recorded data")
    monkeypatch.setattr(sys, "argv", ["replay_lanl.py", "--dry-run", "--from-hour", "200", "--hours", "1"])
    assert replay_lanl.main() == 0
    out = capsys.readouterr().out
    assert "events for LANL hours 200 to 200" in out and "red-team sign-ins" in out and "hourly" not in out.split(";")[0]
