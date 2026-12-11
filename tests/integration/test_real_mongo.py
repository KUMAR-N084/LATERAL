"""Requirement 34: LATERAL against a real MongoDB server, not the in-memory stand-in.

Runs only when LATERAL_TEST_MONGO_URI is set (run_integration_tests.bat sets it to the local server). Every run makes its
own throwaway database, lateral_itest_<random>, and deletes only that database at the end; LATERAL's own database is
never opened. Nothing here can reach another computer: the address must be 127.0.0.1 or localhost.
"""
import os
import secrets
import sys
import threading
from datetime import timedelta
from pathlib import Path

import pytest

URI = os.environ.get("LATERAL_TEST_MONGO_URI")
pytestmark = pytest.mark.skipif(not URI, reason="set LATERAL_TEST_MONGO_URI (run_integration_tests.bat does) to run against real MongoDB")

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "operational"), str(ROOT / "tests")]


@pytest.fixture
def real():
    from pymongo import MongoClient
    assert "127.0.0.1" in URI or "localhost" in URI, "integration tests only run against a local MongoDB"
    client = MongoClient(URI, serverSelectionTimeoutMS=3000)
    name = f"lateral_itest_{secrets.token_hex(4)}"
    db = client[name]
    from lateral_ops import db as dbm
    dbm.set_db(db)
    dbm.init_db(db)
    yield client, db
    client.drop_database(name)                     # only the throwaway database this test made
    client.close()


def _event(event_id, status="done"):
    """A stored event with every field the server's validator requires."""
    from lateral_ops.db import now
    return {"event_id": event_id, "source_id": "itest", "provenance": "test-fixture", "event_type": "auth.logout", "ts": now(),
            "received_at": now(), "status": status}


def _incident(incident_id, severity="high"):
    from lateral_ops.db import now
    return {"incident_id": incident_id, "title": "integration test", "severity": severity, "status": "new",
            "created_at": now(), "updated_at": now()}


def _api(db):
    from fastapi.testclient import TestClient
    from ops_helpers import PASSWORDS
    from lateral_ops import security
    from lateral_ops.api import _ingest_window, _ip_window, app
    from lateral_ops.db import now
    _ingest_window.clear(), _ip_window.clear()
    for role, pw in PASSWORDS.items():
        db.users.insert_one({"username": role, "password_hash": security.hash_password(pw), "role": role, "disabled": False,
                             "display_name": role, "created_at": now()})
    return TestClient(app)


def test_connects_and_reports_the_server(real):
    client, db = real
    info = client.server_info()
    assert int(info["version"].split(".")[0]) >= 5
    print(f"\nMongoDB {info['version']} at {URI}")


def test_schema_validation_is_enforced_by_the_server(real):
    from pymongo.errors import WriteError
    client, db = real
    with pytest.raises(WriteError):
        db.alerts.insert_one({"alert_id": "A-1", "rule_id": "X", "status": "new", "created_at": _event("x")["ts"], "event_ids": [],
                              "severity": "catastrophic"})     # complete except the severity, which is not one of the five
    with pytest.raises(WriteError):
        db.incidents.insert_one({**_incident("INC-1"), "status": "sort of done"})


def test_unique_indexes_hold(real):
    from pymongo.errors import DuplicateKeyError
    client, db = real
    names = {ix["name"]: ix for ix in db.security_events.list_indexes()}
    assert names["event_id_1"]["unique"]
    assert {ix["name"]: ix for ix in db.incidents.list_indexes()}["open_key_1"]["unique"]
    db.security_events.insert_one(_event("e1"))
    with pytest.raises(DuplicateKeyError):
        db.security_events.insert_one(_event("e1"))


def test_two_workers_at_once_make_one_incident_and_one_alert(real):
    from ops_helpers import add_source, event, iso, login
    from lateral_ops import rules as R
    from lateral_ops.worker import run_once
    client, db = real
    c = _api(db)
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(c, login(c, "admin"))
    c.post("/api/v1/events/batch", headers=key, json={"events": [event(i, ts=iso(minutes_ago=5 - i * 0.1)) for i in range(40)]})
    rules = R.load_rules(db)
    errors = []

    def work(wid):
        try:
            run_once(db, wid, rules)
        except Exception as e:                       # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=work, args=(f"w{i}",)) for i in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert db.security_events.count_documents({"status": "done"}) == 40
    assert db.alerts.count_documents({"rule_id": "AUTH-FAIL-BURST"}) == 1
    assert db.incidents.count_documents({}) == 1
    assert len(db.alerts.find_one({"rule_id": "AUTH-FAIL-BURST"})["event_ids"]) == 40


def test_data_survives_a_new_connection(real):
    from pymongo import MongoClient
    client, db = real
    db.security_events.insert_one(_event("kept"))
    other = MongoClient(URI, serverSelectionTimeoutMS=3000)[db.name]
    assert other.security_events.find_one({"event_id": "kept"})


def test_an_unreachable_database_gives_a_clear_503_and_recovers(real, monkeypatch):
    from pymongo import MongoClient
    from lateral_ops import db as dbm
    client, db = real
    c = _api(db)
    dead = MongoClient("mongodb://127.0.0.1:1", serverSelectionTimeoutMS=300)[db.name]   # nothing listens there
    dbm.set_db(dead)
    r = c.get("/api/v1/health")
    assert r.json()["data"]["database"] == "down"
    from ops_helpers import PASSWORDS
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORDS["admin"]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "database_unavailable"
    dbm.set_db(db)                                   # the server is back
    assert c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORDS["admin"]}).status_code == 200


def test_backup_and_restore_round_trip(real, tmp_path, monkeypatch):
    import scripts.lateral as L
    client, db = real
    db.security_events.insert_many([_event(f"b{i}") for i in range(25)])
    db.incidents.insert_one(_incident("INC-0001"))
    monkeypatch.setattr(L, "BACKUPS", tmp_path)
    monkeypatch.setattr(L, "_running", lambda: False)
    path = L.backup(db, quiet=True)
    db.security_events.delete_many({})
    db.incidents.delete_many({})
    assert L.restore(str(path), db=db, confirm=lambda _: "RESTORE") == 0
    assert db.security_events.count_documents({}) == 25 and db.incidents.find_one({"incident_id": "INC-0001"})["severity"] == "high"


def test_an_event_left_half_done_is_picked_up_again(real):
    from lateral_ops import rules as R
    from lateral_ops.db import now
    from lateral_ops.worker import claim, run_once
    client, db = real
    R.seed_rules(db)
    db.security_events.insert_one({"event_id": "q1", "source_id": "s", "provenance": "live-portal", "event_type": "auth.logout",
                                   "ts": now(), "received_at": now(), "status": "pending", "attempts": 0})
    taken = claim(db, "crashed-worker")             # claimed, then the worker "died"
    assert taken["status"] == "processing"
    assert claim(db, "other") is None               # the lease still holds
    db.security_events.update_one({"event_id": "q1"}, {"$set": {"lease_until": now() - timedelta(seconds=1)}})
    assert run_once(db, "other", R.load_rules(db)) == 1
    assert db.security_events.find_one({"event_id": "q1"})["status"] == "done"
