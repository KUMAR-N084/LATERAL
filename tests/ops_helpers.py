"""Shared set-up for the operational-edition tests: an in-memory MongoDB (mongomock) and an API test client."""
import sys
import pathlib
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "operational"))

import mongomock  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from lateral_ops import db as dbm, security  # noqa: E402
from lateral_ops.api import app, _ingest_window, _ip_window  # noqa: E402

PASSWORDS = {"admin": "Admin-pass-2026", "analyst": "Analyst-pass-2026", "viewer": "Viewer-pass-2026"}


def fresh():
    """A new empty database with the three console roles, and a test client."""
    db = mongomock.MongoClient()["lateral_test"]
    dbm.set_db(db)
    dbm.init_db(db)
    _ingest_window.clear()
    _ip_window.clear()
    for role, pw in PASSWORDS.items():
        db.users.insert_one({"username": role, "password_hash": security.hash_password(pw), "role": role, "disabled": False,
                             "display_name": role.title(), "created_at": dbm.now()})
    return db, TestClient(app)


def login(client, role: str) -> dict:
    r = client.post("/api/v1/auth/login", json={"username": role, "password": PASSWORDS[role]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['data']['token']}"}


def add_source(client, admin_headers, source_id="portal-1", kind="portal") -> dict:
    r = client.post("/api/v1/sources", headers=admin_headers, json={"source_id": source_id, "kind": kind, "name": source_id})
    assert r.status_code == 201, r.text
    return {"X-Source-Key": r.json()["data"]["key"]}


def iso(dt=None, minutes_ago: float = 0) -> str:
    dt = dt or datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return dt.isoformat()


def event(n: int = 1, **kw) -> dict:
    e = {"source_event_id": f"ev-{n}", "event_type": "auth.login.failure", "ts": iso(), "outcome": "failure",
         "account": "alice", "src_ip": "192.168.1.20", "session_ref": None}
    e.update(kw)
    return e
