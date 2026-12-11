"""Operational edition, day 1: console sign-in, roles, event sources and ingestion (in-memory MongoDB)."""
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import config


def test_sign_in_sign_out_and_wrong_password():
    db, c = fresh()
    h = login(c, "analyst")
    assert c.get("/api/v1/auth/me", headers=h).json()["data"]["role"] == "analyst"
    bad = c.post("/api/v1/auth/login", json={"username": "analyst", "password": "nope-nope-nope"})
    assert bad.status_code == 401 and "nope" not in bad.text
    assert c.post("/api/v1/auth/logout", headers=h).status_code == 200
    assert c.get("/api/v1/auth/me", headers=h).status_code == 401           # the token is gone after sign-out
    assert db.sessions.count_documents({}) == 0
    assert {a["action"] for a in db.audit_logs.find()} >= {"login.ok", "login.failed", "logout"}


def test_no_password_or_token_is_stored_in_plain_text():
    db, c = fresh()
    h = login(c, "admin")
    token = h["Authorization"][7:]
    dump = str(list(db.users.find())) + str(list(db.sessions.find())) + str(list(db.audit_logs.find()))
    assert "Admin-pass-2026" not in dump and token not in dump


def test_repeated_failed_sign_ins_lock_the_account_for_a_while():
    db, c = fresh()
    for _ in range(config.LOGIN_MAX_FAILS):
        assert c.post("/api/v1/auth/login", json={"username": "viewer", "password": "wrong-password"}).status_code == 401
    locked = c.post("/api/v1/auth/login", json={"username": "viewer", "password": "Viewer-pass-2026"})
    assert locked.status_code == 429                                         # even the right password waits now
    assert "Other accounts can still sign in" in locked.json()["error"]["message"]
    assert c.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin-pass-2026"}).status_code == 200   # same address


def test_roles_are_enforced_by_the_api_not_the_console():
    db, c = fresh()
    admin, analyst, viewer = login(c, "admin"), login(c, "analyst"), login(c, "viewer")
    assert c.get("/api/v1/users").status_code == 401                         # not signed in
    assert c.get("/api/v1/users", headers=viewer).status_code == 403
    assert c.get("/api/v1/users", headers=analyst).status_code == 403
    assert c.get("/api/v1/users", headers=admin).status_code == 200
    assert c.get("/api/v1/events", headers=viewer).status_code == 403        # viewers see alerts and incidents, not raw events
    assert c.get("/api/v1/events", headers=analyst).status_code == 200
    r = c.post("/api/v1/sources", headers=analyst, json={"source_id": "x-1", "kind": "portal", "name": "x"})
    assert r.status_code == 403
    assert c.get("/api/v1/audit", headers=analyst).status_code == 403


def test_user_management_rules():
    db, c = fresh()
    admin = login(c, "admin")
    weak = c.post("/api/v1/users", headers=admin, json={"username": "bob", "password": "short", "role": "analyst"})
    assert weak.status_code == 422
    has_name = c.post("/api/v1/users", headers=admin, json={"username": "bob", "password": "Bob-is-an-analyst-1", "role": "analyst"})
    assert has_name.status_code == 422                                       # the password may not contain the username
    assert c.post("/api/v1/users", headers=admin, json={"username": "bob", "password": "Strong-analyst-pass-1", "role": "analyst"}).status_code == 201
    assert c.post("/api/v1/users", headers=admin, json={"username": "bob", "password": "Strong-analyst-pass-1", "role": "analyst"}).status_code == 409
    bob = c.post("/api/v1/auth/login", json={"username": "bob", "password": "Strong-analyst-pass-1"}).json()["data"]["token"]
    assert c.patch("/api/v1/users/bob", headers=admin, json={"disabled": True}).status_code == 200
    assert c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bob}"}).status_code == 401   # disabled: signed out at once
    assert c.patch("/api/v1/users/admin", headers=admin, json={"role": "viewer"}).status_code == 409   # last administrator


def test_ingestion_needs_a_registered_enabled_source():
    db, c = fresh()
    admin = login(c, "admin")
    assert c.post("/api/v1/events", json=event()).status_code == 401
    assert c.post("/api/v1/events", headers={"X-Source-Key": "made-up"}, json=event()).status_code == 401
    key = add_source(c, admin)
    assert c.post("/api/v1/events", headers=key, json=event()).status_code == 200
    c.patch("/api/v1/sources/portal-1", headers=admin, json={"enabled": False})
    assert c.post("/api/v1/events", headers=key, json=event(2)).status_code == 403
    assert "key_hash" not in c.get("/api/v1/sources", headers=admin).text


def test_duplicates_are_stored_once_and_provenance_is_set_by_the_server():
    db, c = fresh()
    key = add_source(c, login(c, "admin"), "win-laptop", "windows")
    w = dict(event_type="windows.logon.failure", host="LAPTOP-1")       # a Windows source sends Windows events (requirement 20)
    r1 = c.post("/api/v1/events/batch", headers=key, json={"events": [event(1, **w), event(2, **w), event(1, **w)]}).json()["data"]
    assert (r1["accepted"], r1["duplicates"]) == (2, 1)
    r2 = c.post("/api/v1/events", headers=key, json=event(2, **w)).json()["data"]          # a retry after a lost reply
    assert (r2["accepted"], r2["duplicates"]) == (0, 1)
    assert db.security_events.count_documents({}) == 2
    assert {e["provenance"] for e in db.security_events.find()} == {"live-windows"}
    assert {e["status"] for e in db.security_events.find()} == {"pending"}


def test_bad_events_are_refused_with_a_reason():
    db, c = fresh()
    key = add_source(c, login(c, "admin"))
    assert c.post("/api/v1/events", headers=key, json=event(provenance="live-windows")).status_code == 422   # unknown field
    assert c.post("/api/v1/events", headers=key, json=event(event_type="made.up")).status_code == 422
    assert c.post("/api/v1/events", headers=key, json=event(ts="2026-12-07T10:00:00")).status_code == 422    # no time zone
    assert c.post("/api/v1/events", headers=key, json=event(src_ip="not-an-ip")).status_code == 422
    assert c.post("/api/v1/events", headers=key, json=event(details={"$where": "1"})).status_code == 422     # operator as a key
    assert c.post("/api/v1/events", headers=key, json=event(account={"$ne": None})).status_code == 422        # operator as a value
    future = c.post("/api/v1/events", headers=key, json=event(5, ts=iso(minutes_ago=-60))).json()["data"]
    old = c.post("/api/v1/events", headers=key, json=event(6, ts=iso(minutes_ago=60 * 24 * 30))).json()["data"]
    assert future["rejected"][0]["reason"] == "timestamp is in the future"
    assert "days old" in old["rejected"][0]["reason"]
    late = c.post("/api/v1/events", headers=key, json=event(7, ts=iso(minutes_ago=30))).json()["data"]
    assert late["accepted"] == 1 and late["late"] == 1                                 # accepted, marked as late
    assert db.security_events.count_documents({}) == 1


def test_secrets_sent_by_a_source_are_not_stored_and_errors_do_not_echo_input():
    db, c = fresh()
    key = add_source(c, login(c, "admin"))
    c.post("/api/v1/events", headers=key, json=event(details={"password": "hunter2-secret", "browser": "Firefox"}))
    stored = db.security_events.find_one()
    assert stored["details"] == {"password": "[redacted]", "browser": "Firefox"}
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin-pass-2026", "extra": "S3cret-value"})
    assert r.status_code == 422 and "S3cret-value" not in r.text and "Admin-pass-2026" not in r.text


def test_batches_are_limited_and_events_can_be_filtered():
    db, c = fresh()
    admin = login(c, "admin")
    key = add_source(c, admin)
    big = {"events": [event(i) for i in range(config.MAX_BATCH + 1)]}
    assert c.post("/api/v1/events/batch", headers=key, json=big).status_code == 413
    c.post("/api/v1/events/batch", headers=key, json={"events": [event(1), event(2, account="bob", event_type="auth.login.success",
                                                                                       outcome="success")]})
    r = c.get("/api/v1/events", headers=admin, params={"account": "bob"}).json()
    assert r["meta"]["total"] == 1 and r["data"][0]["event_type"] == "auth.login.success"
    assert c.get("/api/v1/events", headers=admin, params={"event_type": "made.up"}).status_code == 422
    assert c.get("/api/v1/events", headers=admin, params={"page_size": 1000}).status_code == 422


def test_health_is_public_but_minimal():
    db, c = fresh()
    r = c.get("/api/v1/health").json()
    assert r["data"]["database"] == "up" and "pending_events" not in str(r)
    assert c.get("/api/v1/health/details").status_code == 401
