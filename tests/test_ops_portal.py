"""Operational edition, day 2: the Corvane demo intranet (employee portal) and its path into LATERAL.

The portal talks to the real LATERAL API in-process (FastAPI test client) and both use one in-memory MongoDB, so these
tests cover sign-in -> event -> ingestion -> worker -> alert -> incident without a network.
"""
import json
import re

import pytest
from ops_helpers import add_source, fresh, login

from lateral_ops import config, security
from lateral_ops import rules as R
from lateral_ops.db import now
from lateral_ops.worker import run_once
from portal.app import create_app
from lateral_ops.sender import Emitter

KEY = "k" * 40
PW = {"asha": "Ledger-cup-41", "sana": "Spruce-gate-77", "vikram": "Bench-line-22"}


def setup(tmp_path, send=None):
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})   # independent of the hour tests run
    src = add_source(api, login(api, "admin"))
    for user, dept, role in (("asha", "finance", "employee"), ("sana", "it", "admin"), ("vikram", "production", "employee")):
        db.portal_users.insert_one({"username": user, "full_name": user.title() + " Demo", "department": dept, "role": role,
                                    "password_hash": security.hash_password(PW[user]), "disabled": False, "created_at": now()})
    em = Emitter("http://unused", "x", tmp_path, start=False,
                 send=send or (lambda batch: api.post("/api/v1/events/batch", headers=src, json={"events": batch})))
    app = create_app(db=db, emitter=em, secret_key=KEY)
    return db, api, em, app


def client(app, ip="192.168.1.40"):
    c = app.test_client()
    c.environ_base.update(REMOTE_ADDR=ip, HTTP_USER_AGENT="Mozilla/5.0 Chrome/131.0 Safari/537.36")
    return c


def csrf(c, path="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).get_data(as_text=True)).group(1)


def sign_in(c, user, pw=None, **extra):
    return c.post("/login", data={"username": user, "password": PW.get(user, "") if pw is None else pw, "csrf": csrf(c), **extra})


def events(db, **q):
    return list(db.security_events.find(q).sort("ts", 1))


def test_portal_refuses_to_start_without_a_proper_secret(tmp_path):
    db, *_ = fresh()
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(db=db, emitter=Emitter("http://x", "x", tmp_path, start=False), secret_key="short")


def test_a_normal_visit_is_reported_event_by_event(tmp_path):
    db, api, em, app = setup(tmp_path)
    c = client(app)
    assert c.get("/").status_code == 302                                         # not signed in
    assert c.post("/login", data={"username": "asha", "password": PW["asha"]}).status_code == 400    # no CSRF token
    assert sign_in(c, "asha").headers["Location"] == "/"
    assert "Hello, Asha." in c.get("/").get_data(as_text=True)
    assert c.get("/documents/payroll-nov").status_code == 200                    # her department
    dl = c.get("/documents/payroll-nov/download")
    assert dl.status_code == 200 and "fictional company" in dl.get_data(as_text=True)
    assert c.get("/documents/salary-bands").status_code == 403                   # HR only
    assert c.post("/logout", data={"csrf": csrf(c, "/")}).status_code == 302
    em.flush()
    evs = events(db)
    assert [e["event_type"] for e in evs] == ["auth.login.success", "resource.access", "resource.access", "file.download",
                                              "resource.denied", "resource.access", "auth.logout"]
    assert {e["provenance"] for e in evs} == {"live-portal"} and {e["account"] for e in evs} == {"asha"}
    assert {e["src_ip"] for e in evs} == {"192.168.1.40"} and len({e["details"]["device"] for e in evs}) == 1
    assert len({e["session_ref"] for e in evs}) == 1 and evs[0]["details"]["browser"] == "Chrome"
    raw = json.dumps([{k: v for k, v in e.items() if k not in ("_id",)} for e in evs], default=str)
    assert PW["asha"] not in raw and "corvane_session" not in raw                 # no password, no session cookie


def test_lateral_detects_guessing_on_the_portal_end_to_end(tmp_path):
    db, api, em, app = setup(tmp_path)
    c = client(app, "10.0.0.66")
    for i in range(config.PORTAL_LOGIN_MAX_FAILS - 1):                             # guesses that stop just short of the lock
        assert sign_in(c, "asha", f"guess-number-{i}").status_code == 401
    assert sign_in(c, "asha").status_code == 302                                  # then the right password
    em.flush()
    run_once(db, "w", R.load_rules(db))
    assert {a["rule_id"] for a in db.alerts.find()} == {"AUTH-SUCCESS-AFTER-FAIL"}
    inc = db.incidents.find_one({"entity": "asha"})
    assert inc["severity"] == "high" and inc["provenance"] == "live-portal"
    reasons = {e["details"]["reason"] for e in events(db, event_type="auth.login.failure")}
    assert reasons == {"wrong password"}


def test_guessing_that_runs_into_the_lock_is_still_detected_and_rises(tmp_path):
    db, api, em, app = setup(tmp_path)
    c = client(app, "10.0.0.66")
    for i in range(12):                                                           # keeps trying after the account locks
        sign_in(c, "asha", f"guess-number-{i}")
    em.flush()
    run_once(db, "w", R.load_rules(db))
    alert = db.alerts.find_one({"rule_id": "AUTH-FAIL-BURST"})
    assert alert and alert["severity"] == "high"                                   # 12 attempts: past the high level of 10
    reasons = [e["details"]["reason"] for e in events(db, event_type="auth.login.failure")]
    assert reasons == ["wrong password"] * config.PORTAL_LOGIN_MAX_FAILS + ["account locked"] * (12 - config.PORTAL_LOGIN_MAX_FAILS)


def test_wrong_passwords_lock_only_that_account_and_keep_being_reported(tmp_path, monkeypatch):
    """8 Dec 2026: before, 10 wrong passwords from a phone locked every account on that phone for 15 minutes."""
    monkeypatch.setattr(config, "PORTAL_LOGIN_MAX_FAILS", 3)
    db, api, em, app = setup(tmp_path)
    phone = client(app, "10.0.0.7")
    for _ in range(3):
        assert sign_in(phone, "asha", "wrong-guess-1").status_code == 401
    locked = sign_in(phone, "asha")                                                # even her right password waits now
    assert locked.status_code == 429 and b"This account is locked for 15 more minutes" in locked.data
    assert b"Other accounts can still sign in" in locked.data
    assert sign_in(phone, "vikram").status_code == 302                             # same phone, another account: fine
    assert db.login_attempts.count_documents({"key": "user:asha"}) == 0              # kept apart from console lockouts
    em.flush()
    reasons = [e["details"]["reason"] for e in events(db, event_type="auth.login.failure")]
    assert reasons == ["wrong password"] * 3 + ["account locked"]                  # LATERAL still sees the locked attempt


def test_one_address_trying_many_accounts_waits_but_others_do_not(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PORTAL_IP_MAX_FAILS", 4)
    db, api, em, app = setup(tmp_path)
    sprayer = client(app, "10.0.0.9")
    for name in ("asha", "vikram", "meera", "nobody-here"):                          # one guess per account: password spraying
        assert sign_in(sprayer, name, "Winter2026!").status_code == 401
    r = sign_in(sprayer, "sana")                                                   # sana's right password
    assert r.status_code == 429 and b"Too many wrong passwords from this device" in r.data
    assert sign_in(client(app, "10.0.0.10"), "sana").status_code == 302             # another device is not affected
    em.flush()
    assert events(db, event_type="auth.login.failure")[-1]["details"]["reason"] == "too many attempts from this address"


def test_the_lock_message_counts_down_and_the_lock_lifts(tmp_path, monkeypatch):
    from datetime import timedelta

    from lateral_ops import security
    monkeypatch.setattr(config, "PORTAL_LOGIN_MAX_FAILS", 2)
    db, api, em, app = setup(tmp_path)
    phone = client(app, "10.0.0.7")
    sign_in(phone, "asha", "wrong-1")
    sign_in(phone, "asha", "wrong-2")
    first = min(a["at"] for a in db.login_attempts.find({"key": "portal:user:asha"}))
    db.login_attempts.update_many({"key": "portal:user:asha"}, {"$set": {"at": first - timedelta(minutes=11)}})
    assert security.lock_state(db, "asha", "10.0.0.7", "portal:", 2, 30) == ("account", 4)
    db.login_attempts.update_many({"key": "portal:user:asha"}, {"$set": {"at": first - timedelta(minutes=16)}})
    assert sign_in(phone, "asha").status_code == 302                                # 15 minutes later: open again


def test_only_portal_administrators_open_the_people_page(tmp_path):
    db, api, em, app = setup(tmp_path)
    emp, adm = client(app), client(app, "192.168.1.41")
    sign_in(emp, "vikram")
    sign_in(adm, "sana")
    assert emp.get("/admin").status_code == 403
    page = adm.get("/admin").get_data(as_text=True)
    assert "Vikram Demo" in page and "argon2" not in page                         # never the password hashes
    assert "People" not in emp.get("/").get_data(as_text=True).split("<main>")[0]   # the link is not shown to employees
    em.flush()
    assert events(db, event_type="resource.denied")[0]["resource"] == "/admin"


def test_idle_session_ends_and_says_so(tmp_path, monkeypatch):
    db, api, em, app = setup(tmp_path)
    c = client(app)
    sign_in(c, "asha")
    clock = __import__("time").time() + (config.PORTAL_IDLE_MINUTES + 1) * 60
    monkeypatch.setattr("portal.app.time.time", lambda: clock)
    r = c.get("/documents")
    assert r.status_code == 302 and "expired=1" in r.headers["Location"]
    assert "signed out after a while without activity" in c.get(r.headers["Location"]).get_data(as_text=True)
    em.flush()
    assert events(db, event_type="session.activity")[0]["details"]["action"] == "session expired"


def test_a_disabled_person_is_signed_out_at_the_next_click(tmp_path):
    db, api, em, app = setup(tmp_path)
    c = client(app)
    sign_in(c, "asha")
    db.portal_users.update_one({"username": "asha"}, {"$set": {"disabled": True}})
    assert c.get("/").status_code == 302
    assert sign_in(c, "asha").status_code == 401


def test_headers_cookies_and_redirects_are_safe(tmp_path):
    db, api, em, app = setup(tmp_path)
    c = client(app)
    r = c.get("/login")
    assert "script-src 'none'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"
    cookies = r.headers.getlist("Set-Cookie")
    assert any(h.startswith("corvane_device=") and "HttpOnly" in h and "SameSite=Lax" in h for h in cookies)
    assert any(h.startswith("corvane_session=") and "HttpOnly" in h and "SameSite=Lax" in h for h in cookies)
    assert sign_in(c, "asha", next="//evil.example/x").headers["Location"] == "/"     # no open redirect
    c2 = client(app)
    assert sign_in(c2, "asha", next="/documents").headers["Location"] == "/documents"
    assert "<script>" not in c.get("/nowhere/<script>").get_data(as_text=True)          # the path is escaped in pages


def test_a_new_device_is_noticed_after_some_history(tmp_path):
    db, api, em, app = setup(tmp_path)
    usual = client(app)
    for _ in range(3):
        sign_in(usual, "asha")
        usual.post("/logout", data={"csrf": csrf(usual, "/")})
    sign_in(client(app), "asha")                                                  # same address, a browser never seen
    em.flush()
    run_once(db, "w", R.load_rules(db))
    a = db.alerts.find_one({"rule_id": "NEW-DEVICE"})
    assert a is not None and a["severity"] == "informational" and "device" in a["reason"]
    assert db.incidents.count_documents({}) == 0                                  # unusual is not an incident by itself


def test_intranet_events_wait_in_the_outbox_while_lateral_is_down(tmp_path):
    state = {"up": False}
    holder = {}

    def send(batch):                                   # LATERAL stopped, then running again
        if not state["up"]:
            raise ConnectionError("refused")
        return holder["api"].post("/api/v1/events/batch", headers=holder["key"], json={"events": batch})

    db, api, em, app = setup(tmp_path, send=send)
    holder.update(api=api, key=add_source(api, login(api, "admin"), "corvane-3"))
    c = client(app)
    sign_in(c, "asha")
    c.get("/documents")
    em.flush()
    assert em.status()["pending"] == 2 and db.security_events.count_documents({}) == 0
    em.emit({"source_event_id": "bad-1", "event_type": "made.up"})                 # LATERAL refuses this one
    state["up"] = True
    em.flush()
    st = em.status()
    assert [e["event_type"] for e in db.security_events.find().sort("ts", 1)] == ["auth.login.success", "resource.access"]
    assert st["pending"] == 0 and st["accepted"] == 2 and st["rejected"] == 1 and st["dead"] == 1
    assert "invalid fields" in em.box.dead_letters()[0]["reason"]


def test_the_intranet_reports_it_is_up_even_when_nobody_uses_it(tmp_path):
    db, api, em, app = setup(tmp_path)
    em.http = api                                                                # the in-process API stands in for the network
    src = add_source(api, login(api, "admin"), "corvane-2")
    em.key = src["X-Source-Key"]
    em.heartbeat()
    s = db.monitored_sources.find_one({"source_id": "corvane-2"})
    assert s["last_heartbeat"] is not None and s["collector"]["channels"] == {"intranet": "running"}


def test_the_wrong_password_that_locks_the_account_says_so(tmp_path, monkeypatch):
    """9 Dec 2026, from the laptop demo: the fifth wrong password locked the account, but the page only said "wrong"; the lock
    message appeared from the sixth attempt. The attempt that locks it now says so."""
    db, api, em, app = setup(tmp_path)
    phone = client(app, "10.0.0.8")
    for i in range(config.PORTAL_LOGIN_MAX_FAILS - 1):
        r = sign_in(phone, "asha", f"wrong-{i}")
        assert r.status_code == 401 and b"locked" not in r.data
    last = sign_in(phone, "asha", "wrong-last")
    assert last.status_code == 401 and b"this account is locked for 15 minutes" in last.data
