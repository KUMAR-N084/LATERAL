"""Priority 2 (requirements 18 to 25): intranet sessions that can be ended one by one, every API route checked against
every role, sources held to their own event types and computer, refused keys recorded, request size and rate limits,
no twin incidents or alerts when two workers race, collection switches on the Windows collector, and the health
figures (delays, refused counts, quiet streams, CPU and memory)."""
import inspect
import re

import httpx
import pytest
from ops_helpers import add_source, event, fresh, iso, login
from test_ops_portal import PW, client, csrf, setup, sign_in

from lateral_ops import cases, config, security
from lateral_ops import rules as R
from lateral_ops.api import app
from lateral_ops.worker import run_once


# ------------------------------------------------------------------ 18: intranet sessions
def test_signing_out_everywhere_else_ends_the_other_browsers_session(tmp_path):
    db, api, em, app_ = setup(tmp_path)
    laptop, phone = client(app_, "192.168.1.40"), client(app_, "192.168.1.77")
    sign_in(laptop, "asha"), sign_in(phone, "asha")
    page = laptop.get("/profile").get_data(as_text=True)
    assert page.count("<tr><td>Chrome") == 2 and "this one" in page and "Sign out everywhere else" in page
    r = laptop.post("/sessions/others/end", data={"csrf": csrf(laptop, "/profile")})
    assert r.status_code == 302 and "ended=1" in r.headers["Location"]
    assert phone.get("/documents").status_code == 302                       # the phone is signed out on its next page
    assert laptop.get("/documents").status_code == 200                      # this browser stays signed in
    em.flush()
    refused = db.security_events.find_one({"event_type": "session.activity", "details.action": "ended session refused"})
    assert refused and refused["details"]["reason"] == "signed out from another device"


def test_an_intranet_administrator_signs_someone_out_everywhere(tmp_path):
    db, api, em, app_ = setup(tmp_path)
    asha, sana = client(app_, "192.168.1.40"), client(app_, "192.168.1.41")
    sign_in(asha, "asha"), sign_in(sana, "sana")
    assert asha.post("/admin/people/sana/sessions/end", data={"csrf": csrf(asha, "/")}).status_code == 403   # not an admin
    page = sana.get("/admin").get_data(as_text=True)
    assert re.search(r"<code>asha</code>.*?Sign out", page, re.S)
    r = sana.post("/admin/people/asha/sessions/end", data={"csrf": csrf(sana, "/admin")})
    assert r.status_code == 302 and "ended=1" in r.headers["Location"]
    assert asha.get("/").status_code == 302
    row = db.portal_sessions.find_one({"username": "asha"})
    assert row["ended_by"] == "sana" and row["end_reason"] == "ended by administrator sana"


def test_signing_out_ends_the_session_record_and_an_old_cookie_does_not_work(tmp_path):
    db, api, em, app_ = setup(tmp_path)
    c = client(app_)
    sign_in(c, "asha")
    cookie = c.get_cookie("corvane_session").value
    c.post("/logout", data={"csrf": csrf(c, "/")})
    assert db.portal_sessions.find_one({"username": "asha"})["end_reason"] == "signed out"
    replay = client(app_)
    replay.set_cookie("corvane_session", cookie)                                     # someone kept a copy of the cookie
    assert replay.get("/documents").status_code == 302


def test_the_first_administrator_cannot_be_created_twice(monkeypatch, capsys):
    import scripts.create_admin as ca
    db, api = fresh()                                                        # fresh() already has an active admin
    monkeypatch.setattr(ca, "get_db", lambda: db)
    monkeypatch.setattr(ca, "init_db", lambda d: None)
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("must not ask for a username"))
    assert ca.main() == 1 and "already exists" in capsys.readouterr().out


# ------------------------------------------------------------------ 19: every route, every role
PUBLIC = {("GET", "/api/v1/health"), ("POST", "/api/v1/auth/login")}
SOURCE = {("POST", "/api/v1/events"), ("POST", "/api/v1/events/batch"), ("POST", "/api/v1/sources/heartbeat")}


def _permission(route):
    for dep in route.dependant.dependencies:
        for d in [dep, *dep.dependencies]:
            call = d.call
            if getattr(call, "__qualname__", "").startswith("require.<locals>"):
                return inspect.getclosurevars(call).nonlocals["permission"]
            if getattr(call, "__name__", "") == "current_user":
                return "signed-in"
    return None


def _flat(routes):
    for r in routes:                                 # included routers appear as wrappers in newer FastAPI versions
        inner = getattr(getattr(r, "original_router", None), "routes", None) or getattr(r, "routes", None)
        if inner and not hasattr(r, "methods"):
            yield from _flat(inner)
        else:
            yield r


def _routes():
    out = []
    for r in _flat(app.routes):
        if not getattr(r, "path", "").startswith("/api/v1"):
            continue
        for m in r.methods - {"HEAD", "OPTIONS"}:
            out.append((m, r.path, _permission(r)))
    return out


def test_every_route_refuses_anonymous_callers_and_checks_the_role_on_the_server():
    db, c = fresh()
    tokens = {role: login(c, role) for role in ("admin", "analyst", "viewer")}
    checked = 0
    for method, path, perm in _routes():
        url = re.sub(r"\{[^}]+\}", "x-none", path)
        if (method, path) in PUBLIC:
            continue
        if (method, path) in SOURCE:
            assert c.request(method, url, json={}).status_code == 401, path            # a source key is required
            continue
        assert perm, f"{method} {path} has no permission check"
        assert c.request(method, url, json={}).status_code == 401, f"anonymous reached {method} {path}"
        for role, h in tokens.items():
            code = c.request(method, url, headers=h, json={}).status_code
            if path == "/api/v1/auth/logout":                                  # that call ended the session: sign in again
                tokens[role] = login(c, role)
            allowed = perm == "signed-in" or security.can(role, perm)
            assert (code != 403) == allowed, f"{role} {method} {path} -> {code} (permission {perm})"
        checked += 1
    routes = _routes()
    assert checked == len(routes) - len(PUBLIC) - len(SOURCE) and checked >= 39      # every other route, none skipped


def test_viewers_change_nothing_and_analysts_manage_nothing():
    for method, path, perm in _routes():
        if perm and perm != "signed-in":
            if method != "GET" and not perm.endswith(":read"):
                assert not security.can("viewer", perm) or path.startswith("/api/v1/me") or path.startswith("/api/v1/notifications"), path
            if perm.endswith(":manage") or perm == "incidents:reopen":
                assert not security.can("analyst", perm), path


# ------------------------------------------------------------------ 20: sources
def _stack():
    db, c = fresh()
    R.seed_rules(db)
    admin = login(c, "admin")
    return db, c, admin, add_source(c, admin, "corvane", "portal"), add_source(c, admin, "win-a", "windows")


def test_a_source_may_only_send_its_own_kinds_of_event():
    db, c, admin, portal, windows = _stack()
    r = c.post("/api/v1/events/batch", headers=portal, json={"events": [
        event(1), event(2, event_type="process.start", host="LAPTOP-A", process="C:\\x.exe")]}).json()["data"]
    assert r["accepted"] == 1 and r["rejected"][0]["reason"] == "a portal source may not send process.start events"
    r = c.post("/api/v1/events/batch", headers=windows, json={"events": [event(3)]}).json()["data"]
    assert r["rejected"][0]["reason"] == "a windows source may not send auth.login.failure events"


def test_a_windows_source_is_tied_to_its_computer():
    db, c, admin, portal, windows = _stack()
    w = dict(event_type="windows.logon.failure")
    assert c.post("/api/v1/events/batch", headers=windows, json={"events": [event(1, host="LAPTOP-A", **w)]}).json()["data"]["accepted"] == 1
    src = db.monitored_sources.find_one({"source_id": "win-a"})
    assert src["host"] == "LAPTOP-A" and src["host_pinned_at"] and db.audit_logs.find_one({"action": "source.host_pinned"})
    r = c.post("/api/v1/events/batch", headers=windows, json={"events": [event(2, host="LAPTOP-B", **w),
                                                                         event(3, host="laptop-a.home", **w)]}).json()["data"]
    assert r["accepted"] == 1 and "different computer" in r["rejected"][0]["reason"]
    assert c.post("/api/v1/sources/heartbeat", headers=windows, json={"host": "LAPTOP-B"}).status_code == 403
    assert c.post("/api/v1/sources/heartbeat", headers=windows, json={"host": "LAPTOP-A"}).status_code == 200


def test_refused_keys_are_counted_and_audited_without_flooding():
    db, c, admin, portal, windows = _stack()
    for _ in range(5):
        assert c.post("/api/v1/events/batch", headers={"X-Source-Key": "guess-" + "z" * 30}, json={"events": [event(1)]}).status_code == 401
    assert c.post("/api/v1/sources/corvane", headers=admin, json={"enabled": False}).status_code in (404, 405)
    c.patch("/api/v1/sources/corvane", headers=admin, json={"enabled": False})
    assert c.post("/api/v1/events/batch", headers=portal, json={"events": [event(2)]}).status_code == 403
    rows = list(db.source_auth_failures.find())
    assert sum(r["count"] for r in rows) == 6 and all(len(r["key_fingerprint"]) == 12 for r in rows)
    audited = list(db.audit_logs.find({"action": "source.refused"}))
    assert len(audited) == 1 and "guess" not in str(audited) and audited[0]["details"]["reason"] == "unknown key"
    m = c.get("/api/v1/metrics", headers=admin).json()["data"]
    assert m["refused_source_keys_24h"] == 6


# ------------------------------------------------------------------ 21: API limits and injection
def test_a_request_body_over_the_limit_is_refused_before_it_is_read(monkeypatch):
    db, c, admin, portal, windows = _stack()
    big = b'{"events": [' + b",".join([b'{"x": "' + b"a" * 1000 + b'"}'] * (config.MAX_BODY_BYTES // 1000 + 10)) + b"]}"
    r = c.post("/api/v1/events/batch", headers={**portal, "content-type": "application/json"}, content=big)
    assert r.status_code == 413 and r.json()["error"]["code"] == "too_large"

    def chunks():                                                            # no Content-Length: counted as it arrives
        for _ in range(config.MAX_BODY_BYTES // 65536 + 5):
            yield b"a" * 65536
    r = c.post("/api/v1/auth/login", headers={"content-type": "application/json"}, content=chunks())
    assert r.status_code == 413
    assert c.post("/api/v1/auth/login", json={"username": "x", "password": "y"}).status_code == 401   # normal size still works


def test_one_address_is_rate_limited_but_sources_have_their_own_limit(monkeypatch):
    db, c, admin, portal, windows = _stack()
    from lateral_ops.api import _ip_window
    monkeypatch.setattr(config, "API_PER_IP_PER_MINUTE", 5)
    _ip_window.clear()
    codes = [c.get("/api/v1/auth/me", headers=admin).status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[5:] == [429, 429]
    assert c.post("/api/v1/events/batch", headers=portal, json={"events": [event(9)]}).status_code == 200


def test_query_operators_cannot_be_smuggled_in():
    db, c, admin, portal, windows = _stack()
    assert c.post("/api/v1/auth/login", json={"username": {"$ne": ""}, "password": "x"}).status_code == 422
    assert c.post("/api/v1/auth/login", json={"username": "admin", "password": {"$gt": ""}}).status_code == 422
    r = c.get("/api/v1/events", headers=admin, params={"account": '{"$ne": null}'})
    assert r.status_code == 200 and r.json()["meta"]["total"] == 0        # read as a plain name, matching nothing
    assert c.patch("/api/v1/settings", headers=admin, json={"important_accounts": ["$where"]}).status_code == 422


def test_errors_never_echo_what_was_sent():
    db, c, admin, portal, windows = _stack()
    r = c.post("/api/v1/users", headers=admin, json={"username": "x", "password": "Secret-Value-123", "role": "boss"})
    assert r.status_code == 422 and "Secret-Value-123" not in r.text


# ------------------------------------------------------------------ 22: no twins when two workers race
def test_a_second_worker_joins_the_incident_the_first_one_just_opened(monkeypatch):
    db, c, admin, portal, windows = _stack()
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    c.post("/api/v1/events/batch", headers=portal, json={"events": [event(i, ts=iso(minutes_ago=5 - i * 0.2)) for i in range(6)]})
    run_once(db, "w1", R.load_rules(db))
    first = db.incidents.find_one()
    assert first["open_key"] == first["correlation_key"]
    real = cases._find_open
    monkeypatch.setattr(cases, "_find_open", lambda *a: None)              # as if the other worker's insert was not visible yet
    alert = db.alerts.find_one()
    db.alerts.update_one({"_id": alert["_id"]}, {"$set": {"incident_id": None}})
    joined = cases.attach_to_incident(db, db.alerts.find_one({"_id": alert["_id"]}))
    monkeypatch.setattr(cases, "_find_open", real)
    assert joined["incident_id"] == first["incident_id"] and db.incidents.count_documents({}) == 1


def test_a_second_worker_extends_the_alert_the_first_one_just_made(monkeypatch):
    db, c, admin, portal, windows = _stack()
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    c.post("/api/v1/events/batch", headers=portal, json={"events": [event(i, ts=iso(minutes_ago=5 - i * 0.2)) for i in range(6)]})
    run_once(db, "w1", R.load_rules(db))
    (a,) = list(db.alerts.find())
    hidden = db.alerts.find

    def blind(q, *args, **kw):                                              # the first lookup misses the fresh alert
        monkeypatch.setattr(db.alerts, "find", hidden)
        return hidden({"_id": None})
    monkeypatch.setattr(db.alerts, "find", blind)
    ev = db.security_events.find_one({"source_event_id": "ev-5"})
    hit = {"rule": db.detection_rules.find_one({"rule_id": "AUTH-FAIL-BURST"}), "severity": "medium",
           "evidence": [{"event_id": ev["event_id"], "ts": ev["ts"]}, {"event_id": "extra", "ts": ev["ts"]}],
           "reason": "again", "entity_field": "account", "entity": "alice", "extra": {}}
    out = cases.record_alert(db, hit, ev)
    assert out["alert_id"] == a["alert_id"] and db.alerts.count_documents({}) == 1 and "extra" in db.alerts.find_one()["event_ids"]


def test_decided_incidents_give_up_their_place_and_old_data_gets_keys():
    db, c, admin, portal, windows = _stack()
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    c.post("/api/v1/events/batch", headers=portal, json={"events": [event(i, ts=iso(minutes_ago=5 - i * 0.2)) for i in range(6)]})
    run_once(db, "w1", R.load_rules(db))
    inc = db.incidents.find_one()
    c.patch(f"/api/v1/incidents/{inc['incident_id']}", headers=login(c, "analyst"), json={"status": "dismissed", "decision": "her typo"})
    assert "open_key" not in db.incidents.find_one() and "active_key" not in db.alerts.find_one()
    c.post(f"/api/v1/incidents/{inc['incident_id']}/reopen", headers=admin, json={"reason": "she now says it was not her"})
    assert db.incidents.find_one()["open_key"] and db.alerts.find_one()["active_key"]
    db.incidents.update_many({}, {"$unset": {"open_key": ""}})
    db.alerts.update_many({}, {"$unset": {"active_key": ""}})
    assert cases.backfill_open_keys(db) == 2


# ------------------------------------------------------------------ 23: what the collector reads
def test_switched_off_kinds_never_leave_the_computer(monkeypatch):
    from collector.agent import collection_settings, restrict
    dns = {"event_type": "dns.query", "dest": "example.org", "details": {}}
    proc = {"event_type": "process.start", "process": "C:\\x.exe", "details": {"command_line": "x.exe --token [redacted]"}}
    assert restrict(dns, collection_settings()) == dns
    monkeypatch.setattr(config, "COLLECT_DNS", False)
    monkeypatch.setattr(config, "COLLECT_COMMAND_LINES", False)
    s = collection_settings()
    assert restrict(dns, s) is None
    assert restrict(proc, s)["details"]["command_line"] == "[not collected]" and proc["details"]["command_line"].startswith("x.exe")


# ------------------------------------------------------------------ 25: health figures
def test_metrics_show_delays_refusals_quiet_streams_and_resources():
    from lateral_ops.worker import beat
    db, c, admin, portal, windows = _stack()
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    c.post("/api/v1/events/batch", headers=portal, json={"events": [event(i, ts=iso(minutes_ago=5 - i * 0.2)) for i in range(6)]
                                                                 + [{"source_event_id": "bad"}]})
    run_once(db, "w1", R.load_rules(db))
    beat(db, "w1", 7, db.security_events.find_one()["received_at"])
    c.post("/api/v1/sources/heartbeat", headers=windows, json={"host": "LAPTOP-A"})     # connected, but no events at all
    m = c.get("/api/v1/metrics", headers=admin).json()["data"]
    assert m["processing_latency"]["count"] == 6 and m["warning_latency"]["count"] >= 1
    assert m["events_rejected_total"] == 1
    assert {s["name"]: s["stale"] for s in m["sources_state"]} == {"corvane": False, "win-a": True}
    assert set(m["worker_resources"]) == {"cpu_percent", "memory_mb", "system_cpu_percent", "system_memory_percent"}
    assert m["worker_resources"]["memory_mb"] > 0
    h = c.get("/api/v1/health/details", headers=admin).json()["data"]
    assert h["api_resources"]["memory_mb"] > 0 and h["queue"] == {"pending": 0, "processing": 0, "failed": 0}
    assert h["stale_sources"] == ["win-a"]
    assert httpx                                                             # the client library the senders use is installed


def test_a_source_over_its_limit_is_told_how_long_to_wait(monkeypatch):
    """9 Dec 2026: LATERAL's 429 now carries Retry-After, which the senders honour (see test_ops_sender.py)."""
    db, c, admin, portal, windows = _stack()
    from lateral_ops import api
    monkeypatch.setattr(api, "INGEST_PER_MINUTE", 1)
    api._ingest_window.clear()
    codes = [c.post("/api/v1/events/batch", headers=portal, json={"events": [event(i)]}) for i in (31, 32)]
    assert codes[-1].status_code == 429 and codes[-1].headers.get("Retry-After") == "60"
