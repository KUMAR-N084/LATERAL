"""Operational edition, day 3: the live pages of the console, driven by Streamlit's own test runner against the real API
(in-process, in-memory database). Covers sign-in, roles, an analyst action, a one-time key, and the service being down."""
import pathlib

import httpx
import pytest
from ops_helpers import PASSWORDS, add_source, event, fresh, iso, login
from streamlit.testing.v1 import AppTest

from app import live, live_api
from lateral_ops import rules as R
from lateral_ops.worker import run_once

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = '''
import html
from types import SimpleNamespace
import streamlit as st
from app import live
live.ui = SimpleNamespace(head=lambda section, title, sub="": st.markdown(f"## {title}"),
                          kpis=lambda items: st.markdown(" | ".join(f"{i['label']}: {i['value']}" for i in items)),
                          label=lambda t, extra="": st.caption(t), table=lambda df, **k: st.dataframe(df), note=lambda t: st.caption(t),
                          tip=lambda t: "", E=html.escape, C={"blue": "#5B8BD0", "panel": "#111A28"}, filter_bar=lambda key: st.container(), chart_cfg=lambda c: c)
main = st.Page(getattr(live, st.session_state["_page"]), title="main", url_path="main", default=True)
live.pages = {k: st.Page(lambda: None, title=k, url_path=k) for k in ("alerts", "incidents", "notes", "events", "sources", "rules", "users", "health")}
st.navigation([main, *live.pages.values()], position="hidden").run()
'''


@pytest.fixture
def stack(monkeypatch):
    """The API with one live intranet source, an attack on 'alice' already detected, and the console pointed at it."""
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    key = add_source(api, login(api, "admin"))
    evs = [event(i, ts=iso(minutes_ago=4)) for i in range(6)] + [event(9, event_type="auth.login.success", outcome="success", ts=iso(minutes_ago=3))]
    assert api.post("/api/v1/events/batch", headers=key, json={"events": evs}).status_code == 200
    run_once(db, "w", R.load_rules(db))
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()
    return db, api


def text(at) -> str:
    return " ".join(str(getattr(e, "value", "")) for kind in ("markdown", "caption", "info", "error", "warning", "success")
                    for e in getattr(at, kind))


def page(api, name: str, role: str | None) -> AppTest:
    at = AppTest.from_string(HARNESS, default_timeout=60)
    at.session_state["_page"] = name
    if role:
        token = login(api, role)["Authorization"].split()[1]
        me = api.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["data"]
        at.session_state["live_auth"] = {"token": token, "user": me}
    return at.run()


def test_console_asks_for_a_sign_in_then_shows_the_live_dashboard(stack):
    db, api = stack
    db.users.update_one({"username": "analyst"}, {"$set": {"preferences.onboarded": True}})   # Getting started already seen
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=120).run()
    assert not at.exception and "Security monitoring and incident investigation" in text(at)
    field = {t.label: t for t in at.text_input}
    field["Username"].input("analyst")
    field["Password"].input("not-the-password")
    next(b for b in at.button if b.label == "Sign in").click()
    at.run()
    assert "wrong" in text(at).lower() and "live_auth" not in at.session_state
    field = {t.label: t for t in at.text_input}
    field["Username"].input("analyst")
    field["Password"].input(PASSWORDS["analyst"])
    next(b for b in at.button if b.label == "Sign in").click()
    at.run()
    t = text(at)
    assert not at.exception and at.session_state["live_auth"]["user"]["role"] == "analyst"
    assert "Needs attention" in t and "1 high or critical alert open" in t                   # the open-alerts band
    assert "Repeated failed sign-ins" in t and "Sign-in succeeded after repeated failures" in t   # the attack chain, in order
    assert t.index("Repeated failed sign-ins") < t.index("Sign-in succeeded after repeated failures")
    assert "At risk now" in t and "alice" in t and "Live stream" in t
    next(b for b in at.button if b.label == "Sign out").click()
    at.run()
    assert "live_auth" not in at.session_state and "Security monitoring and incident investigation" in text(at)


def test_a_viewer_can_look_but_not_change(stack):
    db, api = stack
    assert "cannot open this page" in text(page(api, "users_page", "viewer"))
    inc = page(api, "incidents_page", "viewer")
    assert "Several related activities: alice" in text(inc)
    assert not [b for b in inc.button if b.label in ("Save changes", "Add note")]
    alerts = page(api, "alerts_page", "viewer")
    assert not [b for b in alerts.button if b.label == "Acknowledge"]


def test_an_analyst_acknowledges_an_alert_from_the_console(stack):
    db, api = stack
    at = page(api, "alerts_page", "analyst")
    next(b for b in at.button if b.label == "Acknowledge").click()     # the first row is shown by default
    at.run()
    assert db.alerts.count_documents({"status": "acknowledged", "acked_by": "analyst"}) == 1
    assert "acknowledged" in text(at)


def test_a_new_source_key_is_shown_once(stack):
    db, api = stack
    at = page(api, "sources_page", "admin")
    {t.label: t for t in at.text_input}["Source id"].input("win-lab-1")
    {t.label: t for t in at.text_input}["Name"].input("Lab PC collector")
    at.selectbox[0].select("windows")
    next(b for b in at.button if b.label == "Create and show the key").click()
    at.run()
    assert len(at.code) == 1 and len(at.code[0].value) >= 40 and db.monitored_sources.count_documents({"source_id": "win-lab-1"}) == 1
    at.run()
    assert len(at.code) == 0                                                          # gone at the next refresh


def test_the_sources_page_shows_what_was_stored_refused_and_still_waiting(stack):
    db, api = stack
    key = add_source(api, login(api, "admin"), "win-lab-2")
    api.post("/api/v1/events/batch", headers=key, json={"events": [event(40), {"source_event_id": "x-1", "event_type": "made.up"}]})
    api.post("/api/v1/sources/heartbeat", headers=key, json={"pending": 3, "rejected_total": 1, "last_error": "LATERAL not reachable",
                                                               "last_success": iso(minutes_ago=2), "channels": {"Security": "reading"}})
    at = page(api, "sources_page", "admin")
    row = at.dataframe[1].value.set_index("Source").loc["win-lab-2"]                # the delivery table
    assert (row["Stored"], row["Refused"], row["Waiting at source"]) == (1, 1, "3")
    assert row["Source says"] == "LATERAL not reachable · Security: reading" and row["Last delivery"] != "–"


def test_the_console_says_plainly_when_the_live_service_is_down(monkeypatch):
    monkeypatch.setattr(live_api, "client", httpx.Client(base_url="http://127.0.0.1:9", timeout=0.5))
    live.service_up.clear()
    at = page(None, "dashboard", None)
    assert "The live service is not running" in text(at) and not at.exception


def test_settings_page_saves_each_persons_preferences_and_guards_system_settings(stack):
    db, api = stack
    at = page(api, "settings_page", "viewer")
    assert not at.exception and "an administrator sets this" in text(at)
    assert not [s for s in at.selectbox if s.label == "Notify everyone from severity"]          # viewers cannot change it
    next(t for t in at.toggle if t.label == "Play a sound for new alerts").set_value(True)
    at.select_slider[0].set_value(30)
    next(b for b in at.button if b.label == "Save my preferences").click()
    at.run()
    saved = db.users.find_one({"username": "viewer"})["preferences"]
    assert saved == {"sound": True, "refresh_seconds": 30} and at.session_state["live_prefs"]["sound"] is True
    assert "Your preferences are saved." in text(at)
    admin = page(api, "settings_page", "admin")
    box = next(s for s in admin.selectbox if s.label == "Notify everyone from severity")
    box.select("high")
    admin.run()
    assert db.system_settings.find_one({"key": "notify_min_severity"})["value"] == "high"


def test_every_alert_sound_is_a_new_sound():
    """8 Dec 2026: Streamlit plays an autoplaying sound only the first time it sees it, and every beep was the same
    sound, so only the first alert of a session (or the Settings test button) made a sound."""
    from streamlit.testing.v1 import AppTest

    def two_beeps():
        from app import live
        live._play_beep()
        live._play_beep()
    at = AppTest.from_function(two_beeps, default_timeout=30)
    at.run()
    sounds = [e.proto for e in at.get("audio")]
    assert len(sounds) == 2 and all(p.autoplay for p in sounds) and sounds[0].id != sounds[1].id
