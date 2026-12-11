"""The 10 Dec 2026 interface changes from the redesign brief: monitoring health is reported apart from alert severity,
and the dashboard never says "no open alerts" in green while part of the monitoring is down."""
from ops_helpers import add_source, fresh, login
from test_ops_console import page, text

from app import live, live_api
from lateral_ops import rules as R
from lateral_ops.worker import beat


def m(worker=True, sources=()):
    return {"worker_alive": worker, "sources_state": list(sources)}


def src(name="intranet", online=True, stale=False, enabled=True, kind="portal"):
    return {"name": name, "kind": kind, "online": online, "stale": stale, "enabled": enabled}


def test_monitoring_state_is_about_coverage_not_alerts():
    assert live.monitor_state(None)[0] == "unknown"
    assert live.monitor_state(m(worker=False, sources=[src()]))[0] == "down"          # a stopped worker comes first
    assert live.monitor_state(m(sources=[]))[0] == "unset"
    assert live.monitor_state(m(sources=[src(enabled=False)]))[0] == "unset"          # a disabled source does not count
    assert live.monitor_state(m(sources=[src(online=False)]))[0] == "none"
    state, why = live.monitor_state(m(sources=[src(), src("win-laptop", stale=True, kind="windows")]))
    assert state == "degraded" and "win-laptop" in why
    assert live.monitor_state(m(sources=[src(), src("win-laptop", kind="windows")]))[0] == "ok"


def test_every_monitoring_state_has_words_and_a_mark_not_only_a_colour():
    for word, colour, mark in live.MONITOR.values():
        assert word and mark and colour.startswith("#")
    assert {"Under attack", "Calm"}.isdisjoint(w for w, _ in live.LEVELS.values())


def quiet_stack(monkeypatch, worker: bool):
    db, api = fresh()
    R.seed_rules(db)
    add_source(api, login(api, "admin"))
    if worker:
        beat(db, "w", 0, None)
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()
    return db, api


def test_no_alerts_with_the_worker_stopped_is_not_shown_as_all_clear(monkeypatch):
    db, api = quiet_stack(monkeypatch, worker=False)
    t = text(page(api, "dashboard", "analyst"))
    assert "Monitoring incomplete" in t and "cannot see everything" in t
    assert "No open alerts" not in t and "STALE" in t


# ---------------------------------------------------------------- sign-in first, Getting started once
import pathlib  # noqa: E402

from ops_helpers import PASSWORDS  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_getting_started_seen_is_a_checked_preference_kept_per_person():
    db, c = fresh()
    viewer = login(c, "viewer")
    assert c.get("/api/v1/me/preferences", headers=viewer).json()["data"]["onboarded"] is False
    assert c.patch("/api/v1/me/preferences", headers=viewer, json={"onboarded": "yes"}).status_code == 422
    assert c.patch("/api/v1/me/preferences", headers=viewer, json={"onboarded": True}).json()["data"]["onboarded"] is True
    assert c.get("/api/v1/me/preferences", headers=login(c, "analyst")).json()["data"]["onboarded"] is False


def sign_in(at, user):
    field = {t.label: t for t in at.text_input}
    field["Username"].input(user)
    field["Password"].input(PASSWORDS[user])
    next(b for b in at.button if b.label == "Sign in").click()
    return at.run()


def test_signed_out_people_see_only_the_sign_in_card_and_a_first_sign_in_opens_getting_started_once(monkeypatch):
    db, api = quiet_stack(monkeypatch, worker=True)
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=120).run()
    t = text(at)
    assert not at.exception and "Security monitoring and incident investigation" in t and "No account?" in t
    assert not at.sidebar.children or not any(getattr(e, "value", "") for e in at.sidebar)     # no menu before sign-in
    assert "Overview" not in t and "Alert centre" not in t                                        # nor any page behind it
    at = sign_in(at, "analyst")
    t = text(at)
    assert not at.exception and "Set-up" in t and "opens by itself only the first time" in t      # Getting started, once
    assert db.users.find_one({"username": "analyst"})["preferences"]["onboarded"] is True
    next(b for b in at.button if b.label == "Sign out").click()
    at = sign_in(at.run(), "analyst")
    assert not at.exception and "opens by itself only the first time" not in text(at)             # not the second time
    assert "Open alerts" in text(at) or "Monitoring incomplete" in text(at) or "No open alerts" in text(at)   # the dashboard


# ---------------------------------------------------------------- Getting started can be closed; the dashboard tour, once
def test_the_tour_seen_mark_is_a_checked_preference():
    db, c = fresh()
    analyst = login(c, "analyst")
    assert c.get("/api/v1/me/preferences", headers=analyst).json()["data"]["toured"] is False
    assert c.patch("/api/v1/me/preferences", headers=analyst, json={"toured": 1}).status_code == 422
    assert c.patch("/api/v1/me/preferences", headers=analyst, json={"toured": True}).json()["data"]["toured"] is True


def test_the_tour_script_is_safe_to_put_in_the_page_and_covers_every_part():
    s = live.tour_script()
    assert s.startswith("<script>") and s.endswith("</script>") and s.count("</script") == 1   # nothing can end it early
    for sel, title, text_ in live.TOUR_STEPS:
        assert sel and title and text_ and title in s
    titles = [t for _, t, _ in live.TOUR_STEPS]
    assert {"Open alerts", "Monitoring status", "The most serious open incident", "Live stream", "The menu"} <= set(titles)
    js = (ROOT / "app" / "tour.js").read_text(encoding="utf-8")
    assert "textContent = st.title" in js and "textContent = st.text" in js and "innerHTML = st." not in js   # text, never HTML
    assert "Escape" in js and "Skip tour" in js and "Back" in js


def has_tour(at) -> bool:
    """Whether this run drew the hidden frame that starts the tour."""
    def walk(n):
        kids = getattr(n, "children", None)
        for c in (kids.values() if isinstance(kids, dict) else []):
            if "tourjs" in str(getattr(c, "proto", ""))[:200] or walk(c):
                return True
        return False
    return walk(at.main)


def test_getting_started_closes_to_the_dashboard_and_the_tour_starts_only_the_first_time(monkeypatch):
    db, api = quiet_stack(monkeypatch, worker=True)
    at = sign_in(AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=120).run(), "analyst")
    assert "Set-up" in text(at) and not has_tour(at)                                        # Getting started first, no tour
    assert [b for b in at.button if b.label == "Take the dashboard tour"]
    next(b for b in at.button if b.label == "Close").click()
    at.run()
    assert not at.exception and "Set-up" not in text(at) and "Open alerts" in text(at)       # the dashboard
    assert has_tour(at)                                                                      # the tour starts
    assert db.users.find_one({"username": "analyst"})["preferences"]["toured"] is True      # and is marked seen
    at.run()
    assert not at.exception and "Open alerts" in text(at) and not has_tour(at)              # not on the next redraw


def test_the_tour_can_be_taken_again(monkeypatch):
    db, api = quiet_stack(monkeypatch, worker=True)
    db.users.update_one({"username": "analyst"}, {"$set": {"preferences.onboarded": True, "preferences.toured": True}})
    at = sign_in(AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=120).run(), "analyst")
    assert "Open alerts" in text(at) and not has_tour(at)                                   # seen before: no tour
    at.session_state["live_tour_again"] = True                                               # what the Help button sets
    at.run()
    assert has_tour(at) and "live_tour_again" not in at.session_state                       # once, then the request is used up
    at.run()
    assert not has_tour(at)
