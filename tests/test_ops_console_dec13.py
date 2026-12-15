"""The 13 Dec 2026 console additions: the incident's Attack path tab, the Live attack paths page, the behaviour model on the
Detection rules page, the model's view in an alert, and the setting that lets the model learn from this network."""
import pytest
from ops_helpers import fresh, login, add_source
from test_ops_console import page, text
from test_ops_paths import scenario

from app import live, live_api
from lateral_ops import behaviour, config, rules as R, worker


@pytest.fixture
def stack(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RUN_DIR", tmp_path / "run")
    db, api = fresh()
    key = add_source(api, login(api, "admin"), "replay-1", "replay")
    assert api.post("/api/v1/events/batch", headers=key, json={"events": scenario()}).status_code in (200, 202, 207)
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    rules = R.load_rules(db)
    while worker.run_once(db, "w", rules, limit=1000):
        pass
    while db.behaviour_dirty.count_documents({}):
        behaviour.score_dirty(db, rules, worker._store)
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()
    return db, api


def test_incident_shows_its_attack_path(stack):
    db, api = stack
    inc = db.incidents.find_one({"entity": "alice"})
    at = page(api, "incidents_page", "analyst")
    at.session_state["live_incident"] = inc["incident_id"]
    at.run()
    assert not at.exception
    tabs = [t.label for t in at.tabs]
    assert any(lbl.startswith("Attack path (") for lbl in tabs)
    t = text(at)
    assert "Joined attack path PATH-" in t and "never signed in to from there before" in t


def test_live_attack_paths_page_lists_and_opens_a_path(stack):
    db, api = stack
    at = page(api, "paths_page", "analyst")
    at.radio(key="paths_origin").set_value("historical").run()
    assert not at.exception
    t = text(at)
    assert "Attack path through C5" in t and "Why these incidents are joined" in t
    assert "does not prove" in t


def test_rules_page_describes_the_behaviour_model(stack):
    db, api = stack
    at = page(api, "rules_page", "analyst")
    assert not at.exception
    t = text(at)
    assert "Behaviour model (AI)" in t and "no attack labels" in t and "27 behaviour features" in t
    assert "rarer than 1 in 3,000" in t


def test_only_an_administrator_turns_on_local_learning(stack):
    db, api = stack
    at = page(api, "settings_page", "admin")
    assert not at.exception
    tog = next(t for t in at.toggle if t.label.startswith("Let the behaviour model learn"))
    assert tog.value is False
    tog.set_value(True).run()
    assert behaviour.learn_locally(db) is True
    at2 = page(api, "settings_page", "viewer")
    assert not any(t.label.startswith("Let the behaviour model learn") for t in at2.toggle)
    assert "learns from this network: **yes**" in " ".join(str(m.value) for m in at2.markdown)


def test_a_model_alert_shows_what_the_model_saw(stack, monkeypatch):
    db, api = stack
    from test_ops_behaviour import normal_history, unusual_hour
    key = add_source(api, login(api, "admin"), "replay-2", "replay")
    evs = normal_history(account="carol") + unusual_hour(account="carol")
    for i in range(0, len(evs), 500):
        assert api.post("/api/v1/events/batch", headers=key, json={"events": evs[i:i + 500]}).status_code in (200, 202, 207)
    rules = R.load_rules(db)
    while worker.run_once(db, "w", rules, limit=1000):
        pass
    while db.behaviour_dirty.count_documents({}):
        behaviour.score_dirty(db, rules, worker._store)
    a = db.alerts.find_one({"rule_id": "AI-BEHAVIOUR", "entity": "carol"})
    assert a
    at = page(api, "alerts_page", "analyst")
    at.session_state["sel_alerts"] = a["alert_id"]
    at.run()
    assert not at.exception
    t = text(at)
    assert "behaviour model (AI) detection" in t and "What the behaviour model saw" in t and "not that it was an attack" in t
