"""The API behind the console additions of 9 Dec 2026: search, the global time range, chart-block windows and the
display preferences (layout, rows, density, time range, saved views)."""
from datetime import datetime, timedelta, timezone

from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.worker import run_once


def setup():
    db, c = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    admin = login(c, "admin")
    return db, c, admin, add_source(c, admin)


def send(c, key, events):
    r = c.post("/api/v1/events/batch", headers=key, json={"events": events})
    assert r.status_code == 200, r.text


def work(db):
    run_once(db, "test-worker", R.load_rules(db))


# ---------------------------------------------------------------- search
def test_search_finds_accounts_alerts_and_incidents_and_matches_text_literally():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=iso(minutes_ago=2)) for i in range(5)] +
         [event(9, account="a.b", event_type="resource.access", outcome="success", resource="/x")])
    work(db)
    r = c.get("/api/v1/search", params={"q": "ALI"}, headers=admin).json()["data"]
    assert r["accounts"] == ["alice"] and r["alerts"] and r["incidents"]          # case does not matter
    # a regular expression is searched as plain text: ".*" matches nothing, "a.b" matches only "a.b"
    assert c.get("/api/v1/search", params={"q": ".*"}, headers=admin).json()["data"]["accounts"] == []
    assert c.get("/api/v1/search", params={"q": "a.b"}, headers=admin).json()["data"]["accounts"] == ["a.b"]
    for odd in ("((", "[a-", "$where", "\\\\"):                                     # never a server error
        assert c.get("/api/v1/search", params={"q": odd}, headers=admin).status_code == 200
    assert c.get("/api/v1/search", params={"q": "a"}, headers=admin).status_code == 422             # two characters at least
    assert c.get("/api/v1/search", params={"q": "x" * 65}, headers=admin).status_code == 422


def test_search_only_looks_where_the_role_may_read():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=iso(minutes_ago=2)) for i in range(5)])
    work(db)
    viewer = c.get("/api/v1/search", params={"q": "alice"}, headers=login(c, "viewer")).json()["data"]
    assert set(viewer) == {"incidents", "alerts"}                    # viewers may not read events or sources
    analyst = c.get("/api/v1/search", params={"q": "portal"}, headers=login(c, "analyst")).json()["data"]
    assert analyst["sources"] and "key_hash" not in analyst["sources"][0]
    assert c.get("/api/v1/search", params={"q": "alice"}).status_code == 401


# ---------------------------------------------------------------- the global time range
def test_time_range_limits_alerts_and_incidents_by_their_latest_activity():
    db, c, admin, key = setup()
    send(c, key, [event(i, ts=iso(minutes_ago=2)) for i in range(5)])
    work(db)
    old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=5)
    db.alerts.update_many({}, {"$set": {"last_seen": old}})
    db.incidents.update_many({}, {"$set": {"last_seen": old}})
    for path in ("/api/v1/alerts", "/api/v1/incidents"):
        assert c.get(path, params={"since_minutes": 60}, headers=admin).json()["data"] == []
        assert len(c.get(path, params={"since_minutes": 360}, headers=admin).json()["data"]) == 1
        assert c.get(path, params={"since_minutes": 0}, headers=admin).status_code == 422


# ---------------------------------------------------------------- a block of the dashboard chart
def test_events_by_several_types_and_by_the_time_they_were_received():
    db, c, admin, key = setup()
    send(c, key, [event(1), event(2, event_type="auth.login.success", outcome="success"),
                  event(3, event_type="resource.access", outcome="success", resource="/a")])
    got = c.get("/api/v1/events", params={"types": "auth.login.failure,auth.login.success"}, headers=admin).json()["data"]
    assert sorted(e["event_type"] for e in got) == ["auth.login.failure", "auth.login.success"]
    assert c.get("/api/v1/events", params={"types": "auth.login.failure,nope"}, headers=admin).status_code == 422
    assert c.get("/api/v1/events", params={"types": "{\"$ne\":1}"}, headers=admin).status_code == 422

    at = datetime.fromisoformat(c.get("/api/v1/metrics", headers=admin).json()["data"]["computed_at"].replace("Z", "+00:00"))
    window = {"received_from": (at - timedelta(minutes=1)).isoformat(), "received_to": (at + timedelta(seconds=1)).isoformat()}
    assert len(c.get("/api/v1/events", params=window, headers=admin).json()["data"]) == 3
    earlier = {"received_from": (at - timedelta(minutes=10)).isoformat(), "received_to": (at - timedelta(minutes=9)).isoformat()}
    assert c.get("/api/v1/events", params=earlier, headers=admin).json()["data"] == []
    backwards = {"received_from": window["received_to"], "received_to": window["received_from"]}
    assert c.get("/api/v1/events", params=backwards, headers=admin).status_code == 422
    assert c.get("/api/v1/events", params={"received_from": "yesterday"}, headers=admin).status_code == 422


# ---------------------------------------------------------------- display preferences
def test_display_preferences_are_checked_and_kept_per_person():
    db, c, admin, key = setup()
    p = c.get("/api/v1/me/preferences", headers=admin).json()["data"]
    assert p["layout"] == "stacked" and p["panel_rows"] == 8 and p["time_range"] == 1440 and p["saved_views"] == []
    assert "paused" not in p                                        # pausing lasts one sign-in; it is never stored
    ok = {"layout": "side-50", "panel_rows": 15, "density": "compact", "time_range": 60}
    assert c.patch("/api/v1/me/preferences", json=ok, headers=admin).json()["data"] | ok == \
        c.get("/api/v1/me/preferences", headers=admin).json()["data"]
    assert c.get("/api/v1/me/preferences", headers=login(c, "analyst")).json()["data"]["layout"] == "stacked"
    for bad in ({"layout": "sideways"}, {"panel_rows": 9}, {"time_range": 61}, {"density": "tiny"}, {"paused": True},
                {"time_range": True}):
        assert c.patch("/api/v1/me/preferences", json=bad, headers=admin).status_code == 422, bad


def test_saved_views_are_validated():
    db, c, admin, key = setup()
    view = {"name": "asha, high and up", "page": "alerts", "filters": {"entity": "asha", "minsev": "high"}}
    r = c.patch("/api/v1/me/preferences", json={"saved_views": [view]}, headers=admin)
    assert r.status_code == 200 and r.json()["data"]["saved_views"] == [view]
    same_name = dict(view, name="ASHA, high and up ")
    for bad in ([view, same_name],                                            # two views with one name
                [dict(view, page="users")],                                   # only the three list pages
                [dict(view, name="")], [dict(view, name="x" * 41)],
                [dict(view, filters={"entity": "x" * 129})],                  # a filter longer than any field
                [dict(view, filters={"entity": {"$ne": ""}})],                # values are plain text, numbers or true/false
                [dict(view, filters={f"k{i}": "v" for i in range(13)})],
                [dict(view, name=f"v{i}") for i in range(21)]):
        assert c.patch("/api/v1/me/preferences", json={"saved_views": bad}, headers=admin).status_code == 422
