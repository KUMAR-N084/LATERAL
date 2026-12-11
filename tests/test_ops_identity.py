"""Requirement 9: intranet and Windows activity of one person go into one incident only through verified links (an
account, a registered computer or intranet browser), each join shows its basis, confidence and evidence, and nothing
is joined on a shared IP address, a coincidence in time, or across live, test and historical data."""
import pytest
from ops_helpers import add_source, event, fresh, iso, login

from lateral_ops import rules as R
from lateral_ops.worker import run_once


@pytest.fixture
def stack():
    db, api = fresh()
    R.seed_rules(db)
    db.detection_rules.update_one({"rule_id": "OFF-HOURS"}, {"$set": {"enabled": False}})
    admin = login(api, "admin")
    keys = {"portal": add_source(api, admin, "corvane", "portal"), "windows": add_source(api, admin, "win-a", "windows"),
            "test": add_source(api, admin, "fixture", "test")}
    return db, api, admin, keys


def send(db, api, key, events):
    r = api.post("/api/v1/events/batch", headers=key, json={"events": events})
    assert r.status_code == 200 and all(x["status"] == "accepted" for x in r.json()["data"]["results"]), r.json()
    run_once(db, "w", R.load_rules(db))


def portal_guessing(start=0, minutes_ago=20, account="asha", src_ip="192.168.1.50"):
    return [event(start + i, account=account, src_ip=src_ip, ts=iso(minutes_ago=minutes_ago - i * 0.1)) for i in range(6)]


def windows_failures(start=100, minutes_ago=10, account="asha.rao", host="LAPTOP-A", src_ip="192.168.1.50"):
    return [event(start + i, event_type="windows.logon.failure", account=account, host=host, src_ip=src_ip,
                  ts=iso(minutes_ago=minutes_ago - i * 0.1)) for i in range(6)]


def make_asha(api, admin, windows_account="asha.rao", computer=None, browser=None):
    ident = api.post("/api/v1/identities", headers=admin, json={"name": "Asha Rao"}).json()["data"]["identity_id"]
    for src, acc in (("live-portal", "asha"), ("live-windows", windows_account)):
        if acc:
            assert api.post(f"/api/v1/identities/{ident}/accounts", headers=admin,
                            json={"source": src, "account": acc, "evidence": "IT asset register, checked with Asha"}).status_code == 201
    for kind, value in (("computer", computer), ("browser", browser)):
        if value:
            assert api.post(f"/api/v1/identities/{ident}/devices", headers=admin,
                            json={"kind": kind, "value": value, "evidence": "issued to Asha by IT"}).status_code == 201
    return ident


def test_without_a_verified_link_the_sources_stay_apart_even_on_one_ip_address(stack):
    db, api, admin, keys = stack
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())                # same IP address, minutes apart: still not joined
    incs = list(db.incidents.find())
    assert len(incs) == 2 and {i["entity_type"] for i in incs} == {"account"}
    assert all(not i["cross_source"] and i["links"][0]["basis"] == "same account" for i in incs)


def test_a_verified_identity_joins_intranet_and_windows_activity_with_its_evidence(stack):
    db, api, admin, keys = stack
    ident = make_asha(api, admin)
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())
    incs = list(db.incidents.find())
    assert len(incs) == 1
    inc = incs[0]
    assert inc["entity_type"] == "identity" and inc["entity"] == ident and inc["identity_name"] == "Asha Rao"
    assert inc["sources"] == ["live-portal", "live-windows"] and inc["cross_source"] and inc["correlation_key"] == f"identity|{ident}|live"
    assert [(link["source"], link["basis"], link["confidence"]) for link in inc["links"]] == [
        ("live-portal", "verified account", "high"), ("live-windows", "verified account", "high")]
    assert "Windows account 'asha.rao' belongs to Asha Rao: IT asset register" in inc["links"][1]["evidence"]
    bundle = api.get(f"/api/v1/incidents/{inc['incident_id']}", headers=login(api, "analyst")).json()["data"]
    assert {e["evidence"] for e in bundle["timeline"]} == {"direct"} and len(bundle["incident"]["links"]) == 2


def test_a_registered_computer_joins_with_medium_confidence_and_says_why(stack):
    db, api, admin, keys = stack
    make_asha(api, admin, windows_account=None, computer="laptop-a")
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], [event(200, event_type="process.start", account="helpdesk", host="LAPTOP-A",
                                          process="C:\\Windows\\System32\\certutil.exe", ts=iso(minutes_ago=5))])
    inc = db.incidents.find_one()
    assert db.incidents.count_documents({}) == 1 and inc["cross_source"]
    win = inc["links"][1]
    assert (win["basis"], win["confidence"]) == ("registered computer", "medium")
    assert "account 'helpdesk', which is not one of theirs" in win["evidence"] and "someone else may have used it" in win["evidence"]
    bundle = api.get(f"/api/v1/incidents/{inc['incident_id']}", headers=admin).json()["data"]
    assert [e["evidence"] for e in bundle["timeline"]][-1] == "device-level"


def test_a_registered_intranet_browser_is_evidence_too(stack):
    db, api, admin, keys = stack
    ident = make_asha(api, admin, windows_account=None, browser="0123456789abcdef")
    db.identities.update_one({"identity_id": ident}, {"$set": {"accounts": []}})                    # no verified accounts at all
    evs = [{**e, "details": {"device": "0123456789abcdef"}} for e in portal_guessing(account="a.rao")]
    send(db, api, keys["portal"], evs)
    inc = db.incidents.find_one()
    assert inc["entity_type"] == "identity" and inc["links"][0]["basis"] == "registered intranet browser"


def test_alerts_far_apart_in_event_time_are_not_joined_even_for_one_person(stack):
    db, api, admin, keys = stack
    make_asha(api, admin)
    send(db, api, keys["windows"], windows_failures(minutes_ago=10))
    send(db, api, keys["portal"], portal_guessing(minutes_ago=200))   # arrives now, happened over three hours earlier
    assert db.incidents.count_documents({}) == 2


def test_test_data_is_never_joined_to_a_live_person(stack):
    db, api, admin, keys = stack
    make_asha(api, admin)
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["test"], portal_guessing(start=300))          # same account name, test fixture source
    keys_seen = sorted(i["correlation_key"] for i in db.incidents.find())
    assert len(keys_seen) == 2 and keys_seen[1].startswith("identity|") and keys_seen[0] == "account|asha|test-fixture"


def test_identity_links_are_admin_only_audited_and_never_claimed_twice(stack):
    db, api, admin, keys = stack
    analyst, viewer = login(api, "analyst"), login(api, "viewer")
    assert api.post("/api/v1/identities", headers=analyst, json={"name": "Ravi"}).status_code == 403
    assert api.get("/api/v1/identities", headers=viewer).status_code == 403
    ident = make_asha(api, admin)
    other = api.post("/api/v1/identities", headers=admin, json={"name": "Vikram Shah"}).json()["data"]["identity_id"]
    r = api.post(f"/api/v1/identities/{other}/accounts", headers=admin,
                 json={"source": "live-portal", "account": "ASHA", "evidence": "a mistake"})
    assert r.status_code == 409 and "already belongs to Asha Rao" in r.json()["error"]["message"]
    bad = api.post(f"/api/v1/identities/{ident}/devices", headers=admin, json={"kind": "browser", "value": "laptop", "evidence": "guess"})
    assert bad.status_code == 422 and "Profile page" in bad.json()["error"]["message"]
    assert api.post(f"/api/v1/identities/{ident}/accounts", headers=admin,
                    json={"source": "live-portal", "account": "x", "evidence": ""}).status_code == 422   # evidence required
    assert len(api.get("/api/v1/identities", headers=analyst).json()["data"]) == 2
    actions = [a["action"] for a in db.audit_logs.find({"action": {"$regex": "^identity"}})]
    assert actions.count("identity.create") == 2 and actions.count("identity.link_account") == 2


def test_removing_a_link_keeps_it_on_record_and_stops_new_joins(stack):
    db, api, admin, keys = stack
    ident = make_asha(api, admin)
    send(db, api, keys["portal"], portal_guessing())
    r = api.post(f"/api/v1/identities/{ident}/unlink?kind=account&source=live-windows&value=asha.rao", headers=admin,
                 json={"reason": "account given to a new employee"})
    assert r.status_code == 200
    link = db.identities.find_one({"identity_id": ident})["accounts"][1]
    assert link["active"] is False and link["removed_reason"] == "account given to a new employee"
    send(db, api, keys["windows"], windows_failures())
    assert db.incidents.count_documents({}) == 2                       # the Windows account is no longer hers
    assert db.incidents.find_one({"entity_type": "identity"})["links"][0]["basis"] == "verified account"   # history kept


def _console(monkeypatch, api):
    from app import live, live_api
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()


def test_the_console_lists_people_and_shows_why_alerts_are_together(stack, monkeypatch):
    from test_ops_console import page, text
    db, api, admin, keys = stack
    make_asha(api, admin, computer="laptop-a")
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())
    _console(monkeypatch, api)
    at = page(api, "people_page", "admin")
    people = at.dataframe[0].value
    assert list(people["Kind"]) == ["intranet account", "Windows account", "computer"]
    assert set(people["State"]) == {"active"} and "Add person" in [b.label for b in at.button]
    ro = page(api, "people_page", "analyst")
    assert "Only administrators can add or remove links." in text(ro) and "Add person" not in [b.label for b in ro.button]
    assert "cannot open this page" in text(page(api, "people_page", "viewer"))
    inc = page(api, "incidents_page", "analyst")
    why = next(d.value for d in inc.dataframe if "Joined because" in d.value.columns)
    assert list(why["Joined because"]) == ["verified account", "verified account"] and list(why["Source"]) == ["intranet", "Windows"]
    assert "Windows account &#x27;asha.rao&#x27; belongs to Asha Rao: IT asset register" in text(inc)        # the evidence, in full
    assert "Person</span>Asha Rao (ID-0001)" in text(inc) and "intranet + Windows" in text(inc)


def test_the_incident_report_says_why_its_alerts_are_together(stack):
    import io
    PdfReader = pytest.importorskip("pypdf", reason="pypdf reads the PDF's text; not part of LATERAL's requirements").PdfReader
    db, api, admin, keys = stack
    make_asha(api, admin)
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())
    inc = db.incidents.find_one()
    pdf = api.get(f"/api/v1/incidents/{inc['incident_id']}/report.pdf", headers=admin)
    words = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.content)).pages)
    words = " ".join(words.split())
    assert "Why these alerts are together" in words and "Asha Rao (ID-0001)" in words
    assert "verified account" in words and "live-portal, live-windows" in words
