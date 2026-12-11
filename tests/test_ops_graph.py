"""Requirement 17: an incident's relationship graph. Every edge says whether events show it (direct) or a verified link
implies it (inferred), separates successful from failed attempts, carries a confidence and a reason, and the graph is
always presented as a candidate picture, never as proof that anyone moved between computers."""
import pytest
from ops_helpers import iso, login
from test_ops_identity import make_asha, portal_guessing, send, stack, windows_failures  # noqa: F401  (fixture)



def edge(g, frm, rel, to):
    label = {n["id"]: n["label"] for n in g["nodes"]}
    found = [e for e in g["edges"] if label[e["from"]] == frm and e["relation"] == rel and label[e["to"]] == to]
    return found[0] if found else None


def graph(api, inc_id, role="analyst"):
    r = api.get(f"/api/v1/incidents/{inc_id}/graph", headers=login(api, role))
    assert r.status_code == 200, r.text
    return r.json()["data"]


def test_failed_and_successful_sign_ins_are_separate_direct_edges(stack):
    db, api, admin, keys = stack
    send(db, api, keys["portal"], portal_guessing() + [{"source_event_id": "ok-1", "event_type": "auth.login.success", "outcome": "success",
                                                         "account": "asha", "src_ip": "192.168.1.50", "ts": iso(minutes_ago=19),
                                                         "details": {"device": "a1b2c3d4e5f60718"}}])
    inc = db.incidents.find_one()
    g = graph(api, inc["incident_id"])
    fail = edge(g, "192.168.1.50", "failed sign-in from", "asha")
    ok = edge(g, "192.168.1.50", "signed in from", "asha")
    assert fail["outcome"] == "failure" and fail["count"] == 6 and fail["basis"] == "direct" and fail["confidence"] == "high"
    assert ok["outcome"] == "success" and ok["count"] == 1 and len(fail["event_ids"]) == 6
    assert fail["why"].startswith("Direct: 192.168.1.50 failed sign-in from asha: 6 recorded event(s) (auth.login.failure)")
    assert edge(g, "a1b2c3d4e5f60718", "signed in using", "asha")["outcome"] == "success"
    assert g["kinds"] == ["address", "browser", "account"] and g["counts"]["failure"] == 1
    assert "does not show that anyone moved from one computer to another" in g["notes"][0]


def test_a_persons_incident_shows_verified_links_as_inferred_edges(stack):
    db, api, admin, keys = stack
    make_asha(api, admin, computer="LAPTOP-A")
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())
    inc = db.incidents.find_one()
    g = graph(api, inc["incident_id"])
    person = "Asha Rao (" + inc["entity"] + ")"
    has = [edge(g, person, "has account", a) for a in ("asha", "asha.rao")]
    assert all(e and e["basis"] == "inferred" and e["confidence"] == "high" and "IT asset register" in e["why"] for e in has)
    uses = edge(g, person, "uses", "LAPTOP-A")
    assert uses["basis"] == "inferred" and uses["confidence"] == "medium" and "someone else may also use it" in uses["why"]
    assert edge(g, "asha.rao", "failed sign-in to", "LAPTOP-A")["basis"] == "direct"
    assert g["kinds"][0] == "person" and g["counts"]["inferred"] == 3


def test_programs_connections_and_a_shared_computer(stack):
    db, api, admin, keys = stack
    w = keys["windows"]
    evs = [{"source_event_id": "p1", "event_type": "process.start", "outcome": "info", "account": "asha", "host": "LAPTOP-A",
            "process": "C:\\Windows\\System32\\certutil.exe", "parent_process": "C:\\Windows\\System32\\cmd.exe", "ts": iso(minutes_ago=3)},
           {"source_event_id": "p2", "event_type": "process.start", "outcome": "info", "account": "ravi", "host": "LAPTOP-A",
            "process": "C:\\Windows\\System32\\wbem\\WMIC.exe", "parent_process": "C:\\Windows\\System32\\cmd.exe", "ts": iso(minutes_ago=2)},
           {"source_event_id": "c1", "event_type": "network.connection", "outcome": "info", "account": "asha", "host": "LAPTOP-A",
            "process": "C:\\Windows\\System32\\certutil.exe", "dest": "185.199.108.133:443", "ts": iso(minutes_ago=2.5),
            "details": {"outgoing": True}}]
    send(db, api, w, evs)
    inc = db.incidents.find_one({"entity": "LAPTOP-A"})
    g = graph(api, inc["incident_id"])
    assert edge(g, "LAPTOP-A", "ran", "certutil.exe") and edge(g, "cmd.exe", "started", "wmic.exe")
    assert edge(g, "asha", "ran as", "certutil.exe")
    assert any("Several accounts appear on LAPTOP-A (asha, ravi)" in n for n in g["notes"])


def test_the_graph_never_claims_movement_or_an_attack(stack):
    db, api, admin, keys = stack
    make_asha(api, admin, computer="LAPTOP-A")
    send(db, api, keys["portal"], portal_guessing())
    send(db, api, keys["windows"], windows_failures())
    g = graph(api, db.incidents.find_one()["incident_id"])
    text = " ".join([*g["notes"], *(e["why"] for e in g["edges"]), *(e["relation"] for e in g["edges"])]).lower()
    assert "lateral movement" not in text and "confirmed" not in text and "attacker" not in text
    assert "candidate picture" in text


def test_who_may_see_the_graph(stack):
    db, api, admin, keys = stack
    send(db, api, keys["portal"], portal_guessing())
    inc = db.incidents.find_one()
    assert api.get(f"/api/v1/incidents/{inc['incident_id']}/graph").status_code == 401
    assert api.get("/api/v1/incidents/INC-9999/graph", headers=login(api, "analyst")).status_code == 404
    assert graph(api, inc["incident_id"], role="viewer")["edges"]


def test_the_pdf_has_the_relationships_and_why_this_severity(stack):
    pypdf = pytest.importorskip("pypdf")
    import io
    db, api, admin, keys = stack
    send(db, api, keys["portal"], portal_guessing())
    inc = db.incidents.find_one()
    pdf = api.get(f"/api/v1/incidents/{inc['incident_id']}/report.pdf", headers=login(api, "analyst"))
    text = " ".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages)
    assert "Relationships" in text and "failed sign-in from" in text and "Why this severity" in text
    assert "Strongest single alert" in text


def test_the_console_shows_the_relationships_tab(stack, monkeypatch):
    from test_ops_console import live, live_api, page, text
    db, api, admin, keys = stack
    send(db, api, keys["portal"], portal_guessing())
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()
    at = page(api, "incidents_page", "analyst")
    t = text(at)
    assert not at.exception, at.exception
    assert "direct relationship(s) from recorded events" in t and "Why this severity" in t and "candidate picture" in t
    assert any(tab.label.startswith("Relationships (") for tab in at.tabs)
