"""An incident's relationship graph (requirement 17): who and what its evidence connects, and why.

Nodes are the accounts, network addresses, intranet browsers, computers, programs, documents and destinations that appear
in the incident's evidence events, plus the person when the incident is built on a verified identity. Each edge is one
kind of relationship between two nodes, with:

- basis "direct" when recorded events show it (the edge counts them and keeps their ids), or "inferred" when it comes
  from a link an administrator verified (a person's account or device), never from closeness in time or a shared address;
- outcome "success", "failure" or "denied" for sign-ins and requests, so successful and failed attempts are separate edges;
- confidence: high for direct observations and verified accounts, medium for device-level links;
- why: one sentence a person can check against the timeline.

The graph is a candidate picture for investigation. It never states that an attacker moved between computers; the notes
say so, and so does every page that shows it.
"""
from collections import OrderedDict

KIND_ORDER = ["person", "address", "browser", "account", "computer", "process", "resource", "destination"]
KIND_LABEL = {"person": "Person", "address": "Network address", "browser": "Intranet browser", "account": "Account",
              "computer": "Computer", "process": "Program", "resource": "Document or page", "destination": "Destination"}
MAX_NODES, MAX_EDGES = 60, 120
NOTE = ("A candidate picture of related activity built from recorded events and verified links, for investigation. It does "
        "not show that anyone moved from one computer to another or that an attack took place; an analyst decides that.")


def _prog(path):
    return (path or "").replace("/", "\\").split("\\")[-1].lower() or None


def _edges_from(e: dict) -> list[tuple]:
    """(from (kind, value), to (kind, value), relation, outcome) for one event."""
    t, out = e["event_type"], []
    acc = ("account", e["account"]) if e.get("account") else None
    host = ("computer", e["host"]) if e.get("host") else None
    ip = ("address", e["src_ip"]) if e.get("src_ip") else None
    dev = (e.get("details") or {}).get("device")
    browser = ("browser", dev) if dev else None
    res = ("resource", e["resource"]) if e.get("resource") else None
    proc = ("process", _prog(e.get("process"))) if e.get("process") else None
    if t in ("auth.login.success", "auth.login.failure"):
        ok = "success" if t.endswith("success") else "failure"
        if acc and ip:
            out.append((ip, acc, "signed in from" if ok == "success" else "failed sign-in from", ok))
        if acc and browser:
            out.append((browser, acc, "signed in using" if ok == "success" else "failed sign-in using", ok))
    elif t in ("windows.logon.success", "windows.logon.failure"):
        ok = "success" if t.endswith("success") else "failure"
        if acc and host:
            out.append((acc, host, "signed in to" if ok == "success" else "failed sign-in to", ok))
        if ip and host:
            out.append((ip, host, "sign-in came from" if ok == "success" else "failed sign-in came from", ok))
    elif t in ("resource.access", "resource.denied", "file.download") and acc and res:
        rel, ok = {"resource.access": ("opened", "success"), "resource.denied": ("was refused", "denied"),
                   "file.download": ("downloaded", "success")}[t]
        out.append((acc, res, rel, ok))
    elif t == "process.start" and proc:
        if host:
            out.append((host, proc, "ran", None))
        if e.get("parent_process"):
            out.append((("process", _prog(e["parent_process"])), proc, "started", None))
        if acc:
            out.append((acc, proc, "ran as", None))
    elif t in ("network.connection", "dns.query") and e.get("dest"):
        dst = ("destination", e["dest"])
        out.append((proc or host, dst, "connected to" if t == "network.connection" else "looked up", None))
    return [x for x in out if x[0] and x[1]]


def _why(rel: str, a: tuple, b: tuple, n: int, first, last, kinds: set[str]) -> str:
    span = f"{first:%d %b %H:%M:%S}" + (f" to {last:%d %b %H:%M:%S}" if last != first else "") + " UTC"
    return f"{a[1]} {rel} {b[1]}: {n} recorded event(s) ({', '.join(sorted(kinds))}), {span}."


def build_graph(db, inc: dict, events: list[dict]) -> dict:
    """The graph for an incident from its evidence events (as the incident bundle reads them, archive included)."""
    nodes, edges = OrderedDict(), OrderedDict()

    def node(k, first=None, last=None):
        kind, value = k
        nid = f"{kind}:{value}"
        n = nodes.setdefault(nid, {"id": nid, "kind": kind, "label": str(value), "events": 0, "first_seen": first, "last_seen": last})
        if first and (n["first_seen"] is None or first < n["first_seen"]):
            n["first_seen"] = first
        if last and (n["last_seen"] is None or last > n["last_seen"]):
            n["last_seen"] = last
        return nid

    for e in events:
        for a, b, rel, outcome in _edges_from(e):
            na, nb = node(a, e["ts"], e["ts"]), node(b, e["ts"], e["ts"])
            nodes[na]["events"] += 1
            nodes[nb]["events"] += 1
            key = (na, nb, rel)
            ed = edges.setdefault(key, {"from": na, "to": nb, "relation": rel, "outcome": outcome, "basis": "direct",
                                        "confidence": "high", "count": 0, "first_seen": e["ts"], "last_seen": e["ts"],
                                        "event_ids": [], "_kinds": set(), "_a": a, "_b": b})
            ed["count"] += 1
            ed["first_seen"], ed["last_seen"] = min(ed["first_seen"], e["ts"]), max(ed["last_seen"], e["ts"])
            ed["_kinds"].add(e["event_type"])
            if len(ed["event_ids"]) < 20:
                ed["event_ids"].append(e["event_id"])
    for ed in edges.values():
        ed["why"] = "Direct: " + _why(ed["relation"], ed["_a"], ed["_b"], ed["count"], ed["first_seen"], ed["last_seen"], ed["_kinds"])

    if inc.get("entity_type") == "identity":                 # inferred: the verified links behind a person's incident
        ident = db.identities.find_one({"identity_id": inc["entity"]}) or {}
        person = node(("person", f"{inc.get('identity_name') or inc['entity']} ({inc['entity']})"))
        lower = {k.lower(): k for k in nodes}                  # verified links are stored in lower case
        for acc in ident.get("accounts") or []:
            target = lower.get(f"account:{acc['account']}".lower())
            if acc.get("active", True) and target:
                edges[(person, target, "has account")] = {
                    "from": person, "to": target, "relation": "has account", "outcome": None, "basis": "inferred", "confidence": "high",
                    "count": 0, "event_ids": [], "why": f"Inferred from a verified link: {acc['account']} ({acc['source']}) was linked to "
                                                       f"this person by {acc.get('verified_by', 'an administrator')}. Evidence given: "
                                                       f"{acc.get('evidence', '-')}"}
        for dev in ident.get("devices") or []:
            target = lower.get(f"{dev['kind']}:{dev['value']}".lower())
            if dev.get("active", True) and target:
                edges[(person, target, "uses")] = {
                    "from": person, "to": target, "relation": "uses", "outcome": None, "basis": "inferred", "confidence": "medium",
                    "count": 0, "event_ids": [], "why": f"Inferred from a verified device link: this {dev['kind']} is registered to the "
                                                       f"person; someone else may also use it. Evidence given: {dev.get('evidence', '-')}"}

    notes = [NOTE]
    on_host = {}
    for e in events:
        if e.get("host") and e.get("account"):
            on_host.setdefault(e["host"], set()).add(e["account"])
    for h, users in sorted(on_host.items()):
        if len(users) > 1:
            notes.append(f"Several accounts appear on {h} ({', '.join(sorted(users))}): activity seen on that computer cannot be "
                         "put down to one person without more evidence.")
    ranked = sorted(edges.values(), key=lambda x: (x["basis"] != "inferred", -x["count"]))
    shown_edges = ranked[:MAX_EDGES]
    keep = {x for ed in shown_edges for x in (ed["from"], ed["to"])}
    shown_nodes = [n for n in nodes.values() if n["id"] in keep][:MAX_NODES]
    ids = {n["id"] for n in shown_nodes}
    shown_edges = [ed for ed in shown_edges if ed["from"] in ids and ed["to"] in ids]
    if len(edges) > len(shown_edges):
        notes.append(f"{len(edges) - len(shown_edges)} less frequent relationship(s) are not drawn; every event is in the timeline.")
    clean = lambda ed: {k: (v.isoformat() + "Z" if hasattr(v, "isoformat") else v) for k, v in ed.items() if not k.startswith("_")}  # noqa: E731
    return {"nodes": [clean(n) for n in shown_nodes], "edges": [clean(ed) for ed in shown_edges], "notes": notes,
            "kinds": [k for k in KIND_ORDER if any(n["kind"] == k for n in shown_nodes)],
            "counts": {"direct": sum(ed["basis"] == "direct" for ed in shown_edges),
                       "inferred": sum(ed["basis"] == "inferred" for ed in shown_edges),
                       "failure": sum(ed["outcome"] in ("failure", "denied") for ed in shown_edges)}}
