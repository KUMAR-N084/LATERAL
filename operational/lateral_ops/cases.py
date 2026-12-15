"""Alerts, incidents and notifications: what the worker stores after a rule fires.

- One alert per rule and account (or computer) while it stays active: later evidence is added to the same alert
  instead of a new one (duplicate suppression).
- An alert of low severity or more opens an incident, or joins the open incident of the same account (or computer)
  if that incident was active within the correlation window. Informational alerts only join an existing incident.
- Incidents order their evidence by the time the events happened. A later alert is only described as following an
  earlier one when its first event is at or after the earlier alert's first event.
- A notification is written for every new alert, and for an alert or incident whose severity rises, from the
  configured minimum severity up. Nothing is ever blocked or changed automatically.
- A decided incident (confirmed, dismissed, inconclusive, resolved, closed) is never changed by new activity (requirement
  8). New evidence goes into a new alert and, if it is serious enough, a new incident that names the decided one as
  related; the decided incident only gets a line in its history saying so. Reopening is a separate, audited step
  (api_cases.reopen_incident).
"""
import secrets
from datetime import timedelta

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from .db import now
from .identity import direct_link, environment, link_record, resolve
from .rules import SEVERITIES

ALERT_ACTIVE_MINUTES = 30          # evidence within this time is added to the same alert
REASONS_KEPT = 50                  # a grouped alert keeps this many of its reasons (each with time and severity)
CORRELATION_MINUTES = 60           # an incident takes new alerts for its account/computer while active within this
RELATED_DAYS = 7                   # a decided incident this recent is named as related when new activity opens another
OPEN_STATES = ["new", "open", "investigating"]
PRIORITY = {"critical": "P1", "high": "P1", "medium": "P2", "low": "P3", "informational": "P4"}
NOTIFY_MIN_DEFAULT = "low"


def assessment(severity: str) -> str:
    return "unusual" if SEVERITIES.index(severity) <= 1 else "suspicious"


def _sev_max(a: str, b: str) -> str:
    return a if SEVERITIES.index(a) >= SEVERITIES.index(b) else b


def _new_id(prefix: str) -> str:
    return f"{prefix}-{now():%Y%m%d}-{secrets.token_hex(3).upper()}"


def next_incident_number(db) -> str:
    doc = db.system_settings.find_one_and_update({"key": "incident_counter"}, {"$inc": {"value": 1}}, upsert=True,
                                                 return_document=ReturnDocument.AFTER)
    return f"INC-{doc['value']:04d}"


def notify_min(db) -> str:
    s = db.system_settings.find_one({"key": "notify_min_severity"})
    return s["value"] if s and s.get("value") in SEVERITIES else NOTIFY_MIN_DEFAULT


ROUTINE_PER_HOUR_DEFAULT = 20
URGENT = ("high", "critical")


def routine_per_hour(db) -> int:
    s = db.system_settings.find_one({"key": "notify_routine_per_hour"})
    return int(s["value"]) if s and isinstance(s.get("value"), int) else ROUTINE_PER_HOUR_DEFAULT


def _count(db, outcome: str, t, n: int = 1) -> None:
    """Notification outcomes per clock hour (requirement 16): what was shown, repeated, grouped or held back."""
    db.notification_stats.update_one({"hour": t.replace(minute=0, second=0, microsecond=0)}, {"$inc": {outcome: n}}, upsert=True)


def notify(db, kind: str, severity: str, title: str, body: str, alert_id: str | None, incident_id: str | None, dedupe_key: str,
           since=None):
    """Write a notification for the console's bell and pop-ups, within the operational alert budget (requirement 16):

    - below the minimum severity: no notification (the alert itself is kept and listed as usual);
    - the same warning again within 10 minutes: counted on the first one, not repeated;
    - high and critical: always shown, whatever the budget;
    - other severities: at most `notify_routine_per_hour` an hour; past that they are grouped into one notification per
      hour that counts them and names their alerts. Nothing is discarded: every alert stays in the alert queue."""
    t = now()
    if SEVERITIES.index(severity) < SEVERITIES.index(notify_min(db)):
        _count(db, "below_minimum", t)
        return None
    recent = db.notifications.find_one({"dedupe_key": dedupe_key, "created_at": {"$gte": t - timedelta(minutes=10)}})
    if recent:                                   # the same warning again within 10 minutes: count it, do not repeat it
        db.notifications.update_one({"_id": recent["_id"]}, {"$inc": {"repeats": 1}, "$set": {"last_at": t, "severity": _sev_max(recent["severity"], severity)}})
        _count(db, "repeated", t)
        return recent["notification_id"]
    urgent = severity in URGENT
    if not urgent:
        budget = routine_per_hour(db)
        used = db.notifications.count_documents({"urgent": False, "kind": {"$ne": "digest"}, "created_at": {"$gte": t - timedelta(hours=1)}})
        if used >= budget:
            hour = t.replace(minute=0, second=0, microsecond=0)
            d = db.notifications.find_one_and_update(
                {"dedupe_key": f"digest|{hour:%Y%m%d%H}"},
                {"$inc": {"grouped": 1}, "$set": {"last_at": t, "body": f"The routine budget ({budget} an hour) was reached, so further "
                                                                          "low and medium warnings are grouped here. Every one of them is "
                                                                          "in the alert queue."},
                 "$max": {"severity": severity}, "$push": {"grouped_alert_ids": {"$each": [alert_id] if alert_id else [], "$slice": -200}},
                 "$setOnInsert": {"notification_id": _new_id("NTF"), "kind": "digest", "title": "More routine warnings this hour",
                                  "alert_id": None, "incident_id": None, "created_at": t, "repeats": 0, "read_by": [], "acked_by": None,
                                  "urgent": False}},
                upsert=True, return_document=ReturnDocument.AFTER)
            db.notifications.update_one({"_id": d["_id"]}, {"$set": {"title": f"{d['grouped']} more routine warning(s) this hour"}})
            _count(db, "grouped_budget", t)
            return d["notification_id"]
    nid = _new_id("NTF")
    db.notifications.insert_one({"notification_id": nid, "kind": kind, "severity": severity, "title": title, "body": body,
                                 "alert_id": alert_id, "incident_id": incident_id, "dedupe_key": dedupe_key, "created_at": t,
                                 "last_at": t, "repeats": 0, "read_by": [], "acked_by": None, "urgent": urgent,
                                 # from the event reaching LATERAL to this warning existing (requirement 25)
                                 "latency_ms": int((t - since).total_seconds() * 1000) if since else None})
    _count(db, "shown_urgent" if urgent else "shown_routine", t)
    return nid


def record_alert(db, hit: dict, ev: dict, _depth: int = 0) -> dict:
    """Create or extend the alert for this rule and entity. Returns the alert and whether it is new or more severe."""
    rule, t = hit["rule"], now()
    entity = hit["entity"] or ev.get("host") or ev.get("account") or "unknown"
    ids = [e["event_id"] for e in hit["evidence"]]
    times = [e["ts"] for e in hit["evidence"]]
    key = f"{rule['rule_id']}|{hit['entity_field']}|{entity}|{ev['provenance']}"
    candidates = db.alerts.find({"dedupe_key": key, "status": {"$ne": "closed"},
                                 "last_seen": {"$gte": min(times) - timedelta(minutes=ALERT_ACTIVE_MINUTES)}}).sort("last_seen", -1)
    existing = next((a for a in candidates if _still_open(db, a.get("incident_id"))), None)   # never extend a decided case
    latency_ms = int((t - ev["received_at"]).total_seconds() * 1000)
    if existing and set(ids) <= set(existing["event_ids"]) and \
            SEVERITIES.index(hit["severity"]) <= SEVERITIES.index(existing["severity"]):
        existing["_raised"] = False              # nothing new (a retry, or a re-check after a late event): leave it as it is
        existing["_unchanged"] = True
        return existing
    if existing:
        sev = _sev_max(existing["severity"], hit["severity"])
        db.alerts.update_one({"_id": existing["_id"]},
                             {"$addToSet": {"event_ids": {"$each": ids}}, "$set": {"last_seen": max(max(times), existing["last_seen"]),
                                                                                    "severity": sev, "reason": hit["reason"], "updated_at": t,
                                                                                    "assessment": assessment(sev),
                                                                                    **({"model": hit["extra"]["model"]}
                                                                                       if (hit.get("extra") or {}).get("model") else {})},
                              "$min": {"first_seen": min(times)},
                              "$inc": {"occurrences": 1},
                              "$push": {"reasons": {"$each": [{"at": t, "severity": hit["severity"], "reason": hit["reason"]}],
                                                    "$slice": -REASONS_KEPT}}})
        alert = db.alerts.find_one({"_id": existing["_id"]})
        alert["_raised"] = sev != existing["severity"]
        return alert
    alert = {"alert_id": _new_id("ALT"), "rule_id": rule["rule_id"], "rule_version": rule.get("version", 1), "active_key": key,
             "detection_method": hit.get("method", "rule"), "title": rule["title"], "description": rule["description"], "reason": hit["reason"],
             "severity": hit["severity"], "assessment": assessment(hit["severity"]), "recommended_action": rule.get("action", ""),
             "entity_type": hit["entity_field"], "entity": entity, "account": ev.get("account"), "host": ev.get("host"),
             "device": (ev.get("details") or {}).get("device"),          # the intranet browser reference, when there is one
             "src_ip": ev.get("src_ip"), "provenance": ev["provenance"], "source_id": ev["source_id"], "event_ids": ids,
             "first_seen": min(times), "last_seen": max(times), "created_at": t, "updated_at": t, "status": "new",
             "dedupe_key": key, "incident_id": None, "detection_latency_ms": latency_ms, "occurrences": 1,
             "reasons": [{"at": t, "severity": hit["severity"], "reason": hit["reason"]}],
             "delivery_latency_ms": int((ev["received_at"] - ev["ts"]).total_seconds() * 1000)}
    if (hit.get("extra") or {}).get("model"):
        alert["model"] = hit["extra"]["model"]      # the behaviour model's score, top features and all 27 values
    try:
        db.alerts.insert_one(alert)
    except DuplicateKeyError:                    # requirement 22: another worker made this alert a moment ago
        holder = db.alerts.find_one({"active_key": key})      # (asked of the data: error texts differ between servers)
        if holder is None or _depth > 2:
            raise
        alive = holder and holder["status"] != "closed" and _still_open(db, holder.get("incident_id")) and \
            holder["last_seen"] >= min(times) - timedelta(minutes=ALERT_ACTIVE_MINUTES)
        if not alive:                            # the holder has gone quiet: it stops being the current one
            db.alerts.update_one({"_id": holder["_id"], "active_key": key}, {"$unset": {"active_key": ""}})
        return record_alert(db, hit, ev, _depth=_depth + 1)       # extends the holder, or creates the new current one
    alert["_raised"] = True
    alert["_new"] = True
    return alert


def _overlaps(inc: dict, alert: dict) -> bool:
    gap = timedelta(minutes=CORRELATION_MINUTES)
    return inc["last_seen"] >= alert["first_seen"] - gap and inc["first_seen"] <= alert["last_seen"] + gap


def _find_open(db, corr_key: str, alert: dict) -> dict | None:
    """The open incident this alert joins: same key, active within the correlation window by event time, both ways, so a
    late alert does not join a later incident."""
    gap = timedelta(minutes=CORRELATION_MINUTES)
    return db.incidents.find_one({"correlation_key": corr_key, "status": {"$in": OPEN_STATES},
                                  "last_seen": {"$gte": alert["first_seen"] - gap}, "first_seen": {"$lte": alert["last_seen"] + gap}},
                                 sort=[("updated_at", -1)])


def backfill_open_keys(db) -> int:
    """Incidents and alerts stored before 8 Dec 2026 have no current-key; give it to the newest open one per key."""
    n = 0
    for inc in db.incidents.find({"status": {"$in": OPEN_STATES}, "open_key": {"$exists": False}}).sort("updated_at", -1):
        try:
            n += db.incidents.update_one({"_id": inc["_id"]}, {"$set": {"open_key": inc["correlation_key"]}}).modified_count
        except DuplicateKeyError:
            pass
    for a in db.alerts.find({"status": {"$ne": "closed"}, "active_key": {"$exists": False}}).sort("last_seen", -1):
        try:
            n += db.alerts.update_one({"_id": a["_id"]}, {"$set": {"active_key": a["dedupe_key"]}}).modified_count
        except DuplicateKeyError:
            pass
    return n


def _still_open(db, incident_id: str | None) -> bool:
    """True for an alert without an incident, or whose incident is still under investigation."""
    return not incident_id or db.incidents.count_documents({"incident_id": incident_id, "status": {"$in": OPEN_STATES}}) > 0


def attach_to_incident(db, alert: dict) -> dict | None:
    """Put the alert into its account's (or computer's) open incident, or open one. Returns the incident or None."""
    if alert.get("incident_id"):
        inc = db.incidents.find_one({"incident_id": alert["incident_id"]})
        if inc:
            if inc["status"] in OPEN_STATES:          # a decided incident is left exactly as the analyst left it
                _refresh_incident(db, inc["incident_id"])
            return db.incidents.find_one({"incident_id": alert["incident_id"]})
    person = resolve(db, alert)                      # a verified identity joins sources; nothing else does
    if person:
        corr_key = f"identity|{person['identity_id']}|{environment(alert['provenance'])}"
        link = person
    else:
        corr_key = f"{alert['entity_type']}|{alert['entity']}|{alert['provenance']}"
        link = direct_link(alert)
    t = now()
    inc = _find_open(db, corr_key, alert)
    if inc is None:
        if alert["severity"] == "informational":
            return None                         # unusual on its own: kept as an alert, no incident
        number = next_incident_number(db)
        who = person["name"] if person else alert["entity"]
        related = list(db.incidents.find({"correlation_key": corr_key, "status": {"$nin": OPEN_STATES},
                                          "last_seen": {"$gte": alert["first_seen"] - timedelta(days=RELATED_DAYS)}},
                                         {"incident_id": 1, "status": 1}).sort("last_seen", -1).limit(3))
        inc = {"incident_id": number, "title": f"{alert['title']}: {who}", "description": alert["reason"],
               "severity": alert["severity"], "priority": PRIORITY[alert["severity"]], "status": "new", "assigned_to": None,
               "correlation_key": corr_key, "provenance": alert["provenance"],
               **({"entity_type": "identity", "entity": person["identity_id"], "identity_name": person["name"],
                   "evidence_kind": "a person, through verified links to their accounts and devices"} if person else
                  {"entity_type": alert["entity_type"], "entity": who,
                   "evidence_kind": "direct (the account itself)" if alert["entity_type"] == "account" else "host-level (the "
                                    "computer; who used it may be uncertain)"}),
               "alert_ids": [], "accounts": [], "hosts": [], "sources": [], "links": [],
               "first_seen": alert["first_seen"], "last_seen": alert["last_seen"], "created_at": t, "updated_at": t,
               "decision": None, "decisions": [], "related_incidents": [r["incident_id"] for r in related],
               "status_history": [{"status": "new", "from": None, "at": t, "by": "LATERAL worker", "reason": None}],
               "open_key": corr_key}
        created = False
        for _ in range(3):                       # requirement 22: one current open incident per key, even with two workers
            try:
                db.incidents.insert_one(inc)
                created = True
                break
            except DuplicateKeyError:
                holder = db.incidents.find_one({"open_key": corr_key})
                if holder is None:               # the number itself collided: take the next one
                    inc.pop("_id", None)
                    inc["incident_id"] = number = next_incident_number(db)
                    continue
                if holder and holder["status"] in OPEN_STATES and _overlaps(holder, alert):
                    inc = holder                 # opened by another worker a moment ago: join it
                    break
                db.incidents.update_one({"_id": holder["_id"], "open_key": corr_key}, {"$unset": {"open_key": ""}})
                inc.pop("_id", None)             # the holder has gone quiet: it stops being the current one, then retry
        else:
            raise RuntimeError(f"could not open an incident for {corr_key}")
        if created:
            rel = "; ".join(f"{r['incident_id']} ({r['status']})" for r in related)
            db.analyst_actions.insert_one({"incident_id": number, "at": t, "actor": "LATERAL worker", "type": "created",
                                           "text": f"Opened from alert {alert['alert_id']} ({alert['rule_id']})."
                                                   + (f" Related decided incident: {rel}." if related else "")})
            for r in related:                        # said in the decided incident's history; its fields are not touched
                db.analyst_actions.insert_one({"incident_id": r["incident_id"], "at": t, "actor": "LATERAL worker", "type": "related",
                                               "text": f"New activity for {who} after this decision opened {number}. "
                                                       f"This incident was not changed."})
    db.incidents.update_one({"incident_id": inc["incident_id"]}, {"$addToSet": {"alert_ids": alert["alert_id"]},
                                                                  "$push": {"links": link_record(alert, link)}})
    db.alerts.update_one({"alert_id": alert["alert_id"]}, {"$set": {"incident_id": inc["incident_id"]}})
    _refresh_incident(db, inc["incident_id"])
    return db.incidents.find_one({"incident_id": inc["incident_id"]})


# ------------------------------------------------------------------ severity (requirement 14)
KINDS_BY_PREFIX = [("AUTH-", "authentication"), ("ACCESS-", "resource access"), ("DOWNLOAD-", "data access"),
                   ("NEW-DEVICE", "sign-in context"), ("OFF-HOURS", "sign-in context"), ("PROC-", "process activity"),
                   ("DNS-", "DNS lookups"), ("NET-", "network connections"), ("AI-", "behaviour model")]
CONTEXT_KINDS = {"sign-in context"}            # when and where someone signed in: context, never corroboration by itself
CONSEQUENCES = {"AUTH-SUCCESS-AFTER-FAIL": "a sign-in succeeded right after the failures",
                "DOWNLOAD-BURST": "documents were downloaded"}


def evidence_kind(rule_id: str) -> str:
    return next((k for pre, k in KINDS_BY_PREFIX if rule_id.startswith(pre)), "other")


def _independent_kinds(alerts: list[dict]) -> list[str]:
    """Kinds of evidence that do not rest on the same events. Alerts that share any event are one observation (two rules
    reading the same failed sign-ins are not two signs of trouble); each group counts once, as its strongest alert's kind."""
    parent = list(range(len(alerts)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    owner = {}
    for i, a in enumerate(alerts):
        for e in a["event_ids"]:
            if e in owner:
                parent[root(i)] = root(owner[e])
            else:
                owner[e] = i
    groups = {}
    for i, a in enumerate(alerts):
        g = groups.setdefault(root(i), a)
        if SEVERITIES.index(a["severity"]) > SEVERITIES.index(g["severity"]):
            groups[root(i)] = a
    return sorted({evidence_kind(a["rule_id"]) for a in groups.values()} - CONTEXT_KINDS)


def _setting_list(db, key: str) -> list[str]:
    return list((db.system_settings.find_one({"key": key}) or {}).get("value") or [])


def _importance(db, alerts: list[dict]) -> list[str]:
    out = []
    accounts = sorted({a["account"] for a in alerts if a.get("account")})
    hosts = sorted({a["host"] for a in alerts if a.get("host")})
    out += [f"account {x} is on the important-accounts list" for x in accounts if x.lower() in _setting_list(db, "important_accounts")]
    out += [f"computer {x} is on the important-computers list" for x in hosts if x.lower() in _setting_list(db, "important_hosts")]
    admins = db.security_events.distinct("account", {"account": {"$in": accounts}, "event_type": "auth.login.success",
                                                     "details.role": "admin"}) if accounts else []
    out += [f"account {x} is an intranet administrator" for x in sorted(admins)]
    ids = [e for a in alerts for e in a["event_ids"]][:2000]
    restricted = sorted({e.get("resource") for e in db.security_events.find(
        {"event_id": {"$in": ids}, "details.access": {"$in": ["dept", "admin"]}}, {"resource": 1, "_id": 0}).limit(20) if e.get("resource")})
    if restricted:
        out.append("restricted documents were asked for or opened: " + ", ".join(restricted[:4]) + (" and more" if len(restricted) > 4 else ""))
    return out


def assess_severity(db, inc: dict, alerts: list[dict]) -> tuple[str, list[str]]:
    """An incident's severity and the reasons for it, in words.

    It starts at its strongest single alert (each rule's severity already reflects how far past its threshold the
    activity went). It rises one level only when at least two independent kinds of evidence agree AND there is something
    that makes the activity matter more: an observed consequence, an important account, computer or document, or a
    verified high-confidence link between sources. Critical therefore needs a high alert to begin with. The number of
    rules that fired is never a reason by itself."""
    scored = [a for a in alerts if a["severity"] != "informational"]
    if not scored:
        return "informational", ["Only informational alerts: context, not a warning on its own."]
    top = max(scored, key=lambda a: (SEVERITIES.index(a["severity"]), a["last_seen"]))
    base = top["severity"]
    kinds = _independent_kinds(scored)
    consequences = sorted({CONSEQUENCES[a["rule_id"]] for a in scored if a["rule_id"] in CONSEQUENCES})
    important = _importance(db, alerts)
    high_links = {(l["source"]) for l in inc.get("links") or [] if l.get("confidence") == "high"}
    verified = inc.get("entity_type") == "identity" and len(high_links) > 1
    factors = [f"Strongest single alert: {base} ({top['rule_id']}: {top['title'].lower()}).",
               f"Independent kinds of evidence: {len(kinds)}" + (f" ({', '.join(kinds)})." if kinds else "."),
               "Observed consequence: " + ("; ".join(consequences) + "." if consequences else "none recorded."),
               "Importance: " + ("; ".join(important) + "." if important else "no important account, computer or document named."),
               "Verified link between sources: " + ("yes, high-confidence links in " + ", ".join(sorted(high_links)) + "."
                                                    if verified else "no.")]
    support = consequences or important or verified
    if len(kinds) >= 2 and support:
        sev = SEVERITIES[min(SEVERITIES.index(base) + 1, 4)]
        factors.append(f"Raised one level, from {base} to {sev}: independent evidence agrees and it matters more (see above).")
    else:
        sev = base
        why = "only one kind of independent evidence" if len(kinds) < 2 else "nothing that makes it matter more"
        factors.append(f"Not raised above the strongest alert: {why}." + (f" {len(scored)} alerts from {len({a['rule_id'] for a in scored})} "
                                                                          "rules do not by themselves make it worse." if len(scored) > 1 else ""))
    return sev, factors


def _refresh_incident(db, incident_id: str) -> None:
    """Recompute an incident's severity, time span, accounts and computers from its alerts (open incidents only).
    A severity an analyst set stands until new evidence raises LATERAL's own assessment above what it was at that time."""
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None or inc["status"] not in OPEN_STATES:
        return
    alerts = list(db.alerts.find({"alert_id": {"$in": inc["alert_ids"]}}))
    if not alerts:
        return
    computed, factors = assess_severity(db, inc, alerts)
    sev, override, note = computed, inc.get("severity_by_analyst"), None
    if override:
        if SEVERITIES.index(computed) <= SEVERITIES.index(override["computed_then"]):
            sev = override["severity"]
        else:
            note = (f"New evidence raised LATERAL's assessment to {computed}; the severity {override['by']} set "
                    f"({override['severity']}) no longer applies.")
    multi = len({a["rule_id"] for a in alerts if a["severity"] != "informational"}) >= 2
    accounts = sorted({a["account"] for a in alerts if a.get("account")})
    hosts = sorted({a["host"] for a in alerts if a.get("host")})
    first, last = min(a["first_seen"] for a in alerts), max(a["last_seen"] for a in alerts)
    ordered = sorted(alerts, key=lambda a: (a["first_seen"], a["last_seen"]))
    reasons = [a["reason"] for a in ordered[:4]] + ([f"and {len(ordered) - 4} more alerts"] if len(ordered) > 4 else [])
    upd = {"description": "; ".join(reasons),       # rebuilt each time, so it never shows an alert's earlier count
           "severity": sev, "severity_computed": computed, "severity_factors": factors, "priority": PRIORITY[sev],
           "accounts": accounts, "hosts": hosts, "first_seen": first, "last_seen": last,
           "updated_at": now(), "multi_activity": multi, "rule_ids": sorted({a["rule_id"] for a in alerts}),
           "event_count": len({e for a in alerts for e in a["event_ids"]}),
           "evidence_kinds": _independent_kinds([a for a in alerts if a["severity"] != "informational"]),
           "sources": sorted({a["provenance"] for a in alerts})}
    upd["cross_source"] = len(upd["sources"]) > 1
    if multi and not inc.get("multi_activity"):
        upd["title"] = f"Several related activities: {inc.get('identity_name') or inc['entity']}"
    db.incidents.update_one({"incident_id": incident_id}, {"$set": upd, **({"$unset": {"severity_by_analyst": ""}} if note else {})})
    if note:
        db.analyst_actions.insert_one({"incident_id": incident_id, "at": now(), "actor": "LATERAL worker", "type": "severity", "text": note})
    if SEVERITIES.index(sev) > SEVERITIES.index(inc["severity"]):
        db.analyst_actions.insert_one({"incident_id": incident_id, "at": now(), "actor": "LATERAL worker", "type": "severity",
                                       "text": f"Severity raised from {inc['severity']} to {sev}. " + factors[-1]})
        notify(db, "incident", sev, f"{incident_id} is now {sev}", upd.get("title", inc["title"]), None, incident_id,
               f"incident-sev|{incident_id}|{sev}")


LIVE_ONLY = ("_id", "status", "lease_until", "worker_id", "attempts")


def evidence_events(db, ids: list[str]) -> list[dict]:
    """The events behind alerts, oldest first: from the live table, or from the evidence archive once the retention
    clean-up has moved them there (each of those carries archived=True and archived_at)."""
    found = {e["event_id"]: {k: v for k, v in e.items() if k not in LIVE_ONLY} | {"archived": False}
             for e in db.security_events.find({"event_id": {"$in": ids}})}
    missing = [i for i in ids if i not in found]
    if missing:
        for e in db.evidence_archive.find({"event_id": {"$in": missing}}):
            found[e["event_id"]] = {k: v for k, v in e.items() if k not in ("_id", "alert_ids", "incident_ids")} | {"archived": True}
    return sorted(found.values(), key=lambda e: (e["ts"], e.get("received_at") or e["ts"], e["event_id"]))


def candidate_sequence(db, incident_id: str) -> list[dict]:
    """The incident's alerts in the order their first events happened. Each step says how it relates to the one before:
    "followed by" only when it started at or after it; overlapping activities are said to overlap, not to follow."""
    inc = db.incidents.find_one({"incident_id": incident_id})
    alerts = sorted(db.alerts.find({"alert_id": {"$in": inc["alert_ids"]}}), key=lambda a: (a["first_seen"], a["last_seen"], a["created_at"], a["alert_id"]))  # same start: earlier end first
    out, prev = [], None
    for a in alerts:
        if prev is None:
            link = "first"
        elif a["first_seen"] >= prev["last_seen"]:
            link = "followed by"
        else:
            link = "overlapping with the previous step"
        out.append({"step": len(out) + 1, "link": link, "alert_id": a["alert_id"], "rule_id": a["rule_id"], "title": a["title"],
                    "severity": a["severity"], "first_seen": a["first_seen"], "last_seen": a["last_seen"], "reason": a["reason"]})
        prev = a
    return out
