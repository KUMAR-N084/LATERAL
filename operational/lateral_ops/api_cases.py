"""API routes for investigation: alerts, incidents, notifications, detection rules, settings and live metrics."""
import io
import statistics
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from pymongo.errors import DuplicateKeyError

from .api import ApiError, clean, client_ip, db_dep, ok, page_args, paged, require
from .cases import OPEN_STATES, PRIORITY, candidate_sequence, evidence_events
from .db import audit, now
from .events import PROVENANCE
from .rules import SEVERITIES

router = APIRouter(prefix="/api/v1")
KINDS = ["sign-ins", "failed sign-ins", "refused", "downloads", "browsing", "computer activity"]


def event_kind(event_type: str | None, outcome: str | None) -> str:
    """The six groups the dashboard draws."""
    t = event_type or ""
    if t.endswith(".failure"):
        return "failed sign-ins"
    if t in ("auth.login.success", "windows.logon.success"):
        return "sign-ins"
    if t == "resource.denied":
        return "refused"
    if t == "file.download":
        return "downloads"
    if t in ("process.start", "network.connection", "dns.query"):
        return "computer activity"
    return "browsing"
INCIDENT_STATES = ["new", "open", "investigating", "confirmed", "dismissed", "inconclusive", "resolved", "closed"]
DECISION_STATES = {"confirmed", "dismissed", "inconclusive", "resolved", "closed"}


def _sev_filter(min_severity: str | None) -> dict:
    if not min_severity:
        return {}
    if min_severity not in SEVERITIES:
        raise ApiError(422, "invalid_input", "Unknown severity.")
    return {"severity": {"$in": SEVERITIES[SEVERITIES.index(min_severity):]}}


# ------------------------------------------------------------------ alerts
@router.get("/alerts", tags=["alerts"])
def list_alerts(db=Depends(db_dep), _=Depends(require("alerts:read")), pg=Depends(page_args),
                status: str | None = Query(None, pattern=r"^(new|acknowledged|closed)$"),
                min_severity: str | None = Query(None, max_length=16), entity: str | None = Query(None, max_length=128),
                provenance: str | None = Query(None, max_length=20),
                order: str = Query("newest", pattern=r"^(newest|priority)$"),
                since_minutes: int | None = Query(None, ge=1, le=60 * 24 * 90)):
    q = _sev_filter(min_severity)
    if since_minutes:                            # the console's time range: alerts with activity in it
        q["last_seen"] = {"$gte": now() - timedelta(minutes=since_minutes)}
    if status:
        q["status"] = status
    if entity:
        q["entity"] = entity
    if provenance:
        if provenance not in PROVENANCE.values():
            raise ApiError(422, "invalid_input", "Unknown provenance.")
        q["provenance"] = provenance
    page, size = pg
    if order == "priority":                      # most severe first, then the newest (requirement 16)
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        rows = sorted(db.alerts.find(q, {"event_ids": 0, "reasons": 0}).sort("last_seen", -1).limit(5000),
                      key=lambda a: -rank.get(a["severity"], 0))
        return ok([clean(a, ("_id", "dedupe_key")) for a in rows[(page - 1) * size:page * size]], page=page, page_size=size, total=len(rows))
    return paged(lambda: db.alerts.find(q, {"event_ids": 0}).sort("last_seen", -1), db.alerts.count_documents(q), page, size,
                 drop=("_id", "dedupe_key"))


@router.get("/alerts/{alert_id}", tags=["alerts"])
def get_alert(alert_id: str, db=Depends(db_dep), _=Depends(require("alerts:read"))):
    a = db.alerts.find_one({"alert_id": alert_id})
    if a is None:
        raise ApiError(404, "not_found", "No such alert.")
    events = [clean(e) for e in evidence_events(db, a["event_ids"][:500])]          # live, or from the evidence archive
    return ok(clean(a, drop=("_id", "dedupe_key")) | {"events": events})


@router.post("/alerts/{alert_id}/ack", tags=["alerts"])
def ack_alert(alert_id: str, request: Request, db=Depends(db_dep), user=Depends(require("alerts:ack"))):
    r = db.alerts.update_one({"alert_id": alert_id, "status": "new"},
                             {"$set": {"status": "acknowledged", "acked_by": user["username"], "acked_at": now()}})
    if r.matched_count == 0 and db.alerts.count_documents({"alert_id": alert_id}) == 0:
        raise ApiError(404, "not_found", "No such alert.")
    db.notifications.update_many({"alert_id": alert_id, "acked_by": None}, {"$set": {"acked_by": user["username"], "acked_at": now()},
                                                                             "$addToSet": {"read_by": user["username"]}})
    audit(db, user["username"], "alert.ack", alert_id, ip=client_ip(request))
    return ok({"alert_id": alert_id, "status": "acknowledged"})


# ------------------------------------------------------------------ incidents
class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str | None = Field(default=None, pattern=r"^(new|open|investigating|confirmed|dismissed|inconclusive|resolved|closed)$")
    assigned_to: str | None = Field(default=None, max_length=32)
    severity: str | None = Field(default=None, pattern=r"^(informational|low|medium|high|critical)$")
    decision: str | None = Field(default=None, max_length=1000)


class ReopenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=5, max_length=1000)
    status: str = Field(default="investigating", pattern=r"^(open|investigating)$")


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=2000)


@router.get("/incidents", tags=["incidents"])
def list_incidents(db=Depends(db_dep), _=Depends(require("incidents:read")), pg=Depends(page_args),
                   status: str | None = Query(None, max_length=16), open_only: bool = False,
                   min_severity: str | None = Query(None, max_length=16), entity: str | None = Query(None, max_length=128),
                   since_minutes: int | None = Query(None, ge=1, le=60 * 24 * 90)):
    q = _sev_filter(min_severity)
    if since_minutes:
        q["last_seen"] = {"$gte": now() - timedelta(minutes=since_minutes)}
    if status:
        if status not in INCIDENT_STATES:
            raise ApiError(422, "invalid_input", "Unknown status.")
        q["status"] = status
    elif open_only:
        q["status"] = {"$in": OPEN_STATES}
    if entity:
        q["entity"] = entity
    page, size = pg
    return paged(lambda: db.incidents.find(q).sort("updated_at", -1), db.incidents.count_documents(q), page, size)


def _incident_bundle(db, incident_id: str) -> dict:
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None:
        raise ApiError(404, "not_found", "No such incident.")
    alerts = list(db.alerts.find({"alert_id": {"$in": inc["alert_ids"]}}).sort("first_seen", 1))
    ids = list({e for a in alerts for e in a["event_ids"]})[:1000]
    events = []
    ident = db.identities.find_one({"identity_id": inc["entity"]}) if inc["entity_type"] == "identity" else None
    own = {(a["source"], a["account"]) for a in (ident or {}).get("accounts", [])}
    devices = {(d["kind"], d["value"]) for d in (ident or {}).get("devices", [])}
    raw = evidence_events(db, ids)                  # still readable after the retention clean-up archived them
    for e in raw:
        d = clean(e)
        if ident:                                   # whose activity this is, as far as the verified links say
            acc, dev = (e.get("account") or "").lower(), ((e.get("details") or {}).get("device") or "")
            d["evidence"] = ("direct" if (e["provenance"], acc) in own else
                             "device-level" if ("computer", (e.get("host") or "").lower()) in devices or ("browser", dev) in devices
                             else "related")
        else:
            d["evidence"] = ("direct" if inc["entity_type"] == "account" and e.get("account") == inc["entity"]
                             else "host-level" if inc["entity_type"] == "host" else "related")
        events.append(d)
    actions = [clean(a) for a in db.analyst_actions.find({"incident_id": incident_id}).sort("at", 1)]
    seq = [clean(s) for s in candidate_sequence(db, incident_id)]
    shared = []
    if inc["entity_type"] == "host":                 # several accounts on one computer: who did what is uncertain
        accs = sorted({e.get("account") for e in events if e.get("account")})
        if len(accs) > 1:
            shared = accs
    from .graph import build_graph
    from .paths import incident_path
    return {"path": deep_clean(incident_path(db, inc)), "incident": clean(inc), "alerts": [clean(a, drop=("_id", "dedupe_key", "event_ids")) | {"event_count": len(a["event_ids"])}
                                               for a in alerts],
            "timeline": events, "sequence": seq, "actions": actions, "shared_host_accounts": shared,
            "graph": build_graph(db, inc, raw),
            "evidence": {"cited": len(ids), "shown": len(events), "archived": sum(e["archived"] for e in events)}}


@router.get("/incidents/{incident_id}", tags=["incidents"])
def get_incident(incident_id: str, db=Depends(db_dep), _=Depends(require("incidents:read"))):
    return ok(_incident_bundle(db, incident_id))


@router.get("/incidents/{incident_id}/graph", tags=["incidents"])
def get_incident_graph(incident_id: str, db=Depends(db_dep), _=Depends(require("incidents:read"))):
    """The incident's relationship graph: nodes, edges (direct or inferred, outcome, confidence, why) and notes."""
    return ok(_incident_bundle(db, incident_id)["graph"])


@router.get("/incidents/{incident_id}/path", tags=["incidents"])
def get_incident_path(incident_id: str, db=Depends(db_dep), _=Depends(require("incidents:read"))):
    """The incident's attack path: its sign-ins from computer to computer in time order (first time or known, succeeded
    or failed), the alerts on each computer, and the joined path it belongs to, if any. A candidate, not a confirmed attack."""
    from .paths import incident_path
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None:
        raise ApiError(404, "not_found", "No such incident.")
    return ok(deep_clean(incident_path(db, inc)))


@router.get("/paths", tags=["incidents"])
def list_paths(provenance: str | None = Query(None, max_length=32), db=Depends(db_dep), _=Depends(require("incidents:read")),
               page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200)):
    """Joined attack paths (campaigns), newest activity first: incidents that meet through a computer."""
    q = {"provenance": provenance} if provenance else {}
    total = db.campaigns.count_documents(q)
    items = [deep_clean(c) | {"incident_count": len(c["incident_ids"]), "join_count": len(c.get("joins") or [])}
             for c in db.campaigns.find(q, {"_id": 0}).sort("last_seen", -1).skip((page - 1) * page_size).limit(page_size)]
    return ok(items, page=page, page_size=page_size, total=total)


@router.get("/paths/{campaign_id}", tags=["incidents"])
def get_path(campaign_id: str, db=Depends(db_dep), _=Depends(require("incidents:read"))):
    from .paths import campaign_view
    c = campaign_view(db, campaign_id)
    if c is None:
        raise ApiError(404, "not_found", "No such attack path.")
    return ok(deep_clean(c))


@router.get("/model", tags=["rules"])
def get_model_status(db=Depends(db_dep), _=Depends(require("dashboard:read"))):
    """The behaviour model: how it was trained, its features, its rule settings and what it has scored per environment."""
    from . import behaviour
    return ok(deep_clean(behaviour.status(db)))


@router.get("/model/scores", tags=["rules"])
def get_model_scores(account: str | None = Query(None, max_length=128), environment: str = Query("live", max_length=32),
                     db=Depends(db_dep), _=Depends(require("alerts:read")), limit: int = Query(50, ge=1, le=500)):
    """The highest-scoring hours (or one account's latest hours) with their top features."""
    q = {"env": environment} | ({"account": account} if account else {})
    sort = [("hour", -1)] if account else [("score", -1)]
    rows = [deep_clean(r) for r in db.behaviour_scores.find(q, {"_id": 0}).sort(sort).limit(limit)]
    return ok(rows)


@router.patch("/incidents/{incident_id}", tags=["incidents"])
def update_incident(incident_id: str, body: IncidentPatch, request: Request, db=Depends(db_dep), user=Depends(require("incidents:write"))):
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None:
        raise ApiError(404, "not_found", "No such incident.")
    changes, texts, push = {}, [], {}
    decided = inc["status"] in DECISION_STATES
    if decided and body.status and body.status not in DECISION_STATES:
        raise ApiError(409, "reopen_needed", f"{incident_id} is {inc['status']}. Reopening it is a separate step, for an "
                                             "administrator, with a reason; the earlier decision is kept.")
    if decided and (body.severity or body.assigned_to is not None):
        raise ApiError(409, "decided", f"{incident_id} is {inc['status']}, so it is not changed. Add a note, or ask an "
                                       "administrator to reopen it.")
    if body.status and body.status != inc["status"]:
        if body.status in DECISION_STATES and not (body.decision or "").strip():
            raise ApiError(422, "decision_needed", f"Say why when setting the status to {body.status}.")
        changes["status"] = body.status
        texts.append(f"status changed from {inc['status']} to {body.status}")
        push["status_history"] = {"status": body.status, "from": inc["status"], "at": now(), "by": user["username"],
                                  "reason": (body.decision or "").strip() or None}
    if body.assigned_to is not None and body.assigned_to != inc.get("assigned_to"):
        if body.assigned_to:
            a = db.users.find_one({"username": body.assigned_to.lower(), "disabled": False, "role": {"$in": ["admin", "analyst"]}})
            if a is None:
                raise ApiError(422, "invalid_input", "Assign to an active analyst or administrator.")
        changes["assigned_to"] = body.assigned_to.lower() or None
        texts.append(f"assigned to {changes['assigned_to'] or 'nobody'}")
    if body.severity and body.severity != inc["severity"]:
        changes["severity"] = body.severity
        changes["priority"] = PRIORITY[body.severity]
        changes["severity_by_analyst"] = {"severity": body.severity, "by": user["username"], "at": now(),
                                          "computed_then": inc.get("severity_computed") or inc["severity"]}
        texts.append(f"severity changed from {inc['severity']} to {body.severity} by an analyst; it stands until new evidence "
                     f"raises LATERAL's own assessment above {changes['severity_by_analyst']['computed_then']}")
    if body.decision:
        changes["decision"] = {"text": body.decision.strip(), "by": user["username"], "at": now(),
                               "status": changes.get("status", inc["status"])}
        push["decisions"] = changes["decision"]              # every decision is kept, not only the latest
        texts.append("decision recorded")
    if not changes:
        raise ApiError(422, "nothing_to_change", "Nothing would change.")
    changes["updated_at"] = now()
    unset = {"$unset": {"open_key": ""}} if changes.get("status") in DECISION_STATES else {}   # no longer the current one
    db.incidents.update_one({"incident_id": incident_id}, {"$set": changes, **({"$push": push} if push else {}), **unset})
    if unset:                                    # its alerts stop being current too, now, so new activity never touches them
        db.alerts.update_many({"incident_id": incident_id}, {"$unset": {"active_key": ""}})
    db.analyst_actions.insert_one({"incident_id": incident_id, "at": now(), "actor": user["username"], "type": "update",
                                   "text": "; ".join(texts) + (f". Decision: {body.decision.strip()}" if body.decision else "")})
    audit(db, user["username"], "incident.update", incident_id, {k: v for k, v in changes.items() if k != "updated_at"}, client_ip(request))
    return ok(_incident_bundle(db, incident_id)["incident"])


@router.post("/incidents/{incident_id}/reopen", tags=["incidents"])
def reopen_incident(incident_id: str, body: ReopenIn, request: Request, db=Depends(db_dep), user=Depends(require("incidents:reopen"))):
    """Bring a decided incident back under investigation: administrators only, with a reason. The earlier decision stays in
    the incident's decisions and status history; nothing else about the incident changes."""
    inc = db.incidents.find_one({"incident_id": incident_id})
    if inc is None:
        raise ApiError(404, "not_found", "No such incident.")
    if inc["status"] not in DECISION_STATES:
        raise ApiError(409, "not_decided", f"{incident_id} is {inc['status']}: it is already open.")
    t, reason = now(), body.reason.strip()
    db.incidents.update_one({"incident_id": incident_id, "status": inc["status"]},      # only if nobody changed it meanwhile
                            {"$set": {"status": body.status, "decision": None, "updated_at": t,
                                      "reopened": {"by": user["username"], "at": t, "reason": reason, "was": inc["status"]}},
                             "$inc": {"reopen_count": 1},
                             "$push": {"status_history": {"status": body.status, "from": inc["status"], "at": t,
                                                          "by": user["username"], "reason": reason}}})
    try:                                         # current again, unless a newer open incident took its place meanwhile
        db.incidents.update_one({"incident_id": incident_id}, {"$set": {"open_key": inc["correlation_key"]}})
    except DuplicateKeyError:
        pass
    for a in db.alerts.find({"incident_id": incident_id, "status": {"$ne": "closed"}}, {"_id": 1, "dedupe_key": 1}):
        try:
            db.alerts.update_one({"_id": a["_id"]}, {"$set": {"active_key": a["dedupe_key"]}})
        except DuplicateKeyError:
            pass
    prev = (inc.get("decision") or {}).get("text")
    db.analyst_actions.insert_one({"incident_id": incident_id, "at": t, "actor": user["username"], "type": "reopened",
                                   "text": f"Reopened (was {inc['status']}): {reason}" + (f". Earlier decision kept: {prev}" if prev else "")})
    audit(db, user["username"], "incident.reopen", incident_id, {"was": inc["status"], "now": body.status, "reason": reason},
          client_ip(request))
    return ok(_incident_bundle(db, incident_id)["incident"])


@router.post("/incidents/{incident_id}/notes", tags=["incidents"], status_code=201)
def add_note(incident_id: str, body: NoteIn, request: Request, db=Depends(db_dep), user=Depends(require("incidents:write"))):
    if db.incidents.count_documents({"incident_id": incident_id}) == 0:
        raise ApiError(404, "not_found", "No such incident.")
    db.analyst_actions.insert_one({"incident_id": incident_id, "at": now(), "actor": user["username"], "type": "note",
                                   "text": body.text.strip()})
    db.incidents.update_one({"incident_id": incident_id}, {"$set": {"updated_at": now()}})
    audit(db, user["username"], "incident.note", incident_id, ip=client_ip(request))
    return ok({"incident_id": incident_id, "added": True})


@router.get("/incidents/{incident_id}/report.pdf", tags=["incidents"])
def incident_report(incident_id: str, request: Request, db=Depends(db_dep), user=Depends(require("reports:read"))):
    from .report import incident_pdf
    b = _incident_bundle(db, incident_id)
    pdf = incident_pdf(b, generated_by=user["username"])
    audit(db, user["username"], "incident.report", incident_id, ip=client_ip(request))
    return StreamingResponse(io.BytesIO(pdf), media_type="application/pdf",
                             headers={"Content-Disposition": f'attachment; filename="{incident_id}.pdf"'})


# ------------------------------------------------------------------ notifications
@router.get("/notifications", tags=["notifications"])
def list_notifications(db=Depends(db_dep), user=Depends(require("notifications:read")), pg=Depends(page_args),
                       unread_only: bool = False, min_severity: str | None = Query(None, max_length=16)):
    q = _sev_filter(min_severity)
    if unread_only:
        q["read_by"] = {"$nin": [user["username"]]}
    page, size = pg
    res = paged(lambda: db.notifications.find(q).sort("created_at", -1), db.notifications.count_documents(q), page, size,
                drop=("_id", "dedupe_key"))
    for n in res["data"]:
        n["read"] = user["username"] in n.pop("read_by", [])
    res["meta"]["unread"] = db.notifications.count_documents({"read_by": {"$nin": [user["username"]]}})
    return res


@router.post("/notifications/{notification_id}/read", tags=["notifications"])
def read_notification(notification_id: str, db=Depends(db_dep), user=Depends(require("notifications:read"))):
    db.notifications.update_one({"notification_id": notification_id}, {"$addToSet": {"read_by": user["username"]}})
    return ok({"notification_id": notification_id, "read": True})


@router.post("/notifications/read_all", tags=["notifications"])
def read_all(db=Depends(db_dep), user=Depends(require("notifications:read"))):
    r = db.notifications.update_many({"read_by": {"$nin": [user["username"]]}}, {"$addToSet": {"read_by": user["username"]}})
    return ok({"marked": r.modified_count})


# ------------------------------------------------------------------ detection rules
class RulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    severity: str | None = Field(default=None, pattern=r"^(informational|low|medium|high|critical)$")
    params: dict[str, StrictInt | list[StrictStr]] | None = None      # strict: "3" is refused, not read as 3


@router.get("/rules", tags=["rules"])
def list_rules(db=Depends(db_dep), _=Depends(require("rules:read"))):
    """Each rule with what its settings may be: limits (number range, or how many list entries) and help."""
    from .rules import HELP, LIMITS
    counters = {c["rule_id"]: c for c in db.rule_counters.find()}
    return ok([{**clean(r), "limits": {k: list(v) for k, v in LIMITS.get(r["rule_id"], {}).items()},
                "help": {k: HELP[k] for k in r["params"] if k in HELP},
                "excluded": counters.get(r["rule_id"], {}).get("excluded", 0),          # left out by the rule's exclusion list
                "last_excluded": counters.get(r["rule_id"], {}).get("last_excluded")}
               for r in db.detection_rules.find().sort("rule_id", 1)])


@router.patch("/rules/{rule_id}", tags=["rules"])
def update_rule(rule_id: str, body: RulePatch, request: Request, db=Depends(db_dep), user=Depends(require("rules:manage"))):
    r = db.detection_rules.find_one({"rule_id": rule_id})
    if r is None:
        raise ApiError(404, "not_found", "No such rule.")
    changes = {}
    if body.enabled is not None:
        changes["enabled"] = body.enabled
    if body.severity:
        changes["severity"] = body.severity
    if body.params:
        from . import config
        from .rules import check_params, normalise_params
        unknown = sorted(set(body.params) - set(r["params"]))
        if unknown:
            raise ApiError(422, "invalid_input", f"Not a setting of {rule_id}: {', '.join(unknown)}.")
        params = normalise_params({**r["params"], **body.params})
        errs = check_params(rule_id, params, config.RETENTION_DAYS)     # the whole set, so relationships are checked too
        if errs:                                                        # nothing is saved: the active rule stays as it was
            raise ApiError(422, "invalid_input", "Not saved: " + "; ".join(errs) + ".")
        if params != r["params"]:
            changes["params"] = params
    if not changes:
        raise ApiError(422, "nothing_to_change", "Nothing would change.")
    changes.update(version=r.get("version", 1) + 1, updated_at=now(), updated_by=user["username"])
    db.detection_rules.update_one({"rule_id": rule_id}, {"$set": changes})
    audit(db, user["username"], "rule.update", rule_id, {k: v for k, v in changes.items() if k not in ("updated_at",)}, client_ip(request))
    return ok(clean(db.detection_rules.find_one({"rule_id": rule_id})))


# ------------------------------------------------------------------ settings
_NAME = r"^[A-Za-z0-9._\-][A-Za-z0-9._$\-]{0,63}$"          # a Windows machine account may end in $, nothing starts with it


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    notify_min_severity: str | None = Field(default=None, pattern=r"^(informational|low|medium|high|critical)$")
    notify_routine_per_hour: StrictInt | None = Field(default=None, ge=1, le=500)
    important_accounts: list[StrictStr] | None = Field(default=None, max_length=100)
    important_hosts: list[StrictStr] | None = Field(default=None, max_length=100)
    behaviour_learn_locally: StrictBool | None = None        # the behaviour model learns from this environment's own hours


def deep_clean(v):
    """Dates anywhere inside, as the API writes them elsewhere (ISO, UTC, ending in Z)."""
    if isinstance(v, dict):
        return {k: deep_clean(x) for k, x in v.items() if k != "_id"}
    if isinstance(v, (list, tuple)):
        return [deep_clean(x) for x in v]
    if hasattr(v, "isoformat"):
        return v.isoformat() + "Z"
    return v


@router.get("/settings", tags=["settings"])
def get_settings(db=Depends(db_dep), _=Depends(require("dashboard:read"))):
    from . import config
    from .cases import _setting_list, notify_min, routine_per_hour
    last = (db.system_settings.find_one({"key": "retention_last_run"}) or {}).get("value")
    return ok({"notify_min_severity": notify_min(db), "retention_days": config.RETENTION_DAYS,
               "notify_routine_per_hour": routine_per_hour(db), "important_accounts": _setting_list(db, "important_accounts"),
               "important_hosts": _setting_list(db, "important_hosts"),
               "behaviour_learn_locally": bool((db.system_settings.find_one({"key": "behaviour_learn_locally"}) or {}).get("value")),
               "session_hours": config.SESSION_HOURS, "login_max_fails": config.LOGIN_MAX_FAILS,
               "portal_login_max_fails": config.PORTAL_LOGIN_MAX_FAILS, "lock_minutes": config.LOGIN_LOCK_MINUTES,
               "retention_last_run": clean(last) if last else None, "evidence_archived": db.evidence_archive.estimated_document_count()})


@router.patch("/settings", tags=["settings"])
def update_settings(body: SettingsPatch, request: Request, db=Depends(db_dep), user=Depends(require("settings:manage"))):
    import re
    for k in ("important_accounts", "important_hosts"):
        v = getattr(body, k)
        if v is not None:
            bad = [x for x in v if not re.match(_NAME, x.strip())]
            if bad:
                raise ApiError(422, "invalid_input", f"{k.replace('_', ' ')}: names may use letters, digits and . _ - $ only (1 to 64).")
            setattr(body, k, sorted({x.strip().lower() for x in v if x.strip()}))
    changed = {k: v for k, v in body.model_dump().items() if v is not None}
    if not changed:
        raise ApiError(422, "nothing_to_change", "Nothing would change.")
    for k, v in changed.items():
        db.system_settings.update_one({"key": k}, {"$set": {"value": v}}, upsert=True)
        audit(db, user["username"], "settings.update", k, {"value": v}, client_ip(request))
    return get_settings(db, user)


# ------------------------------------------------------------------ each person's own preferences
DEFAULT_PREFS = {"sound": False, "sound_from": "high", "popups": True, "refresh_seconds": 5,
                 # 9 Dec 2026: how the console looks and behaves for this person
                 "density": "comfortable", "layout": "stacked", "time_range": 1440, "saved_views": [],
                 "panel_rows": 8,
                 # 10 Dec 2026: the Getting started page has been shown to this person (it opens by itself only once)
                 "onboarded": False,
                 # 10 Dec 2026: the dashboard tour has been shown to this person (it starts by itself only once)
                 "toured": False}
TIME_RANGES = (15, 60, 240, 1440, 10080, 43200, 0)       # minutes; 0 = everything kept
VIEW_PAGES = ("alerts", "incidents", "events")


class SavedView(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: StrictStr = Field(min_length=1, max_length=40)
    page: StrictStr = Field(pattern=r"^(alerts|incidents|events)$")
    filters: dict[StrictStr, StrictStr | StrictInt | StrictBool] = Field(default_factory=dict, max_length=12)


class PrefsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sound: StrictBool | None = None
    sound_from: str | None = Field(default=None, pattern=r"^(medium|high|critical)$")
    popups: StrictBool | None = None
    refresh_seconds: StrictInt | None = Field(default=None, ge=5, le=60)
    density: str | None = Field(default=None, pattern=r"^(comfortable|compact)$")
    layout: str | None = Field(default=None, pattern=r"^(stacked|side-40|side-50|side-60)$")
    time_range: StrictInt | None = None
    saved_views: list[SavedView] | None = Field(default=None, max_length=20)
    panel_rows: StrictInt | None = None
    onboarded: StrictBool | None = None
    toured: StrictBool | None = None


@router.get("/me/preferences", tags=["settings"])
def get_prefs(db=Depends(db_dep), user=Depends(require("dashboard:read"))):
    saved = (db.users.find_one({"username": user["username"]}, {"preferences": 1}) or {}).get("preferences") or {}
    return ok(DEFAULT_PREFS | {k: v for k, v in saved.items() if k in DEFAULT_PREFS})


@router.patch("/me/preferences", tags=["settings"])
def update_prefs(body: PrefsPatch, db=Depends(db_dep), user=Depends(require("dashboard:read"))):
    changes = body.model_dump(exclude_none=True)
    if body.refresh_seconds is not None and body.refresh_seconds not in (5, 10, 30, 60):
        raise ApiError(422, "invalid_input", "Refresh every 5, 10, 30 or 60 seconds.")
    if body.panel_rows is not None and body.panel_rows not in (8, 15, 30):
        raise ApiError(422, "invalid_input", "Show 8, 15 or 30 rows.")
    if body.time_range is not None and body.time_range not in TIME_RANGES:
        raise ApiError(422, "invalid_input", "Choose one of the offered time ranges.")
    if body.saved_views is not None:
        names = [v.name.strip().lower() for v in body.saved_views]
        if len(names) != len(set(names)):
            raise ApiError(422, "invalid_input", "Two saved views have the same name.")
        for v in body.saved_views:
            if any(len(k) > 24 or (isinstance(x, str) and len(x) > 128) for k, x in v.filters.items()):
                raise ApiError(422, "invalid_input", "A saved filter is too long.")
        changes["saved_views"] = [v.model_dump() for v in body.saved_views]
    if not changes:
        raise ApiError(422, "nothing_to_change", "Nothing would change.")
    db.users.update_one({"username": user["username"]}, {"$set": {f"preferences.{k}": v for k, v in changes.items()}})
    return get_prefs(db, user)


# ------------------------------------------------------------------ live metrics for the dashboard
@router.get("/stats/alerting", tags=["metrics"])
def alerting_stats(db=Depends(db_dep), _=Depends(require("dashboard:read")), hours: int = Query(24, ge=1, le=168)):
    """What happened to warnings in the last `hours` (requirement 16): shown, repeated, grouped by the budget, below the
    minimum. Alerts themselves are never dropped, so their count is given beside these for comparison."""
    from .cases import routine_per_hour
    t = now()
    since = t - timedelta(hours=hours)
    totals = {k: 0 for k in ("shown_urgent", "shown_routine", "repeated", "grouped_budget", "below_minimum")}
    per_hour = []
    for doc in db.notification_stats.find({"hour": {"$gte": since.replace(minute=0, second=0, microsecond=0)}}).sort("hour", 1):
        row = {k: doc.get(k, 0) for k in totals}
        per_hour.append({"hour": doc["hour"].isoformat() + "Z", **row})
        for k in totals:
            totals[k] += row[k]
    used = db.notifications.count_documents({"urgent": False, "kind": {"$ne": "digest"}, "created_at": {"$gte": t - timedelta(hours=1)}})
    return ok({"hours": hours, "totals": totals, "per_hour": per_hour,
               "alerts_created": db.alerts.count_documents({"created_at": {"$gte": since}}),
               "routine_budget_per_hour": routine_per_hour(db), "routine_used_last_hour": used})


@router.get("/stats/workload", tags=["metrics"])
def workload_stats(db=Depends(db_dep), _=Depends(require("incidents:read"))):
    """The analysts' workload: open incidents by person and status, alerts waiting, how fast alerts are acknowledged,
    decisions per person in the last 7 days, and how long the oldest unassigned incident has waited."""
    t = now()
    week = t - timedelta(days=7)
    open_inc = list(db.incidents.find({"status": {"$in": OPEN_STATES}}, {"assigned_to": 1, "status": 1, "severity": 1, "created_at": 1}))
    by_person, by_status = {}, {}
    for i in open_inc:
        who = i.get("assigned_to") or "unassigned"
        by_person[who] = by_person.get(who, 0) + 1
        by_status[i["status"]] = by_status.get(i["status"], 0) + 1
    unassigned = [i["created_at"] for i in open_inc if not i.get("assigned_to")]
    acks = [(a["acked_at"] - a["created_at"]).total_seconds() for a in db.alerts.find(
        {"acked_at": {"$gte": week}}, {"acked_at": 1, "created_at": 1}) if a.get("acked_at") and a.get("created_at")]
    acked_by = {}
    for a in db.alerts.find({"acked_at": {"$gte": week}}, {"acked_by": 1}):
        acked_by[a.get("acked_by") or "?"] = acked_by.get(a.get("acked_by") or "?", 0) + 1
    decided_by = {}
    for i in db.incidents.find({"decisions.at": {"$gte": week}}, {"decisions": 1}):
        for d in i.get("decisions") or []:
            if d.get("at") and d["at"] >= week:
                decided_by[d["by"]] = decided_by.get(d["by"], 0) + 1
    waiting = {s: db.alerts.count_documents({"status": "new", "severity": s}) for s in SEVERITIES}
    return ok({"open_incidents": len(open_inc), "open_by_person": by_person, "open_by_status": by_status,
               "alerts_waiting_by_severity": waiting, "alerts_waiting": sum(waiting.values()),
               "acknowledged_7d_by_person": acked_by, "decisions_7d_by_person": decided_by,
               "median_minutes_to_acknowledge_7d": round(statistics.median(acks) / 60, 1) if acks else None,
               "oldest_unassigned_hours": round((t - min(unassigned)).total_seconds() / 3600, 1) if unassigned else None})


@router.get("/search", tags=["search"])
def search(q: str = Query(..., min_length=2, max_length=64), db=Depends(db_dep), user=Depends(require("dashboard:read"))):
    """One box for accounts, computers, incidents, alerts and sources (9 Dec 2026). The text is matched literally (escaped,
    case-insensitive), so it can never act as a query operator or a regular expression. Each part is searched only when
    the person's role may read it."""
    import re as _re
    rx = {"$regex": _re.escape(q.strip()), "$options": "i"}
    from .security import PERMISSIONS
    perms, out = PERMISSIONS.get(user["role"], set()), {}
    if "incidents:read" in perms:
        out["incidents"] = [clean(i, ("_id", "links", "severity_factors", "status_history", "decisions")) for i in db.incidents.find(
            {"$or": [{"incident_id": rx}, {"title": rx}, {"entity": rx}, {"accounts": rx}, {"hosts": rx}]},
            {"incident_id": 1, "title": 1, "severity": 1, "status": 1, "entity": 1, "accounts": 1, "hosts": 1, "last_seen": 1}
        ).sort("updated_at", -1).limit(15)]
    if "alerts:read" in perms:
        out["alerts"] = [clean(a, ("_id",)) for a in db.alerts.find(
            {"$or": [{"alert_id": rx}, {"entity": rx}, {"title": rx}, {"rule_id": rx}]},
            {"alert_id": 1, "title": 1, "severity": 1, "entity": 1, "rule_id": 1, "status": 1, "last_seen": 1, "incident_id": 1}
        ).sort("last_seen", -1).limit(15)]
    if "events:read" in perms:                    # who and what appear in events: distinct names, newest first
        since = now() - timedelta(days=30)
        out["accounts"] = sorted(a for a in db.security_events.distinct("account", {"account": rx, "ts": {"$gte": since}}) if a)[:15]
        out["computers"] = sorted(h for h in db.security_events.distinct("host", {"host": rx, "ts": {"$gte": since}}) if h)[:15]
    if "sources:read" in perms:
        out["sources"] = [clean(s, ("_id", "key_hash", "previous_key_hash")) for s in db.monitored_sources.find(
            {"$or": [{"source_id": rx}, {"name": rx}, {"host": rx}]}, {"source_id": 1, "name": 1, "kind": 1, "host": 1}).limit(10)]
    return ok(out, query=q.strip())


@router.get("/changes", tags=["metrics"])
def changes(db=Depends(db_dep), _=Depends(require("dashboard:read"))):
    """When alerts, incidents and notifications last changed: a cheap check the console makes every second, so a page
    redraws as soon as something new happens instead of on its next timed refresh (9 Dec 2026)."""
    def latest(name: str, field: str):
        d = db[name].find_one({}, {field: 1, "_id": 0}, sort=[(field, -1)])
        return d[field].isoformat() + "Z" if d and d.get(field) else None
    return ok({"alerts": latest("alerts", "updated_at"), "incidents": latest("incidents", "updated_at"),
               "notifications": latest("notifications", "last_at")})


@router.get("/metrics", tags=["metrics"])
def metrics(db=Depends(db_dep), _=Depends(require("dashboard:read"))):
    t = now()
    by_prov = {p: db.security_events.count_documents({"provenance": p, "received_at": {"$gte": t - timedelta(hours=24)}})
               for p in PROVENANCE.values()}
    recent = list(db.security_events.find({"received_at": {"$gte": t - timedelta(minutes=30)}},
                                          {"received_at": 1, "event_type": 1, "outcome": 1, "_id": 0}).limit(50_000))
    per_min = [0] * 30
    per_kind = {k: [0] * 30 for k in KINDS}
    for e in recent:
        i = int((t - e["received_at"]).total_seconds() // 60)
        if 0 <= i < 30:
            per_min[29 - i] += 1
            per_kind[event_kind(e.get("event_type"), e.get("outcome"))][29 - i] += 1
    # the newest events, reduced to what the dashboard's stream shows (viewers may see this much, not the full events)
    stream = [{"ts": e["ts"].isoformat() + "Z", "event_type": e["event_type"], "outcome": e.get("outcome"),
               "account": e.get("account"), "where": e.get("host") or e.get("src_ip"),
               "what": (e.get("resource") or (e.get("process") or "").replace("/", "\\").split("\\")[-1] or e.get("dest") or "")[:80],
               "origin": e["provenance"]}
              for e in db.security_events.find({}, {"ts": 1, "event_type": 1, "outcome": 1, "account": 1, "host": 1, "src_ip": 1,
                                                    "resource": 1, "process": 1, "dest": 1, "provenance": 1, "_id": 0})
              .sort([("received_at", -1), ("ts", -1)]).limit(14)]
    last = db.security_events.find_one({}, {"received_at": 1, "_id": 0}, sort=[("received_at", -1)])
    open_alerts = {s: db.alerts.count_documents({"status": "new", "severity": s}) for s in SEVERITIES}
    lat = [a["detection_latency_ms"] for a in db.alerts.find({}, {"detection_latency_ms": 1, "_id": 0}).sort("created_at", -1).limit(100)
           if a.get("detection_latency_ms") is not None]
    lat_stats = None
    if lat:
        s = sorted(lat)
        lat_stats = {"alerts": len(s), "median_ms": int(statistics.median(s)), "p95_ms": int(s[min(len(s) - 1, int(0.95 * len(s)))]),
                     "max_ms": int(s[-1])}
    sources = list(db.monitored_sources.find({}, {"name": 1, "kind": 1, "last_heartbeat": 1, "last_seen": 1, "enabled": 1,
                                                  "rejected_total": 1, "_id": 0}))
    is_on = [bool((s.get("last_heartbeat") or s.get("last_seen")) and
                  (t - (s.get("last_heartbeat") or s.get("last_seen"))).total_seconds() < 120) for s in sources]
    online = sum(is_on)
    from . import config

    def stale(s, on):                            # connected, but no events for a long time: a Windows source always has some
        return bool(on and s.get("kind") == "windows" and
                    (not s.get("last_seen") or (t - s["last_seen"]).total_seconds() > config.STALE_EVENTS_MINUTES * 60))

    def median_of(values):
        v = sorted(x for x in values if x is not None)
        return {"count": len(v), "median_ms": int(statistics.median(v)), "p95_ms": int(v[min(len(v) - 1, int(0.95 * len(v)))])} if v else None
    processing = median_of(e.get("processing_ms") for e in db.security_events.find(
        {"status": "done", "processing_ms": {"$exists": True}}, {"processing_ms": 1, "_id": 0}).sort("processed_at", -1).limit(200))
    warning = median_of(n.get("latency_ms") for n in db.notifications.find(
        {"latency_ms": {"$ne": None}}, {"latency_ms": 1, "_id": 0}).sort("created_at", -1).limit(200))
    refused_keys = sum(d.get("count", 0) for d in db.source_auth_failures.find({"hour": {"$gte": t - timedelta(hours=24)}}, {"count": 1}))
    worker = db.worker_status.find_one(sort=[("last_beat", -1)])
    return ok({"computed_at": t.isoformat() + "Z", "events_total": db.security_events.count_documents({}), "events_24h_by_provenance": by_prov,
               "events_last_hour": db.security_events.count_documents({"received_at": {"$gte": t - timedelta(hours=1)}}),
               "events_per_minute_last_30": per_min, "events_per_minute_by_kind": per_kind, "recent_events": stream,
               "last_event_seconds": int((t - last["received_at"]).total_seconds()) if last else None,
               "queue_pending": db.security_events.count_documents({"status": "pending"}),
               "events_failed": db.security_events.count_documents({"status": "failed"}),
               "open_alerts_by_severity": open_alerts, "open_incidents": db.incidents.count_documents({"status": {"$in": OPEN_STATES}}),
               "detection_latency": lat_stats, "sources_online": online, "sources_total": len(sources),
               "sources_state": [{"name": s.get("name"), "kind": s.get("kind"), "online": on, "enabled": s.get("enabled", True),
                                  "stale": stale(s, on)} for s, on in zip(sources, is_on) if s.get("kind") != "test"],
               "processing_latency": processing, "warning_latency": warning,
               "warnings_24h": db.notifications.count_documents({"created_at": {"$gte": t - timedelta(hours=24)}, "kind": {"$ne": "digest"}})
               + sum(d.get("grouped", 0) for d in db.notifications.find({"kind": "digest", "created_at": {"$gte": t - timedelta(hours=24)}},
                                                                          {"grouped": 1})),
               "events_rejected_total": sum(s.get("rejected_total", 0) for s in sources), "refused_source_keys_24h": refused_keys,
               "worker_alive": bool(worker) and (t - worker["last_beat"]).total_seconds() < 30,
               "worker_resources": {k: worker.get(k) for k in ("cpu_percent", "memory_mb", "system_cpu_percent", "system_memory_percent")}
               if worker else None,
               "worker_last_beat": worker["last_beat"].isoformat() + "Z" if worker else None, "server_time": t.isoformat() + "Z"})
