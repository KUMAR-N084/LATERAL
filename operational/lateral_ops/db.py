"""MongoDB: one connection, the collections, their indexes and validation rules, and a health check.

All times are stored as UTC without a time zone (PyMongo's default); `now()` gives that form.
"""
from datetime import datetime, timezone

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import CollectionInvalid, OperationFailure, PyMongoError

from . import config

_db = None


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_db():
    """The application database. Tests call set_db() with an in-memory stand-in first."""
    global _db
    if _db is None:
        client = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=3000, appname="lateral")
        _db = client[config.MONGO_DB]
    return _db


def set_db(db) -> None:
    global _db
    _db = db


# Collections and the fields MongoDB itself must check (on top of the API's own validation).
_STR, _DATE = {"bsonType": "string"}, {"bsonType": "date"}
VALIDATORS = {
    "users": {"required": ["username", "password_hash", "role", "disabled", "created_at"],
              "properties": {"username": _STR, "password_hash": _STR, "role": {"enum": ["admin", "analyst", "viewer"]},
                             "disabled": {"bsonType": "bool"}, "created_at": _DATE}},
    "portal_users": {"required": ["username", "password_hash", "role", "created_at"],
                     "properties": {"username": _STR, "password_hash": _STR, "role": {"enum": ["employee", "admin"]},
                                    "created_at": _DATE}},
    "security_events": {"required": ["event_id", "source_id", "provenance", "event_type", "ts", "received_at", "status"],
                        "properties": {"event_id": _STR, "source_id": _STR, "event_type": _STR, "ts": _DATE, "received_at": _DATE,
                                       "provenance": {"enum": ["live-portal", "live-windows", "replay-lanl", "test-fixture", "live-external"]},
                                       "status": {"enum": ["pending", "processing", "done", "failed"]}}},
    "monitored_sources": {"required": ["source_id", "kind", "key_hash", "enabled", "created_at"],
                          "properties": {"source_id": _STR, "kind": {"enum": ["portal", "windows", "replay", "test", "external"]},
                                         "key_hash": _STR, "enabled": {"bsonType": "bool"}}},
    "alerts": {"required": ["alert_id", "rule_id", "severity", "status", "created_at", "event_ids"],
               "properties": {"alert_id": _STR, "rule_id": _STR, "status": {"enum": ["new", "acknowledged", "closed"]},
                              "severity": {"enum": ["informational", "low", "medium", "high", "critical"]}}},
    "evidence_archive": {"required": ["event_id", "ts", "archived_at", "alert_ids"],
                         "properties": {"event_id": _STR, "ts": _DATE, "archived_at": _DATE, "alert_ids": {"bsonType": "array"}}},
    "identities": {"required": ["identity_id", "name", "accounts", "devices", "created_at"],
                   "properties": {"identity_id": _STR, "name": _STR, "accounts": {"bsonType": "array"},
                                  "devices": {"bsonType": "array"}, "created_at": _DATE}},
    "incidents": {"required": ["incident_id", "title", "severity", "status", "created_at", "updated_at"],
                  "properties": {"incident_id": _STR, "title": _STR,
                                 "status": {"enum": ["new", "open", "investigating", "confirmed", "dismissed", "inconclusive",
                                                     "resolved", "closed"]},
                                 "severity": {"enum": ["informational", "low", "medium", "high", "critical"]}}},
}
OTHER = ["sessions", "login_attempts", "feature_windows", "campaigns", "analyst_actions", "notifications", "audit_logs",
         "model_versions", "processing_jobs", "detection_rules", "system_settings", "worker_status", "rule_counters",
         "notification_stats", "portal_sessions", "source_auth_failures", "behaviour_dirty", "behaviour_seen", "behaviour_hours",
         "behaviour_scores"]


def _indexes(db) -> None:
    ix = lambda name, keys, **kw: db[name].create_index(keys, **kw)
    ix("users", [("username", ASCENDING)], unique=True)
    ix("portal_users", [("username", ASCENDING)], unique=True)
    ix("sessions", [("token_hash", ASCENDING)], unique=True)
    ix("sessions", [("expires_at", ASCENDING)], expireAfterSeconds=0)          # MongoDB removes expired sessions itself
    ix("login_attempts", [("key", ASCENDING), ("at", DESCENDING)])
    ix("login_attempts", [("at", ASCENDING)], expireAfterSeconds=24 * 3600)
    ix("security_events", [("event_id", ASCENDING)], unique=True)                # the same event can never be stored twice
    ix("security_events", [("status", ASCENDING), ("received_at", ASCENDING)])  # queue length, retention
    ix("security_events", [("status", ASCENDING), ("priority", ASCENDING), ("received_at", ASCENDING)])   # the worker's queue
    ix("security_events", [("ts", DESCENDING)])
    ix("security_events", [("account", ASCENDING), ("ts", DESCENDING)])
    ix("security_events", [("host", ASCENDING), ("ts", DESCENDING)])
    ix("security_events", [("host", ASCENDING), ("event_type", ASCENDING), ("ts", DESCENDING)])   # DNS and connection rules
    ix("security_events", [("host", ASCENDING), ("event_type", ASCENDING), ("dest", ASCENDING)])
    ix("security_events", [("source_id", ASCENDING), ("ts", DESCENDING)])
    ix("security_events", [("event_type", ASCENDING), ("ts", DESCENDING)])
    ix("monitored_sources", [("source_id", ASCENDING)], unique=True)
    ix("monitored_sources", [("key_hash", ASCENDING)], unique=True)
    ix("alerts", [("alert_id", ASCENDING)], unique=True)
    ix("alerts", [("dedupe_key", ASCENDING)])
    ix("alerts", [("active_key", ASCENDING)], unique=True, sparse=True)       # one current alert per rule and entity (req. 22)
    ix("alerts", [("status", ASCENDING), ("created_at", DESCENDING)])
    ix("alerts", [("incident_id", ASCENDING)])
    ix("alerts", [("updated_at", DESCENDING)])                                    # the console's change check
    ix("alerts", [("event_ids", ASCENDING)])                                      # which alerts cite an event (retention)
    ix("evidence_archive", [("event_id", ASCENDING)], unique=True)
    ix("identities", [("identity_id", ASCENDING)], unique=True)
    ix("identities", [("accounts.source", ASCENDING), ("accounts.account", ASCENDING)])
    ix("identities", [("devices.kind", ASCENDING), ("devices.value", ASCENDING)])
    ix("incidents", [("incident_id", ASCENDING)], unique=True)
    ix("incidents", [("status", ASCENDING), ("updated_at", DESCENDING)])
    ix("incidents", [("correlation_key", ASCENDING), ("status", ASCENDING)])
    ix("incidents", [("open_key", ASCENDING)], unique=True, sparse=True)      # one current open incident per key (req. 22)
    ix("notifications", [("created_at", DESCENDING)])
    ix("notifications", [("last_at", DESCENDING)])
    ix("notifications", [("dedupe_key", ASCENDING)])
    ix("analyst_actions", [("incident_id", ASCENDING), ("at", ASCENDING)])
    ix("audit_logs", [("at", DESCENDING)])
    ix("detection_rules", [("rule_id", ASCENDING)], unique=True)
    ix("system_settings", [("key", ASCENDING)], unique=True)
    ix("model_versions", [("version", ASCENDING)], unique=True)
    ix("worker_status", [("worker_id", ASCENDING)], unique=True)
    ix("rule_counters", [("rule_id", ASCENDING)], unique=True)
    ix("source_auth_failures", [("ip", ASCENDING), ("hour", ASCENDING)], unique=True)
    ix("source_auth_failures", [("hour", ASCENDING)], expireAfterSeconds=7 * 86400)    # refused-key records go after 7 days
    ix("portal_sessions", [("ref", ASCENDING)], unique=True)
    ix("portal_sessions", [("username", ASCENDING), ("ended_at", ASCENDING)])
    ix("portal_sessions", [("started_at", ASCENDING)], expireAfterSeconds=30 * 86400)   # old session records go after 30 days
    ix("notification_stats", [("hour", DESCENDING)], unique=True)
    ix("behaviour_dirty", [("env", ASCENDING), ("kind", ASCENDING), ("key", ASCENDING), ("hour", ASCENDING)], unique=True)
    ix("behaviour_dirty", [("hour", ASCENDING), ("marked_at", ASCENDING)])
    ix("behaviour_seen", [("env", ASCENDING), ("kind", ASCENDING), ("scope", ASCENDING), ("value", ASCENDING)], unique=True)
    ix("behaviour_hours", [("env", ASCENDING), ("hour", ASCENDING)], unique=True)
    ix("behaviour_scores", [("env", ASCENDING), ("account", ASCENDING), ("hour", ASCENDING)], unique=True)
    ix("behaviour_scores", [("env", ASCENDING), ("scored_at", DESCENDING)])
    ix("behaviour_scores", [("env", ASCENDING), ("score", DESCENDING)])
    ix("security_events", [("details.src_host", ASCENDING), ("ts", DESCENDING)])    # accounts active on a computer (model)


def init_db(db=None) -> dict:
    """Create collections with their validation rules and every index. Safe to run again: nothing is dropped."""
    db = db if db is not None else get_db()
    report = {"validators": [], "validator_skipped": []}
    existing = set(db.list_collection_names())
    for name, schema in VALIDATORS.items():
        rule = {"$jsonSchema": {"bsonType": "object", **schema}}
        try:
            if name in existing:
                db.command("collMod", name, validator=rule, validationLevel="strict")
            else:
                db.create_collection(name, validator=rule, validationLevel="strict")
            report["validators"].append(name)
        except (NotImplementedError, OperationFailure, CollectionInvalid, TypeError):
            # the in-memory test database does not support validators; the real MongoDB does
            if name not in set(db.list_collection_names()):
                db.create_collection(name)
            report["validator_skipped"].append(name)
    for name in OTHER:
        if name not in set(db.list_collection_names()):
            db.create_collection(name)
    _indexes(db)
    return report


def health(db=None) -> dict:
    db = db if db is not None else get_db()
    try:
        db.command("ping")
        return {"ok": True, "pending_events": db.security_events.count_documents({"status": "pending"}),
                "failed_events": db.security_events.count_documents({"status": "failed"})}
    except (PyMongoError, NotImplementedError) as exc:
        return {"ok": False, "error": type(exc).__name__}


def audit(db, actor: str, action: str, target: str = "", details: dict | None = None, ip: str = "") -> None:
    """One line in the audit log for every change and every sign-in. Never pass passwords or tokens here."""
    db.audit_logs.insert_one({"at": now(), "actor": actor, "action": action, "target": target, "details": details or {}, "ip": ip})
