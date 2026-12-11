"""LATERAL API (FastAPI): the only way into the live system.

Run:  uvicorn lateral_ops.api:app --host 127.0.0.1 --port 8000      (from the `operational` folder; see start.bat)
Docs: http://127.0.0.1:8000/docs

Every response is {"ok": true, "data": ..., "meta": {...}} or {"ok": false, "error": {"code": ..., "message": ...}}.
Console users send `Authorization: Bearer <token>`; event sources send `X-Source-Key: <key>`.
"""
import logging
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Literal

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from pymongo.errors import DuplicateKeyError, PyMongoError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, config, security
from .db import audit, get_db, health, now
from .events import EVENT_TYPES, PROVENANCE, EventBatch, EventIn, key_hash, parse_event, short_host, to_document

config.LOG_DIR.mkdir(parents=True, exist_ok=True)
log = logging.getLogger("lateral.api")
if not log.handlers:
    h = RotatingFileHandler(config.LOG_DIR / "api.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(h)
    log.setLevel(logging.INFO)

app = FastAPI(title="LATERAL API", version=__version__,
              description="Live event ingestion, detection results, incidents and administration for the LATERAL console.",
              **({} if config.API_DOCS else {"docs_url": None, "redoc_url": None, "openapi_url": None}))


class BodyLimit:
    """Refuses a request body larger than MAX_BODY_BYTES before the application reads it (requirement 21): at once when
    the declared Content-Length is too large, or as soon as the bytes received pass the limit when no length is sent."""

    def __init__(self, inner, limit: int):
        self.inner, self.limit = inner, limit

    async def _refuse(self, send):
        body = b'{"ok": false, "error": {"code": "too_large", "message": "The request is larger than the server accepts."}}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        length = dict(scope.get("headers") or []).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self.limit):
            return await self._refuse(send)
        state = {"seen": 0, "over": False, "answered": False}

        async def counted():
            if state["over"]:                    # nothing more is read once the limit is passed
                return {"type": "http.request", "body": b"", "more_body": False}
            msg = await receive()
            if msg["type"] == "http.request":
                state["seen"] += len(msg.get("body", b""))
                if state["seen"] > self.limit:  # cut the body off here; the app's answer is replaced below
                    state["over"] = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return msg

        async def guarded(msg):
            if not state["over"]:
                return await send(msg)
            if not state["answered"]:            # FastAPI turns a failed body read into its own 400, so swap the answer
                state["answered"] = True
                await self._refuse(send)

        await self.inner(scope, counted, guarded)


app.add_middleware(BodyLimit, limit=config.MAX_BODY_BYTES)
_ip_window: dict = defaultdict(deque)
_UNLIMITED = ("/api/v1/events", "/api/v1/sources/heartbeat", "/api/v1/health")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


def ok(data=None, **meta) -> dict:
    return {"ok": True, "data": data, "meta": meta}


def _error(status: int, code: str, message: str, extra: dict | None = None) -> JSONResponse:
    body = {"ok": False, "error": {"code": code, "message": message, **(extra or {})}}
    return JSONResponse(body, status_code=status)


@app.exception_handler(ApiError)
async def _api_error(_, exc: ApiError):
    resp = _error(exc.status, exc.code, exc.message)
    if exc.code == "rate_limited":               # how long a sender should wait: the limits count over one minute
        resp.headers["Retry-After"] = "60"
    return resp


@app.exception_handler(RequestValidationError)
async def _validation_error(_, exc: RequestValidationError):
    # the field and the problem, never the submitted value (it may hold a password)
    problems = [{"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "problem": e.get("msg", "")} for e in exc.errors()][:20]
    return _error(422, "invalid_input", "The request did not pass validation.", {"problems": problems})


@app.exception_handler(StarletteHTTPException)
async def _http_error(_, exc: StarletteHTTPException):
    return _error(exc.status_code, "http_error", str(exc.detail))


@app.exception_handler(PyMongoError)
async def _db_error(_, exc: PyMongoError):
    log.error("database error: %s", type(exc).__name__)
    return _error(503, "database_unavailable", "The database is not reachable. Check that the MongoDB service is running.")


@app.exception_handler(Exception)
async def _unexpected(_, exc: Exception):
    log.exception("unexpected error")
    return _error(500, "internal_error", "Something went wrong on the server. The details are in the API log.")


@app.middleware("http")
async def _request_log(request: Request, call_next):
    t0 = time.perf_counter()
    path = request.url.path
    if not path.startswith(_UNLIMITED):       # ingestion and health have their own limits
        ip = client_ip(request)
        q, t = _ip_window[ip], time.monotonic()
        while q and t - q[0] > 60:
            q.popleft()
        if len(q) >= config.API_PER_IP_PER_MINUTE:
            log.warning("rate limit: %s %s from %s", request.method, path, ip)
            return _error(429, "rate_limited", "Too many requests from this address; wait a minute.")
        q.append(t)
    response = await call_next(request)
    # path only: no query string, no headers, so tokens and keys never reach the log
    log.info("%s %s %s %.0fms %s", request.method, request.url.path, response.status_code, (time.perf_counter() - t0) * 1000,
             request.client.host if request.client else "-")
    return response


# ------------------------------------------------------------------ dependencies
def db_dep():
    return get_db()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def current_user(authorization: str | None = Header(default=None), db=Depends(db_dep)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise ApiError(401, "not_signed_in", "Sign in first.")
    user = security.session_user(db, authorization[7:].strip())
    if user is None:
        raise ApiError(401, "session_expired", "The session has ended. Sign in again.")
    return user


def require(permission: str):
    def check(user: dict = Depends(current_user)) -> dict:
        if not security.can(user["role"], permission):
            raise ApiError(403, "forbidden", f"The {user['role']} role may not do this.")
        return user
    return check


_ingest_window: dict = defaultdict(deque)
INGEST_PER_MINUTE = 6000


def _refused_source(db, request: Request, reason: str, key: str | None, source_id: str | None = None) -> None:
    """Record a refused source key (requirement 20): counted per address and hour, and in the audit log at most once per
    address every 10 minutes. Only the first 12 characters of the key's hash are kept, never the key."""
    t, ip = now(), client_ip(request)
    hour = t.replace(minute=0, second=0, microsecond=0)
    doc = db.source_auth_failures.find_one_and_update(
        {"ip": ip, "hour": hour}, {"$inc": {"count": 1}, "$set": {"last_at": t, "last_reason": reason, "source_id": source_id,
                                                                  "key_fingerprint": key_hash(key)[:12] if key else None}},
        upsert=True, return_document=True)
    last_audit = doc.get("audited_at")
    if last_audit is None or (t - last_audit).total_seconds() > 600:
        db.source_auth_failures.update_one({"_id": doc["_id"]}, {"$set": {"audited_at": t}})
        audit(db, source_id or "unknown source", "source.refused", source_id or "", {"reason": reason, "count_this_hour": doc.get("count", 1),
                                                                                    "key_fingerprint": key_hash(key)[:12] if key else None}, ip)


def event_source(request: Request, x_source_key: str | None = Header(default=None), db=Depends(db_dep)) -> dict:
    if not x_source_key:
        _refused_source(db, request, "no key", None)
        raise ApiError(401, "no_source_key", "Event sources must send their X-Source-Key.")
    src = db.monitored_sources.find_one({"key_hash": key_hash(x_source_key)})
    if src is None:
        _refused_source(db, request, "unknown key", x_source_key)
        raise ApiError(401, "unknown_source", "This source key is not registered.")
    if not src.get("enabled", False):
        _refused_source(db, request, "disabled source", x_source_key, src["source_id"])
        raise ApiError(403, "source_disabled", "This source has been disabled by an administrator.")
    return src


def _pin_host(db, src: dict, host: str | None) -> dict:
    """A Windows source registered without a computer name is tied to the first one it reports (trust on first use);
    the pin is audited and shown on the Sources page, and from then on other names are refused."""
    if src["kind"] != "windows" or src.get("host") or not host:
        return src
    r = db.monitored_sources.update_one({"_id": src["_id"], "host": {"$in": [None, ""]}}, {"$set": {"host": host, "host_pinned_at": now()}})
    if r.modified_count:
        audit(db, "LATERAL API", "source.host_pinned", src["source_id"], {"host": host})
    return db.monitored_sources.find_one({"_id": src["_id"]})


def _rate_ok(source_id: str, n: int) -> bool:
    q, t = _ingest_window[source_id], time.monotonic()
    while q and t - q[0][0] > 60:
        q.popleft()
    if sum(c for _, c in q) + n > INGEST_PER_MINUTE:
        return False
    q.append((t, n))
    return True


def page_args(page: int = Query(1, ge=1, le=10_000), page_size: int = Query(50, ge=1, le=200)) -> tuple[int, int]:
    return page, page_size


def clean(doc: dict, drop=("_id",)) -> dict:
    out = {k: v for k, v in doc.items() if k not in drop}
    for k, v in out.items():
        if hasattr(v, "isoformat"):
            out[k] = v.isoformat() + "Z"
    return out


def paged(cursor_fn, total: int, page: int, page_size: int, drop=("_id",)) -> dict:
    items = [clean(d, drop) for d in cursor_fn().skip((page - 1) * page_size).limit(page_size)]
    return ok(items, page=page, page_size=page_size, total=total)


# ------------------------------------------------------------------ health
@app.get("/api/v1/health", tags=["health"])
def get_health(db=Depends(db_dep)):
    """Public: is the API up and can it reach the database. No counts or names."""
    h = health(db)
    return ok({"api": "up", "database": "up" if h["ok"] else "down", "version": __version__})


@app.get("/api/v1/health/details", tags=["health"])
def get_health_details(db=Depends(db_dep), _=Depends(require("dashboard:read"))):
    workers = []
    for w in db.worker_status.find({}, {"_id": 0}):
        alive = bool(w.get("last_beat")) and (now() - w["last_beat"]).total_seconds() < WORKER_STALE_SECONDS
        workers.append(clean(w) | {"alive": alive})
    from .worker import resources
    stale = [s["source_id"] for s in db.monitored_sources.find({"kind": "windows", "enabled": True})
             if s.get("last_heartbeat") and (now() - s["last_heartbeat"]).total_seconds() < HEARTBEAT_STALE_SECONDS
             and (not s.get("last_seen") or (now() - s["last_seen"]).total_seconds() > config.STALE_EVENTS_MINUTES * 60)]
    return ok({"database": health(db), "workers": workers, "api_version": __version__, "api_resources": resources(),
               "queue": {"pending": db.security_events.count_documents({"status": "pending"}),
                         "processing": db.security_events.count_documents({"status": "processing"}),
                         "failed": db.security_events.count_documents({"status": "failed"})},
               "stale_sources": stale})


WORKER_STALE_SECONDS = 30


# ------------------------------------------------------------------ console sign-in
class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


@app.post("/api/v1/auth/login", tags=["auth"])
def login(body: LoginIn, request: Request, db=Depends(db_dep)):
    ip = client_ip(request)
    name = body.username.strip().lower()
    lock = security.lock_state(db, name, ip)
    if lock:
        why, mins = lock
        audit(db, name, "login.locked", details={"lock": why, "minutes_left": mins}, ip=ip)
        raise ApiError(429, "locked", f"This account is locked for {mins} more minute{'s' * (mins != 1)} after too many wrong "
                                      "passwords. Other accounts can still sign in." if why == "account" else
                                      f"Too many wrong passwords from this address. Try again in {mins} minute{'s' * (mins != 1)}.")
    user = security.authenticate(db, name, body.password)
    security.record_attempt(db, name, ip, user is not None)
    if user is None:
        audit(db, name, "login.failed", ip=ip)
        raise ApiError(401, "bad_credentials", "Wrong username or password.")
    token, expires = security.new_session(db, user, ip)
    audit(db, user["username"], "login.ok", ip=ip)
    return ok({"token": token, "expires_at": expires.isoformat() + "Z",
               "user": {"username": user["username"], "role": user["role"], "display_name": user.get("display_name", user["username"])}})


@app.post("/api/v1/auth/logout", tags=["auth"])
def logout(request: Request, authorization: str | None = Header(default=None), db=Depends(db_dep), user=Depends(current_user)):
    security.end_session(db, authorization[7:].strip())
    audit(db, user["username"], "logout", ip=client_ip(request))
    return ok({"signed_out": True})


@app.get("/api/v1/auth/me", tags=["auth"])
def me(user=Depends(current_user)):
    return ok({k: user[k] for k in ("username", "role", "display_name")} | {"permissions": sorted(security.PERMISSIONS[user["role"]])})


# ------------------------------------------------------------------ console users (administrators only)
class UserIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9._-]+$")
    password: str = Field(min_length=1, max_length=256)
    role: str = Field(pattern=r"^(admin|analyst|viewer)$")
    display_name: str | None = Field(default=None, max_length=64)


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = Field(default=None, pattern=r"^(admin|analyst|viewer)$")
    disabled: bool | None = None
    password: str | None = Field(default=None, max_length=256)
    display_name: str | None = Field(default=None, max_length=64)


@app.get("/api/v1/users", tags=["users"])
def list_users(db=Depends(db_dep), _=Depends(require("users:manage"))):
    return ok([clean(u) for u in db.users.find({}, {"_id": 0, "password_hash": 0}).sort("username", 1)])


@app.post("/api/v1/users", tags=["users"], status_code=201)
def create_user(body: UserIn, request: Request, db=Depends(db_dep), actor=Depends(require("users:manage"))):
    name = body.username.lower()
    problem = security.password_problem(body.password, name)
    if problem:
        raise ApiError(422, "weak_password", problem)
    try:
        db.users.insert_one({"username": name, "password_hash": security.hash_password(body.password), "role": body.role,
                             "display_name": body.display_name or name, "disabled": False, "created_at": now(),
                             "created_by": actor["username"]})
    except DuplicateKeyError:
        raise ApiError(409, "exists", "That username is already taken.")
    audit(db, actor["username"], "user.create", name, {"role": body.role}, client_ip(request))
    return ok({"username": name, "role": body.role})


@app.patch("/api/v1/users/{username}", tags=["users"])
def update_user(username: str, body: UserPatch, request: Request, db=Depends(db_dep), actor=Depends(require("users:manage"))):
    name = username.lower()
    target = db.users.find_one({"username": name})
    if target is None:
        raise ApiError(404, "not_found", "No such user.")
    changes = {}
    if body.role is not None:
        changes["role"] = body.role
    if body.disabled is not None:
        changes["disabled"] = body.disabled
    if body.display_name is not None:
        changes["display_name"] = body.display_name
    if body.password is not None:
        problem = security.password_problem(body.password, name)
        if problem:
            raise ApiError(422, "weak_password", problem)
        changes["password_hash"] = security.hash_password(body.password)
    losing_admin = target["role"] == "admin" and (changes.get("role", "admin") != "admin" or changes.get("disabled"))
    if losing_admin and db.users.count_documents({"role": "admin", "disabled": False}) <= 1:
        raise ApiError(409, "last_admin", "This is the last active administrator; create another one first.")
    if not changes:
        raise ApiError(422, "nothing_to_change", "Send at least one field to change.")
    db.users.update_one({"username": name}, {"$set": changes})
    if "password_hash" in changes or changes.get("disabled") or "role" in changes:
        db.sessions.delete_many({"username": name})      # the change takes effect at once: the user signs in again
    audit(db, actor["username"], "user.update", name, {k: v for k, v in changes.items() if k != "password_hash"}
          | ({"password": "changed"} if "password_hash" in changes else {}), client_ip(request))
    return ok({"username": name, "changed": sorted(k if k != "password_hash" else "password" for k in changes)})


# ------------------------------------------------------------------ event sources
class SourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_id: str = Field(min_length=3, max_length=48, pattern=r"^[a-zA-Z0-9._-]+$")
    kind: str = Field(pattern=r"^(portal|windows|replay|test|external)$")
    name: str = Field(min_length=1, max_length=80)
    host: str | None = Field(default=None, max_length=128)


class SourcePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class GapIn(BaseModel):
    """A stretch the Windows collector could not read (see collector.agent)."""
    model_config = ConfigDict(extra="forbid")
    channel: str = Field(max_length=60)
    kind: Literal["not running", "unreadable", "failing", "overwritten", "log cleared", "checkpoint damaged"]
    start: str | None = Field(default=None, max_length=40)
    end: str | None = Field(default=None, max_length=40)
    records: int | None = Field(default=None, ge=0)
    detail: str = Field(default="", max_length=400)


class CollectionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    last_collected: str | None = Field(default=None, max_length=40)
    error: str | None = Field(default=None, max_length=300)
    gaps: list[GapIn] = Field(default_factory=list, max_length=20)


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str | None = Field(default=None, max_length=32)
    host: str | None = Field(default=None, max_length=128)
    channels: dict[str, str] = Field(default_factory=dict)        # e.g. {"Security": "reading", "Sysmon": "not installed"}
    sent_total: int | None = Field(default=None, ge=0)
    last_error: str | None = Field(default=None, max_length=300)
    pending: int | None = Field(default=None, ge=0)                 # waiting in the source's outbox
    rejected_total: int | None = Field(default=None, ge=0)          # refused by LATERAL, kept in the source's dead letters
    duplicate_total: int | None = Field(default=None, ge=0)
    last_success: str | None = Field(default=None, max_length=40)   # the source's last confirmed delivery (ISO time)
    collection: CollectionIn | None = None                          # Windows collector only


HEARTBEAT_STALE_SECONDS = 120


def _source_view(s: dict) -> dict:
    out = clean(s, drop=("_id", "key_hash"))
    beat = s.get("last_heartbeat") or s.get("last_seen")
    out["online"] = bool(beat) and (now() - beat).total_seconds() < HEARTBEAT_STALE_SECONDS
    return out


@app.get("/api/v1/sources", tags=["sources"])
def list_sources(db=Depends(db_dep), _=Depends(require("sources:read"))):
    return ok([_source_view(s) for s in db.monitored_sources.find().sort("source_id", 1)])


@app.post("/api/v1/sources", tags=["sources"], status_code=201)
def create_source(body: SourceIn, request: Request, db=Depends(db_dep), actor=Depends(require("sources:manage"))):
    key = secrets.token_urlsafe(32)
    try:
        db.monitored_sources.insert_one({"source_id": body.source_id, "kind": body.kind, "name": body.name, "host": body.host,
                                         "key_hash": key_hash(key), "enabled": True, "created_at": now(),
                                         "created_by": actor["username"], "events_total": 0})
    except DuplicateKeyError:
        raise ApiError(409, "exists", "A source with this id already exists.")
    audit(db, actor["username"], "source.create", body.source_id, {"kind": body.kind}, client_ip(request))
    return ok({"source_id": body.source_id, "key": key,
               "note": "Copy the key now into the source's .env file: it is shown only once and stored only as a hash."})


@app.post("/api/v1/sources/{source_id}/rotate", tags=["sources"])
def rotate_source_key(source_id: str, request: Request, db=Depends(db_dep), actor=Depends(require("sources:manage"))):
    key = secrets.token_urlsafe(32)
    r = db.monitored_sources.update_one({"source_id": source_id}, {"$set": {"key_hash": key_hash(key), "rotated_at": now()}})
    if r.matched_count == 0:
        raise ApiError(404, "not_found", "No such source.")
    audit(db, actor["username"], "source.rotate_key", source_id, ip=client_ip(request))
    return ok({"source_id": source_id, "key": key, "note": "The old key stops working now."})


@app.patch("/api/v1/sources/{source_id}", tags=["sources"])
def update_source(source_id: str, body: SourcePatch, request: Request, db=Depends(db_dep), actor=Depends(require("sources:manage"))):
    r = db.monitored_sources.update_one({"source_id": source_id}, {"$set": {"enabled": body.enabled}})
    if r.matched_count == 0:
        raise ApiError(404, "not_found", "No such source.")
    audit(db, actor["username"], "source.enable" if body.enabled else "source.disable", source_id, ip=client_ip(request))
    return ok({"source_id": source_id, "enabled": body.enabled})


@app.post("/api/v1/sources/heartbeat", tags=["ingest"])
def heartbeat(body: HeartbeatIn, db=Depends(db_dep), src=Depends(event_source)):
    src = _pin_host(db, src, body.host)
    if src["kind"] == "windows" and src.get("host") and body.host and short_host(body.host) != short_host(src["host"]):
        raise ApiError(403, "wrong_host", "This key belongs to another computer.")
    db.monitored_sources.update_one({"_id": src["_id"]}, {"$set": {"last_heartbeat": now(), "collector": body.model_dump()}})
    return ok({"source_id": src["source_id"], "received_at": now().isoformat() + "Z"})


# ------------------------------------------------------------------ ingestion
def _ingest(events: list, src: dict, db) -> dict:
    if len(events) > config.MAX_BATCH:
        raise ApiError(413, "batch_too_large", f"Send at most {config.MAX_BATCH} events in one request.")
    if not _rate_ok(src["source_id"], len(events)):
        raise ApiError(429, "rate_limited", f"More than {INGEST_PER_MINUTE} events a minute from this source; slow down.")
    accepted, duplicates, rejected, late, results = 0, 0, [], 0, []
    if src["kind"] == "windows" and not src.get("host"):
        first = next((r.get("host") for r in events if isinstance(r, dict) and isinstance(r.get("host"), str) and r.get("host")), None)
        src = _pin_host(db, src, first[:128].strip() if first else None)
    for i, raw in enumerate(events):
        ev, bad_sid, bad = parse_event(raw)
        if ev is None:                     # malformed: refused on its own, the rest of the batch is still stored
            rejected.append({"index": i, "source_event_id": bad_sid, "reason": bad})
            results.append({"source_event_id": bad_sid, "status": "rejected", "reason": bad})
            continue
        doc, reason = to_document(ev, src)
        if doc is None:
            rejected.append({"index": i, "source_event_id": ev.source_event_id, "reason": reason})
            results.append({"source_event_id": ev.source_event_id, "status": "rejected", "reason": reason})
            continue
        try:
            db.security_events.insert_one(doc)
            accepted += 1
            late += doc["late"]
            results.append({"source_event_id": ev.source_event_id, "status": "accepted"})
        except DuplicateKeyError:          # sent before (a retry after a lost reply): stored once, reported as duplicate
            duplicates += 1
            results.append({"source_event_id": ev.source_event_id, "status": "duplicate"})
    db.monitored_sources.update_one({"_id": src["_id"]}, {"$set": {"last_seen": now()},
                                                           "$inc": {"events_total": accepted, "rejected_total": len(rejected)}})
    # one line per event, in the order sent, so a sender can confirm each event by its source_event_id
    return {"accepted": accepted, "duplicates": duplicates, "late": late, "rejected": rejected, "results": results}


@app.post("/api/v1/events", tags=["ingest"])
def ingest_one(event: EventIn, db=Depends(db_dep), src=Depends(event_source)):
    return ok(_ingest([event.model_dump()], src, db))


@app.post("/api/v1/events/batch", tags=["ingest"])
def ingest_batch(batch: EventBatch, db=Depends(db_dep), src=Depends(event_source)):
    return ok(_ingest(batch.events, src, db))


# ------------------------------------------------------------------ reading events
@app.get("/api/v1/events", tags=["events"])
def list_events(db=Depends(db_dep), _=Depends(require("events:read")), pg=Depends(page_args),
                account: str | None = Query(None, max_length=128), host: str | None = Query(None, max_length=128),
                event_type: str | None = Query(None, max_length=40), provenance: str | None = Query(None, max_length=20),
                source_id: str | None = Query(None, max_length=48), session_ref: str | None = Query(None, max_length=64),
                since_minutes: int | None = Query(None, ge=1, le=60 * 24 * 90),
                types: str | None = Query(None, max_length=400),
                received_from: datetime | None = Query(None), received_to: datetime | None = Query(None)):
    # every filter is a plain string compared for equality, so no request can smuggle a query operator in
    q = {}
    for field, value in (("account", account), ("host", host), ("source_id", source_id), ("session_ref", session_ref)):
        if value:
            q[field] = value
    if event_type:
        if event_type not in EVENT_TYPES:
            raise ApiError(422, "invalid_input", "Unknown event type.")
        q["event_type"] = event_type
    if provenance:
        if provenance not in PROVENANCE.values():
            raise ApiError(422, "invalid_input", "Unknown provenance.")
        q["provenance"] = provenance
    if types:                                    # several event types at once (a chart segment is a kind, not one type)
        wanted = [t for t in types.split(",") if t]
        if not wanted or any(t not in EVENT_TYPES for t in wanted):
            raise ApiError(422, "invalid_input", "Unknown event type.")
        q["event_type"] = {"$in": wanted}
    from datetime import timedelta
    if since_minutes:
        q["ts"] = {"$gte": now() - timedelta(minutes=since_minutes)}
    # a window on when LATERAL received the events: a block of the dashboard chart is counted that way, so a click on it
    # opens exactly the events it counted, even late ones from a collector catching up (9 Dec 2026)
    rec = {}
    for op, value in (("$gte", received_from), ("$lt", received_to)):
        if value is not None:
            rec[op] = value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    if rec.get("$gte") and rec.get("$lt") and rec["$gte"] >= rec["$lt"]:
        raise ApiError(422, "invalid_input", "The window ends before it starts.")
    if rec:
        q["received_at"] = rec
    page, size = pg
    return paged(lambda: db.security_events.find(q).sort([("ts", -1), ("received_at", -1)]), db.security_events.count_documents(q),
                 page, size)


# ------------------------------------------------------------------ audit log
@app.get("/api/v1/audit", tags=["audit"])
def list_audit(db=Depends(db_dep), _=Depends(require("audit:read")), pg=Depends(page_args)):
    page, size = pg
    return paged(lambda: db.audit_logs.find().sort("at", -1), db.audit_logs.count_documents({}), page, size)


# ------------------------------------------------------------------ investigation routes (alerts, incidents, ...)
from .api_cases import router as _cases_router  # noqa: E402  (imported last: it uses the helpers above)

app.include_router(_cases_router)
from .api_identities import router as _identities_router  # noqa: E402
app.include_router(_identities_router)
