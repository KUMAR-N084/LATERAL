"""The common event format every source sends, and how an incoming event is checked and stored.

A source never decides its own provenance or event id: the server sets both from the source's key, so a portal
cannot pretend to be a Windows computer and the same event cannot be stored twice.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import config
from .db import now

EVENT_TYPES = (
    # employee portal
    "auth.login.success", "auth.login.failure", "auth.logout", "resource.access", "resource.denied", "file.download",
    "session.activity",
    # Windows computers (Security log 4624/4625/4688, Sysmon 1/3/22)
    "windows.logon.success", "windows.logon.failure", "process.start", "network.connection", "dns.query",
)
# What each kind of source may send (requirement 20). Replayed history, test fixtures and external tools may send any type.
ALLOWED_TYPES = {
    "portal": {"auth.login.success", "auth.login.failure", "auth.logout", "resource.access", "resource.denied", "file.download",
               "session.activity"},
    "windows": {"windows.logon.success", "windows.logon.failure", "process.start", "network.connection", "dns.query"},
}
PROVENANCE = {"portal": "live-portal", "windows": "live-windows", "replay": "replay-lanl", "test": "test-fixture",
              "external": "live-external"}
SECRET_WORDS = ("password", "passwd", "secret", "token", "cookie", "authorization", "apikey", "api_key")
_ID = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")
_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")
LATE_AFTER = timedelta(minutes=5)          # an event that arrives this much after it happened is flagged "late"


class EventIn(BaseModel):
    """One event as a source sends it. Unknown fields are refused, every text field has a length limit."""
    model_config = ConfigDict(extra="forbid")

    source_event_id: str = Field(min_length=1, max_length=128)
    event_type: Literal[EVENT_TYPES]
    ts: datetime
    outcome: Literal["success", "failure", "denied", "info"] = "info"
    account: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=128)
    src_ip: str | None = Field(default=None, max_length=64)
    session_ref: str | None = Field(default=None, max_length=64)      # a random reference, never the session cookie
    resource: str | None = Field(default=None, max_length=256)
    process: str | None = Field(default=None, max_length=260)
    parent_process: str | None = Field(default=None, max_length=260)
    dest: str | None = Field(default=None, max_length=256)            # a domain name, or ip:port for a connection
    details: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("source_event_id")
    @classmethod
    def _id(cls, v):
        if not _ID.match(v):
            raise ValueError("source_event_id may use letters, digits and . _ : - only")
        return v

    @field_validator("ts")
    @classmethod
    def _aware(cls, v):
        if v.tzinfo is None:
            raise ValueError("ts must carry a time zone, e.g. 2026-12-07T10:15:00+05:30 or ...Z")
        return v

    @field_validator("src_ip")
    @classmethod
    def _ip(cls, v):
        if v is not None:
            ipaddress.ip_address(v)          # raises ValueError for anything that is not an address
        return v

    @field_validator("account", "host", "resource", "process", "parent_process", "dest", "session_ref")
    @classmethod
    def _text(cls, v):
        if v is None:
            return v
        v = v.strip()
        if any(ch in v for ch in "\x00\r\n"):
            raise ValueError("control characters are not allowed")
        return v or None

    @field_validator("details")
    @classmethod
    def _details(cls, v):
        if len(v) > 20:
            raise ValueError("at most 20 detail fields")
        out = {}
        for k, val in v.items():
            if not _KEY.match(k):                     # also keeps out MongoDB operators such as $where or dotted keys
                raise ValueError(f"detail field name not allowed: {k[:40]!r}")
            if isinstance(val, str):
                val = val[:512]
            if any(w in k.lower() for w in SECRET_WORDS):
                val = "[redacted]"                    # a source must not send secrets; if one does, they are not stored
            out[k] = val
        return out


class EventBatch(BaseModel):
    """A batch is checked event by event (see parse_event), so one malformed event is refused on its own and the others
    are stored."""
    model_config = ConfigDict(extra="forbid")
    events: list[dict[str, Any]] = Field(min_length=1)


def parse_event(raw) -> tuple[EventIn | None, str | None, str | None]:
    """(event, None, None) when valid; otherwise (None, its source_event_id when that part is safe, a reason naming the
    fields only, never echoing what was sent)."""
    if isinstance(raw, EventIn):
        return raw, None, None
    try:
        return EventIn.model_validate(raw), None, None
    except ValidationError as e:
        fields = sorted({".".join(str(x) for x in err["loc"]) or "event" for err in e.errors()})[:6]
        sid = raw.get("source_event_id") if isinstance(raw, dict) else None
        sid = sid if isinstance(sid, str) and _ID.match(sid) else None
        return None, sid, "invalid fields: " + ", ".join(fields)


def short_host(name: str) -> str:
    """A computer's name without its domain, in lower case: Windows writes LAPTOP-A in one place and laptop-a.home in another."""
    return name.strip().split(".")[0].lower()


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def event_id(source_id: str, source_event_id: str) -> str:
    return hashlib.sha256(f"{source_id}|{source_event_id}".encode("utf-8")).hexdigest()[:32]


def check_time(ts_utc: datetime, received: datetime, source_kind: str) -> str | None:
    """Reason to refuse the timestamp, or None. Replayed history may be old; live events may not."""
    if source_kind == "replay":
        return None
    if ts_utc > received + timedelta(seconds=config.FUTURE_SKEW_SECONDS):
        return "timestamp is in the future"
    if ts_utc < received - timedelta(days=config.LATE_EVENT_DAYS):
        return f"timestamp is more than {config.LATE_EVENT_DAYS} days old"
    return None


# Bulk telemetry (Sysmon connections and DNS lookups) arrives by the thousand; sign-ins, intranet activity and program starts
# are checked first, so a burst of bulk events never delays their alerts (9 Dec 2026, from the laptop run with Sysmon).
# Order does not change results: late events are checked again against what was checked before them (requirement 15).
BULK_TYPES = {"network.connection", "dns.query"}


def priority_of(event_type: str) -> int:
    return 1 if event_type in BULK_TYPES else 0


def to_document(ev: EventIn, source: dict) -> tuple[dict | None, str | None]:
    """The stored form of one event, or (None, reason) when it is refused."""
    received = now()
    ts = ev.ts.astimezone(timezone.utc).replace(tzinfo=None)
    reason = check_time(ts, received, source["kind"])
    if reason:
        return None, reason
    allowed = ALLOWED_TYPES.get(source["kind"])
    if allowed is not None and ev.event_type not in allowed:
        return None, f"a {source['kind']} source may not send {ev.event_type} events"
    if source["kind"] == "windows" and source.get("host") and ev.host and short_host(ev.host) != short_host(source["host"]):
        return None, "the event names a different computer from the one this source is registered for"
    doc = ev.model_dump()
    doc.update(ts=ts, event_id=event_id(source["source_id"], ev.source_event_id), source_id=source["source_id"],
               source_kind=source["kind"], provenance=PROVENANCE[source["kind"]], received_at=received,
               late=bool(received - ts > LATE_AFTER), status="pending", attempts=0, priority=priority_of(ev.event_type))
    if source.get("host") and not doc.get("host"):
        doc["host"] = source["host"]
    return doc, None
