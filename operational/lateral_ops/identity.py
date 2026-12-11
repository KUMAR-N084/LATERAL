"""Verified identities (requirement 9): which accounts, computers and intranet browsers belong to one person.

An administrator enters every link by hand, with how it was verified (an asset register, the person themselves). Only
these links join activity from different sources into one incident; a shared IP address or two events close in time
never do. Each join records its basis, a confidence and the evidence in words, so the analyst can see why alerts are
together.

How sure each kind of link is:
- the alert's account is a verified account of the person: high (the account is theirs);
- the alert came from a computer or intranet browser registered to the person, but its account is not one of theirs
  (or it has none): medium, because someone else may have used that device.

Identities exist only for the live network. Replayed research data and test fixtures are never joined to them, so
historical, live and test incidents stay apart.
"""
import re

from .db import now

ENVIRONMENT = {"live-portal": "live", "live-windows": "live", "live-external": "live",
               "replay-lanl": "historical", "test-fixture": "test"}
ACCOUNT_SOURCES = {"live-portal": "intranet", "live-windows": "Windows"}       # where a verified account can come from
DEVICE_KINDS = {"computer": "computer", "browser": "intranet browser"}
_BROWSER_RE = re.compile(r"^[0-9a-f]{16}$")                                   # the hash the intranet sends (portal/app.py)


def environment(provenance: str) -> str:
    return ENVIRONMENT.get(provenance, "other")


def norm(value: str) -> str:
    return value.strip().lower()


def valid_device(kind: str, value: str) -> str | None:
    """Why a device reference cannot be registered, or None when it can."""
    if kind not in DEVICE_KINDS:
        return "kind must be computer or browser"
    if kind == "browser" and not _BROWSER_RE.fullmatch(value):
        return "an intranet browser reference is the 16-character code shown on that browser's Profile page"
    if kind == "computer" and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", value):
        return "a computer name is letters, digits, dots, dashes or underscores (as Windows shows it)"
    return None


def _when(link: dict) -> str:
    return f"{link['verified_by']}, {link['verified_at']:%d %b %Y}"


def resolve(db, alert: dict) -> dict | None:
    """The person an alert belongs to, through a verified link, or None. Returns
    {"identity_id", "name", "basis", "confidence", "evidence"}."""
    prov = alert["provenance"]
    if environment(prov) != "live":
        return None
    account = norm(alert["account"]) if alert.get("account") else None
    if account and prov in ACCOUNT_SOURCES:
        ident = db.identities.find_one({"accounts": {"$elemMatch": {"source": prov, "account": account, "active": True}}})
        if ident:
            link = next(a for a in ident["accounts"] if a["source"] == prov and a["account"] == account and a["active"])
            return {"identity_id": ident["identity_id"], "name": ident["name"], "basis": "verified account", "confidence": "high",
                    "evidence": f"{ACCOUNT_SOURCES[prov]} account '{account}' belongs to {ident['name']}: "
                                f"{link['evidence']} (verified by {_when(link)})"}
    for kind, value in (("computer", alert.get("host")), ("browser", alert.get("device"))):
        if not value:
            continue
        value = norm(value)
        ident = db.identities.find_one({"devices": {"$elemMatch": {"kind": kind, "value": value, "active": True}}})
        if ident:
            link = next(d for d in ident["devices"] if d["kind"] == kind and d["value"] == value and d["active"])
            who = f"account '{account}', which is not one of theirs" if account else "no named account"
            return {"identity_id": ident["identity_id"], "name": ident["name"], "basis": f"registered {DEVICE_KINDS[kind]}",
                    "confidence": "medium",
                    "evidence": f"{DEVICE_KINDS[kind]} '{value}' is registered to {ident['name']}: {link['evidence']} "
                                f"(verified by {_when(link)}). The activity used {who}, so someone else may have used it."}
    return None


def direct_link(alert: dict) -> dict:
    """The link of an alert joined on its own account or computer, in the same source (no identity needed)."""
    what = "account" if alert["entity_type"] == "account" else "computer"
    return {"basis": f"same {what}", "confidence": "high",
            "evidence": f"Same {what} '{alert['entity']}' in the same source ({alert['provenance']})."}


def link_record(alert: dict, link: dict) -> dict:
    """What an incident keeps about one joined alert, to show why it is there."""
    return {"alert_id": alert["alert_id"], "rule_id": alert["rule_id"], "source": alert["provenance"],
            "account": alert.get("account"), "host": alert.get("host"), "device": alert.get("device"),
            "first_seen": alert["first_seen"], "last_seen": alert["last_seen"],
            "basis": link["basis"], "confidence": link["confidence"], "evidence": link["evidence"], "at": now()}
