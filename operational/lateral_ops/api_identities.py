"""Identities: which accounts, computers and intranet browsers belong to one person (see identity.py).

Administrators add and remove links, each with how it was verified; analysts can read them. A removed link is kept,
marked removed, so incidents joined through it still show the evidence they were joined on. An account or device can
belong to one person only; a second claim is refused rather than guessed between.
"""
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from pymongo import ReturnDocument

from .api import ApiError, clean, client_ip, db_dep, ok, require
from .db import audit, now
from .identity import ACCOUNT_SOURCES, DEVICE_KINDS, norm, valid_device

router = APIRouter(prefix="/api/v1")


class IdentityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80)
    notes: str = Field(default="", max_length=500)


class AccountLinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(pattern=r"^(live-portal|live-windows)$")
    account: str = Field(min_length=1, max_length=100)
    evidence: str = Field(min_length=5, max_length=300)        # how it was verified: an asset register, the person, ...


class DeviceLinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(pattern=r"^(computer|browser)$")
    value: str = Field(min_length=1, max_length=100)
    label: str = Field(default="", max_length=80)
    evidence: str = Field(min_length=5, max_length=300)


class UnlinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=5, max_length=300)


def _get(db, identity_id: str) -> dict:
    ident = db.identities.find_one({"identity_id": identity_id})
    if ident is None:
        raise ApiError(404, "not_found", "No such identity.")
    return ident


def _view(ident: dict) -> dict:
    return clean(ident) | {"active_accounts": sum(a["active"] for a in ident["accounts"]),
                           "active_devices": sum(d["active"] for d in ident["devices"])}


@router.get("/identities", tags=["identities"])
def list_identities(db=Depends(db_dep), _=Depends(require("identities:read"))):
    return ok([_view(i) for i in db.identities.find().sort("identity_id", 1)])


@router.post("/identities", tags=["identities"], status_code=201)
def create_identity(body: IdentityIn, request: Request, db=Depends(db_dep), user=Depends(require("identities:manage"))):
    n = db.system_settings.find_one_and_update({"key": "identity_counter"}, {"$inc": {"value": 1}}, upsert=True,
                                               return_document=ReturnDocument.AFTER)["value"]
    ident = {"identity_id": f"ID-{n:04d}", "name": body.name.strip(), "notes": body.notes.strip(), "accounts": [], "devices": [],
             "created_by": user["username"], "created_at": now()}
    db.identities.insert_one(ident)
    audit(db, user["username"], "identity.create", ident["identity_id"], {"name": ident["name"]}, client_ip(request))
    return ok(_view(ident))


def _claimed(db, field: str, match: dict) -> dict | None:
    return db.identities.find_one({field: {"$elemMatch": {**match, "active": True}}})


@router.post("/identities/{identity_id}/accounts", tags=["identities"], status_code=201)
def link_account(identity_id: str, body: AccountLinkIn, request: Request, db=Depends(db_dep),
                 user=Depends(require("identities:manage"))):
    ident = _get(db, identity_id)
    acc = norm(body.account)
    other = _claimed(db, "accounts", {"source": body.source, "account": acc})
    if other:
        raise ApiError(409, "already_linked", f"{ACCOUNT_SOURCES[body.source]} account '{acc}' already belongs to "
                                              f"{other['name']} ({other['identity_id']}). Remove that link first.")
    link = {"source": body.source, "account": acc, "evidence": body.evidence.strip(), "active": True,
            "verified_by": user["username"], "verified_at": now()}
    db.identities.update_one({"identity_id": identity_id}, {"$push": {"accounts": link}})
    audit(db, user["username"], "identity.link_account", identity_id,
          {"source": body.source, "account": acc, "evidence": link["evidence"]}, client_ip(request))
    return ok(_view(_get(db, identity_id)))


@router.post("/identities/{identity_id}/devices", tags=["identities"], status_code=201)
def link_device(identity_id: str, body: DeviceLinkIn, request: Request, db=Depends(db_dep),
                user=Depends(require("identities:manage"))):
    _get(db, identity_id)
    value = norm(body.value)
    problem = valid_device(body.kind, value)
    if problem:
        raise ApiError(422, "invalid_input", problem[0].upper() + problem[1:] + ".")
    other = _claimed(db, "devices", {"kind": body.kind, "value": value})
    if other:
        raise ApiError(409, "already_linked", f"{DEVICE_KINDS[body.kind].capitalize()} '{value}' is already registered to "
                                              f"{other['name']} ({other['identity_id']}). Remove that link first.")
    link = {"kind": body.kind, "value": value, "label": body.label.strip(), "evidence": body.evidence.strip(), "active": True,
            "verified_by": user["username"], "verified_at": now()}
    db.identities.update_one({"identity_id": identity_id}, {"$push": {"devices": link}})
    audit(db, user["username"], "identity.link_device", identity_id,
          {"kind": body.kind, "value": value, "evidence": link["evidence"]}, client_ip(request))
    return ok(_view(_get(db, identity_id)))


@router.post("/identities/{identity_id}/unlink", tags=["identities"])
def unlink(identity_id: str, body: UnlinkIn, request: Request, kind: str, value: str, source: str | None = None,
           db=Depends(db_dep), user=Depends(require("identities:manage"))):
    """Mark one link removed (kept, so earlier incidents still show what they were joined on). kind: account, computer
    or browser; for an account, source too."""
    ident = _get(db, identity_id)
    value = norm(value)
    field, match = (("accounts", {"source": source, "account": value}) if kind == "account"
                    else ("devices", {"kind": kind, "value": value}))
    items = ident[field]
    i = next((n for n, x in enumerate(items) if x["active"] and all(x.get(k) == v for k, v in match.items())), None)
    if i is None:
        raise ApiError(404, "not_found", "That link is not active on this identity.")
    db.identities.update_one({"identity_id": identity_id},
                             {"$set": {f"{field}.{i}.active": False, f"{field}.{i}.removed_by": user["username"],
                                       f"{field}.{i}.removed_at": now(), f"{field}.{i}.removed_reason": body.reason.strip()}})
    audit(db, user["username"], "identity.unlink", identity_id, {"kind": kind, "value": value, "source": source,
                                                                 "reason": body.reason.strip()}, client_ip(request))
    return ok(_view(_get(db, identity_id)))
