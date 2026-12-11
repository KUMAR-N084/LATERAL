"""Console accounts: password hashing, sessions, roles and the login lock.

Passwords are hashed with argon2 (argon2-cffi); nothing here is home-made cryptography. A session token is a random
string handed to the browser once; the database keeps only its SHA-256, so a copy of the database cannot be used to
sign in.
"""
import hashlib
import math
import secrets
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from . import config
from .db import now

_ph = PasswordHasher()

ROLES = ("admin", "analyst", "viewer")
# What each role may do. The API checks these on every request; hiding a button in the console is not the protection.
PERMISSIONS = {
    "viewer": {"dashboard:read", "alerts:read", "incidents:read", "reports:read", "notifications:read"},
    "analyst": {"dashboard:read", "alerts:read", "incidents:read", "reports:read", "notifications:read",
                "events:read", "alerts:ack", "incidents:write", "sources:read", "rules:read", "identities:read"},
}
PERMISSIONS["admin"] = PERMISSIONS["analyst"] | {"users:manage", "sources:manage", "rules:manage", "settings:manage",
                                                 "audit:read", "models:manage", "incidents:reopen",   # reopening a decided case
                                                 "identities:manage"}                                  # who owns which account
MIN_PASSWORD = 10


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


# A real hash to check against when the username does not exist, so a wrong username takes as long as a wrong password.
_DUMMY_HASH = _ph.hash(secrets.token_urlsafe(16))


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"use at least {MIN_PASSWORD} characters"
    if username and username.lower() in password.lower():
        return "the password must not contain the username"
    if password.lower() in {"password123", "administrator", "qwertyuiop", "1234567890"}:
        return "this password is too common"
    return None


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def lock_state(db, username: str, ip: str, scope: str = "", max_fails: int | None = None,
               ip_max_fails: int | None = None) -> tuple[str, int] | None:
    """Why a sign-in must wait, and for how many more minutes: ("account", n) after too many wrong passwords for this
    username, or ("address", n) after too many from this address for any usernames (password spraying). None when it
    may go ahead. The address limit is much higher on purpose: one person's wrong passwords lock only their own account,
    because a phone or a whole office reaches LATERAL from one address. `scope` keeps the intranet's counts apart from the
    console's."""
    window = timedelta(minutes=config.LOGIN_LOCK_MINUTES)
    t = now()
    for reason, key, limit in (("account", f"{scope}user:{username.lower()}", max_fails or config.LOGIN_MAX_FAILS),
                               ("address", f"{scope}ip:{ip}", ip_max_fails or config.LOGIN_IP_MAX_FAILS)):
        recent = list(db.login_attempts.find({"key": key, "ok": False, "at": {"$gte": t - window}}).sort("at", -1).limit(limit))
        if len(recent) >= limit:
            oldest = recent[-1]["at"].replace(tzinfo=None)   # LATERAL keeps UTC times without a zone (db.now)
            return reason, max(1, math.ceil((oldest + window - t).total_seconds() / 60))
    return None


def record_attempt(db, username: str, ip: str, ok: bool, scope: str = "") -> None:
    at = now()
    db.login_attempts.insert_many([{"key": f"{scope}user:{username.lower()}", "ok": ok, "at": at},
                                   {"key": f"{scope}ip:{ip}", "ok": ok, "at": at}])
    if ok:   # a successful sign-in clears the user's earlier failures
        db.login_attempts.delete_many({"key": f"{scope}user:{username.lower()}", "ok": False})


def authenticate(db, username: str, password: str, collection: str = "users") -> dict | None:
    user = db[collection].find_one({"username": username.lower()})
    if user is None or user.get("disabled"):
        verify_password(_DUMMY_HASH, password)
        return None
    if not verify_password(user["password_hash"], password):
        return None
    if _ph.check_needs_rehash(user["password_hash"]):
        db[collection].update_one({"_id": user["_id"]}, {"$set": {"password_hash": hash_password(password)}})
    return user


def new_session(db, user: dict, ip: str) -> tuple[str, object]:
    token = secrets.token_urlsafe(32)
    expires = now() + timedelta(hours=config.SESSION_HOURS)
    db.sessions.insert_one({"token_hash": token_hash(token), "username": user["username"], "role": user["role"],
                            "created_at": now(), "expires_at": expires, "ip": ip})
    db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login": now()}})
    return token, expires


def session_user(db, token: str) -> dict | None:
    """The signed-in user for a token, or None when the token is unknown, expired, or the account was disabled."""
    s = db.sessions.find_one({"token_hash": token_hash(token)})
    if s is None or s["expires_at"] <= now():
        return None
    user = db.users.find_one({"username": s["username"]})
    if user is None or user.get("disabled"):
        return None
    return {"username": user["username"], "role": user["role"], "display_name": user.get("display_name", user["username"]),
            "token_hash": s["token_hash"]}


def end_session(db, token: str) -> None:
    db.sessions.delete_one({"token_hash": token_hash(token)})


def can(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())
