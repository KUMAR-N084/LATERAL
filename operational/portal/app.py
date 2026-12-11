"""Corvane Instruments intranet: a small demo employee portal whose activity LATERAL watches.

Corvane Instruments is invented. The portal exists so that real people can sign in, open documents, get refused and
download files on a local network, and LATERAL can detect what happens from the events alone. The portal never
raises alerts itself and never tells LATERAL what is suspicious: it reports what happened, nothing more.

Security in short: passwords hashed with Argon2; every form carries a CSRF token; the session cookie is signed,
HttpOnly and SameSite=Lax (Secure once served over HTTPS); sessions end after 15 idle minutes or 8 hours; repeated
failed sign-ins lock that one account for a while (and, far later, an address trying many accounts); no scripts run in
the pages (Content-Security-Policy).
"""
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, session, url_for

from lateral_ops import config, security
from lateral_ops.db import get_db, now
from lateral_ops.sender import Emitter

from .documents import BY_ID, DEPARTMENTS, DOCUMENTS, NOTICES, can_open

SCOPE = "portal:"                               # keeps portal lockouts apart from the console's
DEVICE_COOKIE = "corvane_device"
ABSOLUTE_SECONDS = 8 * 3600
_DEVICE_RE = re.compile(r"[A-Za-z0-9_-]{20,64}")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")


def _plain(text: str | None, limit: int) -> str | None:
    if text is None:
        return None
    return _CTRL.sub("", text).strip()[:limit] or None


def _browser(ua: str) -> str:
    name = ("Edge" if "Edg/" in ua else "Chrome" if "Chrome/" in ua else "Firefox" if "Firefox/" in ua
            else "Safari" if "Safari/" in ua else "other")
    return name + (" (mobile)" if "Mobile" in ua else "")


def create_app(db=None, emitter: Emitter | None = None, secret_key: str | None = None) -> Flask:
    secret_key = secret_key or config.PORTAL_SECRET_KEY
    if not secret_key or len(secret_key) < 32:
        raise RuntimeError("Set LATERAL_PORTAL_SECRET_KEY in operational/.env (32 characters or more; setup.bat writes one).")
    if emitter is None:
        if not config.PORTAL_SOURCE_KEY:
            raise RuntimeError("Set LATERAL_PORTAL_SOURCE_KEY in operational/.env (an administrator creates it in the console, "
                               "Sources page, kind 'portal').")
        emitter = Emitter(config.API_URL, config.PORTAL_SOURCE_KEY, config.OUTBOX_DIR,
                          legacy_spool=config.LOG_DIR / "spool" / "portal_spool.jsonl")   # events the old sender left behind
    db = db if db is not None else get_db()

    app = Flask(__name__)
    app.config.update(SECRET_KEY=secret_key, SESSION_COOKIE_NAME="corvane_session", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=config.PORTAL_COOKIE_SECURE,
                      MAX_CONTENT_LENGTH=16 * 1024)
    app.extensions["emitter"] = emitter
    idle = config.PORTAL_IDLE_MINUTES * 60

    # ------------------------------------------------------------ helpers
    def client_ip() -> str | None:
        try:                                       # the address that connected; forwarded headers are not trusted
            return str(ipaddress.ip_address(request.remote_addr or ""))
        except ValueError:
            return None

    def emit(event_type: str, outcome: str, account: str | None = None, resource: str | None = None, **details) -> None:
        ev = {"source_event_id": "portal-" + uuid.uuid4().hex, "event_type": event_type,
              "ts": datetime.now(timezone.utc).isoformat(), "outcome": outcome, "account": _plain(account, 64),
              "src_ip": client_ip(), "session_ref": session.get("ref"), "resource": _plain(resource, 256),
              "details": {"device": g.device, "browser": _browser(request.user_agent.string or ""), **details}}
        emitter.emit({k: v for k, v in ev.items() if v is not None})

    def login_required(view):
        @wraps(view)
        def wrapper(*a, **kw):
            if g.user is None:
                return redirect(url_for("login", next=request.path, expired=1 if g.expired else None))
            return view(*a, **kw)
        return wrapper

    def refuse(resource: str, why: str, access: str | None = None):
        emit("resource.denied", "denied", g.user["username"], resource, reason=why, access=access)
        return render_template("denied.html", resource=resource), 403

    # ------------------------------------------------------------ every request
    @app.before_request
    def load_user():
        g.user, g.expired, g.new_device = None, False, None
        dev = request.cookies.get(DEVICE_COOKIE, "")
        if not _DEVICE_RE.fullmatch(dev):          # first visit from this browser: give it a random device reference
            dev = g.new_device = secrets.token_urlsafe(24)
        g.device = hashlib.sha256(dev.encode()).hexdigest()[:16]     # only a hash of the cookie leaves the portal
        session.setdefault("csrf", secrets.token_urlsafe(24))
        if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
            abort(400)
        name = session.get("user")
        if not name:
            return
        t = time.time()
        if t - session.get("seen", 0) > idle or t - session.get("started", 0) > ABSOLUTE_SECONDS:
            emit("session.activity", "info", name, request.path, action="session expired")
            session.clear()
            session["csrf"] = secrets.token_urlsafe(24)
            g.expired = True
            return
        user = db.portal_users.find_one({"username": name, "disabled": {"$ne": True}})
        if user is None:                           # disabled or removed since signing in
            session.clear()
            session["csrf"] = secrets.token_urlsafe(24)
            return
        row = db.portal_sessions.find_one({"ref": session.get("ref"), "username": name})
        if row is None or row.get("ended_at"):     # signed out elsewhere, or ended by an administrator (requirement 18)
            emit("session.activity", "info", name, request.path, action="ended session refused",
                 reason=(row or {}).get("end_reason") or "unknown session")
            session.clear()
            session["csrf"] = secrets.token_urlsafe(24)
            g.expired = True
            return
        g.user, g.session_row = user, row
        session["seen"] = t
        if (now() - row["last_seen"]).total_seconds() > 60:      # at most one write a minute per session
            db.portal_sessions.update_one({"_id": row["_id"]}, {"$set": {"last_seen": now()}})

    @app.after_request
    def harden(resp: Response):
        resp.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                             "Referrer-Policy": "same-origin", "Cache-Control": "no-store"})
        if g.get("new_device"):
            resp.set_cookie(DEVICE_COOKIE, g.new_device, max_age=400 * 86400, httponly=True, samesite="Lax",
                            secure=config.PORTAL_COOKIE_SECURE)
        return resp

    @app.context_processor
    def common():
        return {"me": g.get("user"), "csrf": session.get("csrf", ""), "departments": DEPARTMENTS}

    # ------------------------------------------------------------ sign-in and out
    @app.route("/login", methods=["GET", "POST"])
    def login():
        nxt = request.values.get("next", "")
        nxt = nxt if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt else ""
        if request.method == "GET":
            if g.user:
                return redirect(nxt or url_for("home"))
            return render_template("login.html", next=nxt, expired=g.expired or request.args.get("expired") == "1")
        username = (_plain(request.form.get("username", ""), 64) or "").lower()
        password = request.form.get("password", "")[:256]
        if not username or not password:
            return render_template("login.html", next=nxt, error="Enter your username and password.", username=username), 400
        ip = client_ip() or "unknown"
        lock = security.lock_state(db, username, ip, SCOPE, config.PORTAL_LOGIN_MAX_FAILS, config.PORTAL_IP_MAX_FAILS)
        if lock:                                   # still sent to LATERAL: someone who keeps trying is worth an alert
            why, mins = lock
            emit("auth.login.failure", "failure", username, "/login",
                 reason="account locked" if why == "account" else "too many attempts from this address")
            msg = (f"This account is locked for {mins} more minute{'s' * (mins != 1)} after too many wrong passwords. "
                   "Other accounts can still sign in. If this was not you, tell the IT desk."
                   if why == "account" else
                   f"Too many wrong passwords from this device. Try again in {mins} minute{'s' * (mins != 1)}.")
            return render_template("login.html", next=nxt, username=username, error=msg), 429
        user = security.authenticate(db, username, password, "portal_users")
        security.record_attempt(db, username, ip, user is not None, SCOPE)
        if user is None:
            known = db.portal_users.count_documents({"username": username}) > 0
            emit("auth.login.failure", "failure", username, "/login", reason="wrong password" if known else "unknown username")
            msg = "Username or password is wrong."
            now_locked = security.lock_state(db, username, ip, SCOPE, config.PORTAL_LOGIN_MAX_FAILS, config.PORTAL_IP_MAX_FAILS)
            if now_locked and now_locked[0] == "account":      # this was the last try: say so now, not at the next attempt
                msg += (f" That was too many wrong passwords, so this account is locked for {now_locked[1]} minutes. "
                        "Other accounts can still sign in.")
            return render_template("login.html", next=nxt, username=username, error=msg), 401
        t = time.time()
        session.clear()                            # a fresh session (and CSRF token) for the signed-in person
        session.update(user=user["username"], started=t, seen=t, ref=secrets.token_hex(8), csrf=secrets.token_urlsafe(24))
        db.portal_users.update_one({"_id": user["_id"]}, {"$set": {"last_login": now()}})
        db.portal_sessions.insert_one({"ref": session["ref"], "username": user["username"], "started_at": now(), "last_seen": now(),
                                       "ip": client_ip(), "device": g.device, "browser": _browser(request.user_agent.string or ""),
                                       "ended_at": None, "end_reason": None})
        emit("auth.login.success", "success", user["username"], "/login", role=user["role"])
        return redirect(nxt or url_for("home"))

    def end_sessions(query: dict, reason: str, by: str) -> int:
        return db.portal_sessions.update_many({**query, "ended_at": None},
                                              {"$set": {"ended_at": now(), "end_reason": reason, "ended_by": by}}).modified_count

    @app.post("/logout")
    def logout():
        if g.user:
            emit("auth.logout", "success", g.user["username"], "/logout")
            end_sessions({"ref": session.get("ref")}, "signed out", g.user["username"])
        session.clear()
        return redirect(url_for("login"))

    @app.post("/sessions/others/end")
    @login_required
    def end_other_sessions():
        n = end_sessions({"username": g.user["username"], "ref": {"$ne": session.get("ref")}}, "signed out from another device",
                         g.user["username"])
        emit("session.activity", "info", g.user["username"], "/sessions/others/end", action="other sessions ended", count=n)
        return redirect(url_for("profile", ended=n))

    @app.post("/admin/people/<username>/sessions/end")
    @login_required
    def admin_end_sessions(username):
        if g.user["role"] != "admin":
            return refuse(f"/admin/people/{username}/sessions/end", "administrators only")
        name = (_plain(username, 64) or "").lower()
        n = end_sessions({"username": name}, f"ended by administrator {g.user['username']}", g.user["username"])
        emit("session.activity", "info", g.user["username"], f"/admin/people/{name}/sessions/end", action="sessions ended by admin",
             target=name, count=n)
        return redirect(url_for("admin", ended=n, who=name))

    # ------------------------------------------------------------ pages
    @app.get("/")
    @login_required
    def home():
        emit("resource.access", "success", g.user["username"], "/")
        mine = [d for d in DOCUMENTS if can_open(g.user, d)]
        return render_template("home.html", notices=NOTICES, recent=sorted(mine, key=lambda d: d["updated"], reverse=True)[:4])

    @app.get("/documents")
    @login_required
    def documents():
        emit("resource.access", "success", g.user["username"], "/documents")
        groups = {}
        for d in sorted(DOCUMENTS, key=lambda d: (DEPARTMENTS[d["dept"]], d["title"])):
            groups.setdefault(DEPARTMENTS[d["dept"]], []).append((d, can_open(g.user, d)))
        return render_template("documents.html", groups=groups)

    @app.get("/documents/<doc_id>")
    @login_required
    def document(doc_id):
        doc = BY_ID.get(doc_id) or abort(404)
        path = f"/documents/{doc_id}"
        if not can_open(g.user, doc):
            owner = "administrators" if doc["access"] == "admin" else DEPARTMENTS[doc["dept"]]
            return refuse(path, f"restricted to {owner}", doc["access"])
        emit("resource.access", "success", g.user["username"], path, access=doc["access"])
        return render_template("document.html", doc=doc)

    @app.get("/documents/<doc_id>/download")
    @login_required
    def download(doc_id):
        doc = BY_ID.get(doc_id) or abort(404)
        path = f"/documents/{doc_id}/download"
        if not can_open(g.user, doc):
            return refuse(path, "download of a restricted document", doc["access"])
        emit("file.download", "success", g.user["username"], f"{doc_id}.txt", access=doc["access"])
        text = (f"{doc['title']}\nCorvane Instruments (a fictional company) - {DEPARTMENTS[doc['dept']]} - updated {doc['updated']}\n\n"
                f"{doc['body']}\n")
        return Response(text, mimetype="text/plain", headers={"Content-Disposition": f'attachment; filename="{doc_id}.txt"'})

    @app.get("/profile")
    @login_required
    def profile():
        emit("resource.access", "success", g.user["username"], "/profile")
        mine = list(db.portal_sessions.find({"username": g.user["username"], "ended_at": None}).sort("last_seen", -1).limit(20))
        return render_template("profile.html", device=g.device, sessions=mine, current=session.get("ref"),
                               ended=request.args.get("ended", type=int))

    @app.get("/admin")
    @login_required
    def admin():
        if g.user["role"] != "admin":
            return refuse("/admin", "administrators only")
        emit("resource.access", "success", g.user["username"], "/admin")
        people = list(db.portal_users.find({}, {"password_hash": 0}).sort("username", 1))
        active = {}
        for r in db.portal_sessions.find({"ended_at": None}, {"username": 1}):
            active[r["username"]] = active.get(r["username"], 0) + 1
        return render_template("admin.html", people=people, active=active, ended=request.args.get("ended", type=int),
                               who=_plain(request.args.get("who"), 64))

    @app.get("/healthz")
    def healthz():
        st = emitter.status()                   # counts only: this address is reachable from the network
        return jsonify(ok=True, pending=st["pending"], dead=st["dead"])

    # ------------------------------------------------------------ errors
    @app.errorhandler(404)
    def not_found(_):
        emit("resource.access", "failure", g.user["username"] if g.get("user") else None, request.path, status=404)
        return render_template("message.html", title="Page not found", text="There is no page at this address."), 404

    @app.errorhandler(400)
    def bad_request(_):
        return render_template("message.html", title="This form has expired",
                               text="Go back, reload the page and try again."), 400

    @app.errorhandler(413)
    def too_large(_):
        return render_template("message.html", title="Too much data", text="That request was larger than this portal accepts."), 413

    return app
