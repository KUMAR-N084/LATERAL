"""Set up, start, stop and back up LATERAL's live part. The .bat files in the operational folder call this.

  python operational\\scripts\\lateral.py setup      first time: settings, database, first administrator, source keys
  python operational\\scripts\\lateral.py start      starts the API, the detection worker, the intranet and the console;
                                                    keeps running in this window (Ctrl+C or stop.bat stops everything)
  python operational\\scripts\\lateral.py stop       asks a running start to stop, from another window
  python operational\\scripts\\lateral.py status     what is running, and whether each part answers
  python operational\\scripts\\lateral.py backup     a zip of the database in operational\\backups
  python operational\\scripts\\lateral.py restore F  puts a backup back (asks first, and backs up the current data)
  python operational\\scripts\\lateral.py rotate-keys  new secret keys (after a copy of operational\\.env may have been shared)

It changes no Windows setting: no services installed, no firewall rules, no audit policy. Where one is needed it
prints the command for a person to run.
"""
import datetime as dt
import ipaddress
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path

OPS = Path(__file__).resolve().parents[1]
ROOT = OPS.parent
sys.path.insert(0, str(OPS))

from lateral_ops import config  # noqa: E402

PY = sys.executable
WIN = os.name == "nt"
ENV = OPS / ".env"
PIDS = config.RUN_DIR / "pids.json"
STOP = config.RUN_DIR / "stop.request"
BACKUPS = OPS / "backups"
SKIP_IN_BACKUP = {"sessions", "login_attempts"}          # sign-ins in progress are not worth keeping
GRACE_SECONDS = 15


def services() -> dict:
    """What `start` runs: name -> (command, working folder, address that answers when it is up)."""
    return {
        "api": ([PY, "-m", "uvicorn", "lateral_ops.api:app", "--host", config.API_HOST, "--port", str(config.API_PORT)], OPS,
                f"{config.API_URL}/api/v1/health"),
        "worker": ([PY, "-m", "lateral_ops.worker"], OPS, None),
        "intranet": ([PY, "scripts/run_portal.py"], OPS, f"http://127.0.0.1:{config.PORTAL_PORT}/healthz"),
        "console": ([PY, "-m", "streamlit", "run", "streamlit_app.py", "--server.address", config.CONSOLE_HOST,
                     "--server.port", str(config.CONSOLE_PORT), "--server.headless", "true"], ROOT,
                    f"http://127.0.0.1:{config.CONSOLE_PORT}/_stcore/health"),
    }


# ------------------------------------------------------------------ small helpers
def alive(pid: int) -> bool:
    if WIN:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pid)                 # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        k.GetExitCodeProcess(h, ctypes.byref(code))
        k.CloseHandle(h)
        return code.value == 259                              # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def started(pid: int) -> int | None:
    """When the process started (an opaque number), or None when it cannot be read."""
    if WIN:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pid)
        if not h:
            return None
        t = [ctypes.c_ulonglong() for _ in range(4)]
        ok = k.GetProcessTimes(h, *(ctypes.byref(x) for x in t))
        k.CloseHandle(h)
        return t[0].value if ok else None
    try:
        return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def ours(entry) -> bool:
    """True only for a process this program started: same number and same start time. A list of process numbers can be
    left behind (a window closed with X), and Windows reuses numbers, so a number alone could point to another program."""
    if not isinstance(entry, list) or len(entry) != 2:
        return False                                      # an old-style or damaged list: trust nothing in it
    pid, when = entry
    return alive(pid) and (when is None or started(pid) == when)


def _entry(pid: int) -> list:
    return [pid, started(pid)]


def answers(url: str | None, timeout: float = 2.0) -> bool:
    if not url:
        return True
    import httpx
    try:
        return httpx.get(url, timeout=timeout).status_code == 200
    except httpx.HTTPError:
        return False


def mongo():
    """The database, or None with a message saying what to do."""
    from pymongo.errors import PyMongoError
    from lateral_ops.db import get_db
    try:
        db = get_db()
        db.command("ping")
        return db
    except PyMongoError as e:
        print(f"  MongoDB is not answering at {config.MONGO_URI} ({type(e).__name__}).")
        print("  Start it: open Services (services.msc), find 'MongoDB Server', click Start. Or, in a Command Prompt run as")
        print("  administrator:  net start MongoDB")
        return None


def mongo_listens_locally(db) -> bool | None:
    """True when MongoDB accepts connections only from this computer; None when it cannot tell."""
    try:
        opts = db.client.admin.command("getCmdLineOpts").get("parsed", {})
    except Exception:
        return None
    bind = str(opts.get("net", {}).get("bindIp", "127.0.0.1"))
    if opts.get("net", {}).get("bindIpAll"):
        return False
    return all(b.strip() in ("127.0.0.1", "localhost", "::1") for b in bind.split(","))


def env_set(key: str, value: str) -> None:
    """Write KEY=value into operational/.env, replacing an existing line."""
    path = ENV
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    for i, line in enumerate(lines):
        if line.split("=", 1)[0].strip() == key:
            lines[i] = f"{key}={value}"
            break
    else:
        lines.append(f"{key}={value}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.environ[key] = value


def env_get(key: str) -> str:
    path = ENV
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.split("=", 1)[0].strip() == key and "=" in line:
                return line.split("=", 1)[1].strip()
    return ""


# ------------------------------------------------------------------ setup
def ensure_source(db, source_id: str, kind: str, name: str, env_key: str, force: bool = False) -> str:
    """Create the source (or give it a new key when .env lost it, or when force=True) and keep the key only in .env."""
    from lateral_ops.db import audit, now
    from lateral_ops.events import key_hash
    if not force and env_get(env_key) and \
            db.monitored_sources.count_documents({"source_id": source_id, "key_hash": key_hash(env_get(env_key))}):
        return "kept"
    key = secrets.token_urlsafe(32)
    r = db.monitored_sources.update_one({"source_id": source_id}, {"$set": {"key_hash": key_hash(key), "enabled": True},
                                        "$setOnInsert": {"kind": kind, "name": name, "host": socket.gethostname(), "created_at": now(),
                                                         "created_by": "setup", "events_total": 0}}, upsert=True)
    audit(db, "setup", "source.create" if r.upserted_id else "source.rotate", source_id, {"kind": kind})
    env_set(env_key, key)
    return "created" if r.upserted_id else "new key"


def setup() -> int:
    print("LATERAL setup (live part)\n")
    env = ENV
    if not env.exists():
        env.write_text((OPS / ".env.example").read_text(encoding="utf-8"), encoding="utf-8")
        print("  Settings file created: operational\\.env")
    if len(env_get("LATERAL_PORTAL_SECRET_KEY")) < 32:
        env_set("LATERAL_PORTAL_SECRET_KEY", secrets.token_urlsafe(48))
        print("  A random signing key for the intranet was written to .env")
    db = mongo()
    if db is None:
        print("\nSetup stopped: start MongoDB, then run setup.bat again (it carries on from where it stopped).")
        return 1
    local = mongo_listens_locally(db)
    print("  MongoDB: answering; " + {True: "accepts connections from this computer only (good).",
                                       False: "WARNING: it accepts connections from the network. Set bindIp: 127.0.0.1 in "
                                              "mongod.cfg and restart the MongoDB service.",
                                       None: "could not check which addresses it listens on."}[local])
    rc = subprocess.call([PY, str(OPS / "scripts" / "init_db.py")], cwd=OPS)
    if rc:
        return rc
    if not db.users.count_documents({"role": "admin", "disabled": False}):
        print("\nNo console administrator yet. Choose the first one now:")
        rc = subprocess.call([PY, str(OPS / "scripts" / "create_admin.py")], cwd=OPS)
        if rc:
            return rc
    host = socket.gethostname().lower()[:40]
    print("  Intranet source:", ensure_source(db, "corvane-intranet", "portal", "Corvane intranet", "LATERAL_PORTAL_SOURCE_KEY"))
    print("  Collector source:", ensure_source(db, f"win-{host}", "windows", f"Windows collector on {host}", "LATERAL_COLLECTOR_SOURCE_KEY"))
    print("  (their keys are in .env only)")
    if not db.portal_users.count_documents({}):
        subprocess.call([PY, str(OPS / "scripts" / "create_portal_users.py"), "--demo"], cwd=OPS)
    print("\nSetup finished. Next: start.bat (keep its window open), then open http://127.0.0.1:"
          f"{config.CONSOLE_PORT} for the console and http://127.0.0.1:{config.PORTAL_PORT} for the intranet.")
    return 0


def lan_addresses() -> list[str]:
    """This computer's addresses on the local network, the one Windows uses for outgoing traffic first. Nothing is sent:
    connecting a UDP socket only asks the system which network card it would use."""
    found = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            found.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        found += [i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    out = []
    for a in found:
        ip = ipaddress.ip_address(a)
        if ip.is_private and not ip.is_loopback and not ip.is_link_local and a not in out:
            out.append(a)
    return out


def rotate_keys(db=None) -> int:
    """New secrets after a possible exposure (for example a zipped copy of the folder that held operational\\.env): a new
    intranet signing key (everyone signed in to the intranet signs in again) and new keys for both sources."""
    if _running():
        print("Stop LATERAL first (stop.bat): the running intranet and collector would keep using the old keys.")
        return 1
    db = db if db is not None else mongo()
    if db is None:
        return 1
    from lateral_ops.db import audit
    env_set("LATERAL_PORTAL_SECRET_KEY", secrets.token_urlsafe(48))
    audit(db, "rotate_keys", "settings.rotate", "LATERAL_PORTAL_SECRET_KEY")
    host = socket.gethostname().lower()[:40]
    for sid, kind, name, key in (("corvane-intranet", "portal", "Corvane intranet", "LATERAL_PORTAL_SOURCE_KEY"),
                                 (f"win-{host}", "windows", f"Windows collector on {host}", "LATERAL_COLLECTOR_SOURCE_KEY")):
        ensure_source(db, sid, kind, name, key, force=True)
    print("New keys written to operational\\.env: the intranet signing key and both source keys. The old ones no longer work.")
    print("MongoDB here has no password (it accepts connections from this computer only), so there is nothing else to change.")
    return 0


# ------------------------------------------------------------------ start, stop, status
def _spawn(name: str, cmd: list, cwd: Path):
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    out = open(config.LOG_DIR / f"{name}.out.log", "a", encoding="utf-8")
    out.write(f"\n--- started {dt.datetime.now():%Y-%m-%d %H:%M:%S} ---\n")
    out.flush()
    kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WIN else {"start_new_session": True}
    return subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **kw)


def _ask_to_stop(p) -> None:
    try:
        p.send_signal(signal.CTRL_BREAK_EVENT if WIN else signal.SIGINT)
    except (OSError, ValueError):
        pass


def _running() -> dict:
    try:
        pids = json.loads(PIDS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v[0] for k, v in pids.items() if ours(v)}     # never another program that got a reused number


def start(only: list[str] | None = None) -> int:
    running = _running()
    if running.get("supervisor"):
        print(f"LATERAL is already running (started from another window, process {running['supervisor']}). Use stop.bat first.")
        return 1
    for key in ("LATERAL_PORTAL_SECRET_KEY", "LATERAL_PORTAL_SOURCE_KEY"):
        if not env_get(key) and not os.environ.get(key):
            print(f"{key} is not set. Run setup.bat first.")
            return 1
    db = mongo()
    if db is None:
        return 1
    try:                                                  # collections and indexes added by an update; nothing is dropped
        from lateral_ops.db import init_db
        init_db(db)
    except Exception as e:                                # noqa: BLE001  (the services can still start)
        print(f"  Note: the database set-up could not be brought up to date ({type(e).__name__}). Run setup.bat once.")
    plan = {k: v for k, v in services().items() if not only or k in only}
    config.RUN_DIR.mkdir(parents=True, exist_ok=True)
    STOP.unlink(missing_ok=True)
    procs, restarts = {}, {k: [] for k in plan}
    for name, (cmd, cwd, _) in plan.items():
        procs[name] = _spawn(name, cmd, cwd)
    PIDS.write_text(json.dumps({"supervisor": _entry(os.getpid()), **{k: _entry(p.pid) for k, p in procs.items()}}), encoding="utf-8")
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(now=True))
    if WIN:
        signal.signal(signal.SIGBREAK, lambda *_: stop.update(now=True))
    deadline = time.monotonic() + 40
    waiting = {k for k, (_, _, url) in plan.items() if url}
    while waiting and time.monotonic() < deadline and not stop["now"]:
        waiting = {k for k in waiting if not answers(plan[k][2], 1.0)}
        time.sleep(1)
    print("LATERAL live part is running. Keep this window open; Ctrl+C here or stop.bat stops everything.\n")
    for name, (_, _, url) in plan.items():
        state = "starting (still not answering; see operational\\logs)" if name in waiting else "running"
        print(f"  {name:<9} {state}")
    print(f"\n  Console:  http://127.0.0.1:{config.CONSOLE_PORT}   (on this laptop)")
    print(f"  Intranet: http://127.0.0.1:{config.PORTAL_PORT}   (on this laptop)")
    if config.PORTAL_HOST == "0.0.0.0":
        addrs = lan_addresses()
        for a in addrs:
            print(f"  Intranet from a phone on the same Wi-Fi:  http://{a}:{config.PORTAL_PORT}")
        if len(addrs) > 1:
            print("    (more than one address: the first is usually the Wi-Fi; others can be virtual network cards)")
        if not addrs:
            print("  No network address found: connect the laptop to your hotspot or router first.")
    else:
        print("  The intranet is open to this laptop only. For the phone test see operational\\LAN_GUIDE.md.")
    print("  Logs:     operational\\logs\\")
    if "console" in plan and "console" not in waiting and sys.stdout.isatty():
        import webbrowser                                   # only in a real window, never in scripts or tests
        webbrowser.open(f"http://127.0.0.1:{config.CONSOLE_PORT}")
    while not stop["now"] and not STOP.exists():
        time.sleep(1)
        for name, p in list(procs.items()):
            if p.poll() is None:
                continue
            recent = [t for t in restarts[name] if time.monotonic() - t < 600]
            if len(recent) >= 5:
                print(f"  {name} keeps stopping (exit code {p.returncode}); not restarting it. See operational\\logs\\{name}.out.log")
                procs.pop(name)
                continue
            print(f"  {name} stopped unexpectedly (exit code {p.returncode}); starting it again.")
            restarts[name] = recent + [time.monotonic()]
            procs[name] = _spawn(name, *plan[name][:2])
            PIDS.write_text(json.dumps({"supervisor": _entry(os.getpid()), **{k: _entry(q.pid) for k, q in procs.items()}}),
                            encoding="utf-8")
    print("\nStopping ...")
    first = [n for n in ("console", "intranet", "api", "worker") if n in procs]   # the intranet sends its queue before the API stops
    for name in first + [n for n in procs if n not in first]:
        if name in procs:
            _ask_to_stop(procs[name])
            try:
                procs[name].wait(GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                procs[name].kill()
                print(f"  {name} did not stop in {GRACE_SECONDS} s and was ended.")
    PIDS.unlink(missing_ok=True)
    STOP.unlink(missing_ok=True)
    print("Stopped.")
    return 0


def stop() -> int:
    running = _running()
    if not running:
        print("LATERAL is not running.")
        PIDS.unlink(missing_ok=True)
        return 0
    if "supervisor" in running:
        STOP.write_text("stop", encoding="utf-8")
        print("Asked LATERAL to stop ...")
        for _ in range(GRACE_SECONDS * 5 + 10):
            if not alive(running["supervisor"]):
                print("Stopped.")
                return 0
            time.sleep(1)
        print("It is taking too long; ending the remaining processes.")
    for name, pid in running.items():
        if WIN:
            subprocess.call(["taskkill", "/PID", str(pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    PIDS.unlink(missing_ok=True)
    STOP.unlink(missing_ok=True)
    print("Stopped.")
    return 0


def status() -> int:
    running = _running()
    print("LATERAL live part\n")
    db = mongo()
    if db is not None:
        print("  MongoDB    answering" + {True: ", this computer only", False: ", WARNING: open to the network", None: ""}[mongo_listens_locally(db)])
    for name, (_, _, url) in services().items():
        pid = running.get(name)
        up = answers(url) if pid else False
        print(f"  {name:<10} " + (f"running (process {pid})" + ("" if up else ", not answering yet") if pid else "not running"))
    if db is not None:
        w = db.worker_status.find_one(sort=[("last_beat", -1)])
        if w:
            age = (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - w["last_beat"]).total_seconds()
            print(f"  worker     last reported {int(age)} s ago, {w.get('processed_total', 0)} events processed")
        print(f"  events     {db.security_events.count_documents({}):,} stored, "
              f"{db.security_events.count_documents({'status': 'pending'})} waiting, "
              f"{db.security_events.count_documents({'status': 'failed'})} set aside")
    return 0


# ------------------------------------------------------------------ backup and restore
def backup(db=None, quiet: bool = False) -> Path | None:
    from bson import json_util
    db = db if db is not None else mongo()
    if db is None:
        return None
    BACKUPS.mkdir(parents=True, exist_ok=True)
    path = BACKUPS / f"lateral-{dt.datetime.now():%Y%m%d-%H%M%S}.zip"
    n = 2
    while path.exists():                                  # two backups in one second never share a file
        path = BACKUPS / f"lateral-{dt.datetime.now():%Y%m%d-%H%M%S}-{n}.zip"
        n += 1
    counts = {}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(db.list_collection_names()):
            if name in SKIP_IN_BACKUP or name.startswith("system."):
                continue
            docs = list(db[name].find())
            counts[name] = len(docs)
            z.writestr(f"{name}.jsonl", "".join(json_util.dumps(d, json_options=json_util.CANONICAL_JSON_OPTIONS) + "\n" for d in docs))
        z.writestr("backup.json", json.dumps({"made": dt.datetime.now().isoformat(timespec="seconds"), "database": config.MONGO_DB,
                                              "counts": counts}, indent=1))
    if not quiet:
        print(f"Backup written: {path}")
        print("  " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        print("  It holds password hashes and key hashes: keep it private, never put it on GitHub.")
    return path


def restore(file: str, db=None, confirm=input) -> int:
    from bson import json_util
    path = Path(file)
    if not path.exists():
        print(f"No such file: {path}")
        return 1
    if _running():
        print("Stop LATERAL first (stop.bat): restoring under a running system would mix old and new data.")
        return 1
    db = db if db is not None else mongo()
    if db is None:
        return 1
    with zipfile.ZipFile(path) as z:                      # read it all (and check it is whole) before changing anything
        meta = json.loads(z.read("backup.json"))
        data = {name: [json_util.loads(line) for line in z.read(f"{name}.jsonl").decode("utf-8").splitlines() if line.strip()]
                for name in meta["counts"]}
    print(f"Backup made {meta['made']}: " + ", ".join(f"{k} {v}" for k, v in meta["counts"].items()))
    if confirm("This replaces everything in LATERAL's database with the backup. Type RESTORE to go on: ").strip() != "RESTORE":
        print("Nothing changed.")
        return 1
    safety = backup(db, quiet=True)
    print(f"  The current data was saved first: {safety}")
    for name, docs in data.items():
        db[name].delete_many({})
        if docs:
            db[name].insert_many(docs)
    print("Restored. Everyone signed in before must sign in again.")
    db.sessions.delete_many({})
    return 0


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else ""
    if cmd == "setup":
        return setup()
    if cmd == "start":
        return start(argv[1:] or None)
    if cmd == "stop":
        return stop()
    if cmd == "status":
        return status()
    if cmd == "rotate-keys":
        return rotate_keys()
    if cmd == "backup":
        return 0 if backup() else 1
    if cmd == "restore" and len(argv) == 2:
        return restore(argv[1])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
