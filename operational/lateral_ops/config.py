"""Settings, read from environment variables or an `.env` file in the `operational` folder.

Nothing secret has a default: secrets come from `.env` (copied from `.env.example`) or the environment.
"""
import os
from pathlib import Path

OPS_DIR = Path(__file__).resolve().parents[1]          # .../operational
ROOT = OPS_DIR.parent                                   # the project folder


def _load_env_file(path: Path) -> None:
    """KEY=VALUE lines; # comments; existing environment variables win. Small on purpose: no quoting rules needed."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


_load_env_file(OPS_DIR / ".env")


def get(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name, default)


def get_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


MONGO_URI = get("LATERAL_MONGO_URI", "mongodb://127.0.0.1:27017")   # local only; MongoDB is never exposed
MONGO_DB = get("LATERAL_MONGO_DB", "lateral")

API_HOST = get("LATERAL_API_HOST", "127.0.0.1")         # 0.0.0.0 only when other devices must send events
API_PORT = get_int("LATERAL_API_PORT", 8000)
API_URL = get("LATERAL_API_URL", f"http://127.0.0.1:{API_PORT}")

SESSION_HOURS = get_int("LATERAL_SESSION_HOURS", 8)      # console sessions expire after this
LOGIN_MAX_FAILS = get_int("LATERAL_LOGIN_MAX_FAILS", 5)   # wrong console passwords that lock that one account for a while
LOGIN_IP_MAX_FAILS = get_int("LATERAL_LOGIN_IP_MAX_FAILS", 20)   # wrong console passwords, any accounts, from one address
LOGIN_LOCK_MINUTES = get_int("LATERAL_LOGIN_LOCK_MINUTES", 15)

MAX_BATCH = get_int("LATERAL_MAX_BATCH", 500)             # events in one ingestion request
MAX_BODY_BYTES = get_int("LATERAL_MAX_BODY_BYTES", 2_000_000)    # larger requests are refused before they are read
API_PER_IP_PER_MINUTE = get_int("LATERAL_API_PER_IP_PER_MINUTE", 1200)   # console API requests from one address (ingestion
                                                                         # has its own per-source limit)
API_DOCS = get("LATERAL_API_DOCS", "true").lower() == "true"     # /docs and /openapi.json; set false when other devices can reach the API
STALE_EVENTS_MINUTES = get_int("LATERAL_STALE_EVENTS_MINUTES", 30)   # a connected Windows source that sends nothing this long is flagged
LATE_EVENT_DAYS = get_int("LATERAL_LATE_EVENT_DAYS", 7)   # older events are refused
FUTURE_SKEW_SECONDS = get_int("LATERAL_FUTURE_SKEW_SECONDS", 300)   # clocks may differ a little, not more
RETENTION_DAYS = get_int("LATERAL_RETENTION_DAYS", 90)    # live events older than this are removed by the worker

CONSOLE_HOST = get("LATERAL_CONSOLE_HOST", "127.0.0.1")   # the console stays on this computer
CONSOLE_PORT = get_int("LATERAL_CONSOLE_PORT", 8501)

PORTAL_HOST = get("LATERAL_PORTAL_HOST", "127.0.0.1")
PORTAL_PORT = get_int("LATERAL_PORTAL_PORT", 5000)
PORTAL_SECRET_KEY = get("LATERAL_PORTAL_SECRET_KEY")      # Flask session signing key, required
PORTAL_SOURCE_KEY = get("LATERAL_PORTAL_SOURCE_KEY")      # the portal's ingestion key, required
PORTAL_COOKIE_SECURE = get("LATERAL_PORTAL_COOKIE_SECURE", "false").lower() == "true"   # true once the portal is served over HTTPS
PORTAL_IDLE_MINUTES = get_int("LATERAL_PORTAL_IDLE_MINUTES", 15)    # a portal session ends after this long without a request
PORTAL_LOGIN_MAX_FAILS = get_int("LATERAL_PORTAL_LOGIN_MAX_FAILS", 5)    # wrong intranet passwords that lock that one account
PORTAL_IP_MAX_FAILS = get_int("LATERAL_PORTAL_IP_MAX_FAILS", 30)         # wrong intranet passwords, any accounts, from one
                                                                         # address (a phone or an office shares one)

LOG_DIR = Path(get("LATERAL_LOG_DIR", str(OPS_DIR / "logs")))
RUN_DIR = Path(get("LATERAL_RUN_DIR", str(OPS_DIR / "run")))      # process ids, collector checkpoint
OUTBOX_DIR = Path(get("LATERAL_OUTBOX_DIR", str(OPS_DIR / "outbox")))   # the senders' local outboxes (SQLite)
COLLECTOR_SOURCE_KEY = get("LATERAL_COLLECTOR_SOURCE_KEY")       # the Windows collector's ingestion key

# What the Windows collector reads (requirement 23). Switch a kind off to stop collecting it; nothing of it leaves the computer.
COLLECT_PROCESSES = get("LATERAL_COLLECT_PROCESSES", "true").lower() == "true"
COLLECT_NETWORK = get("LATERAL_COLLECT_NETWORK", "true").lower() == "true"
COLLECT_DNS = get("LATERAL_COLLECT_DNS", "true").lower() == "true"
COLLECT_COMMAND_LINES = get("LATERAL_COLLECT_COMMAND_LINES", "true").lower() == "true"   # false: programs only, no command lines
