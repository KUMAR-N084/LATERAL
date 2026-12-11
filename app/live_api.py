"""The console's link to the LATERAL live service (operational/lateral_ops). The console never touches MongoDB itself:
every read and change goes through the API with the signed-in person's token, and the API checks the role each time.
"""
import os
import pathlib
import sys

import httpx

_OPS = pathlib.Path(__file__).resolve().parents[1] / "operational"
if str(_OPS) not in sys.path:
    sys.path.insert(0, str(_OPS))
from lateral_ops import config  # noqa: E402  (reads operational/.env)

API_URL = os.environ.get("LATERAL_API_URL", config.API_URL).rstrip("/")
client = httpx.Client(base_url=API_URL, timeout=8)        # tests swap in the FastAPI test client


class Down(Exception):
    """The live service is not running or not reachable."""


class SignedOut(Exception):
    """The session ended (expired, signed out elsewhere, or the account was changed)."""


class Refused(Exception):
    """The API refused the request; the message is safe to show."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


class Broken(Refused):
    """The service answered, but with an error of its own (5xx). It is running, so this is not "disconnected"."""


def call(method: str, path: str, token: str | None = None, raw: bool = False, **kw):
    """Returns (data, meta), or the bytes when raw=True."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        r = client.request(method, "/api/v1" + path, headers=headers, **kw)
    except httpx.HTTPError as e:
        raise Down(type(e).__name__) from None
    if r.status_code == 401 and token:
        raise SignedOut()
    if r.status_code >= 400:
        try:
            msg = r.json()["error"]["message"]
        except (ValueError, KeyError, TypeError):
            msg = f"The live service answered {r.status_code}."
        if r.status_code >= 500:                 # running but failing: say so, never "not running" (9 Dec 2026)
            raise Broken(msg, r.status_code)
        raise Refused(msg, r.status_code)
    if raw:
        return r.content
    body = r.json()
    return body.get("data"), body.get("meta", {})


def up() -> bool:
    try:
        call("GET", "/health")
        return True
    except (Down, Refused):
        return False
