"""The release script: what it leaves out, that its credential scan catches real secrets, and that the console runs
without the live part (as in the Academic edition)."""
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import make_release as mr  # noqa: E402


@pytest.mark.parametrize("path, keep", [
    ("operational/.env", False), ("operational/.env.local", False), ("operational/.env.example", True),
    (".venv/Lib/site.py", False), ("operational/logs/api.log", False), ("operational/run/pids.json", False),
    ("operational/backups/lateral-1.zip", False), ("operational/outbox/portal.sqlite3", False), ("app/__pycache__/core.pyc", False),
    ("_packages/old.zip", False), (".streamlit/secrets.toml", False), ("operational/certs/server.key", False),
    ("operational/lateral_ops/api.py", True), ("app_data/features.parquet", True)])
def test_private_and_runtime_files_are_never_packed(path, keep):
    assert mr.wanted(Path(path)) is keep


def _zip(tmp_path, files: dict) -> Path:
    z = tmp_path / "x.zip"
    with zipfile.ZipFile(z, "w") as f:
        for n, text in files.items():
            f.writestr(f"lateral/{n}", text)
    return z


def test_the_scan_stops_real_secrets_and_only_notes_made_up_test_values(tmp_path):
    key = "Xk2PqL9vR7tZ0mN4bW8cY1dH6sJ3fG5aQ_uE-iO2rT9"            # shaped like the keys setup writes
    for files in ({"operational/.env": "LATERAL_PORTAL_SECRET_KEY=" + key},
                  {"operational/notes.txt": "LATERAL_PORTAL_SOURCE_KEY=" + key},
                  {"operational/lateral_ops/x.py": f'KEY = "{key}"'},
                  {"README.md": "mongodb://admin:" + "hunter2@127.0.0.1:27017"},       # built here so this file holds
                  {"x.md": "-----BEGIN RSA " + "PRIVATE KEY-----"}):                 # no secret-shaped text itself
        fatal, _ = mr.scan(_zip(tmp_path, files))
        assert fatal, files
    fatal, notes = mr.scan(_zip(tmp_path, {"tests/test_x.py": f'PW = "{key}"',
                                           "operational/.env.example": "LATERAL_PORTAL_SOURCE_KEY=\nLATERAL_COLLECTOR_SOURCE_KEY=\n",
                                           "app/core.py": "sha = 'a1944d14b2a89741a1944d14b2a89741a1944d14b2a89741a1944d14b2a8974'"}))
    assert not fatal and len(notes) == 1                                   # empty settings and hex digests are fine


def test_the_academic_edition_has_no_live_part_and_the_operational_one_has_no_secrets(tmp_path):
    assert mr.main(["--out", str(tmp_path)]) == 0
    acad = zipfile.ZipFile(tmp_path / "LATERAL_Academic_Edition_v1.0.zip").namelist()
    oper = zipfile.ZipFile(tmp_path / "LATERAL_Operational_Edition_v1.0_beta.zip").namelist()
    assert not [n for n in acad if "/operational/" in n or n.endswith(("live.py", "live_api.py", "make_release.py", "test_release.py"))
                or "test_ops_" in n]
    assert "lateral/requirements.txt" in acad and "fastapi" not in zipfile.ZipFile(tmp_path / "LATERAL_Academic_Edition_v1.0.zip"
                                                                                    ).read("lateral/requirements.txt").decode()
    assert "lateral/operational/lateral_ops/api.py" in oper and not [n for n in oper if n.endswith(("/.env", ".zip", ".log"))]
    assert (tmp_path / "RELEASE_MANIFEST.txt").read_text().count("# LATERAL_") == 2


def test_the_console_runs_without_the_live_part(monkeypatch):
    from streamlit.testing.v1 import AppTest
    import app as app_pkg
    monkeypatch.delattr(app_pkg, "live", raising=False)
    monkeypatch.setitem(sys.modules, "app.live", None)                   # importing it now fails, as in the Academic edition
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=300).run()
    assert not at.exception
    text = " ".join(str(getattr(m, "value", "")) for m in at.markdown)
    assert "LIVE · YOUR NETWORK" not in text and "Overview" in text
