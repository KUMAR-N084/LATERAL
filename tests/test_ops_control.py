"""Operational edition, day 4: setup, start/stop supervision and backup/restore (operational/scripts/lateral.py)."""
import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest
from ops_helpers import fresh

OPS = Path(__file__).resolve().parents[1] / "operational"
sys.path.insert(0, str(OPS / "scripts"))
import lateral  # noqa: E402

from lateral_ops.events import key_hash  # noqa: E402


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    p = tmp_path / ".env"
    monkeypatch.setattr(lateral, "ENV", p)
    return p


def test_source_keys_live_only_in_the_settings_file(env_file):
    db, _ = fresh()
    assert lateral.ensure_source(db, "corvane-intranet", "portal", "Corvane intranet", "LATERAL_PORTAL_SOURCE_KEY") == "created"
    key = lateral.env_get("LATERAL_PORTAL_SOURCE_KEY")
    src = db.monitored_sources.find_one({"source_id": "corvane-intranet"})
    assert len(key) >= 40 and src["key_hash"] == key_hash(key) and key not in json.dumps(src, default=str)
    assert lateral.ensure_source(db, "corvane-intranet", "portal", "x", "LATERAL_PORTAL_SOURCE_KEY") == "kept"
    lateral.env_set("LATERAL_PORTAL_SOURCE_KEY", "")                     # .env lost the key: a new one, the old one stops working
    assert lateral.ensure_source(db, "corvane-intranet", "portal", "x", "LATERAL_PORTAL_SOURCE_KEY") == "new key"
    assert db.monitored_sources.find_one({"source_id": "corvane-intranet"})["key_hash"] != key_hash(key)
    assert env_file.read_text().count("LATERAL_PORTAL_SOURCE_KEY=") == 1
    assert db.audit_logs.count_documents({"action": {"$in": ["source.create", "source.rotate"]}}) == 2


def test_backup_and_restore_round_trip_only_after_typed_confirmation(tmp_path, monkeypatch):
    db, _ = fresh()
    monkeypatch.setattr(lateral, "BACKUPS", tmp_path / "backups")
    monkeypatch.setattr(lateral, "_running", lambda: {})
    db.alerts.insert_one({"alert_id": "A1", "severity": "high", "created_at": lateral.dt.datetime(2026, 12, 7, 10, 0)})
    db.sessions.insert_one({"token_hash": "x", "username": "admin"})
    path = lateral.backup(db, quiet=True)
    with __import__("zipfile").ZipFile(path) as z:
        assert "sessions.jsonl" not in z.namelist() and "alerts.jsonl" in z.namelist()
    db.alerts.delete_many({})
    db.alerts.insert_one({"alert_id": "A2", "severity": "low"})
    assert lateral.restore(str(path), db, confirm=lambda _: "yes") == 1                  # anything but RESTORE changes nothing
    assert [a["alert_id"] for a in db.alerts.find()] == ["A2"]
    assert lateral.restore(str(path), db, confirm=lambda _: "RESTORE") == 0
    a = db.alerts.find_one()
    assert a["alert_id"] == "A1" and a["created_at"] == lateral.dt.datetime(2026, 12, 7, 10, 0)    # dates come back as dates
    assert db.sessions.count_documents({}) == 0 and len(list((tmp_path / "backups").glob("*.zip"))) == 2   # a safety copy first


def test_restore_refuses_while_lateral_runs(tmp_path, monkeypatch):
    db, _ = fresh()
    monkeypatch.setattr(lateral, "BACKUPS", tmp_path)
    path = lateral.backup(db, quiet=True)
    monkeypatch.setattr(lateral, "_running", lambda: {"supervisor": 123})
    assert lateral.restore(str(path), db, confirm=lambda _: "RESTORE") == 1


SERVICE = """
import os, signal, sys, time
name, folder = sys.argv[1], sys.argv[2]
starts = os.path.join(folder, f"starts-{name}")
n = int(open(starts).read()) + 1 if os.path.exists(starts) else 1
open(starts, "w").write(str(n))
if name == "flaky" and n < 3:
    sys.exit(3)                                      # crashes twice, then stays up
def bye(*_):
    open(os.path.join(folder, f"stopped-{name}"), "w").write("clean")
    sys.exit(0)
signal.signal(signal.SIGINT, bye)
while True:
    time.sleep(0.1)
"""


@pytest.mark.skipif(os.name == "nt", reason="the Windows path is checked on the laptop")
def test_start_supervises_restarts_a_crashed_part_and_stop_ends_everything_cleanly(tmp_path, monkeypatch):
    (tmp_path / "svc.py").write_text(SERVICE)
    runner = tmp_path / "run_start.py"
    runner.write_text(textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(OPS / 'scripts')!r})
        import lateral
        svc = lambda n: ([sys.executable, {str(tmp_path / 'svc.py')!r}, n, {str(tmp_path)!r}], {str(tmp_path)!r}, None)
        lateral.services = lambda: {{"api": svc("api"), "worker": svc("worker"), "flaky": svc("flaky")}}
        lateral.mongo = lambda: object()
        lateral.env_get = lambda k: "x" * 40
        sys.exit(lateral.start())
    """))
    run_dir = tmp_path / "run"
    env = {**os.environ, "LATERAL_RUN_DIR": str(run_dir), "LATERAL_LOG_DIR": str(tmp_path / "logs")}
    sup = subprocess.Popen([sys.executable, str(runner)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(100):
        if (tmp_path / "starts-flaky").exists() and (tmp_path / "starts-flaky").read_text() == "3":
            break
        time.sleep(0.2)
    assert (tmp_path / "starts-flaky").read_text() == "3"                        # restarted after each crash
    monkeypatch.setattr(lateral, "PIDS", run_dir / "pids.json")
    monkeypatch.setattr(lateral, "STOP", run_dir / "stop.request")
    pids = json.loads((run_dir / "pids.json").read_text())
    assert set(pids) == {"supervisor", "api", "worker", "flaky"} and pids["supervisor"][0] == sup.pid
    result = {}
    reaper = __import__("threading").Thread(target=lambda: result.update(out=sup.communicate(timeout=60)[0]))
    reaper.start()                                   # collect the supervisor when it ends, so it does not linger as a zombie
    t0 = time.monotonic()
    assert lateral.stop() == 0
    reaper.join(60)
    out = result["out"]
    assert time.monotonic() - t0 < 30
    assert sup.returncode == 0 and "stopped unexpectedly" in out and "Stopped." in out
    assert {p.name for p in tmp_path.glob("stopped-*")} == {"stopped-api", "stopped-worker", "stopped-flaky"}   # each one cleanly
    assert not (run_dir / "pids.json").exists() and not any(lateral.alive(p) for p, _ in pids.values())


def test_a_forgotten_console_password_can_be_reset_on_the_laptop(capsys):
    sys.path.insert(0, str(OPS / "scripts"))
    import reset_console_password as rcp
    from ops_helpers import PASSWORDS
    db, api = fresh()
    for _ in range(5):
        api.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-guess-123"})
    assert api.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORDS["admin"]}).status_code == 429   # locked
    pw = iter(["Fresh-start-2026", "Fresh-start-2026"])
    assert rcp.main(ask=lambda _: "admin", secret=lambda _: next(pw)) == 0
    out = capsys.readouterr().out
    assert "admin" in out and "analyst" in out and "Fresh-start-2026" not in out          # names shown, password never
    assert api.post("/api/v1/auth/login", json={"username": "admin", "password": "Fresh-start-2026"}).status_code == 200
    assert db.audit_logs.count_documents({"action": "user.password_reset", "target": "admin"}) == 1
    bad = iter(["short", "short"])
    assert rcp.main(ask=lambda _: "admin", secret=lambda _: next(bad)) == 1                  # the password rules still apply


def test_the_phone_address_is_a_private_network_address():
    for a in lateral.lan_addresses():
        ip = __import__("ipaddress").ip_address(a)
        assert ip.is_private and not ip.is_loopback and not ip.is_link_local


@pytest.mark.skipif(os.name == "nt", reason="the Windows path is checked on the laptop")
def test_a_left_over_process_number_never_points_stop_at_another_program(tmp_path, monkeypatch):
    other = subprocess.Popen(["sleep", "30"])                     # an unrelated program that got a number from an old list
    try:
        monkeypatch.setattr(lateral, "PIDS", tmp_path / "pids.json")
        real = lateral._entry(other.pid)
        for left_over in ({"supervisor": other.pid},                                   # the old list format
                          {"supervisor": [other.pid, (real[1] or 0) + 12345]}):           # same number, other start time
            (tmp_path / "pids.json").write_text(json.dumps(left_over))
            assert lateral._running() == {}                          # so start runs, and stop has nothing to end
        (tmp_path / "pids.json").write_text(json.dumps({"api": real}))
        assert lateral._running() == {"api": other.pid}               # the process it really started is still found
    finally:
        other.kill()


def test_rotating_keys_replaces_every_secret_and_refuses_while_running(env_file, monkeypatch):
    db, _ = fresh()
    monkeypatch.setattr(lateral, "_running", lambda: {})
    lateral.env_set("LATERAL_PORTAL_SECRET_KEY", "old-signing-key-" + "x" * 40)
    lateral.ensure_source(db, "corvane-intranet", "portal", "Corvane intranet", "LATERAL_PORTAL_SOURCE_KEY")
    old_src = lateral.env_get("LATERAL_PORTAL_SOURCE_KEY")
    assert lateral.rotate_keys(db) == 0
    assert lateral.env_get("LATERAL_PORTAL_SECRET_KEY") != "old-signing-key-" + "x" * 40
    new_src = lateral.env_get("LATERAL_PORTAL_SOURCE_KEY")
    assert new_src != old_src and lateral.env_get("LATERAL_COLLECTOR_SOURCE_KEY")
    src = db.monitored_sources.find_one({"source_id": "corvane-intranet"})
    assert src["key_hash"] == key_hash(new_src) != key_hash(old_src)
    assert db.audit_logs.count_documents({"action": "settings.rotate"}) == 1
    assert db.audit_logs.count_documents({"action": "source.rotate", "target": "corvane-intranet"}) == 1   # replaced
    assert db.audit_logs.count_documents({"action": "source.create", "target": {"$regex": "^win-"}}) == 1   # did not exist yet
    monkeypatch.setattr(lateral, "_running", lambda: {"supervisor": 1})
    assert lateral.rotate_keys(db) == 1 and lateral.env_get("LATERAL_PORTAL_SOURCE_KEY") == new_src
