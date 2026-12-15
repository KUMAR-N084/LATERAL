"""The replay test of the live part (scripts/replay_test.py): a tiny run in memory stores the events through the API's
own checks, runs the rules, the behaviour model and the attack paths, grades against the red-team file and writes the
report (13 Dec 2026)."""
import importlib.util
import json
import pathlib
import sys

import pytest
import ops_helpers  # noqa: F401  (puts the operational folder on the path)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "operational" / "scripts" / "replay_test.py"


@pytest.mark.skipif(not (ROOT / "interim" / "auth_edges.parquet").exists(), reason="the hourly LANL tables (interim/) are not here")
def test_a_tiny_replay_test_runs_and_grades(tmp_path, monkeypatch):
    from lateral_ops import config
    monkeypatch.setattr(config, "RUN_DIR", tmp_path / "run")
    spec = importlib.util.spec_from_file_location("replay_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(sys, "argv", ["replay_test.py", "--normal", "2", "--red-team-users", "2", "--history-days", "1",
                                      "--test-days", "12-12", "--no-host-telemetry", "--mongomock", "--out", str(tmp_path)])
    assert mod.main() == 0
    m = json.loads((tmp_path / "live_replay_metrics.json").read_text())
    assert m["sample"]["red_team_users"] == 2 and m["sample"]["normal_users"] == 2 and m["sample"]["attack_hours"] > 0
    assert m["alerts_test_days"]["rules"] > 0 and m["attack_paths"]["red_team_signins_test_days"] > 0
    rep = (tmp_path / "live_replay_report.md").read_text()
    assert "Sign-ins and program starts only" in rep and "No rule or model reads the labels" in rep


def test_the_replay_test_refuses_the_live_database(monkeypatch, capsys):
    from lateral_ops import config
    spec = importlib.util.spec_from_file_location("replay_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not (ROOT / "interim" / "auth_edges.parquet").exists():
        pytest.skip("the hourly LANL tables (interim/) are not here")
    monkeypatch.setattr(sys, "argv", ["replay_test.py", "--db", config.MONGO_DB, "--normal", "1", "--red-team-users", "1",
                                      "--history-days", "0", "--test-days", "12-12", "--no-host-telemetry"])
    assert mod.main() == 1 and "Refusing to use the live database" in capsys.readouterr().out


@pytest.mark.skipif(not (ROOT / "interim" / "auth_edges.parquet").exists(), reason="the hourly LANL tables (interim/) are not here")
def test_grade_only_grades_the_finished_run_again_with_the_same_result(tmp_path, monkeypatch):
    """15 Dec 2026: --grade-only reads the run's own record of its sample and grades the stored results again."""
    import mongomock
    from lateral_ops import config
    shared = mongomock.MongoClient()
    monkeypatch.setattr(mongomock, "MongoClient", lambda *a, **k: shared)          # the second run sees the first one's data
    monkeypatch.setattr(config, "RUN_DIR", tmp_path / "run")
    spec = importlib.util.spec_from_file_location("replay_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    args = ["replay_test.py", "--normal", "2", "--red-team-users", "2", "--history-days", "1", "--test-days", "12-12",
            "--no-host-telemetry", "--mongomock"]
    monkeypatch.setattr(sys, "argv", args + ["--out", str(tmp_path / "full")])
    assert mod.main() == 0
    monkeypatch.setattr(sys, "argv", args + ["--grade-only", "--out", str(tmp_path / "again")])
    assert mod.main() == 0
    full, again = (json.loads((tmp_path / d / "live_replay_metrics.json").read_text()) for d in ("full", "again"))
    assert {k: v for k, v in full.items() if k != "meta"} == {k: v for k, v in again.items() if k != "meta"}
    assert "graded_again" in again["meta"] and "Graded again" in (tmp_path / "again" / "live_replay_report.md").read_text()
    db = shared[config.get("LATERAL_TEST_DB", "lateral_replaytest")]
    db.replay_runs.drop()                                                        # a run from before 15 Dec: no record
    monkeypatch.setattr(sys, "argv", args + ["--grade-only", "--out", str(tmp_path / "old")])
    assert mod.main() == 0
    old = json.loads((tmp_path / "old" / "live_replay_metrics.json").read_text())
    assert {k: v for k, v in full.items() if k != "meta"} == {k: v for k, v in old.items() if k != "meta"}
    monkeypatch.setattr(sys, "argv", args + ["--grade-only", "--out", str(tmp_path / "full")])   # over the run's own file
    assert mod.main() == 0
    kept = json.loads((tmp_path / "full" / "live_replay_metrics.json").read_text())["meta"]
    assert kept["minutes"] == full["meta"]["minutes"] and kept["finished"] == full["meta"]["finished"]   # not "not recorded"
    monkeypatch.setattr(sys, "argv", args[:2] + ["7"] + args[3:] + ["--grade-only", "--out", str(tmp_path / "wrong")])
    assert mod.main() == 1                                                       # other options: other users, refused
    shared.drop_database(config.get("LATERAL_TEST_DB", "lateral_replaytest"))
    assert mod.main() == 1                                                       # nothing to grade: says so, writes nothing new
