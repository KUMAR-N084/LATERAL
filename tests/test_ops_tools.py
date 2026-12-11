"""The measurement script (requirement 36) works end to end on a small load. The numbers it gives here describe the
in-memory stand-in on this test machine and are not reported anywhere; real figures come from running it on the laptop."""
import sys
from pathlib import Path

from ops_helpers import add_source, fresh, login

from lateral_ops import rules as R
from lateral_ops.worker import beat, run_once

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "operational" / "scripts"))
import measure_performance as mp  # noqa: E402


def test_the_measurement_runs_and_reports_every_figure():
    db, c = fresh()
    R.seed_rules(db)
    admin = login(c, "admin")
    key = add_source(c, admin, "perf", "test")["X-Source-Key"]
    token = admin["Authorization"].split()[1]

    def drain():
        run_once(db, "perf-worker", R.load_rules(db), limit=5000)
        beat(db, "perf-worker", 0, db.security_events.find_one()["received_at"])
    res = mp.measure(c, key, token, n=300, batch=100, users=2, wait=30, drain=drain, db=db)
    assert res["ingestion"]["stored"] == 300 and res["processing"]["left_unprocessed"] == 0
    assert res["duplicates"] == {**res["duplicates"], "stored_again": 0, "reported_duplicate": 100}
    assert res["detection_latency"] and res["concurrent_users"]["requests"] == 20 and res["concurrent_users"]["errors"] == 0
    assert set(res["mongodb_queries"]) == {"alerts newest 200", "open incidents", "one account's events, last hour", "queue length"}
    assert {e["provenance"] for e in db.security_events.find()} == {"test-fixture"}
    # newer records that are not this run's must not change its delays
    own = mp._delays(db, res["run"])
    assert own["processing_latency"]["count"] == 300 and own["detection_latency"] == res["detection_latency"]
    t = max(e["received_at"] for e in db.security_events.find())
    db.security_events.insert_one({"event_id": "other", "source_event_id": "demo-1", "received_at": t, "processing_ms": 10**9})
    db.alerts.insert_one({"alert_id": "other", "event_ids": ["other"], "created_at": t, "detection_latency_ms": 10**9})
    db.notifications.insert_one({"alert_id": "other", "created_at": t, "latency_ms": 10**9})
    assert mp._delays(db, res["run"]) == own
    text = mp.report(res, "test machine")
    assert "| Ingestion | 300 stored" in text and "These figures hold for this computer and this load only" in text
