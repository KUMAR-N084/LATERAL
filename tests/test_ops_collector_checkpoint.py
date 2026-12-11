"""Requirement 4: the collector's checkpoint. A damaged checkpoint, a cleared log, a full log that wrapped around, a
stop, an unreadable log and a failing poll are each written down as a gap and shown, never skipped in silence; two
collectors never move the same checkpoint; and the checkpoint moves only once the events are safe on disk."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from ops_helpers import login
from test_ops_collector import FakeReader, checkpoint, logon, stack

from collector.agent import AlreadyRunning, Collector
from collector.mapping import SECURITY, SYSMON

T0 = "2026-12-07T12:34:56.1234567Z"


def at(record, when, **kw):
    """A logon record written at `when` (a datetime)."""
    return logon(record, **kw).replace(T0, when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z")


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


def gaps(tmp_path, kind=None):
    g = json.loads((tmp_path / "cp.json").read_text())["gaps"]
    return [x for x in g if kind is None or x["kind"] == kind]


def test_a_damaged_checkpoint_is_kept_aside_and_reading_starts_from_now(tmp_path):
    db, api, em = stack(tmp_path)
    (tmp_path / "cp.json").write_text('{"version": 2, "channels": {"Security": {"rec')       # cut off mid-write
    reader = FakeReader({SECURITY: [logon(i) for i in range(1, 8)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    assert c.poll_once() == 0 and checkpoint(tmp_path)[SECURITY]["record"] == 7
    kept = list(tmp_path.glob("cp.damaged-*.json"))
    assert len(kept) == 1 and kept[0].read_text().startswith('{"version": 2')
    g = gaps(tmp_path, "checkpoint damaged")
    assert len(g) == 1 and kept[0].name in g[0]["detail"] and em.collection["gaps"][-1]["kind"] == "checkpoint damaged"


@pytest.mark.parametrize("bad", ['[1, 2]', '{"Security": "12"}', '{"Security": -3}',
                                 '{"version": 2, "channels": {"Security": {"record": "5"}}, "gaps": []}', "",
                                 '{"version": 2, "channels": {}, "gaps": [], "last_collected": "yesterday"}'])
def test_any_invalid_checkpoint_is_treated_as_damaged(tmp_path, bad):
    db, api, em = stack(tmp_path)
    (tmp_path / "cp.json").write_text(bad)
    Collector(em, tmp_path / "cp.json", FakeReader({SECURITY: [logon(1)]}, missing={SYSMON})).poll_once()
    assert len(gaps(tmp_path, "checkpoint damaged")) == 1


def test_the_first_checkpoint_format_is_carried_over_without_a_gap(tmp_path):
    db, api, em = stack(tmp_path)
    (tmp_path / "cp.json").write_text(json.dumps({SECURITY: 3}))
    reader = FakeReader({SECURITY: [at(i, datetime.now(timezone.utc)) for i in range(1, 6)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    assert c.poll_once() == 2 and gaps(tmp_path) == [] and db.security_events.count_documents({}) == 2


def test_a_cleared_log_is_read_again_from_its_start_and_its_events_are_not_taken_for_duplicates(tmp_path):
    db, api, em = stack(tmp_path)
    now = datetime.now(timezone.utc)
    reader = FakeReader({SECURITY: [at(i, now - timedelta(minutes=30)) for i in range(1, 4)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()                                                             # starts at record 3
    reader.logs[SECURITY] += [at(i, now - timedelta(minutes=20)) for i in range(4, 10)]
    c.poll_once()
    em.flush()
    assert db.security_events.count_documents({}) == 6                         # records 4 to 9
    reader.logs[SECURITY] = [at(i, now - timedelta(minutes=5)) for i in range(1, 7)]   # cleared: numbering starts again
    assert c.poll_once() == 6
    em.flush()
    assert db.security_events.count_documents({}) == 12      # the new 4 to 6 reuse sent numbers but are new events
    g = gaps(tmp_path, "log cleared")
    assert len(g) == 1 and "read up to record 9" in g[0]["detail"] and checkpoint(tmp_path)[SECURITY]["record"] == 6


def test_a_log_cleared_and_refilled_past_the_checkpoint_is_still_noticed(tmp_path):
    db, api, em = stack(tmp_path)
    reader = FakeReader({SECURITY: [logon(i) for i in range(100, 106)]}, missing={SYSMON})   # a log that has wrapped
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()
    c.close()
    later = datetime.now(timezone.utc)
    reader.logs[SECURITY] = [at(i, later) for i in range(1, 201)]               # cleared while stopped, now past 105
    c = Collector(em, tmp_path / "cp.json", reader)
    assert c.poll_once() == 200 and len(gaps(tmp_path, "log cleared")) == 1     # read from 1, not from 106


def test_records_overwritten_before_they_were_read_are_counted(tmp_path):
    db, api, em = stack(tmp_path)
    reader = FakeReader({SECURITY: [logon(i) for i in range(1, 6)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()
    c.close()
    reader.logs[SECURITY] = [logon(i) for i in range(50, 61)]                    # the full log wrapped while stopped
    c = Collector(em, tmp_path / "cp.json", reader)
    assert c.poll_once() == 11
    g = gaps(tmp_path, "overwritten")
    assert len(g) == 1 and g[0]["records"] == 44 and "records 6 to 49" in g[0]["detail"]
    assert c.poll_once() == 0 and len(gaps(tmp_path, "overwritten")) == 1      # said once, not at every poll


def test_a_stop_is_recorded_with_its_start_and_end(tmp_path):
    db, api, em = stack(tmp_path)
    clock = Clock()
    reader = FakeReader({SECURITY: [logon(1)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader, clock=clock)
    c.poll_once()
    c.close()
    stopped = clock.t
    clock.t += timedelta(minutes=40)
    c = Collector(em, tmp_path / "cp.json", reader, clock=clock)
    g = gaps(tmp_path, "not running")
    assert len(g) == 1 and g[0]["start"] == stopped.isoformat() and g[0]["end"] == clock.t.isoformat()
    c.close()
    clock.t += timedelta(seconds=20)                                              # a quick restart is not a gap
    Collector(em, tmp_path / "cp.json", reader, clock=clock)
    assert len(gaps(tmp_path, "not running")) == 1


def test_a_log_that_becomes_unreadable_opens_a_gap_until_it_can_be_read_again(tmp_path):
    db, api, em = stack(tmp_path)
    clock = Clock()
    reader = FakeReader({SECURITY: [logon(1)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader, clock=clock)
    c.poll_once()
    real = reader.read_after

    def denied(*a, **k):
        raise reader.Unavailable("no permission: run as administrator, or join the Event Log Readers group")
    reader.read_after = denied
    clock.t += timedelta(minutes=1)
    c.poll_once()
    c.poll_once()
    g = gaps(tmp_path, "unreadable")
    assert len(g) == 1 and g[0]["channel"] == "Security log" and g[0]["end"] is None and "administrator" in g[0]["detail"]
    assert c.status["Security log"].startswith("no permission")
    reader.read_after = real
    clock.t += timedelta(minutes=5)
    c.poll_once()
    assert gaps(tmp_path, "unreadable")[0]["end"] == clock.t.isoformat() and c.status["Security log"] == "reading"
    assert gaps(tmp_path, "unreadable")[0]["channel"] == "Security log"
    assert all(x["channel"] != "Sysmon" for x in gaps(tmp_path))               # never installed: not a gap


def test_a_failing_poll_is_shown_until_a_poll_works(tmp_path):
    db, api, em = stack(tmp_path)
    clock = Clock()
    c = Collector(em, tmp_path / "cp.json", FakeReader({SECURITY: [logon(1)]}, missing={SYSMON}), clock=clock)
    c.poll_once()
    c.failed(OSError("The RPC server is unavailable"))
    c.failed(OSError("The RPC server is unavailable"))
    assert "RPC server" in em.collection["error"] and len(gaps(tmp_path, "failing")) == 1
    clock.t += timedelta(seconds=30)
    c.poll_once()
    assert em.collection["error"] is None and gaps(tmp_path, "failing")[0]["end"] == clock.t.isoformat()
    assert em.collection["last_collected"] == clock.t.isoformat()


def test_two_collectors_never_share_a_checkpoint(tmp_path):
    db, api, em = stack(tmp_path)
    reader = FakeReader({SECURITY: [logon(1)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    with pytest.raises(AlreadyRunning):
        Collector(em, tmp_path / "cp.json", reader)
    c.close()
    Collector(em, tmp_path / "cp.json", reader).close()                         # free again once the first one stops


def test_the_checkpoint_does_not_move_if_the_events_could_not_be_written_down(tmp_path):
    db, api, em = stack(tmp_path)
    reader = FakeReader({SECURITY: [logon(1)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()
    reader.logs[SECURITY] += [logon(2), logon(3)]

    def disk_full(ev):
        raise OSError("disk full")
    em.emit = disk_full
    with pytest.raises(OSError):
        c.poll_once()
    assert checkpoint(tmp_path)[SECURITY]["record"] == 1                       # records 2 and 3 will be read again


def test_lateral_keeps_the_collectors_report_and_the_console_shows_it(tmp_path, monkeypatch):
    from test_ops_console import page

    from app import live, live_api
    from lateral_ops import sender
    monkeypatch.setattr(sender.socket, "gethostname", lambda: "laptop-1oh9nnkl.home")   # the same computer, as Windows names it
    db, api, em = stack(tmp_path)
    reader = FakeReader({SECURITY: [logon(i) for i in range(1, 6)]}, missing={SYSMON})
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()
    c.close()
    reader.logs[SECURITY] = [logon(i) for i in range(30, 33)]                    # 24 records lost while stopped
    c = Collector(em, tmp_path / "cp.json", reader)
    c.poll_once()
    em.heartbeat()
    s = db.monitored_sources.find_one({"source_id": "win-laptop"})
    assert s["collector"]["collection"]["gaps"][-1]["kind"] == "overwritten" and s["collector"]["collection"]["last_collected"]
    monkeypatch.setattr(live_api, "client", api)
    live.service_up.clear()
    frames = [d.value for d in page(api, "sources_page", "admin").dataframe]
    gap_table = next(f for f in frames if "What happened" in f.columns)
    assert list(gap_table["What happened"]) == ["Records overwritten"] and list(gap_table["Records"]) == ["24"]
    delivery = next(f for f in frames if "Last read" in f.columns).set_index("Source")
    assert delivery.loc["win-laptop", "Last read"] != "–"
