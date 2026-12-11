import time
"""Event delivery (requirements 2 and 3): every event is confirmed one by one, kept on disk until LATERAL confirms it,
dead-lettered with a reason when refused for good, and never lost or stored twice across failures and restarts."""
import json
import threading
from datetime import datetime, timedelta, timezone

from ops_helpers import add_source, event, fresh, login

from lateral_ops.sender import Emitter


def setup(tmp_path, name="portal"):
    db, api = fresh()
    key = add_source(api, login(api, "admin"))
    post = lambda b: api.post("/api/v1/events/batch", headers=key, json={"events": b})  # noqa: E731
    return db, api, key, post, Emitter("http://x", "x", tmp_path, start=False, name=name, send=post)


def test_each_event_is_confirmed_and_a_refused_one_is_never_counted_as_delivered(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    em.emit(event(1))
    em.emit(event(2, ts=future))                                         # LATERAL refuses: in the future
    em.emit({**event(3), "src_ip": "not-an-address"})                     # LATERAL refuses: malformed
    api.post("/api/v1/events/batch", headers=key, json={"events": [event(4)]})
    em.emit(event(4))                                                    # LATERAL already has it: a duplicate
    em.flush()
    st = em.status()
    assert (st["pending"], st["accepted"], st["duplicates"], st["rejected"], st["dead"]) == (0, 1, 1, 2, 2)
    reasons = {d["source_event_id"]: d["reason"] for d in em.box.dead_letters()}
    assert reasons["ev-2"] == "timestamp is in the future" and reasons["ev-3"] == "invalid fields: src_ip"
    assert "not-an-address" not in json.dumps(reasons)                     # the reason names the field, never the value
    assert db.security_events.count_documents({}) == 2                     # ev-1 and ev-4, once each
    assert st["last_error"].startswith("2 event(s) refused")


def test_one_malformed_event_no_longer_sinks_its_batch(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    r = post([event(1), {"source_event_id": "ev-2", "event_type": "made.up"}, event(3)])
    assert r.status_code == 200
    res = r.json()["data"]["results"]
    assert [x["status"] for x in res] == ["accepted", "rejected", "accepted"] and "event_type" in res[1]["reason"]
    assert db.security_events.count_documents({}) == 2


def test_waiting_events_survive_a_restart_and_are_stored_once(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    em.send = lambda b: (_ for _ in ()).throw(ConnectionError("LATERAL stopped"))
    for i in range(3):
        em.emit(event(i))
    em.flush()
    assert em.status()["pending"] == 3 and "not reachable" in em.status()["last_error"]
    em.box.close()                                                       # the intranet process ends abruptly
    again = Emitter("http://x", "x", tmp_path, start=False, send=post)   # and starts again: same outbox file
    assert again.status()["pending"] == 3
    again.flush()
    assert again.status()["pending"] == 0 and db.security_events.count_documents({}) == 3


def test_a_reply_lost_after_lateral_stored_the_events_does_not_duplicate_them(tmp_path):
    db, api, key, post, em = setup(tmp_path)

    def stored_then_cut(batch):
        post(batch)                                                      # LATERAL stores them ...
        raise ConnectionError("connection reset")                        # ... but the answer never arrives
    em.send = stored_then_cut
    em.emit(event(1))
    em.emit(event(2))
    em.flush()
    assert em.status()["pending"] == 2                                   # not confirmed, so still kept
    em.send = post
    em.flush()
    st = em.status()
    assert st["pending"] == 0 and st["duplicates"] == 2 and db.security_events.count_documents({}) == 2


def test_after_a_failure_events_wait_their_pause_and_flush_overrides_it(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    calls = []
    em.send = lambda b: (calls.append(len(b)), (_ for _ in ()).throw(ConnectionError("down")))[1]
    em.emit(event(1))
    assert em.send_due() == 0 and calls == [1]
    assert em.send_due() == 0 and calls == [1]                           # in its pause: not hammering LATERAL
    em.send = post
    em.flush()
    assert em.status()["pending"] == 0


def test_too_large_batches_are_split_and_a_refused_key_keeps_events(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    sizes = []

    def small_only(batch):
        sizes.append(len(batch))
        if len(batch) > 3:
            return api.post("/api/v1/events/batch", headers=key, json={"events": batch * 200})   # over the limit: 413
        return post(batch)
    em.send = small_only
    for i in range(10):
        em.emit(event(i))
    em.flush()
    assert em.status()["pending"] == 0 and db.security_events.count_documents({}) == 10 and max(sizes) == 10
    bad = Emitter("http://x", "x", tmp_path / "b", start=False,
                  send=lambda b: api.post("/api/v1/events/batch", headers={"X-Source-Key": "wrong-key"}, json={"events": b}))
    bad.emit(event(50))
    bad.flush()
    assert bad.status()["pending"] == 1 and bad.status()["dead"] == 0 and "401" in bad.status()["last_error"]


def test_events_left_by_the_old_sender_are_moved_into_the_outbox(tmp_path):
    spool = tmp_path / "spool" / "portal_spool.jsonl"
    spool.parent.mkdir()
    spool.write_text(json.dumps(event(1)) + "\n" + "not json\n" + json.dumps(event(2)) + "\n")
    em = Emitter("http://x", "x", tmp_path / "outbox", start=False, legacy_spool=spool)
    assert em.status()["pending"] == 2 and not spool.exists() and spool.with_suffix(".imported").exists()


def test_many_pages_writing_at_once_lose_nothing(tmp_path):
    db, api, key, post, em = setup(tmp_path)
    threads = [threading.Thread(target=lambda k=k: [em.emit(event(k * 1000 + i)) for i in range(40)]) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert em.status()["pending"] == 320
    em.flush()
    assert em.status()["accepted"] == 320 and db.security_events.count_documents({}) == 320


def test_a_busy_lateral_pauses_the_whole_sender_not_only_one_batch(tmp_path):
    """9 Dec 2026, from the laptop: the collector had 9,901 events waiting; LATERAL answered 429 "slow down", the refused
    batch waited, but the next untried batch went out a second later, again and again. Now the whole sender waits."""
    db, api, key, post, em = setup(tmp_path)
    calls = []

    class Busy:
        status_code, headers = 429, {"Retry-After": "30"}
        def json(self):
            return {"error": {"message": "slow down"}}
    em.send = lambda b: (calls.append(len(b)), Busy())[1]
    for i in range(350):
        em.emit(event(i))
    assert em.send_due() == 0 and len(calls) == 1
    assert em.send_due() == 0 and len(calls) == 1          # 250 untried events wait too: no second batch
    assert em._hold_until - time.time() > 25                # LATERAL's Retry-After is honoured
    em._hold_until = 0                                       # the pause is over
    em.send = post
    em.flush()
    assert em.status()["pending"] == 0 and db.security_events.count_documents({}) == 350
    assert em._fails == 0
