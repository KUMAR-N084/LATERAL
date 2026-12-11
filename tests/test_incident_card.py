"""Incident card: ATT&CK suggestions tied to evidence, the plain-words story, the PDF and the simulated decision log."""
import io
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # run without installing
import pandas as pd
import pytest

from app import core


def _ev(**z_val):
    z = {c: 0.0 for c in core.FEATURES}
    val = {c: 0.0 for c in core.FEATURES}
    for k, (zz, vv) in z_val.items():
        z[k], val[k] = zz, vv
    return {"user": "U1", "account_type": "human", "hours": 2, "start": 290, "end": 293, "z": z, "val": val,
            "logins": 120, "new_dst": int(val["auth_new_dst_hosts"]), "new_dst_hour": int(val["auth_new_dst_hosts"]), "peak_window": 291, "peak_score": 4.9, "peak_rarity": "beyond every training hour"}


def test_lateral_movement_needs_both_count_and_deviation():
    assert "T1021 Remote Services" in set(core.attack_suggestions(_ev(auth_new_dst_hosts=(5.0, 12)))["Technique"])
    assert core.attack_suggestions(_ev(auth_new_dst_hosts=(1.0, 12))).empty      # many, but normal for this kind of account
    assert core.attack_suggestions(_ev(auth_new_dst_hosts=(6.0, 1))).empty       # one new computer is not movement


def test_flow_features_are_never_mapped():
    ev = _ev(flow_unseen_dst_ratio=(200.0, 0.5), flow_bytes_sum=(50.0, 1e9), flow_dst_ports=(40.0, 900))
    assert core.attack_suggestions(ev).empty


def test_story_says_it_is_a_suggestion_and_names_the_evidence():
    ev = _ev(auth_new_dst_hosts=(5.0, 12))
    tags = core.attack_suggestions(ev)
    s = core.incident_story(ev, tags)
    assert "not a confirmed attack" in s and "12 computers it had never used in training, within one hour" in s and "Day 12, 02:00" in s


def test_pdf_is_a_pdf():
    ev = _ev(auth_new_dst_hosts=(5.0, 12))
    tags = core.attack_suggestions(ev)
    hours = pd.DataFrame({"Time": ["Day 12, 02:00"], "Score": [4.9], "Reasons": ["destination computers new to the user 12 (+5 sd)"]})
    pdf = core.incident_pdf(ev, core.incident_story(ev, tags), tags, hours)
    assert pdf[:5] == b"%PDF-" and len(pdf) > 1500


def test_block_list_follows_the_latest_decision():
    rows = [("2026-11-26 10:00:00", "U1", core.DECISIONS[3]), ("2026-11-26 11:00:00", "U2", core.DECISIONS[3]),
            ("2026-11-26 12:00:00", "U1", core.DECISIONS[1])]           # U1 later closed as benign
    log = pd.DataFrame([{c: "" for c in core.LOG_COLUMNS} | {"recorded_at": t, "user": u, "decision": d, "account_type": "human"} for t, u, d in rows])
    assert core.block_list(log)["user"].tolist() == ["U2"]
    back = core.read_log(io.StringIO(log.to_csv(index=False)))
    assert len(back) == 3
    with pytest.raises(ValueError):
        core.read_log(io.StringIO("a,b\n1,2\n"))


def test_pdf_survives_markup_in_text():
    """An ampersand or angle bracket in the story or in the analyst's note must not break the PDF."""
    import pandas as pd
    from app import core
    ev = {"user": "U1", "account_type": "human", "start": 0, "end": 1, "hours": 2, "peak_score": 3.0}
    tags = pd.DataFrame({"Tactic": ["TA0008 Lateral Movement"], "Technique": ["T1021 Remote Services"], "Evidence": ["a < b & c"]})
    hours = pd.DataFrame({"Time": ["Day 0, 00:00"], "Score": [3.0], "Reasons": ["x <b> & y"]})
    pdf = core.incident_pdf(ev, "MITRE ATT&CK says <maybe>", tags, hours, None, "note with <tag> & ampersand")
    assert pdf[:5] == b"%PDF-"


def test_score_txt_marks_top_of_scale():
    assert core.score_txt(4.8966, 4.8964) == "4.90+"
    assert core.score_txt(3.141, 4.8964) == "3.14"
    assert core.score_txt(7.0, None) == "7.00"      # rule scores (counts) never get the "+"


def test_shared_computer_note(monkeypatch):
    hs = pd.DataFrame({"user": ["A", "B"], "window": [5, 5], "dnsflow_hosts": [1, 3], "users_min": [1, 2], "users_max": [1, 40]})
    monkeypatch.setattr(core, "host_share", lambda: hs.set_index(["user", "window"]))
    assert "alone" in core.shared_note("A", 5)
    assert "3 computers" in core.shared_note("B", 5) and "40 users" in core.shared_note("B", 5)
    assert core.shared_note("C", 5) == ""


def test_attack_tags_say_association_and_confidence():
    tags = core.attack_suggestions(_ev(auth_new_dst_hosts=(5.0, 12)))
    assert {"Attack association (test days)", "Confidence"} <= set(tags.columns)
    assert tags.loc[tags["Technique"] == "T1021 Remote Services", "Confidence"].tolist() == ["higher"]


def test_story_keeps_low_confidence_tags_apart():
    ev = _ev(auth_new_dst_hosts=(5.0, 12), auth_fail_cnt=(4.0, 10))
    s = core.incident_story(ev, core.attack_suggestions(ev))
    assert "What this resembles in MITRE ATT&CK: T1021" in s
    assert "(low confidence): T1110 Brute Force" in s
