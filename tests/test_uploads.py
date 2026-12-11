"""Uploads read with bounded work, and CSV exports that a spreadsheet cannot run as formulas (security review, 30 Nov 2026)."""
import io
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # run without installing
import pandas as pd
import pytest

from app import core


def _csv(header, rows):
    return io.BytesIO(("\n".join([",".join(header)] + [",".join(r) for r in rows]) + "\n").encode())


def test_normal_upload_is_read():
    out = core.read_csv_upload(_csv(["user", "account_type", "a"], [["U1", "human", "1"], ["U2", "machine", "2"]]))
    assert out.shape == (2, 3)


def test_wide_files_are_refused_before_parsing():
    with pytest.raises(ValueError, match="fields"):
        core.read_csv_upload(_csv([f"c{i}" for i in range(500)], [["1"] * 500]))      # wide header
    with pytest.raises(ValueError, match="fields"):
        core.read_csv_upload(_csv(["a", "b", "c"], [["1", "2", "3"], ["1"] * 5000]))  # normal header, one very wide row
    with pytest.raises(ValueError, match="fields"):
        core.read_csv_upload(io.BytesIO(b"c," * 40000))                              # one long line, no line break


def test_too_many_rows_and_binary_files_are_refused():
    with pytest.raises(ValueError, match="rows"):
        core.read_csv_upload(_csv(["a"], [["1"]] * 11), max_rows=10)
    with pytest.raises(ValueError):
        core.read_csv_upload(io.BytesIO(b"\xff\xfe\x00\x01binary\n\x00\x02"))


def test_decision_log_upload_uses_the_same_limits():
    with pytest.raises(ValueError, match="fields"):
        core.read_log(_csv([f"c{i}" for i in range(200)], [["x"] * 200]))


def test_exported_csv_neutralises_formulas():
    df = pd.DataFrame({"note": ["=HYPERLINK(\"x\")", "+1", "-check", "@cmd", "fine"], "n": [1, -2, 3, 4, 5]})
    text = core.csv_bytes(df).decode()
    assert "'=HYPERLINK" in text and "'+1" in text and "'-check" in text and "'@cmd" in text
    assert ",fine," not in text and "fine" in text
    assert "\n-check" not in text and ",-2" in text                 # numbers stay numbers


def _good_row():
    """One plausible user-hour: every count whole and 0 or more, every share between 0 and 1, parts within wholes."""
    r = {c: 0.0 for c in core.FEATURES}
    r.update(auth_total=10, auth_fail_cnt=2, auth_fail_ratio=0.2, auth_dst_hosts=3, auth_src_hosts=1, auth_new_dst_hosts=1,
             auth_net_logon_ratio=0.5, auth_logon_type_entropy=0.7, proc_start_cnt=5, proc_distinct=3,
             flow_cnt=4, flow_dst_hosts=2, flow_bytes_sum=4000, flow_pkts_sum=40, flow_bytes_per_flow=1000.0,
             has_auth=1, has_proc=1, has_dns=0, has_flow=1)
    return r


def test_plausible_values_pass_the_checks():
    assert core.check_values(pd.DataFrame([_good_row()])) == []


@pytest.mark.parametrize("change, words", [
    ({"auth_fail_cnt": -10}, "auth_fail_cnt is a count"),
    ({"auth_total": 2.5}, "auth_total is a count"),
    ({"auth_fail_ratio": 1.8}, "auth_fail_ratio is a share"),
    ({"flow_bytes_sum": -500}, "flow_bytes_sum is a count"),
    ({"auth_total": float("inf")}, "auth_total must be a finite number"),
    ({"auth_fail_cnt": 20}, "auth_fail_cnt cannot be larger than auth_total"),
    ({"has_auth": 7}, "has_auth is a flag"),
])
def test_values_that_cannot_be_real_are_named_with_their_row(change, words):
    rows = [_good_row(), dict(_good_row(), **change)]
    problems = core.check_values(pd.DataFrame(rows))
    assert any(words in p and "row 3" in p for p in problems), problems     # row 3: header is line 1, bad row is line 3
