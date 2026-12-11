"""Regression tests for the corrections of 6-7 Dec 2026: the order of steps in a path, the replay period and the
ATT&CK tag check."""
import importlib.util
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # run without installing
import numpy as np
import pytest
import pandas as pd

from app import core

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _steps(rows):
    """Hand-made logins of one user in hour 10: (src, dst, first successful second)."""
    return pd.DataFrame([{"user": "U1", "window": 10, "src_host": a, "dst_host": b, "red": False, "new_pair": True,
                          "success": True, "first_time": float(t), "first_ok_time": float(t)} for a, b, t in rows])


def _new(steps):
    s = core._path_kinds(steps, show_red=True)
    return s, s[s["kind"].isin(["red", "new"])]


def test_a_computer_does_not_continue_a_path_before_it_is_reached():
    # X logs in to Y at 10:20, but X is only reached from A at 10:45, in the same hour. Joining by whole hours would
    # draw A -> X -> Y; in time order X -> Y came first, so X starts a path of its own and Y is not onward from X.
    s, new = _new(_steps([("A", "X", 10 * 3600 + 45 * 60), ("X", "Y", 10 * 3600 + 20 * 60)]))
    reached, starts = core.path_starts(s, new)
    assert "X" in starts
    assert core.onward_logins(new, "X", reached).empty


def test_a_login_after_the_arrival_continues_the_path():
    s, new = _new(_steps([("A", "X", 10 * 3600 + 45 * 60), ("X", "Z", 11 * 3600 + 5 * 60)]))
    reached, starts = core.path_starts(s, new)
    assert starts == ["A"]
    assert list(core.onward_logins(new, "X", reached)["dst_host"]) == ["Z"]


def test_replay_uses_only_days_the_threshold_was_not_set_on():
    order = ["train", "val", "test"]
    assert set(core.REPLAY_SPLITS) == {"val", "test"}
    for split, ref in core.REPLAY_THRESHOLD_FROM.items():
        assert order.index(ref) < order.index(split)       # the threshold comes from an earlier period
    rng = np.random.default_rng(0)
    sc = pd.DataFrame({"split": ["val"] * 40 + ["test"] * 40, "day": [8] * 20 + [9] * 20 + [12] * 20 + [13] * 20,
                       "forest": rng.random(80)})
    tr = pd.DataFrame({"split": ["train"] * 40, "day": [0] * 20 + [1] * 20, "forest": rng.random(40)})
    thr_test = core.replay_threshold(sc, None, "test", "forest", 3)
    thr_val = core.replay_threshold(sc, tr, "val", "forest", 3)
    sc.loc[sc["split"] == "test", "forest"] += 100        # changing the test days must not move the test threshold
    assert core.replay_threshold(sc, None, "test", "forest", 3) == thr_test
    sc.loc[sc["split"] == "val", "forest"] += 100         # nor changing the validation days the validation threshold
    assert core.replay_threshold(sc, tr, "val", "forest", 3) == thr_val
    with pytest.raises(ValueError):
        core.replay_threshold(sc, None, "val", "forest", 3)


def test_tag_check_counts_every_rule_by_its_key():
    # the check once matched tags by their label text; after a label was renamed one tag counted 0 incidents
    spec = importlib.util.spec_from_file_location("check_after_review2", ROOT / "scripts" / "check_after_review2.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert set(mod.TAGS) == {k for k, *_ in core.ATTACK_RULES}
