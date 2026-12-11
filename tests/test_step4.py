import numpy as np
import pandas as pd

from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.linking import build_incidents, link_summary


def test_rule_ranks_by_new_hosts_and_is_seeded():
    d = pd.DataFrame({"auth_new_dst_hosts": [0, 3, 1, np.nan, 3]})
    s = rule_scores(d, seed=1)["score"]
    assert s[1] > s[2] > s[0] and s[4] > s[2]
    assert abs(s[3] - 0) < 1e-5                      # missing counts as zero
    assert (rule_scores(d, seed=1)["score"] == s).all()


def test_close_hours_merge_and_far_hours_split():
    a = pd.DataFrame({"user": ["u1"] * 4 + ["u2"], "window": [10, 12, 30, 33, 11],
                      "label_relaxed": [1, 1, 0, 0, 0]})
    _, inc = build_incidents(a, gap=6)
    assert len(inc) == 3                              # u1: {10,12}, {30,33}; u2: {11}
    assert inc.loc[inc.user == "u1", "alerts"].tolist() == [2, 2]
    assert inc["has_attack"].sum() == 1


def test_gap_zero_keeps_every_hour_separate():
    a = pd.DataFrame({"user": ["u1"] * 3, "window": [1, 2, 3], "label_relaxed": [0, 0, 0]})
    _, inc = build_incidents(a, gap=0)
    assert len(inc) == 3


def test_link_summary_counts():
    d = pd.DataFrame({"user": ["a", "a", "b", "c"], "window": [0, 1, 2, 3], "day": [0, 0, 0, 0],
                      "score": [4.0, 3.0, 2.0, 1.0], "label_relaxed": [1, 1, 0, 0]})
    r = link_summary(d, k=3, gap=6)
    assert r["alerts"] == 3 and r["incidents"] == 2 and r["attack_incidents"] == 1
    assert abs(r["reduction"] - 1 / 3) < 1e-9
    assert r["attacked_users_caught"] == 1.0
    assert abs(r["alerts_per_hit"] - 1.5) < 1e-9
