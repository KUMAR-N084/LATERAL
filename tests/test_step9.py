import numpy as np
import pandas as pd

from ifbaseline.profiles.behaviour import build_profiles, deviations, explain, profile_score


def _df():
    rng = np.random.default_rng(0)
    rows = []
    for u, base, at in (("U1", 5, "human"), ("U2", 50, "human"), ("U9", 7, "human")):
        n = 30 if u != "U9" else 3                     # U9 has too few training hours
        for h in range(n):
            rows.append({"user": u, "account_type": at, "split": "train", "train_ok": 1, "hod": 9 + h % 8,
                         "auth_total": base + rng.integers(0, 3), "auth_dst_hosts": 2})
    # later hours: U1 jumps to 50 logins (normal for U2, not for U1)
    rows.append({"user": "U1", "account_type": "human", "split": "test", "train_ok": 0, "hod": 3, "auth_total": 50, "auth_dst_hosts": 2})
    rows.append({"user": "U2", "account_type": "human", "split": "test", "train_ok": 0, "hod": 10, "auth_total": 50, "auth_dst_hosts": 2})
    rows.append({"user": "U9", "account_type": "human", "split": "test", "train_ok": 0, "hod": 10, "auth_total": 50, "auth_dst_hosts": 2})
    rows.append({"user": "NEW", "account_type": "human", "split": "test", "train_ok": 0, "hod": 10, "auth_total": 6, "auth_dst_hosts": 2})
    return pd.DataFrame(rows)


def test_same_value_is_unusual_for_one_user_and_normal_for_another():
    df = _df(); cols = ["auth_total", "auth_dst_hosts"]
    prof, tprof, act = build_profiles(df, cols, min_hours=10)
    ev = df[df.split == "test"].reset_index(drop=True)
    z = deviations(ev, cols, prof, tprof)
    s = profile_score(z, "max")
    assert s[0] > 5 * max(s[1], 0.1)          # 50 logins: far above U1's normal, normal for U2
    assert "auth_total" in explain(z.iloc[0])


def test_short_history_and_unknown_users_fall_back_to_the_account_type():
    df = _df(); cols = ["auth_total", "auth_dst_hosts"]
    prof, tprof, act = build_profiles(df, cols, min_hours=10)
    assert prof.loc["U9", "n_train_hours"] == 3
    assert prof.loc["U9", "auth_total_med"] == tprof.loc["human", "auth_total_med"]
    ev = df[df.split == "test"].reset_index(drop=True)
    z = deviations(ev, cols, prof, tprof)
    assert np.isfinite(z.to_numpy()).all() and len(z) == 4
    assert abs(act.loc["U1"].sum() - 1) < 1e-9 and act.loc["U1", 3] == 0


def test_top3_is_not_larger_than_max():
    z = pd.DataFrame({"a": [3.0, 0.0], "b": [1.0, 0.0], "c": [0.5, 2.0], "d": [0.0, 0.0]})
    assert (profile_score(z, "top3") <= profile_score(z, "max")).all()


def test_feature_that_is_always_zero_in_training_gives_one_unit_per_event():
    rows = [{"user": "U1", "account_type": "human", "split": "train", "train_ok": 1, "hod": 9,
             "auth_total": 10, "auth_new_dst_hosts": 0} for _ in range(20)]
    rows.append({"user": "U1", "account_type": "human", "split": "test", "train_ok": 0, "hod": 9,
                 "auth_total": 10, "auth_new_dst_hosts": 1})
    df = pd.DataFrame(rows); cols = ["auth_total", "auth_new_dst_hosts"]
    prof, tprof, _ = build_profiles(df, cols)
    z = deviations(df[df.split == "test"], cols, prof, tprof)
    assert abs(z["auth_new_dst_hosts"].iloc[0] - 1.0) < 1e-9
    prof0, tprof0, _ = build_profiles(df, cols, min_unit=False)
    assert deviations(df[df.split == "test"], cols, prof0, tprof0)["auth_new_dst_hosts"].iloc[0] > 100
