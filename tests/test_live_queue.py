"""Budget-aware live alerting: never more than k alerts a day, never an alert before its hour, highest score first."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # run without installing
import numpy as np
import pandas as pd
from app import core


def _scored(n_users=60, days=(8, 9, 10, 11, 12, 13), seed=0):
    rng = np.random.default_rng(seed)
    rows = [(f"U{u}", d * 24 + h, d, "val" if d < 12 else "test", rng.random(), int(rng.random() < 0.01))
            for d in days for h in range(24) for u in range(n_users)]
    return pd.DataFrame(rows, columns=["user", "window", "day", "split", "forest", "label_relaxed"])


def test_queue_keeps_the_daily_budget_and_never_looks_ahead():
    sc = _scored()
    thr = core.live_threshold(sc, "forest", 50)
    fixed = sc[(sc.split == "test") & (sc.forest >= thr)]
    assert fixed.groupby("day").size().min() > 0
    q = core.live_queue(sc, "test", "forest", 50, thr * 0.9)          # a lower threshold: more candidates than the budget
    r = q[q.raised_at.notna()]
    assert (r.groupby(r.raised_at // 24).size() <= 50).all()
    assert (r.raised_at >= r.window).all()                               # raised in its own hour or later, never before
    assert ((r.raised_at - r.window) <= 24).all()                        # nothing waits longer than a day


def test_queue_takes_the_highest_score_waiting():
    sc = pd.DataFrame({"user": ["A", "B", "C"], "window": [12 * 24] * 3, "day": [12] * 3, "split": ["test"] * 3,
                       "forest": [0.5, 0.9, 0.7], "label_relaxed": [0, 1, 0]})
    q = core.live_queue(sc, "test", "forest", 24, 0.0)                   # 24 a day: one alert an hour
    first = q[q.raised_at == 12 * 24]
    assert list(first.user) == ["B"]
