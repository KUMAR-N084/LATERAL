"""Live alerting within the alert budget (6 Dec 2026, after the external review).

The fixed threshold of Section 6.5.6 raised about twice the aimed number of alerts on the test days (Table 8.18).
Compared here, hour by hour and with no future hours used:
  fixed      score >= threshold fixed on the validation days (as before)
  queue      the same candidates, but the team takes at most k a day, highest score first (core.live_queue)
  adaptive   queue, with each day's threshold set from the earlier days only
  top-k      the retrospective daily top k (needs the whole day; the upper bound a live system cannot reach)
Five seeds, sample user-hours (not population-scaled), attack hours = red team hours of the test days.
Each period is replayed with a threshold set on the days before it: the validation days with one set on the training
days, the test days with one set on the validation days (7 Dec 2026). Before 6 Dec the validation rows used the
validation threshold, which looked ahead; on 6 Dec they were dropped; now they are back without the look-ahead.

  python scripts/check_live_budget.py
"""
import sys, pathlib; ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "src"))
import pandas as pd, numpy as np
from app import core


def pm(x):
    return f"{x.mean():.1f} ± {x.std(ddof=1):.1f}"


def main():
    df = core.load_features()
    rows = []
    for seed in range(42, 47):
        sc, bundles = core.train(df, seed)
        tr = core.score_training_days(df, bundles, seed=seed)
        for method in ("forest", "rule"):
            for k in (100, 1000):
                for split in core.REPLAY_SPLITS:
                    thr = core.replay_threshold(sc, tr, split, method, k)
                    d = sc[sc["split"] == split]; days = d["day"].nunique(); att = int(d["label_relaxed"].sum())
                    hit = d[d[method] >= thr]
                    per_day = hit.groupby("day").size().reindex(sorted(d["day"].unique()), fill_value=0)
                    rows.append(dict(seed=seed, method=method, k=k, split=split, policy="fixed threshold", alerts_a_day=len(hit) / days,
                                     max_day=per_day.max(), days_over=int((per_day > k).sum()), caught=int(hit["label_relaxed"].sum()), attacks=att))
                    for name, ad in (("queue, k a day", False), ("queue, threshold from earlier days", True)):
                        q = core.live_queue(sc, split, method, k, thr, adaptive=ad)
                        r = q[q["raised_at"].notna()]
                        rd = (r["raised_at"] // 24).value_counts().reindex(sorted(d["day"].unique()), fill_value=0)
                        rows.append(dict(seed=seed, method=method, k=k, split=split, policy=name, alerts_a_day=len(r) / days,
                                         max_day=rd.max(), days_over=int((rd > k).sum()), caught=int(r["label_relaxed"].sum()), attacks=att,
                                         wait_h=float((r["raised_at"] - r["window"]).mean()), dropped=int(q["raised_at"].isna().sum())))
                    t = core.alerts(sc, split, method, k)
                    rows.append(dict(seed=seed, method=method, k=k, split=split, policy="daily top k (after the day)", alerts_a_day=len(t) / days,
                                     max_day=t.groupby("day").size().max(), days_over=0, caught=int(t["label_relaxed"].sum()), attacks=att))
        print("seed", seed, flush=True)
    res = pd.DataFrame(rows)
    res.to_csv(ROOT / "results" / "live_budget.csv", index=False)
    order = ["fixed threshold", "queue, k a day", "queue, threshold from earlier days", "daily top k (after the day)"]
    res["policy"] = pd.Categorical(res["policy"], order)
    s = res.groupby(["split", "method", "k", "policy"], observed=True).agg(
        alerts_a_day=("alerts_a_day", pm), busiest_day=("max_day", pm), days_over_budget=("days_over", pm),
        attack_hours_caught=("caught", pm), of=("attacks", "first"), mean_wait_hours=("wait_h", pm)).reset_index()
    md = lambda t: "\n".join(["| " + " | ".join(t.columns) + " |", "|" + "---|" * len(t.columns)] + ["| " + " | ".join(map(str, r)) + " |" for r in t.values])
    txt = ["# Live alerting within the alert budget (mean ± sd over five seeds)\n",
           "Validation days replayed with a threshold set on the training days; test days with one set on the validation days. "
           "The training-day scores are in-sample for the forest (it was fitted on those hours).\n", md(s)]
    (ROOT / "results" / "live_budget_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
