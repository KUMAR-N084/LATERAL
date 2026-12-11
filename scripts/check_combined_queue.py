"""One alert queue fed by both methods, at the same alert budget (6 Dec 2026, after the external review).

The forest and the rule find partly different attack hours (14 by both, 13 only by the forest, 10 only by the rule at
1,000 population-sized alerts a day). That union is not a result at the same budget: two lists of 1,000 are 2,000 alerts.
Here the two rankings take turns inside one daily list of the same size (the best of each, then the second of each, ...;
an hour already taken is skipped), and the population-scaled share of attack hours found is compared with each method
alone. Delivered setup, five seeds; and the label-free setup D (20 draws, see run_labelfree.py).

  python scripts/check_combined_queue.py
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import json
from pathlib import Path
import numpy as np
import pandas as pd
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import evaluate_split_weighted, population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from run_step4 import pm, md


def interleave(forest: pd.DataFrame, rule: pd.DataFrame) -> pd.DataFrame:
    """score = -(turn): row r of the forest's day ranking and row r of the rule's share turn r; the forest goes first."""
    d = forest[["user", "window", "day", "split", "label_relaxed"]].copy()
    rf = forest.groupby("day")["score"].rank(ascending=False, method="first")
    rr = rule.groupby("day")["score"].rank(ascending=False, method="first")
    turn = np.minimum(2 * rf - 1, 2 * rr)              # forest's r-th pick is turn 2r-1, the rule's is turn 2r
    return d.assign(score=-turn.to_numpy())


def measure(sc, rb, w, setup, seed):
    out = []
    for split in ("val", "test"):
        m = sc["split"] == split
        for name, s in (("Isolation Forest", sc), ("New-host rule", rb), ("both, taking turns", interleave(sc, rb))):
            r = evaluate_split_weighted(s[m], w[m])
            out.append({"setup": setup, "seed": seed, "split": split, "method": name, "w_recall@1000/day": r["w_recall@1000/day"],
                        "w_recall@100/day": r["w_recall@100/day"]})
    return out


def main():
    sample, meta = pd.read_csv("outputs/sample_users.csv"), json.loads(Path("outputs/sample_meta.json").read_text())
    df, lf = pd.read_parquet("outputs/features.parquet"), pd.read_parquet("outputs/features_labelfree.parquet")
    rows = []
    for s in range(42, 47):
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        sc = sc.merge(df[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"])
        rows += measure(sc, rule_scores(sc, seed=s), population_weights(sc, sample, meta), "as delivered", s)
    rnd, red = sample[sample.origin == "random"], sample[sample.origin == "redteam"]
    red = red[red.user.isin(set(lf.loc[lf.day == 0, "user"]))]
    p = (rnd.account_type == "human").sum() / (meta["human_pool"] + len(red))
    for r in range(20):
        rng = np.random.default_rng(1000 + r); drawn = set(red.user[rng.random(len(red)) < p]); users = set(rnd.user) | drawn
        s = 42 + r % 5
        sc, _ = run_experiment(lf, params=dict(DEFAULT_PARAMS), seed=s, purge=False, train_users=users)
        sc = sc[sc.user.isin(users)].merge(lf[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"]).reset_index(drop=True)
        w = population_weights(sc, sample, meta); w[sc.user.isin(drawn).to_numpy()] = 1 / p
        rows += measure(sc, rule_scores(sc, seed=s), w, "label-free (D)", r)
    res = pd.DataFrame(rows); res.to_csv("results/combined_queue.csv", index=False)
    summ = res.groupby(["setup", "split", "method"])[["w_recall@100/day", "w_recall@1000/day"]].agg(pm).reset_index()
    txt = ["# One queue fed by both methods at the same budget (population-scaled share of attack hours found)\n", md(summ)]
    Path("results/combined_queue_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
