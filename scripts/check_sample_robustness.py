"""Does the result depend on which benign users happened to be sampled? (6 Dec 2026, after the external review)

Drawing fresh users would mean reprocessing the raw logs (hours). Instead, each of ten runs keeps a random 80% of the
2,500 randomly chosen users (human and machine kept in proportion), trains and evaluates on that subset only, and
scales the benign users up to the population with the smaller sample. Run once for the delivered setup (all red team
users, as in Table 8.4) and once label-free (as setup D of run_labelfree.py: red team users drawn like anyone else,
nothing removed from training). Seeds cycle through 42 to 46.

  python scripts/check_sample_robustness.py
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import json
from pathlib import Path
import numpy as np
import pandas as pd
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from run_step4 import eval_one, pm, md

COLS = ["roc_auc", "recall@1000/day", "w_roc_auc", "w_recall@1000/day", "w_alerts_per_hit@1000/day"]


def main(runs=10, share=0.8):
    sample, meta = pd.read_csv("outputs/sample_users.csv"), json.loads(Path("outputs/sample_meta.json").read_text())
    df, lf = pd.read_parquet("outputs/features.parquet"), pd.read_parquet("outputs/features_labelfree.parquet")
    rnd, red = sample[sample.origin == "random"], sample[sample.origin == "redteam"]
    census = set(lf.loc[lf.day == 0, "user"]); red_c = red[red.user.isin(census)]
    rows = []
    for r in range(runs):
        rng = np.random.default_rng(500 + r)
        sub = pd.concat([g.sample(frac=share, random_state=int(rng.integers(1e9))) for _, g in rnd.groupby("account_type")])
        s = 42 + r % 5
        # delivered setup on the subset
        smp = pd.concat([sub, red]); users = set(smp.user)
        sc, _ = run_experiment(df[df.user.isin(users)], params=dict(DEFAULT_PARAMS), seed=s)
        sc = sc.merge(df[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"])
        w = population_weights(sc, smp, meta)
        rows += [dict(x, setup="as delivered", run=r) for x in eval_one(sc, w, "Isolation Forest", s) + eval_one(rule_scores(sc, seed=s), w, "New-host rule", s)]
        # label-free on the same subset
        p = (sub.account_type == "human").sum() / (meta["human_pool"] + len(red_c))
        drawn = set(red_c.user[rng.random(len(red_c)) < p]); users = set(sub.user) | drawn
        sc, _ = run_experiment(lf[lf.user.isin(users)], params=dict(DEFAULT_PARAMS), seed=s, purge=False)
        sc = sc.merge(lf[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"])
        w = population_weights(sc, pd.concat([sub, red]), meta); w[sc["user"].isin(drawn).to_numpy()] = 1 / p
        rows += [dict(x, setup="label-free", run=r) for x in eval_one(sc, w, "Isolation Forest", s) + eval_one(rule_scores(sc, seed=s), w, "New-host rule", s)]
        print("run", r, flush=True)
    res = pd.DataFrame(rows); res.to_csv("results/sample_robustness.csv", index=False)
    summ = res[res.split == "test"].groupby(["setup", "method"])[COLS].agg(pm).reset_index()
    txt = ["# Sample robustness: ten random 80% subsets of the benign users (test days, mean ± sd over runs)\n", md(summ)]
    Path("results/sample_robustness_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
