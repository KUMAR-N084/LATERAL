"""Label-free check (6 Dec 2026): does the red team file shape the model in any way that changes the results?

Delivered setup: all 98 red team users in the sample, the 24 training user-hours that match red team records
removed from training and from the "usual behaviour" references (new computers, rare programs, usual flows).

Label-free setup:
  - features rebuilt with those hours kept in the references (features_labelfree.parquet, build_features(clean_train=False));
  - the forest learns only from the 2,500 randomly chosen users, so the red team file does not decide whose hours it sees;
  - nothing is removed from training;
  - evaluation only: red team labels grade the result. A random census sample of day 0 could only ever contain
    the red team users active on day 0 (87 of 98), so the label-free evaluation keeps those 87.
Both the forest and the new-host rule are measured, five seeds, same metrics as step 4.

  python scripts/run_labelfree.py --labelfree outputs/features_labelfree.parquet
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import argparse, json
from pathlib import Path
import pandas as pd

from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from run_step4 import eval_one, pm, md

COLS = ["roc_auc", "tpr@1%fpr", "recall@100/day", "recall@1000/day", "w_roc_auc", "w_recall@1000/day", "w_alerts_per_hit@1000/day"]


def run(df, sample, meta, seeds, purge, train_users, keep_users, setup):
    rows = []
    for s in seeds:
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s, purge=purge, train_users=train_users)
        sc = sc.merge(df[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"], how="left")
        if keep_users is not None:
            sc = sc[sc["user"].isin(keep_users)].reset_index(drop=True)
        w = population_weights(sc, sample, meta)
        rows += [dict(r, setup=setup) for r in eval_one(sc, w, "Isolation Forest", s) + eval_one(rule_scores(sc, seed=s), w, "New-host rule", s)]
    return rows


def run_draws(lf, sample, meta, census, n_draws, setup):
    """D: emulate a label-free random sample. A random draw of 2,000 human accounts from the census population would
    contain each census-active red team user with the same chance as anyone else (2,000 / pool). Each draw keeps red team
    users with that chance; the model learns from every drawn user's training hours (nothing removed), and every
    drawn user, red team or not, stands for pool / sampled users in the population-scaled numbers."""
    import numpy as np
    rnd = sample[sample.origin == "random"]
    red = sample[(sample.origin == "redteam") & sample.user.isin(census)]
    n_h = int((rnd.account_type == "human").sum())
    p_h = n_h / (meta["human_pool"] + len(red))                    # every red team user is a human account
    rows = []
    for r in range(n_draws):
        rng = np.random.default_rng(1000 + r)
        drawn = set(red.user[rng.random(len(red)) < p_h])
        users = set(rnd.user) | drawn
        s = 42 + r % 5
        sc, _ = run_experiment(lf, params=dict(DEFAULT_PARAMS), seed=s, purge=False, train_users=users)
        sc = sc[sc["user"].isin(users)].merge(lf[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"], how="left").reset_index(drop=True)
        w = population_weights(sc, sample, meta)
        w[sc["user"].isin(drawn).to_numpy()] = 1 / p_h
        rows += [dict(x, setup=setup, draw=r, red_users=len(drawn)) for x in
                 eval_one(sc, w, "Isolation Forest", s) + eval_one(rule_scores(sc, seed=s), w, "New-host rule", s)]
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="outputs/features.parquet")
    ap.add_argument("--labelfree", default="outputs/features_labelfree.parquet")
    ap.add_argument("--sample", default="outputs/sample_users.csv")
    ap.add_argument("--meta", default="outputs/sample_meta.json")
    ap.add_argument("--out", default="results")
    ap.add_argument("--seeds", type=int, default=5)
    a = ap.parse_args()
    seeds = [42 + i for i in range(a.seeds)]
    sample, meta = pd.read_csv(a.sample), json.loads(Path(a.meta).read_text())
    df, lf = pd.read_parquet(a.features), pd.read_parquet(a.labelfree)
    random_users = set(sample.loc[sample.origin == "random", "user"])
    census = set(lf.loc[lf.day == 0, "user"])                      # users active on the census day
    keep = random_users | (set(sample.loc[sample.origin == "redteam", "user"]) & census)
    rows = run(df, sample, meta, seeds, True, None, None, "A. as delivered")
    rows += run(lf, sample, meta, seeds, False, random_users, keep, "B. label-free")
    rows += run(lf, sample, meta, seeds, False, random_users, None, "C. label-free training, all 98 red team users graded")
    rows += run_draws(lf, sample, meta, census, 20, "D. label-free random sample (20 draws)")
    res = pd.DataFrame(rows)
    Path(a.out).mkdir(exist_ok=True)
    res.to_csv(Path(a.out) / "labelfree_metrics.csv", index=False)
    summ = res.groupby(["setup", "method", "split"])[COLS].agg(pm).reset_index()
    txt = ["# Label-free check (mean ± standard deviation over five seeds)\n",
           "A: as delivered. B: references rebuilt with the 24 red team training hours kept, the forest trained only on the",
           "2,500 randomly chosen users with nothing removed, and only the 87 red team users active on the census day graded.",
           "C: as B, but all 98 red team users graded.",
           "D: label-free random sample: in each of 20 draws, red team users enter only with the chance any user of the census",
           "population has (about 1 in 4), the model learns from every drawn user with nothing removed, and the references keep",
           "the red team hours. This is the closest emulation of a study that never opened the red team file before grading.",
           "Columns starting w_ are scaled to the population.\n",
           md(summ)]
    (Path(a.out) / "labelfree_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
