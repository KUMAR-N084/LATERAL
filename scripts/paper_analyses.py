"""Two analyses used in the research paper (test split, seed 42):
  1. paired user-level bootstrap of the forest against the new-host rule (300 resamples);
  2. composition and overlap of their alert lists at 1,000 population-scaled alerts a day.

Run from the project folder:
  python scripts/paper_analyses.py
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment


def tpr1(y, s):
    f, t, _ = roc_curve(y, s)
    return float(np.interp(0.01, f, t))


def topset(d, col, K=1000):
    d = d.sort_values(col, ascending=False).copy()
    d["cw"] = d.groupby("day")["w"].cumsum()
    return d[d["cw"] <= K]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--resamples", type=int, default=300)
    ap.add_argument("--out-dir", default=None)
    a = ap.parse_args()
    O = Path(load_config(a.config)["data"]["out_dir"])
    out = Path(a.out_dir or O / "paper"); out.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(O / "features.parquet")
    sample = pd.read_csv(O / "sample_users.csv")
    meta = json.loads((O / "sample_meta.json").read_text(encoding="utf-8"))

    sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=a.seed)
    key = df.set_index(["user", "window"])
    mi = pd.MultiIndex.from_frame(sc[["user", "window"]])
    sc = sc.assign(auth_new_dst_hosts=key["auth_new_dst_hosts"].reindex(mi).to_numpy(),
                   auth_total=key["auth_total"].reindex(mi).to_numpy())
    sc["w"] = population_weights(sc, sample, meta).to_numpy()
    sc["rule"] = rule_scores(sc, seed=a.seed)["score"].to_numpy()
    t = sc[sc["split"] == "test"].copy()

    y, f, r, users = t["label_relaxed"].to_numpy(), t["score"].to_numpy(), t["rule"].to_numpy(), t["user"].to_numpy()
    uniq = np.unique(users); idx_by = {u: np.flatnonzero(users == u) for u in uniq}
    rng = np.random.default_rng(0); fa, ra, da, dt = [], [], [], []
    for _ in range(a.resamples):
        idx = np.concatenate([idx_by[u] for u in rng.choice(uniq, len(uniq))])
        yy = y[idx]
        if yy.sum() == 0:
            continue
        a1, a2 = roc_auc_score(yy, f[idx]), roc_auc_score(yy, r[idx])
        fa.append(a1); ra.append(a2); da.append(a2 - a1); dt.append(tpr1(yy, r[idx]) - tpr1(yy, f[idx]))
    q = lambda v: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]
    boot = {"forest_auc": roc_auc_score(y, f), "rule_auc": roc_auc_score(y, r), "B": len(da), "n_users_test": int(len(uniq)),
            "forest_auc_ci": q(fa), "rule_auc_ci": q(ra), "diff_auc_mean": float(np.mean(da)), "diff_auc_ci": q(da),
            "diff_tpr_mean": float(np.mean(dt)), "diff_tpr_ci": q(dt), "share_rule_better_auc": float(np.mean(np.array(da) > 0))}

    AF, AR = topset(t, "score"), topset(t, "rule")
    iF, iR = set(AF.index), set(AR.index); atk = set(t.index[t["label_relaxed"] == 1])
    o = {"rows_forest": len(AF), "rows_rule": len(AR), "overlap_rows": len(iF & iR), "hits_forest": len(atk & iF),
         "hits_rule": len(atk & iR), "hits_both": len(atk & iF & iR), "hits_forest_only": len((atk & iF) - iR),
         "hits_rule_only": len((atk & iR) - iF), "attack_hours_test": len(atk),
         "all_test_median_auth_total": float(t["auth_total"].median()),
         "all_test_machine_share_w": float(t.loc[t["account_type"] == "machine", "w"].sum() / t["w"].sum())}
    for n, A in (("forest", AF), ("rule", AR)):
        o[f"{n}_machine_share_w"] = float(A.loc[A["account_type"] == "machine", "w"].sum() / A["w"].sum())
        o[f"{n}_distinct_users"] = int(A["user"].nunique())
        o[f"{n}_median_auth_total"] = float(A["auth_total"].median())
        c = A.groupby("user")["w"].sum().sort_values(ascending=False)
        o[f"{n}_top10_users_share_w"] = float(c.head(10).sum() / c.sum())
    json.dump(boot, open(out / "paper_user_bootstrap.json", "w"), indent=1)
    json.dump(o, open(out / "paper_alert_overlap.json", "w"), indent=1)
    print(json.dumps(boot, indent=1)); print(json.dumps(o, indent=1))


if __name__ == "__main__":
    main()
