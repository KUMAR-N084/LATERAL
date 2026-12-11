import sys
from pathlib import Path
import numpy as np
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights
from ifbaseline.evaluate.robustness import run_robustness, summarise, EXPERIMENTS
from ifbaseline.sampling import population_counts
from test_step2 import run_all


def _toy(n=4000, seed=0):
    r = np.random.default_rng(seed)
    d = pd.DataFrame({"user": [f"U{i % 80}" for i in range(n)], "day": [i % 4 for i in range(n)],
                      "label_relaxed": 0, "score": r.normal(size=n)})
    d.loc[:39, "label_relaxed"] = 1
    d.loc[:39, "score"] += 2.0
    return d


def test_weights_of_one_match_unweighted():
    d = _toy()
    a, b = evaluate_split(d, budgets=(50, 200)), evaluate_split_weighted(d, np.ones(len(d)), budgets=(50, 200))
    assert abs(a["pr_auc"] - b["w_pr_auc"]) < 1e-9 and abs(a["roc_auc"] - b["w_roc_auc"]) < 1e-9
    assert abs(a["recall@50/day"] - b["w_recall@50/day"]) < 1e-9
    assert abs(a["precision@200/day"] - b["w_precision@200/day"]) < 1e-9


def test_more_benign_users_lowers_precision_not_roc():
    d = _toy()
    w = np.where(d["label_relaxed"] == 1, 1.0, 5.0)
    a = evaluate_split_weighted(d, np.ones(len(d)), budgets=(50,))
    b = evaluate_split_weighted(d, w, budgets=(50,))
    assert abs(a["w_roc_auc"] - b["w_roc_auc"]) < 1e-9
    assert b["w_pr_auc"] < a["w_pr_auc"]


def test_population_weights_and_pipeline(tmp_path):
    cfg, data, sample, feats = run_all(tmp_path)
    meta = population_counts(data, cfg)
    assert meta["human_pool"] > 0 and meta["machine_pool"] > 0
    rows = feats[["user", "account_type"]].reset_index(drop=True)
    w = population_weights(rows, sample, meta)
    red = set(sample.loc[sample.origin == "redteam", "user"])
    assert (w[rows.user.isin(red)] == 1.0).all() and (w >= 1.0).all()
    res = run_robustness(feats, sample, meta, [1, 2], {"n_estimators": 20, "max_samples": 128},
                         {k: v for k, v in EXPERIMENTS.items() if k.startswith("MAIN") or k == "auth only"}, log=lambda m: None)
    if len(res):
        s = summarise(res, ["roc_auc", "w_pr_auc"])
        assert set(s["seeds"]) == {2}
