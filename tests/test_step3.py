import sys
from pathlib import Path
import numpy as np
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ifbaseline.evaluate.metrics import evaluate_split, per_day_topk
from ifbaseline.model.experiment import run_experiment, feature_columns, transform
from test_step2 import run_all


def test_metrics_on_perfect_and_random_scores():
    n = 2000
    d = pd.DataFrame({"user": [f"U{i % 50}" for i in range(n)], "day": [i % 2 for i in range(n)],
                      "label_relaxed": 0})
    d.loc[:9, "label_relaxed"] = 1
    d["score"] = d["label_relaxed"] * 5.0 + np.random.default_rng(0).normal(size=n) * 0.01
    m = evaluate_split(d, budgets=(10, 100))
    assert m["roc_auc"] == 1.0 and m["pr_auc"] == 1.0 and m["recall@10/day"] == 1.0
    assert len(per_day_topk(d, 10)) == 20
    d["score"] = np.random.default_rng(1).normal(size=n)
    assert 0.3 < evaluate_split(d, budgets=(10,))["roc_auc"] < 0.7
    assert evaluate_split(d.assign(label_relaxed=0)) is None


def test_experiment_runs_and_never_trains_on_eval_days(tmp_path):
    cfg, data, sample, feats = run_all(tmp_path)
    scored, bundles = run_experiment(feats, params={"n_estimators": 20, "max_samples": 128}, min_train_rows=20)
    assert set(scored["split"]) <= {"val", "test", "test2"}
    assert scored["score"].notna().all() and len(bundles) >= 1
    assert "dns_query_cnt" not in feature_columns(("auth", "proc"))
    X = transform(feats, feature_columns(("auth", "flow")))
    assert not X.isna().any().any()
    sc2, _ = run_experiment(feats, sources=("auth",), mode="combined", purge=False,
                            params={"n_estimators": 20, "max_samples": 128}, min_train_rows=20)
    assert len(sc2) > 0
