"""Step 4: rule baseline versus the Isolation Forest, TPR at 1% FPR, and linking of flagged hours.

Population-scaled numbers need sample_users.csv and sample_meta.json (made in step 3).
Without them only the plain sample metrics are produced.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.linking import link_summary
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment

SPLITS = ("val", "test")
MODEL, RULE = "Isolation Forest (4 sources)", "Rule: new destination hosts"
KEYS = ["roc_auc", "pr_auc", "tpr@1%fpr", "recall@100/day", "recall@1000/day", "alerts_per_hit@1000/day"]
WKEYS = ["w_roc_auc", "w_recall@1000/day", "w_precision@1000/day", "w_alerts_per_hit@1000/day"]


def tpr_at_fpr(d, fpr=0.01):
    f, t, _ = roc_curve(d["label_relaxed"], d["score"])
    return float(np.interp(fpr, f, t))


def eval_one(sc, w, method, seed):
    out = []
    for sp in SPLITS:
        d = sc[sc["split"] == sp]
        m = evaluate_split(d)
        if not m:
            continue
        m["tpr@1%fpr"] = tpr_at_fpr(d)
        if w is not None:
            m.update(evaluate_split_weighted(d, w.loc[d.index]))
        out.append({"method": method, "split": sp, "seed": seed, **m})
    return out


def pm(x):
    return f"{x.mean():.4f} ± {x.std(ddof=1):.4f}" if len(x) > 1 else f"{x.mean():.4f}"


def md(df):
    cols = list(df.columns)
    rows = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    rows += ["| " + " | ".join(str(v) for v in r) + " |" for _, r in df.iterrows()]
    return "\n".join(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--features", default=None)
    ap.add_argument("--sample", default=None)
    ap.add_argument("--meta", default=None)
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--seeds", type=int, default=5)
    a = ap.parse_args()
    cfg = load_config(a.config)
    O = Path(cfg["data"]["out_dir"])
    df = pd.read_parquet(a.features or O / "features.parquet")
    sp_path, mp_path = Path(a.sample or O / "sample_users.csv"), Path(a.meta or O / "sample_meta.json")
    weighted = sp_path.exists() and mp_path.exists()
    sample = pd.read_csv(sp_path) if weighted else None
    meta = json.loads(mp_path.read_text(encoding="utf-8")) if weighted else None
    out = Path(a.out_dir or O / "step4"); out.mkdir(parents=True, exist_ok=True)
    seeds = [42 + i for i in range(a.seeds)]

    rows, kept = [], {}
    for s in seeds:
        print(f"seed {s}", flush=True)
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
        assert key.index.is_unique, "(user, window) is not unique in the features file"
        mi = pd.MultiIndex.from_frame(sc[["user", "window"]])
        assert mi.isin(key.index).all(), "some scored rows are missing from the features file"
        sc = sc.assign(auth_new_dst_hosts=key.reindex(mi).to_numpy())
        w = population_weights(sc, sample, meta) if weighted else None
        rb = rule_scores(sc, seed=s)
        rows += eval_one(sc, w, MODEL, s) + eval_one(rb, w, RULE, s)
        if s == seeds[0]:
            kept = {MODEL: sc, RULE: rb}
    res = pd.DataFrame(rows)
    res.to_csv(out / "baseline_metrics.csv", index=False, encoding="utf-8")

    cols = KEYS + (WKEYS if weighted else [])
    summ = res.groupby(["method", "split"])[cols].agg(pm).reset_index()
    link = pd.DataFrame([{"method": name, "split": sp, **link_summary(sc[sc["split"] == sp], k, gap)}
                         for name, sc in kept.items() for sp in SPLITS for k in (100, 1000) for gap in (3, 6, 12)])
    link.to_csv(out / "linking_summary.csv", index=False, encoding="utf-8")
    show = link[(link.gap_hours == 6)][["method", "split", "budget_per_day", "alerts", "incidents", "reduction",
                                        "attack_incidents", "attacked_users_caught", "alerts_per_hit",
                                        "incidents_per_attack_incident"]].round(3)
    gaps = link[(link.budget_per_day == 1000) & (link.split == "test")][["method", "gap_hours", "alerts", "incidents",
                                                                            "reduction", "attack_incidents"]].round(3)

    txt = ["# Step 4: rule baseline, TPR at 1% FPR and linking of flagged hours\n",
           f"Seeds: {a.seeds} ({seeds[0]} to {seeds[-1]}). The seed changes the forest for the model and the tie-break for the rule; the user sample is fixed.\n",
           "## A. Rule baseline against the Isolation Forest (mean ± standard deviation over seeds)\n", md(summ), "",
           "## B. Linking at a gap of 6 hours (seed %d)\n" % seeds[0], md(show), "",
           "## C. Effect of the gap size (test, 1000 alerts per day)\n", md(gaps), "",
           "## Notes",
           "- The rule uses destination hosts the user had never logged in to before. It is not the stricter source-and-destination pair rule.",
           "- " + ("Population-scaled columns (w_) use the same weights as step 3b." if weighted else "No sample file was found, so only plain sample metrics are shown."),
           "- Linking joins one user's flagged hours by time only. It does not follow a user across hosts.",
           "- Seeds do not change the user sample, so the spreads understate the real uncertainty."]
    (out / "step4_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
