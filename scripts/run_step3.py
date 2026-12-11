"""STEP 3: train Isolation Forests, score later days, evaluate against redteam labels, run ablations.

  python scripts/run_step3.py                 # uses outputs/features.parquet
  python scripts/run_step3.py --tune          # also pick hyper-parameters on the VALIDATION split
Main model (fixed in advance): all four sources, one model per account type, trained on hours
that do not match a red-team record. Hyper-parameters are never tuned on the test split.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import numpy as np
import pandas as pd
from ifbaseline.config import load_config
from ifbaseline.evaluate.metrics import evaluate_split, bootstrap_ci
from ifbaseline.model.experiment import run_experiment, explain, DEFAULT_PARAMS, EVAL_SPLITS

ABLATIONS = {
    "auth only": dict(sources=("auth",)),
    "auth + proc": dict(sources=("auth", "proc")),
    "auth + proc + flow": dict(sources=("auth", "proc", "flow")),
    "auth + proc + dns": dict(sources=("auth", "proc", "dns")),
    "all sources, ONE combined model": dict(mode="combined"),
    "all sources, training NOT purged of attack hours": dict(purge=False),
}
SHOW = ["experiment", "split", "positives", "roc_auc", "pr_auc", "recall@100/day", "recall@1000/day",
        "users_caught@1000/day", "alerts_per_hit@1000/day"]


def md(df):
    cols = list(df.columns)
    rows = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        rows.append("| " + " | ".join(f"{v:.3f}" if isinstance(v, (float, np.floating)) else str(v) for v in r) + " |")
    return "\n".join(rows)


def measure(name, scored, label="label_relaxed"):
    out = []
    for sp in EVAL_SPLITS:
        d = scored[scored["split"] == sp]
        m = evaluate_split(d, label) if len(d) else None
        if m:
            out.append({"experiment": name, "split": sp, **m})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--features", default=None)
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--tune", action="store_true")
    ap.add_argument("--bootstrap", type=int, default=100)
    ap.add_argument("--skip-ablation", action="store_true")
    a = ap.parse_args()
    cfg = load_config(a.config)
    feats = a.features or str(Path(cfg["data"]["out_dir"]) / "features.parquet")
    out = Path(a.out_dir or Path(cfg["data"]["out_dir"]) / "step3"); out.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(feats)
    print(f"loaded {len(df):,} user-hours")

    params, grid_rows = dict(DEFAULT_PARAMS), []
    if a.tune:
        for ne, ms in [(100, 256), (200, 1024), (200, 4096), (400, 1024)]:
            sc, _ = run_experiment(df, params={"n_estimators": ne, "max_samples": ms})
            m = measure(f"trees={ne}, sample={ms}", sc)
            v = [r for r in m if r["split"] == "val"]
            if v:
                grid_rows.append({"n_estimators": ne, "max_samples": ms, "val_pr_auc": v[0]["pr_auc"], "val_roc_auc": v[0]["roc_auc"]})
        if grid_rows:
            best = max(grid_rows, key=lambda r: r["val_pr_auc"])
            params = {"n_estimators": best["n_estimators"], "max_samples": best["max_samples"]}
            print("tuned on validation:", params)

    print("main model ...", flush=True)
    scored, bundles = run_experiment(df, params=params)
    results = measure("MAIN: all 4 sources, separate human/machine models", scored)
    strict = measure("MAIN (strict labels)", scored, "label_strict")
    by_type = []
    for t in ("human", "machine"):
        by_type += measure(f"MAIN, {t} accounts only", scored[scored.account_type == t])
    cis = {}
    for sp in EVAL_SPLITS:
        d = scored[scored.split == sp]
        if len(d):
            c = bootstrap_ci(d, n=a.bootstrap)
            if c:
                cis[sp] = c
    abl = []
    if not a.skip_ablation:
        for name, kw in ABLATIONS.items():
            print("ablation:", name, flush=True)
            sc, _ = run_experiment(df, params=params, **kw)
            abl += measure(name, sc)
    allres = pd.DataFrame(results + strict + by_type + abl)
    allres.to_csv(out / "metrics.csv", index=False)

    # top alerts with explanations
    for sp in EVAL_SPLITS:
        d = scored[scored.split == sp].nlargest(300, "score")
        if len(d):
            d = d.assign(why=explain(d, df, bundles))
            d.to_csv(out / f"alerts_{sp}.csv", index=False)

    # plots (optional)
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from sklearn.metrics import precision_recall_curve
        fig, ax = plt.subplots(figsize=(6, 4))
        for sp in EVAL_SPLITS:
            d = scored[scored.split == sp]
            if len(d) and d.label_relaxed.sum() > 0:
                p, r, _ = precision_recall_curve(d.label_relaxed, d.score)
                ax.plot(r, p, label=f"{sp} (attack rate {d.label_relaxed.mean():.4f})")
        ax.set_xlabel("recall"); ax.set_ylabel("precision"); ax.set_title("Precision-recall, main model"); ax.legend()
        fig.tight_layout(); fig.savefig(out / "pr_curve.png", dpi=150); plt.close(fig)
        if abl:
            t = allres[allres.experiment.isin(["MAIN: all 4 sources, separate human/machine models"] + list(ABLATIONS)) & (allres.split == "test")]
            if len(t):
                fig, ax = plt.subplots(figsize=(7, 4))
                ax.barh([e[:45] for e in t.experiment], t.pr_auc); ax.invert_yaxis()
                ax.set_xlabel("PR-AUC on test"); ax.set_title("Source ablation (test split)")
                fig.tight_layout(); fig.savefig(out / "ablation_pr_auc.png", dpi=150); plt.close(fig)
    except Exception as e:
        print("plots skipped:", e)

    # report
    L = ["# Step 3 results: Isolation Forest baseline\n",
         f"Features: {feats}  |  parameters: {params}\n",
         "Main model fixed before looking at results: all four sources, one model per account type, "
         "trained only on training-day hours that do not match a red-team record.\n"]
    L.append("## Main result\n")
    L.append(md(pd.DataFrame(results)[SHOW]))
    if cis:
        L.append("\n95% bootstrap intervals (resampling attack and normal hours separately):\n")
        for sp, c in cis.items():
            L.append(f"- {sp}: ROC-AUC {c['roc_auc_ci'][0]:.3f} to {c['roc_auc_ci'][1]:.3f}, PR-AUC {c['pr_auc_ci'][0]:.3f} to {c['pr_auc_ci'][1]:.3f}")
    L.append("\nA model with no skill has PR-AUC equal to the attack rate (the `prevalence` in metrics.csv); compare PR-AUC against that, not against 1.0.\n")
    L.append("## Human and machine accounts separately\n")
    if by_type:
        L.append(md(pd.DataFrame(by_type)[SHOW]))
    if abl:
        L.append("\n## Source ablation and design checks\n")
        L.append(md(pd.DataFrame(abl)[SHOW]))
    if grid_rows:
        L.append("\n## Hyper-parameter search (validation split only)\n")
        L.append(md(pd.DataFrame(grid_rows)))
    L.append("\n## Reading these results\n- recall@K/day: share of all attack hours found when an analyst reviews the K highest-scoring user-hours each day.\n"
             "- users_caught: share of attacked users with at least one attack hour inside that daily budget.\n"
             "- alerts_per_hit: alerts reviewed for each real attack hour found.\n"
             "- Strict and relaxed labels are in metrics.csv (they were identical in the feature summary).\n")
    (out / "step3_report.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
