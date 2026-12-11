"""Step 5: does a blend of the forest score and the new-host rule help?

Both scores are turned into ranks inside each split, then blended:
    blend = (1 - a) * forest_rank + a * rule_rank        (a = 0 is the forest, a = 1 is the rule)
For every seed the weight a is chosen on the validation split only (population-scaled recall at
1000 alerts per day). The test split is used once, at the chosen weight, and at a = 0 and a = 1 for reference.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment

ALPHAS = [0.0, 0.25, 0.5, 0.75, 1.0]
PICK = "w_recall@1000/day"
SHOW = ["roc_auc", "tpr@1%fpr", "recall@1000/day", "w_roc_auc", "w_recall@1000/day",
        "w_precision@1000/day", "w_alerts_per_hit@1000/day"]


def blend(sc, a):
    f = sc.groupby("split")["score"].rank(pct=True)
    r = sc.groupby("split")["rule"].rank(pct=True)
    return sc.assign(score=(1 - a) * f + a * r)


def metrics(sc, w, split):
    d = sc[sc["split"] == split]
    m = evaluate_split(d)
    fpr, tpr, _ = roc_curve(d["label_relaxed"], d["score"])
    m["tpr@1%fpr"] = float(np.interp(0.01, fpr, tpr))
    m.update(evaluate_split_weighted(d, w.loc[d.index]))
    return m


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
    sample = pd.read_csv(a.sample or O / "sample_users.csv")
    meta = json.loads(Path(a.meta or O / "sample_meta.json").read_text(encoding="utf-8"))
    out = Path(a.out_dir or O / "step5"); out.mkdir(parents=True, exist_ok=True)
    key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
    assert key.index.is_unique, "(user, window) is not unique in the features file"

    val_rows, test_rows, chosen = [], [], []
    for s in [42 + i for i in range(a.seeds)]:
        print(f"seed {s}", flush=True)
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        mi = pd.MultiIndex.from_frame(sc[["user", "window"]])
        assert mi.isin(key.index).all(), "some scored rows are missing from the features file"
        sc = sc.assign(auth_new_dst_hosts=key.reindex(mi).to_numpy())
        sc["rule"] = rule_scores(sc, seed=s)["score"]
        w = population_weights(sc, sample, meta)
        val = {al: metrics(blend(sc, al), w, "val") for al in ALPHAS}
        for al, m in val.items():
            val_rows.append({"alpha": al, "seed": s, **m})
        best = max(ALPHAS, key=lambda al: (val[al][PICK], -abs(al - 0.5)))
        chosen.append({"seed": s, "chosen_alpha": best})
        for label, al in (("Isolation Forest alone (a=0)", 0.0), ("New-host rule alone (a=1)", 1.0),
                          ("Blend at the weight chosen on validation", best)):
            test_rows.append({"method": label, "seed": s, "alpha": al, **metrics(blend(sc, al), w, "test")})

    val_df, test_df, ch = pd.DataFrame(val_rows), pd.DataFrame(test_rows), pd.DataFrame(chosen)
    val_df.to_csv(out / "blend_validation.csv", index=False, encoding="utf-8")
    test_df.to_csv(out / "blend_test.csv", index=False, encoding="utf-8")
    vt = val_df.groupby("alpha")[[PICK, "w_roc_auc", "recall@1000/day"]].agg(pm).reset_index()
    tt = test_df.groupby("method")[SHOW].agg(pm).reset_index()
    txt = ["# Step 5: blending the forest score with the new-host rule\n",
           "Both scores are ranked inside each split and blended: (1 - a) * forest + a * rule. The weight a is chosen per seed on the validation split only. Test is used once at that weight.\n",
           "## A. Validation, by weight (mean ± standard deviation over 5 seeds)\n", md(vt), "",
           "## B. Weight chosen on validation, per seed\n", md(ch), "",
           "## C. Test results (mean ± standard deviation over 5 seeds)\n", md(tt), "",
           "## Notes",
           "- Validation has only 81 attack hours, so the choice of weight is noisy.",
           "- The rule counts new destination hosts. It is not the source-and-destination pair rule.",
           "- Seeds change the forest and the tie-break, not the user sample, so the spreads understate the real uncertainty."]
    (out / "step5_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
