"""Step 6: which of the 26 features carry the attack signal, and does a score built from the
best few beat the single-feature rule?

Rules that keep the test honest:
  * each feature is ranked inside (split, account type), so humans and machines are not mixed;
  * the direction of a feature (higher or lower is suspicious) and the set of best features are
    chosen on the validation split only;
  * k (how many features to combine) is chosen on validation only;
  * the test split is read once, for the choice made on validation.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights

KS = [1, 2, 3, 5, 8, 12]
PICK = "w_recall@1000/day"
SHOW = ["roc_auc", "tpr@1%fpr", "recall@1000/day", "w_roc_auc", "w_recall@1000/day", "w_precision@1000/day", "w_alerts_per_hit@1000/day"]


def metrics(d, score, w):
    d = d.assign(score=score)
    m = evaluate_split(d)
    f, t, _ = roc_curve(d["label_relaxed"], d["score"])
    m["tpr@1%fpr"] = float(np.interp(0.01, f, t))
    m.update(evaluate_split_weighted(d, w.loc[d.index]))
    return m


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
    a = ap.parse_args()
    O = Path(load_config(a.config)["data"]["out_dir"])
    df = pd.read_parquet(a.features or O / "features.parquet")
    sample = pd.read_csv(a.sample or O / "sample_users.csv")
    meta = json.loads(Path(a.meta or O / "sample_meta.json").read_text(encoding="utf-8"))
    out = Path(a.out_dir or O / "step6"); out.mkdir(parents=True, exist_ok=True)

    d = df[df["split"].isin(["val", "test"])].reset_index(drop=True)
    w = population_weights(d, sample, meta)
    feats = [c for c in d.columns if c.startswith(("auth_", "proc_", "dns_", "flow_"))]
    assert len(feats) == 26, f"expected 26 features, found {len(feats)}"
    g = d.groupby(["split", "account_type"])
    R = pd.DataFrame({f: g[f].rank(pct=True, method="average") for f in feats})  # 0..1, higher = larger value
    val, test = (d["split"] == "val").to_numpy(), (d["split"] == "test").to_numpy()
    y = d["label_relaxed"].to_numpy()

    rows = []
    for f in feats:
        a_val, a_test = roc_auc_score(y[val], R[f].to_numpy()[val]), roc_auc_score(y[test], R[f].to_numpy()[test])
        sign = 1 if a_val >= 0.5 else -1
        ov, ot = (a_val, a_test) if sign == 1 else (1 - a_val, 1 - a_test)
        rows.append({"feature": f, "direction": "higher" if sign == 1 else "lower", "auc_val": round(ov, 3), "auc_test": round(ot, 3), "_s": sign, "_v": ov})
    scan = pd.DataFrame(rows).sort_values("_v", ascending=False).reset_index(drop=True)
    rho = scan["auc_val"].rank().corr(scan["auc_test"].rank())
    scan.drop(columns=["_s", "_v"]).to_csv(out / "feature_scan.csv", index=False, encoding="utf-8")

    def oriented(f):
        s = int(scan.loc[scan.feature == f, "_s"].iloc[0])
        return R[f] if s == 1 else 1 - R[f]

    def combo(k):
        return pd.concat([oriented(f) for f in scan["feature"][:k]], axis=1).mean(axis=1).to_numpy()

    rng = np.random.default_rng(42)
    noise = rng.random(len(d)) * 1e-9
    kres = {k: metrics(d[val], combo(k)[val] + noise[val], w) for k in KS}
    best_k = max(KS, key=lambda k: (kres[k][PICK], -k))
    rule_val = metrics(d[val], R["auth_new_dst_hosts"].to_numpy()[val] + noise[val], w)
    rule_test = metrics(d[test], R["auth_new_dst_hosts"].to_numpy()[test] + noise[test], w)
    test_best = metrics(d[test], combo(best_k)[test] + noise[test], w)

    vt = pd.DataFrame([{"k": k, **{c: f"{kres[k][c]:.4f}" for c in SHOW}} for k in KS])
    ct = pd.DataFrame([
        {"score": "auth_new_dst_hosts alone (the rule)", **{c: f"{rule_test[c]:.4f}" for c in SHOW}},
        {"score": f"top {best_k} features chosen on validation", **{c: f"{test_best[c]:.4f}" for c in SHOW}}])
    txt = ["# Step 6: single-feature scan and a combined score of the best features\n",
           "Each feature is ranked inside (split, account type). Direction, the best features and k are chosen on validation only. Test is read once.\n",
           f"## A. Single-feature ROC-AUC (direction fixed on validation). Rank correlation between validation and test: {rho:.2f}\n", md(scan.drop(columns=["_s", "_v"])), "",
           "## B. Validation: top-k features combined by mean rank\n", md(vt), "",
           f"Chosen on validation by {PICK}: k = {best_k}\n",
           "## C. Test, read once\n", md(ct), "",
           "## Notes",
           "- Validation holds 81 attack hours and most of its red team events are on one day (day 8), so the choice of features and k is noisy.",
           "- The same tie-break noise seed is used for every score. The rule's value can differ slightly from the five-seed mean in step 4.",
           "- Single features are scored with no model; this is a diagnostic, not a new detector."]
    (out / "step6_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
