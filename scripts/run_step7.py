"""Step 7: does an Isolation Forest trained only on the features that carry signal do better?

Protocol (the test split is read once):
  1. rank the 26 features by their ROC-AUC on the validation split (within account type);
  2. train forests on the top-k features for several k and on all 26 features (the step 4 model);
  3. choose k on the validation split only (population-scaled recall at 1,000 alerts a day);
  4. only then score the test split, for the chosen k, for all 26 features and for the rule.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json, sys, time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment

KS = [4, 6, 8, 10, 14, 18, 22]
PICK = "w_recall@1000/day"
SHOW = ["roc_auc", "tpr@1%fpr", "recall@1000/day", "w_roc_auc", "w_recall@1000/day", "w_precision@1000/day", "w_alerts_per_hit@1000/day"]


def metrics(sc, w, split):
    d = sc[sc["split"] == split]
    m = evaluate_split(d)
    f, t, _ = roc_curve(d["label_relaxed"], d["score"])
    m["tpr@1%fpr"] = float(np.interp(0.01, f, t))
    m.update(evaluate_split_weighted(d, w.loc[d.index]))
    return m


def pm(x):
    return f"{x.mean():.4f} ± {x.std(ddof=1):.4f}" if len(x) > 1 else f"{x.mean():.4f}"


def md(df):
    cols = list(df.columns)
    rows = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    rows += ["| " + " | ".join(str(v) for v in r) + " |" for _, r in df.iterrows()]
    return "\n".join(rows)


def feature_order(df):
    """Features sorted by validation ROC-AUC (rank inside account type, direction fixed on validation)."""
    v = df[(df["split"] == "val") & df["account_type"].isin(["human", "machine"])]
    feats = [c for c in v.columns if c.startswith(("auth_", "proc_", "dns_", "flow_"))]
    g = v.groupby("account_type")
    out = []
    for f in feats:
        auc = roc_auc_score(v["label_relaxed"], g[f].rank(pct=True))
        out.append((f, max(auc, 1 - auc)))
    return [f for f, _ in sorted(out, key=lambda t: -t[1])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--features", default=None)
    ap.add_argument("--sample", default=None)
    ap.add_argument("--meta", default=None)
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--max-seconds", type=float, default=1e9, help="stop after this long; finished runs are kept and a rerun resumes")
    a = ap.parse_args()
    O = Path(load_config(a.config)["data"]["out_dir"])
    df = pd.read_parquet(a.features or O / "features.parquet")
    sample = pd.read_csv(a.sample or O / "sample_users.csv")
    meta = json.loads(Path(a.meta or O / "sample_meta.json").read_text(encoding="utf-8"))
    out = Path(a.out_dir or O / "step7"); out.mkdir(parents=True, exist_ok=True)
    seeds = [42 + i for i in range(a.seeds)]
    order = feature_order(df)
    key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
    assert key.index.is_unique

    def run(k, seed):
        feats = None if k == "all" else order[:k]
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=seed, features=feats)
        return sc, population_weights(sc, sample, meta)

    t0 = time.time()
    cache = out / "cache.json"
    done = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}

    def cached(tag, k, seed, split):
        name = f"{tag}|{k}|{seed}|{split}"
        if name not in done:
            if time.time() - t0 > a.max_seconds:
                cache.write_text(json.dumps(done), encoding="utf-8")
                print(f"STOPPED at {name}; {len(done)} runs saved. Run the same command again to continue.")
                sys.exit(0)
            sc, w = run(k, seed)
            done[name] = metrics(sc, w, split)
            if tag == "rule":
                pass
            cache.write_text(json.dumps(done), encoding="utf-8")
        return done[name]

    # 1-3: grid on validation
    vrows = []
    for k in KS + ["all"]:
        for s in seeds:
            print(f"validation: k={k} seed={s}", flush=True)
            vrows.append({"k": k, "seed": s, **cached("val", k, s, "val")})
    val = pd.DataFrame(vrows)
    val.to_csv(out / "step7_validation.csv", index=False, encoding="utf-8")
    means = val.groupby("k")[PICK].mean()
    best = max(means.index, key=lambda k: (means[k], -(99 if k == "all" else k)))
    print("chosen on validation:", best, flush=True)

    # 4: test, read once
    trows = []
    for s in seeds:
        for label, k in (("Forest, all 26 features (as in step 4)", "all"), (f"Forest, top {best} features (chosen on validation)", best)):
            if label.startswith("Forest, top") and best == "all":
                continue
            print(f"test: {label} seed={s}", flush=True)
            name = f"test|{k}|{s}"
            if f"{name}|test" not in done or (k == "all" and f"rule|{s}|test" not in done):
                if time.time() - t0 > a.max_seconds:
                    cache.write_text(json.dumps(done), encoding="utf-8")
                    print(f"STOPPED at {name}; {len(done)} runs saved. Run the same command again to continue.")
                    sys.exit(0)
                sc, w = run(k, s)
                done[f"{name}|test"] = metrics(sc, w, "test")
                if k == "all":
                    mi = pd.MultiIndex.from_frame(sc[["user", "window"]])
                    assert mi.isin(key.index).all()
                    rb = rule_scores(sc.assign(auth_new_dst_hosts=key.reindex(mi).to_numpy()), seed=s)
                    done[f"rule|{s}|test"] = metrics(rb, w, "test")
                cache.write_text(json.dumps(done), encoding="utf-8")
            trows.append({"method": label, "seed": s, **done[f"{name}|test"]})
            if k == "all":
                trows.append({"method": "Rule: new destination hosts", "seed": s, **done[f"rule|{s}|test"]})
    test = pd.DataFrame(trows)
    test.to_csv(out / "step7_test.csv", index=False, encoding="utf-8")

    vt = val.groupby("k")[["roc_auc", PICK, "w_alerts_per_hit@1000/day"]].agg(pm).reset_index()
    vt["k"] = vt["k"].astype(str)
    vt["order"] = vt["k"].map(lambda k: 99 if k == "all" else int(k))
    vt = vt.sort_values("order").drop(columns="order")
    tt = test.groupby("method")[SHOW].agg(pm).reset_index()
    chosen = "all 26 features" if best == "all" else f"top {best}: " + ", ".join(order[:best])
    txt = ["# Step 7: Isolation Forest on the features with signal\n",
           "Features are ranked by validation ROC-AUC. k is chosen on validation only. Test is read once, for the chosen k, for all 26 features and for the rule.\n",
           f"Seeds: {seeds[0]} to {seeds[-1]}. Mean ± standard deviation over seeds.\n",
           "## A. Validation, by number of features\n", md(vt), "",
           f"Chosen on validation by {PICK}: {chosen}\n",
           "## B. Test, read once\n", md(tt), "",
           "## Notes",
           "- Validation has 81 attack hours and most red team events are on day 8, so the choice of k is noisy.",
           "- The all-features row uses the default model, so it matches the step 4 forest.",
           "- The rule here ranks raw counts of new destination hosts, as in step 4.",
           "- Seeds change the forest and the tie-break, not the user sample, so the spreads understate the real uncertainty."]
    (out / "step7_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
