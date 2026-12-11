"""Step 9: per-user behaviour profiles and a profile-based score, compared with the forest and the rule.

The scoring choice (all 26 features or logins + processes only; largest deviation or mean of the three
largest) is made on the validation split only. The test split is read once.

Run from the project folder:
  python scripts/run_step9.py
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import evaluate_split, evaluate_split_weighted, population_weights
from ifbaseline.model.experiment import DEFAULT_PARAMS, SOURCES, run_experiment
from ifbaseline.profiles.behaviour import build_profiles, deviations, explain, profile_score

PICK = "w_recall@1000/day"
SHOW = ["roc_auc", "pr_auc", "tpr@1%fpr", "recall@100/day", "recall@1000/day", "alerts_per_hit@1000/day",
        "w_roc_auc", "w_recall@1000/day", "w_alerts_per_hit@1000/day"]


def tpr1(y, s):
    f, t, _ = roc_curve(y, s)
    return float(np.interp(0.01, f, t))


def metrics(d, w):
    m = evaluate_split(d)
    m["tpr@1%fpr"] = tpr1(d["label_relaxed"], d["score"])
    m.update(evaluate_split_weighted(d, w.loc[d.index]))
    return m


def pm(x):
    return f"{x.mean():.4f} ± {x.std(ddof=1):.4f}" if len(x) > 1 else f"{x.mean():.4f}"


def md(df):
    cols = list(df.columns)
    rows = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    rows += ["| " + " | ".join(str(v) for v in r) + " |" for _, r in df.iterrows()]
    return "\n".join(rows)


def paired_boot(d, s1, s2, B=300, seed=0):
    """User-level bootstrap of ROC-AUC(s2) - ROC-AUC(s1) and of TPR@1%FPR(s2) - TPR@1%FPR(s1)."""
    y, users = d["label_relaxed"].to_numpy(), d["user"].to_numpy()
    uniq = np.unique(users); idx = {u: np.flatnonzero(users == u) for u in uniq}
    rng = np.random.default_rng(seed); da, dt = [], []
    for _ in range(B):
        ix = np.concatenate([idx[u] for u in rng.choice(uniq, len(uniq))])
        if y[ix].sum() == 0:
            continue
        da.append(roc_auc_score(y[ix], s2[ix]) - roc_auc_score(y[ix], s1[ix]))
        dt.append(tpr1(y[ix], s2[ix]) - tpr1(y[ix], s1[ix]))
    q = lambda v: (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5)))
    return {"auc_diff": float(np.mean(da)), "auc_ci": q(da), "tpr_diff": float(np.mean(dt)), "tpr_ci": q(dt)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--features", default=None)
    ap.add_argument("--sample", default=None)
    ap.add_argument("--meta", default=None)
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--min-hours", type=int, default=10)
    ap.add_argument("--no-min-unit", action="store_true", help="first version: no minimum spread (kept for the record)")
    a = ap.parse_args()
    O = Path(load_config(a.config)["data"]["out_dir"])
    df = pd.read_parquet(a.features or O / "features.parquet")
    sample = pd.read_csv(a.sample or O / "sample_users.csv")
    meta = json.loads(Path(a.meta or O / "sample_meta.json").read_text(encoding="utf-8"))
    out = Path(a.out_dir or O / "step9"); out.mkdir(parents=True, exist_ok=True)
    seeds = [42 + i for i in range(a.seeds)]

    all_cols = [c for s in ("auth", "proc", "dns", "flow") for c in SOURCES[s]]
    ap_cols = [c for s in ("auth", "proc") for c in SOURCES[s]]
    prof, tprof, act = build_profiles(df, all_cols, a.min_hours, min_unit=not a.no_min_unit)
    ev = df[df["split"].isin(["val", "test"])].copy()
    z_all = deviations(ev, all_cols, prof, tprof)
    cands = {(fs, how): profile_score(z_all[cols], how)
             for fs, cols in (("all 26 features", all_cols), ("logins + processes", ap_cols)) for how in ("max", "top3")}

    # forest and rule over the seeds, on the same rows
    base = {}
    for s in seeds:
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
        sc = sc.assign(auth_new_dst_hosts=key.reindex(pd.MultiIndex.from_frame(sc[["user", "window"]])).to_numpy())
        base[s] = (sc, rule_scores(sc, seed=s), population_weights(sc, sample, meta))
    ref = base[seeds[0]][0][["user", "window"]]
    pos = pd.MultiIndex.from_frame(ev[["user", "window"]])
    order = pd.Series(np.arange(len(ev)), index=pos).reindex(pd.MultiIndex.from_frame(ref)).to_numpy()
    assert not np.isnan(order).any(), "profile rows and model rows do not match"
    order = order.astype(int)

    # 1. choose on validation
    vrows = []
    for (fs, how), score in cands.items():
        for s in seeds:
            sc, _, w = base[s]
            rng = np.random.default_rng(s)
            d = sc.assign(score=score[order] + rng.random(len(sc)) * 1e-9)
            vrows.append({"features": fs, "aggregate": how, "seed": s, **metrics(d[d["split"] == "val"], w)})
    val = pd.DataFrame(vrows)
    vm = val.groupby(["features", "aggregate"])[[PICK, "roc_auc", "w_roc_auc"]].mean()
    best = vm[PICK].idxmax()
    print("chosen on validation:", best, flush=True)

    # 2. test, read once
    trows, chosen = [], cands[best]
    for s in seeds:
        sc, rb, w = base[s]
        rng = np.random.default_rng(s)
        prof_d = sc.assign(score=chosen[order] + rng.random(len(sc)) * 1e-9)
        for name, d in (("Isolation Forest", sc), ("New-host rule", rb), ("Behaviour profile", prof_d)):
            for sp in ("val", "test"):
                trows.append({"method": name, "split": sp, "seed": s, **metrics(d[d["split"] == sp], w)})
    res = pd.DataFrame(trows)
    res.to_csv(out / "step9_metrics.csv", index=False, encoding="utf-8")
    summ = res.groupby(["method", "split"])[SHOW].agg(pm).reset_index()

    sc0, rb0, w0 = base[seeds[0]]
    t = (sc0["split"] == "test").to_numpy()
    d0 = sc0[t].reset_index(drop=True)
    p0 = chosen[order][t]
    boot = {"profile - forest": paired_boot(d0, d0["score"].to_numpy(), p0),
            "profile - rule": paired_boot(d0, rb0[t]["score"].to_numpy(), p0)}

    # 3. profile cards for the highest-scoring test hours
    tt = ev[ev["split"] == "test"].assign(pscore=chosen[(ev["split"] == "test").to_numpy()])
    top = tt.sort_values("pscore", ascending=False).head(8)
    zt = z_all.loc[top.index]
    cards = []
    for i, r in top.iterrows():
        p = prof.loc[r["user"]] if r["user"] in prof.index else None
        usual = act.loc[r["user"]].sort_values(ascending=False).head(3).index.tolist() if r["user"] in act.index else []
        cards.append({"user": r["user"], "day": int(r["day"]), "hour": int(r["hod"]), "attack": int(r["label_relaxed"]),
                      "training hours": int(p["n_train_hours"]) if p is not None else 0,
                      "usual hours": ", ".join(map(str, sorted(usual))),
                      "logins (usual, now)": f"{np.expm1(p['auth_total_med']):.0f}, {int(r['auth_total'])}" if p is not None else f"-, {int(r['auth_total'])}",
                      "reasons": explain(zt.loc[i])})
    cards = pd.DataFrame(cards)
    keep = [c for c in all_cols if c in ("auth_total", "auth_dst_hosts", "auth_src_hosts", "proc_start_cnt", "proc_hosts")]
    pc = prof[["account_type", "n_train_hours"] + [f"{c}_med" for c in keep]].copy()
    for c in keep:
        pc[f"{c}_med"] = np.expm1(pc[f"{c}_med"]).round(1)
    pc = pc.join(act.apply(lambda r: ", ".join(map(str, sorted(r.sort_values(ascending=False).head(3).index))), axis=1).rename("usual_hours"))
    pc.to_csv(out / "user_profiles.csv", encoding="utf-8")

    vt = vm.reset_index().round(4)
    txt = ["# Step 9: per-user behaviour profiles\n",
           ("Variant: FIRST VERSION without a minimum spread (kept for the record).\n" if a.no_min_unit else "Variant: minimum spread of one unit per feature (post-hoc fix of the first version, see notes).\n"),
           f"Profiles are built from the training days only (users with fewer than {a.min_hours} training hours borrow the profile of their account type). "
           "A later hour is scored by how many robust spreads it lies above the user's own median. "
           f"The scoring variant is chosen on validation by {PICK}; test is read once. Seeds {seeds[0]} to {seeds[-1]} (they change the forest and all tie-breaks).\n",
           "## A. Validation: choice of the scoring variant (mean over seeds)\n", md(vt), "",
           f"Chosen: {best[0]}, {best[1]}\n",
           "## B. Forest, rule and behaviour profile (mean ± standard deviation over seeds)\n", md(summ), "",
           "## C. Paired user-level bootstrap on the test split (seed 42, 300 resamples; positive = profile higher)\n",
           md(pd.DataFrame([{"comparison": k, "ROC-AUC diff": f"{v['auc_diff']:.3f}", "95% CI": f"{v['auc_ci'][0]:.3f} to {v['auc_ci'][1]:.3f}",
                             "TPR@1%FPR diff": f"{v['tpr_diff']:.3f}", "95% CI ": f"{v['tpr_ci'][0]:.3f} to {v['tpr_ci'][1]:.3f}"} for k, v in boot.items()])), "",
           "## D. Profile cards: highest-scoring hours on the test split\n", md(cards), "",
           "## Notes",
           "- The first version had no minimum spread. Features that are zero in every training hour by construction (destinations and programs new to the user) then got a spread of zero, and any later value looked infinitely unusual. The minimum spread was added after the first test results had been seen, so the corrected run is a post-hoc fix, not a pre-planned result. Run with --no-min-unit to reproduce the first version.",
           "- Only upward deviations count; an hour that is unusually quiet for its user is not flagged.",
           "- The profile of each user is written to user_profiles.csv (medians shown as counts per hour)."]
    (out / "step9_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    json.dump(boot, open(out / "bootstrap.json", "w"), indent=1)
    print("\n".join(txt))


if __name__ == "__main__":
    main()
