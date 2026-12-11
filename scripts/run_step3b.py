"""STEP 3b: robustness. Repeat all experiments over several seeds, and re-evaluate with the benign
users scaled up to the whole census population (fixes the inflated attack rate of the sample).

  python scripts/count_population.py --data-dir "D:\\Downloads\\project_data"   # once
  python scripts/run_step3b.py --seeds 5
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import pandas as pd
from ifbaseline.config import load_config
from ifbaseline.evaluate.robustness import run_robustness, summarise, EXPERIMENTS
from ifbaseline.model.experiment import DEFAULT_PARAMS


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
    ap.add_argument("--main-only", action="store_true", help="only the main model (faster)")
    ap.add_argument("--n-estimators", type=int, default=DEFAULT_PARAMS["n_estimators"])
    ap.add_argument("--max-samples", type=int, default=DEFAULT_PARAMS["max_samples"])
    a = ap.parse_args()
    cfg = load_config(a.config)
    O = Path(cfg["data"]["out_dir"])
    df = pd.read_parquet(a.features or O / "features.parquet")
    sample = pd.read_csv(a.sample or O / "sample_users.csv")
    meta = json.loads(Path(a.meta or O / "sample_meta.json").read_text())
    out = Path(a.out_dir or O / "step3"); out.mkdir(parents=True, exist_ok=True)
    exps = {k: v for k, v in EXPERIMENTS.items() if k.startswith("MAIN")} if a.main_only else EXPERIMENTS
    params = {"n_estimators": a.n_estimators, "max_samples": a.max_samples}
    res = run_robustness(df, sample, meta, [42 + i for i in range(a.seeds)], params, exps, log=lambda m: print(m, flush=True))
    res.to_csv(out / "robustness_metrics.csv", index=False)

    n_h = int(((sample.origin == "random") & (sample.account_type == "human")).sum())
    n_m = int(((sample.origin == "random") & (sample.account_type == "machine")).sum())
    L = ["# Step 3b: robustness over seeds and population-weighted evaluation\n",
         f"Seeds: {a.seeds} (vary the model only; the user sample is fixed). Parameters: {params}\n",
         f"Population: {meta['human_pool']:,} benign human and {meta['machine_pool']:,} machine accounts active on day {meta['census_day']}. "
         f"Sample: {n_h:,} human and {n_m:,} machine plus all red-team users. "
         f"Each sampled benign human therefore stands for about {meta['human_pool']/max(n_h,1):.1f} users, each machine for about {meta['machine_pool']/max(n_m,1):.1f}.\n",
         "## A. Sample as evaluated before (mean ± standard deviation over seeds)\n",
         md(summarise(res, ["roc_auc", "pr_auc", "recall@100/day", "recall@1000/day", "users_caught@1000/day"])),
         "\n## B. Benign users scaled up to the population (budget of K alerts per day, population sized)\n",
         md(summarise(res, ["w_prevalence", "w_roc_auc", "w_pr_auc", "w_recall@100/day", "w_recall@1000/day",
                            "w_precision@1000/day", "w_alerts_per_hit@1000/day"])),
         "\n## Notes\n- Weighting assumes the benign population is the set of users active on the census day; users first seen later are not represented.\n"
         "- ROC-AUC changes only slightly with weighting (benign humans and machines get different weights); PR-AUC and precision change a lot.\n"
         "- Seeds change only the random forest, not the user sample, so these spreads do not capture sampling variation of users.\n"]
    (out / "step3b_report.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
