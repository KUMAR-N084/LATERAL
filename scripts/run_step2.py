"""STEP 2: sample users -> aggregate logs to user-hour tables -> build features.

  python scripts/run_step2.py --data-dir "D:\\Downloads\\project_data"
Stages can be run separately: --stage sample | aggregate | features | all
Aggregation is slow on the real data (hours); results are cached in the interim folder.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import pandas as pd
from ifbaseline import cache
from ifbaseline.config import load_config
from ifbaseline.sampling import build_sample
from ifbaseline.window.aggregate import run_auth_proc, run_flows_dns
from ifbaseline.features.build import build_features


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--stage", default="all", choices=["sample", "aggregate", "features", "all"])
    ap.add_argument("--force", action="store_true", help="redo stages whose outputs already exist")
    ap.add_argument("--labelfree", action="store_true",
                    help="features stage: also write outputs/features_labelfree.parquet, with the red team training hours kept "
                         "in the usual-behaviour references (for run_labelfree.py, check_combined_queue.py, check_sample_robustness.py)")
    ap.add_argument("--reuse-unverified", action="store_true",
                    help="reuse outputs made before manifests existed (only if you are sure they match these settings)")
    a = ap.parse_args()
    cfg = load_config(a.config)
    data_dir = a.data_dir or cfg["data"]["raw_dir"]
    out = Path(cfg["data"]["out_dir"]); out.mkdir(parents=True, exist_ok=True)
    sample_csv = out / "sample_users.csv"

    if a.stage in ("sample", "all"):
        stamp = cache.fingerprint(stage="sample", sample=cfg["sample"], raw=cache.raw_stat(data_dir, ["auth", "redteam"]))
        if a.force or not cache.check(out, "sample", stamp, ["sample_users.csv"], a.reuse_unverified):
            s = build_sample(data_dir, cfg)
            s.to_csv(sample_csv, index=False)
            cache.write(out, "sample", stamp, outputs=["sample_users.csv"])
            print(s.groupby(["account_type", "origin"]).size())
    if a.stage in ("aggregate", "all"):
        users = pd.read_csv(sample_csv)["user"].astype(str).tolist()
        run_auth_proc(cfg, data_dir, users, a.force, a.reuse_unverified)
        run_flows_dns(cfg, data_dir, users, a.force, a.reuse_unverified)
    if a.stage in ("features", "all"):
        build_features(cfg, data_dir)
        if a.labelfree:
            build_features(cfg, data_dir, clean_train=False, out_name="features_labelfree.parquet")


if __name__ == "__main__":
    main()
