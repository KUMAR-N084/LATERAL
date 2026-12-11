"""Prepare the folder app_data/ that the web application reads.

Run once on the computer that holds the raw data, from the project folder:
  python scripts/export_app_data.py --data-dir "D:\\Downloads\\project_data"

It copies the feature table and the sample files, and it extracts, from the large login table of
stage 2, only the logins between computers that the attack path screen needs: the logins in every
user-hour that any of the five forests or the rule puts in the top 1,000 of its day. The result is a
few megabytes and can be pushed to GitHub with the app.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse
import json
import shutil
from pathlib import Path

import pandas as pd

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import per_day_topk
from ifbaseline.ingest.readers import read_redteam
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from ifbaseline.reconstruct.graph import redteam_edges, training_history


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", required=True, help="folder with the raw redteam file")
    ap.add_argument("--out", default="app_data")
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--max-budget", type=int, default=1000)
    a = ap.parse_args()
    cfg = load_config(a.config)
    O, I, W = Path(cfg["data"]["out_dir"]), Path(cfg["data"]["interim_dir"]), cfg["data"]["window_seconds"]
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    per_day = 86400 // W
    train_last = (cfg["split"]["train"][1] + 1) * per_day - 1

    for name in ("features.parquet", "sample_users.csv", "sample_meta.json"):
        shutil.copy(O / name, out / name)
        print("copied", name, flush=True)
    df = pd.read_parquet(O / "features.parquet")

    print("reading login table ...", flush=True)
    ae = pd.read_parquet(I / "auth_edges.parquet", columns=["user", "window", "src_host", "dst_host", "n", "n_fail"])
    ae = ae[ae["user"].isin(set(df["user"]))]
    pairs, popularity = training_history(ae[["user", "window", "src_host", "dst_host"]], train_last)

    key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
    flagged = []
    for s in range(42, 42 + a.seeds):
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        sc = sc.assign(auth_new_dst_hosts=key.reindex(pd.MultiIndex.from_frame(sc[["user", "window"]])).to_numpy())
        for d in (sc, rule_scores(sc, seed=s)):
            for sp in ("val", "test"):
                flagged.append(per_day_topk(d[d["split"] == sp], a.max_budget)[["user", "window"]])
        print(f"  seed {s} done", flush=True)
    fl = pd.concat(flagged).drop_duplicates()

    e = fl.merge(ae, on=["user", "window"], how="inner")
    e = e[e["src_host"] != e["dst_host"]].copy()
    seen = e[["user", "src_host", "dst_host"]].merge(pairs.assign(_s=1), on=["user", "src_host", "dst_host"], how="left")["_s"]
    e["new_pair"] = seen.isna().to_numpy()
    e["success"] = (e["n"] - e["n_fail"]) > 0                       # False: every login of this pair failed (an attempt)
    k = ["user", "window", "src_host", "dst_host"]
    if (I / "edge_times.parquet").exists():                         # exact seconds from the raw log (scripts/scan_auth_times.py)
        et = pd.read_parquet(I / "edge_times.parquet")
        e = e.merge(et[k + [c for c in ("first_time", "first_ok_time") if c in et.columns]], on=k, how="left")
    e = e.drop(columns=["n", "n_fail"])
    e.reset_index(drop=True).to_parquet(out / "incident_edges.parquet", index=False)
    if (I / "host_hour_users.parquet").exists():                    # how many users share the computers behind DNS and flows
        uh = pd.read_parquet(I / "user_hosts.parquet")
        act = pd.concat([pd.read_parquet(I / "dns_edges.parquet", columns=["window", "src_host"]),
                         pd.read_parquet(I / "flows_pairs.parquet", columns=["window", "src_host"])]).drop_duplicates()
        x = (fl.merge(uh, on=["user", "window"]).merge(act.rename(columns={"src_host": "host"}), on=["host", "window"])
             .merge(pd.read_parquet(I / "host_hour_users.parquet"), on=["host", "window"], how="left"))
        hs = x.groupby(["user", "window"]).agg(dnsflow_hosts=("host", "nunique"), users_min=("users_on_host", "min"),
                                               users_max=("users_on_host", "max")).reset_index()
        hs.to_parquet(out / "host_share.parquet", index=False)
    popularity.rename("train_users").reset_index().to_parquet(out / "popularity.parquet", index=False)
    redteam_edges(read_redteam(a.data_dir), W).to_parquet(out / "redteam_edges.parquet", index=False)
    json.dump({"max_budget": a.max_budget, "seeds": list(range(42, 42 + a.seeds)), "train_last_window": int(train_last)},
              open(out / "export_info.json", "w"), indent=1)
    size = sum(p.stat().st_size for p in out.iterdir()) / 1e6
    print(f"wrote {len(fl):,} flagged user-hours, {len(e):,} logins between computers; app_data is {size:.1f} MB")


if __name__ == "__main__":
    main()
