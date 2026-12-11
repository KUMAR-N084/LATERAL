"""Step 8b: reconstruction checks after the external review (6 Dec 2026).

1. Failed logins: an edge whose logins all failed is an attempt, not a move. How many reconstructed edges are like
   that, and how many red team logins (none expected: the red team file lists compromises)?
2. Evidence: keep only "strong" edges (new login pair, a successful login, a destination that at most 10 users
   reached in the training days; 10 chosen on the validation days). Attack-edge recall and precision before and after.
3. Campaigns: joining incidents through strong edges only, against joining through all new login pairs, with both
   joining rules; purity = red team share of the logins inside campaigns that hold red team logins.
Five seeds; the user sample is the delivered one (all red team users included; see labelfree_report.md). The labels are not an input to the scorer or the joining; they grade the result.

  python scripts/run_step8b.py --data-dir "D:\\Downloads\\project_data"
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse
from pathlib import Path
import pandas as pd
from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.linking import build_incidents
from ifbaseline.evaluate.metrics import per_day_topk
from ifbaseline.ingest.readers import read_redteam
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from ifbaseline.reconstruct.graph import (evaluate, incident_edges, link_campaigns, mark_strong, redteam_edges,
                                          training_history, RARE_USERS)


def pm(x):
    return f"{x.mean():.3f} ± {x.std(ddof=1):.3f}" if len(x) > 1 else f"{x.mean():.3f}"


def md(df):
    cols = list(df.columns)
    return "\n".join(["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)] +
                     ["| " + " | ".join(str(v) for v in r) + " |" for _, r in df.iterrows()])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", default=None)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    cfg = load_config(a.config)
    O, I, W = Path(cfg["data"]["out_dir"]), Path(cfg["data"]["interim_dir"]), cfg["data"]["window_seconds"]
    per_day, sp = 86400 // W, cfg["split"]
    win = {s: (sp[s][0] * per_day, (sp[s][1] + 1) * per_day - 1) for s in ("train", "val", "test")}
    df = pd.read_parquet(O / "features.parquet")
    ae = pd.read_parquet(I / "auth_edges.parquet"); ae = ae[ae["user"].isin(set(df["user"]))]
    pairs, pop = training_history(ae[["user", "window", "src_host", "dst_host"]], win["train"][1])
    tp = I / "edge_times.parquet"                                   # exact seconds (scripts/scan_auth_times.py), if made
    times = pd.read_parquet(tp) if tp.exists() else None
    red = redteam_edges(read_redteam(a.data_dir or cfg["data"]["raw_dir"]), W)
    rows = []
    for seed in [42 + i for i in range(a.seeds)]:
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=seed)
        sc = sc.merge(df[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"])
        for name, s in {"Isolation Forest": sc, "New-host rule": rule_scores(sc, seed=seed)}.items():
            for split in ("val", "test"):
                for k in (100, 1000):
                    linked, _ = build_incidents(per_day_topk(s[s["split"] == split], k), 6)
                    e = mark_strong(incident_edges(linked, ae, pairs, times), pop)
                    for join in ("arrive", "source"):
                        for use in ("new", "strong"):
                            camp = link_campaigns(e, 6, pop, 50, join=join, use=use)
                            m, ee, _ = evaluate(e, camp, red, win[split])
                            ns = ee[ee["new_pair"] & ee["success"]]
                            rows.append({"method": name, "split": split, "alerts_a_day": k, "join": join, "joined_through": use,
                                         "seed": seed, **m, "precision_new_successful": float(ns["red"].mean()) if len(ns) else float("nan")})
        print("seed", seed, "done", flush=True)
    res = pd.DataFrame(rows)
    Path(a.out).mkdir(exist_ok=True)
    res.to_csv(Path(a.out) / "step8b_metrics.csv", index=False)
    g = ["method", "split", "alerts_a_day"]
    one = res[(res["join"] == "arrive") & (res["joined_through"] == "new")]
    edge = one.groupby(g)[["edge_recall", "precision_new_pair_edges", "precision_new_successful", "failed_only_edges",
                           "red_failed_only", "strong_recall", "strong_precision"]].agg(pm).reset_index()
    camp = res[res["alerts_a_day"] == 1000].groupby(["method", "split", "join", "joined_through"])[
        ["incidents_with_red", "red_incidents_in_multi_campaigns", "largest_campaign_incidents",
         "red_campaign_purity", "red_campaign_purity_strong"]].agg(pm).reset_index()
    txt = ["# Step 8b: failed logins, strong edges and campaign purity (mean ± sd over five seeds)\n",
           f"Strong edge: new login pair, at least one successful login, destination reached by at most {RARE_USERS} users in the training days.",
           "Campaigns are joined on " + ("exact seconds: an arrival is the first successful login to a computer, and a departure must start at or after it and within 6 hours (or within 6 hours of another departure, for the shared source rule)." if times is not None else "whole hours (no interim/edge_times.parquet)."),
           "Recall: share of the red team logins between computers that appear among the edges. Precision: red team share of the edges.\n",
           "## A. Edges\n", md(edge), "",
           "## B. Campaigns at 1,000 alerts a day\n",
           "purity: red team share of all logins in campaigns that hold red team logins; purity_strong: the same over strong edges only.\n",
           md(camp)]
    (Path(a.out) / "step8b_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt))


if __name__ == "__main__":
    main()
