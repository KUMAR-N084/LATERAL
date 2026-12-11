"""How few training-day users a destination may have for a new, successful login pair to count as a strong edge.

Seed 42, 1,000 alerts a day, 6-hour gap. The threshold with the best F1 of attack-edge recall and precision on the
validation days is chosen; the test columns are printed beside it. Note for the report: the exploratory run of
6 Dec 2026 that led to this choice also printed test numbers for thresholds 5 and 20 before the choice was made, so
the test result for strong edges is not fully blind.
  python scripts/check_strong_threshold.py
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import pandas as pd

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.linking import build_incidents
from ifbaseline.evaluate.metrics import per_day_topk
from ifbaseline.ingest.readers import read_redteam
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from ifbaseline.reconstruct.graph import incident_edges, redteam_edges, training_history

ROOT = pathlib.Path(__file__).resolve().parents[1]
K = ["user", "window", "src_host", "dst_host"]


def main():
    cfg = load_config(ROOT / "config/default.yaml"); sp = cfg["split"]; W = cfg["data"]["window_seconds"]
    win = {s: (sp[s][0] * 24, (sp[s][1] + 1) * 24 - 1) for s in ("train", "val", "test")}
    df = pd.read_parquet(ROOT / "outputs/features.parquet")
    ae = pd.read_parquet(ROOT / "interim/auth_edges.parquet"); ae = ae[ae.user.isin(set(df.user))]
    pairs, pop = training_history(ae[K], win["train"][1])
    red = redteam_edges(read_redteam(ROOT / "data/raw"), W)
    sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=42)
    if "auth_new_dst_hosts" not in sc:
        sc = sc.merge(df[["user", "window", "auth_new_dst_hosts"]], on=["user", "window"])   # the rule's only input
    rows = []
    for name, s in {"Isolation Forest": sc, "New-host rule": rule_scores(sc, seed=42)}.items():
        for spl in ("val", "test"):
            linked, _ = build_incidents(per_day_topk(s[s.split == spl], 1000), 6)
            e = incident_edges(linked, ae, pairs).merge(red.assign(red=1), on=K, how="left").fillna({"red": 0})
            e["ok"], e["pop"] = e.n > e.n_fail, e.dst_host.map(pop).fillna(0)
            lo, hi = win[spl]; n_red = len(red[(red.window >= lo) & (red.window <= hi)])
            for t in (0, 1, 2, 3, 5, 10, 20, 50, 100, None):
                x = e[e.new_pair & e.ok & ((e["pop"] <= t) if t is not None else True)]
                r = len(x[x.red == 1][K].drop_duplicates()) / n_red
                p = x.red.mean() if len(x) else 0.0
                rows.append({"method": name, "split": spl, "max_users": "any" if t is None else t, "edges": len(x),
                             "recall": r, "precision": p, "f1": 2 * r * p / (r + p) if r + p else 0.0})
    res = pd.DataFrame(rows)
    out = ["# Threshold for strong edges (seed 42, 1,000 alerts a day)", "",
           "Strong edge: new login pair, at least one successful login, destination logged in to by at most max_users users "
           "in the training days. The threshold is chosen by the best F1 on the validation days, for each method.", "",
           "Note: the exploratory run that led to this check also printed test numbers for 5 and 20 users before the choice.", ""]
    for name, g in res.groupby("method", sort=False):
        v = g[g.split == "val"].set_index("max_users"); t = g[g.split == "test"].set_index("max_users")
        best = v["f1"].idxmax()
        out += [f"## {name}: chosen on validation = {best}", "", "| max_users | val recall | val precision | val F1 | test recall | test precision | test F1 | test edges |",
                "|---|---|---|---|---|---|---|---|"]
        for m in v.index:
            out.append(f"| {m}{' (chosen)' if m == best else ''} | {v.recall[m]:.1%} | {v.precision[m]:.1%} | {v.f1[m]:.3f} | "
                       f"{t.recall[m]:.1%} | {t.precision[m]:.1%} | {t.f1[m]:.3f} | {int(t.edges[m]):,} |")
        out.append("")
    (ROOT / "results/strong_threshold_scan.md").write_text("\n".join(out))
    res.to_csv(ROOT / "results/strong_threshold_scan.csv", index=False)
    print("\n".join(out))


if __name__ == "__main__":
    main()
