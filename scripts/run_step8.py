"""Step 8: multi-step reconstruction across computers, graded against the red team file.

Needs three things that the earlier steps already produced on your laptop:
  outputs/features.parquet       (step 2)
  interim/auth_edges.parquet     (step 2: logins between computers per user and hour)
  the raw redteam file           (read with --data-dir, small)

Run from the project folder:
  python scripts/run_step8.py --data-dir "D:\\Downloads\\project_data"
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json
from pathlib import Path

import numpy as np
import pandas as pd

from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.linking import build_incidents
from ifbaseline.evaluate.metrics import per_day_topk
from ifbaseline.ingest.readers import read_redteam
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment
from ifbaseline.reconstruct.graph import (campaign_steps, evaluate, incident_edges, link_campaigns,
                                          redteam_edges, training_history)


def md(df):
    cols = list(df.columns)
    rows = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    rows += ["| " + " | ".join(str(v) for v in r) + " |" for _, r in df.iterrows()]
    return "\n".join(rows)


def draw(steps: pd.DataFrame, title: str, path: Path, max_edges: int = 40):
    """Directed graph of one campaign: computers are nodes, logins are edges."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import networkx as nx
    s = steps[steps["new_pair"] | (steps["red"] == 1)].head(max_edges)
    if s.empty:
        return False
    G = nx.DiGraph()
    t0 = int(s["window"].min())
    for _, r in s.iterrows():
        lab = f"{r['user']} +{int(r['window']) - t0}h"
        if G.has_edge(r["src_host"], r["dst_host"]):
            G[r["src_host"]][r["dst_host"]]["label"] += f"\n{lab}"
            G[r["src_host"]][r["dst_host"]]["red"] |= bool(r["red"])
        else:
            G.add_edge(r["src_host"], r["dst_host"], label=lab, red=bool(r["red"]))
    pos = nx.spring_layout(G, seed=1, k=1.2)
    fig, ax = plt.subplots(figsize=(7, 5), dpi=160)
    red = [(u, v) for u, v, d in G.edges(data=True) if d["red"]]
    other = [(u, v) for u, v, d in G.edges(data=True) if not d["red"]]
    nx.draw_networkx_nodes(G, pos, node_color="#E6E6E6", edgecolors="black", node_size=700, ax=ax)
    nx.draw_networkx_labels(G, pos, font_size=7, ax=ax)
    nx.draw_networkx_edges(G, pos, edgelist=other, edge_color="#555555", style="dashed", arrows=True, arrowsize=12, ax=ax)
    nx.draw_networkx_edges(G, pos, edgelist=red, edge_color="#C00000", width=2.0, arrows=True, arrowsize=14, ax=ax)
    nx.draw_networkx_edge_labels(G, pos, edge_labels={(u, v): d["label"] for u, v, d in G.edges(data=True)}, font_size=6, ax=ax)
    ax.set_title(title + "\nred: red team login; dashed: other new login pair", fontsize=8)
    ax.axis("off")
    fig.tight_layout(); fig.savefig(path); plt.close(fig)
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", default=None, help="folder with the raw redteam file")
    ap.add_argument("--features", default=None)
    ap.add_argument("--auth-edges", default=None)
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--budgets", type=int, nargs="+", default=[100, 1000])
    ap.add_argument("--gap", type=int, default=6)
    ap.add_argument("--hub-users", type=int, default=50, help="computers logged in to by more users than this in training are not used to join incidents")
    ap.add_argument("--draw", type=int, default=4, help="campaign graphs to draw per method on the test split")
    a = ap.parse_args()
    cfg = load_config(a.config)
    O, I, W = Path(cfg["data"]["out_dir"]), Path(cfg["data"]["interim_dir"]), cfg["data"]["window_seconds"]
    out = Path(a.out_dir or O / "step8"); (out / "graphs").mkdir(parents=True, exist_ok=True)
    per_day = 86400 // W
    split = cfg["split"]
    win = {s: (split[s][0] * per_day, (split[s][1] + 1) * per_day - 1) for s in ("train", "val", "test")}

    df = pd.read_parquet(a.features or O / "features.parquet")
    users = set(df["user"].unique())
    print("reading login edges ...", flush=True)
    ae = pd.read_parquet(a.auth_edges or I / "auth_edges.parquet", columns=["user", "window", "src_host", "dst_host", "n", "n_fail"])
    tp = I / "edge_times.parquet"                                   # exact seconds (scripts/scan_auth_times.py), if made
    times = pd.read_parquet(tp) if tp.exists() else None
    print("  joining campaigns on", "exact seconds" if times is not None else "whole hours (no interim/edge_times.parquet)", flush=True)
    ae = ae[ae["user"].isin(users)]
    pairs, popularity = training_history(ae[["user", "window", "src_host", "dst_host"]], win["train"][1])
    red = redteam_edges(read_redteam(a.data_dir or cfg["data"]["raw_dir"]), W)
    print(f"  {len(ae):,} login edges, {len(pairs):,} training pairs, {len(red):,} red team movement edges", flush=True)

    sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=a.seed)
    key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
    sc = sc.assign(auth_new_dst_hosts=key.reindex(pd.MultiIndex.from_frame(sc[["user", "window"]])).to_numpy())
    methods = {"Isolation Forest": sc, "New-host rule": rule_scores(sc, seed=a.seed)}

    rows, keep = [], {}
    for name, s in methods.items():
        for sp in ("val", "test"):
            d = s[s["split"] == sp]
            for k in a.budgets:
                alerts = per_day_topk(d, k)
                linked, _ = build_incidents(alerts, a.gap)
                e = incident_edges(linked, ae, pairs, times)
                camp = link_campaigns(e, a.gap, popularity, a.hub_users)
                m, ee, ct = evaluate(e, camp, red, win[sp])
                rows.append({"method": name, "split": sp, "budget_per_day": k, **m})
                if sp == "test" and k == max(a.budgets):
                    keep[name] = (ee, ct)
                print(f"  {name} {sp} K={k}: edge recall {m['edge_recall']:.3f}, campaigns {m['campaigns']}", flush=True)
    res = pd.DataFrame(rows)
    res.to_csv(out / "step8_metrics.csv", index=False, encoding="utf-8")

    txt = ["# Step 8: multi-step reconstruction across computers\n",
           f"Seed {a.seed}. Linking gap {a.gap} h. Computers logged in to by more than {a.hub_users} users in the training days are not used to join incidents.",
           "Campaigns are joined on " + ("exact seconds (an arrival is the first successful login; the departure starts at or after it and within the gap)." if times is not None else "whole hours."),
           "An edge is one login from a source computer to a different destination computer by the incident's user in a flagged hour.",
           "A new login pair is a (user, source, destination) never seen in the training days. Red team events are matched exactly on user, hour, source and destination.\n",
           "## A. Edge and campaign results\n"]
    show = ["method", "split", "budget_per_day", "red_edges", "red_edges_found", "edge_recall", "red_share_new_pair",
            "precision_new_pair_edges", "incidents", "campaigns", "campaigns_multi", "largest_campaign_incidents",
            "campaigns_with_red", "red_incidents_in_multi_campaigns", "max_red_users_in_one_campaign", "red_campaign_purity"]
    txt.append(md(res[show].round(3)))
    txt.append("\n## B. Largest red team campaigns on the test split (highest budget)\n")
    for name, (ee, ct) in keep.items():
        top = ct[ct["red_edges"] > 0].sort_values(["red_edges", "incidents"], ascending=False).head(a.draw)
        txt.append(f"### {name}\n")
        txt.append(md(top.reset_index().rename(columns={"campaign": "campaign_id"})))
        for i, cid in enumerate(top.index):
            st = campaign_steps(ee, cid)
            st.to_csv(out / f"campaign_{name.split()[0].lower()}_{i + 1}.csv", index=False, encoding="utf-8")
            png = out / "graphs" / f"{name.split()[0].lower()}_campaign_{i + 1}.png"
            ok = draw(st, f"{name}: campaign {i + 1} (test split)", png)
            txt.append(f"\nCampaign {i + 1}: {len(st)} logins, {int(st['red'].sum())} red team logins, users {', '.join(sorted(st['user'].unique())[:8])}" + (f" (graph: graphs/{png.name})" if ok else ""))
            txt.append("\n" + md(st.head(12)) + "\n")
    txt += ["## Notes",
            "- Edge recall can only be as high as the share of red team hours that were flagged at all (the alert budget limits it).",
            "- Joining uses new login pairs only, so ordinary logins of busy users do not join incidents.",
            "- Labels are not an input to the scorer or the joining; they grade the result. The user sample includes every red team user (see labelfree_report.md). Nothing here was tuned on the test split; the gap and the busy-computer threshold were fixed in advance."]
    (out / "step8_report.md").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n".join(txt[:8]))
    print(f"\nwrote {out / 'step8_report.md'}")


if __name__ == "__main__":
    main()
