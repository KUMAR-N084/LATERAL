"""Checks added after Review-2, run on the files in app_data/ (no raw logs needed).

  1. ATT&CK suggestions: how often an incident with each suggested tag held a red team hour.
  2. Joining incidents into campaigns: the step 8 rule against joining on a shared source computer.
  3. Live use: a fixed score threshold chosen on the validation days, applied hour by hour.

Every choice is made on the validation days. The checks were added after Review-2, when the test days had already been
seen, so their test numbers are not blind. In part 3 the validation rows are in-sample (the threshold is set on them).
Part 4 is read from results/brute_variant_val.csv (scripts/check_brute_variant.py val 42,43,44,45,46).
Usage:  python scripts/check_after_review2.py [--seeds 42 43 44 45 46]
Writes: results/after_review2_report.md and three CSV files beside it.
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "src"))

import pandas as pd  # noqa: E402

from app import core  # noqa: E402
from ifbaseline.reconstruct.graph import evaluate, link_campaigns  # noqa: E402

TAGS = {"lateral": "T1021 Remote Services", "spread": "(source side of T1021)", "valid": "T1078 Valid Accounts",
        "brute": "T1110 Brute Force", "discovery": "T1018 Remote System Discovery", "exec": "TA0002 Execution (tactic only)"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[42, 43, 44, 45, 46])
    a = ap.parse_args()
    df = core.load_features()
    e, pop, red = core.load_edges()
    tags, joins, live = [], [], []
    for seed in a.seeds:
        sc, b = core.train(df, seed)
        for split in ("val", "test"):
            lo, hi = {"val": (8 * 24, 12 * 24 - 1), "test": (12 * 24, 16 * 24 - 1)}[split]
            al = core.alerts(sc, split, "forest", 1000)
            linked, _ = core.incidents(al, 6)
            for i, rows in linked.groupby("incident"):
                ev = core.incident_evidence(rows, df, b)
                t = {k for k, _, _, test in core.ATTACK_RULES if test(ev)}   # match on the rule key, not its label text
                tags.append({"seed": seed, "split": split, "incident": i, "attack": int(rows["label_relaxed"].max()),
                             **{k: k in t for k in TAGS}})
            for method in ("forest", "rule"):
                for k in (100, 1000):
                    lk, _ = core.incidents(core.alerts(sc, split, method, k), 6)
                    ee = lk[["user", "window", "incident"]].drop_duplicates().merge(e, on=["user", "window"], how="inner")
                    for join in ("arrive", "source", "both"):
                        m, _, _ = evaluate(ee, link_campaigns(ee, 6, pop, 50, join=join), red, (lo, hi))
                        joins.append({"seed": seed, "split": split, "method": method, "k": k, "join": join, **m})
                    thr = core.live_threshold(sc, method, k)
                    fr = core.replay_frame(sc, split, method, thr)
                    live.append({"seed": seed, "split": split, "method": method, "k": k, "threshold": thr,
                                 "alerts_per_day": fr["alerts"].sum() / 4, "attack_hours_caught": int(fr["attacks"].sum()),
                                 "attack_hours": int(fr["total_attacks"].iloc[0])})
        print("seed", seed, "done", flush=True)
    out = ROOT / "results"
    T, J, L = pd.DataFrame(tags), pd.DataFrame(joins), pd.DataFrame(live)
    T.to_csv(out / "after_review2_tags.csv", index=False); J.to_csv(out / "after_review2_joins.csv", index=False); L.to_csv(out / "after_review2_live.csv", index=False)
    lines = ["# Checks added after Review-2", "", "Forest alerts, 6-hour linking gap, seeds " + ", ".join(map(str, a.seeds)) + ". Choices made on validation. Added after Review-2, when the test days had already been seen, so the test numbers are not blind. Campaigns are joined on exact seconds when app_data holds the login times.", ""]
    lines += ["## 1. ATT&CK suggestions (forest, 1,000 alerts a day)", ""]
    for split in ("val", "test"):
        d = T[T["split"] == split]; base = d["attack"].mean()
        lines += [f"**{split}**: {len(d)} incidents, {int(d['attack'].sum())} with a red team hour (base rate {100 * base:.1f}%).", "",
                  "| tag | tagged incidents | with attack | share | times base rate |", "|---|---|---|---|---|"]
        for k, name in TAGS.items():
            g = d[d[k]]
            share = g["attack"].mean() if len(g) else float("nan")
            lines.append(f"| {name} | {len(g)} | {int(g['attack'].sum())} | {100 * share:.1f}% | {share / base:.1f} |")
        lines.append("")
    lines += ["## 2. Joining incidents into campaigns (mean of seeds)", "",
              "| split | method | alerts a day | join | red incidents | red incidents in shared campaigns | red team share of logins in red campaigns | largest campaign | most red team users in one campaign |",
              "|---|---|---|---|---|---|---|---|---|"]
    g = J.groupby(["split", "method", "k", "join"])[["incidents_with_red", "red_incidents_in_multi_campaigns", "red_campaign_purity",
                                                     "largest_campaign_incidents", "max_red_users_in_one_campaign"]].mean()
    for (sp, me, k, jo), r in g.iterrows():
        lines.append(f"| {sp} | {me} | {k} | {jo} | {r.iloc[0]:.1f} | {r.iloc[1]:.1f} | {100 * r.iloc[2]:.1f}% | {r.iloc[3]:.1f} | {r.iloc[4]:.1f} |")
    lines += ["", "## 3. Live use: threshold fixed on validation (mean ± sd of seeds)", "",
              "| method | aimed alerts a day | split | alerts a day | attack hours caught |", "|---|---|---|---|---|"]
    g = L.groupby(["method", "k", "split"]).agg(apd=("alerts_per_day", "mean"), apd_sd=("alerts_per_day", "std"),
                                               c=("attack_hours_caught", "mean"), t=("attack_hours", "first"))
    for (me, k, sp), r in g.iterrows():
        sp = "val (in-sample)" if sp == "val" else sp
        lines.append(f"| {me} | {k} | {sp} | {r['apd']:.0f} ± {r['apd_sd']:.0f} | {r['c']:.1f} of {int(r['t'])} |")
    lines += ["", "The threshold is the median of the validation days' k-th highest daily score, so the validation rows are "
              "in-sample (they hit about k a day by construction). Only the test rows show how the fixed threshold carries over."]
    bv = out / "brute_variant_val.csv"     # written by scripts/check_brute_variant.py val 42,43,44,45,46
    if bv.exists():
        d = pd.read_csv(bv); base = d["attack"].mean()
        lines += ["", "## 4. Brute-force tag: one alternative, validation days only", "",
                  "Made before any test result was read (script `scripts/check_brute_variant.py`, forest, 1,000 alerts a day, five seeds).",
                  "The rule as designed (A: at least 5 failed logins, at least 3 sd above normal) against an alternative",
                  "(B: A plus a share of failed logins at least 3 sd above normal).", "",
                  f"| variant | tagged incidents | with attack | share | times base rate ({100 * base:.2f}%) |", "|---|---|---|---|---|"]
        for c, name in (("brute_A", "A (kept)"), ("brute_B", "B")):
            g = d[d[c]]
            lines.append(f"| {name} | {len(g)} | {int(g['attack'].sum())} | {100 * g['attack'].mean():.1f}% | {g['attack'].mean() / base:.1f} |")
        lines += ["", "B was worse on validation, so the rule was kept as designed. The test days were not used for this choice."]
    (out / "after_review2_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote results/after_review2_report.md")


if __name__ == "__main__":
    main()
