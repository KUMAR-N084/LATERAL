"""Exact login times and users per computer, read once from the raw auth file (6 Dec 2026, after the external review).

The pipeline keeps logins per hour, so the order of logins inside one hour is lost, and DNS and flow activity of a
computer is given to every user on that computer in that hour. This script goes back to the raw auth file for:
  interim/edge_times.parquet       first second, first successful second and last second of each login between
                                   computers in the flagged user-hours
  interim/host_hour_users.parquet  how many different users log in from each computer in the computer-hours whose
                                   DNS or flow activity is shared out to flagged users
"Flagged" = in the daily top 1,000 of any of the five forests or the rule (the same user-hours export_app_data.py keeps).
Run after steps 2 and 3, then run export_app_data.py again:
  python scripts/scan_auth_times.py --data-dir "D:\\Downloads\\project_data"
On 6 Dec 2026 the same pass was made with scan_auth_times.awk (mawk, about 7 minutes for days 8 to 15); this Python
version gives the same tables but is slower.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse
from collections import defaultdict
from pathlib import Path
import pandas as pd
from ifbaseline.config import load_config
from ifbaseline.evaluate.baseline import rule_scores
from ifbaseline.evaluate.metrics import per_day_topk
from ifbaseline.ingest.readers import resolve_path
from ifbaseline.model.experiment import DEFAULT_PARAMS, run_experiment


def flagged_user_hours(df, seeds=range(42, 47), k=1000):
    key = df.set_index(["user", "window"])["auth_new_dst_hosts"]
    out = []
    for s in seeds:
        sc, _ = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=s)
        sc = sc.assign(auth_new_dst_hosts=key.reindex(pd.MultiIndex.from_frame(sc[["user", "window"]])).to_numpy())
        for d in (sc, rule_scores(sc, seed=s)):
            for sp in ("val", "test"):
                out.append(per_day_topk(d[d["split"] == sp], k)[["user", "window"]])
    return pd.concat(out).drop_duplicates()


def scan(path, W, F, H, t_lo, t_hi):
    """One pass over the raw auth lines with t_lo <= time < t_hi. F: {(user, window)}, H: {(host, window)}."""
    import gzip
    op = gzip.open if str(path).endswith(".gz") else open
    first, first_ok, last, n, nf, users = {}, {}, {}, defaultdict(int), defaultdict(int), defaultdict(set)
    with op(path, "rt") as fh:
        for line in fh:
            p = line.rstrip("\n").split(",")
            t = int(p[0])
            if t < t_lo:
                continue
            if t >= t_hi:
                break                                        # the file is sorted by time
            w, u, s, d = t // W, p[1].partition("@")[0], p[3], p[4]
            if (u, w) in F and s != d:
                k = (u, w, s, d)
                if k not in first or t < first[k]: first[k] = t
                if t > last.get(k, -1): last[k] = t
                n[k] += 1
                if p[8].lower().startswith("fail"): nf[k] += 1
                elif k not in first_ok or t < first_ok[k]: first_ok[k] = t       # first SUCCESSFUL login of the pair
            if (s, w) in H:
                users[(s, w)].add(u)
    e = pd.DataFrame([(*k, first[k], last[k], n[k], nf[k], first_ok.get(k)) for k in first],
                     columns=["user", "window", "src_host", "dst_host", "first_time", "last_time", "n_raw", "n_fail_raw", "first_ok_time"])
    h = pd.DataFrame([(*k, len(v)) for k, v in users.items()], columns=["host", "window", "users_on_host"])
    return e, h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", default=None)
    a = ap.parse_args()
    cfg = load_config(a.config)
    O, I, W = Path(cfg["data"]["out_dir"]), Path(cfg["data"]["interim_dir"]), cfg["data"]["window_seconds"]
    data_dir = a.data_dir or cfg["data"]["raw_dir"]
    df = pd.read_parquet(O / "features.parquet")
    fl = flagged_user_hours(df)
    uh = pd.read_parquet(I / "user_hosts.parquet")
    act = pd.concat([pd.read_parquet(I / "dns_edges.parquet", columns=["window", "src_host"]),
                     pd.read_parquet(I / "flows_pairs.parquet", columns=["window", "src_host"])]).drop_duplicates()
    hh = fl.merge(uh, on=["user", "window"])[["host", "window"]].drop_duplicates()
    hh = hh.merge(act.rename(columns={"src_host": "host"}), on=["host", "window"])
    F = set(zip(fl["user"], fl["window"])); H = set(zip(hh["host"], hh["window"]))
    t_lo, t_hi = int(fl["window"].min()) * W, (int(fl["window"].max()) + 1) * W
    print(f"{len(F):,} flagged user-hours, {len(H):,} computer-hours; reading the auth file from second {t_lo} to {t_hi} ...", flush=True)
    e, h = scan(resolve_path(data_dir, "auth"), W, F, H, t_lo, t_hi)
    e.to_parquet(I / "edge_times.parquet", index=False)
    h.to_parquet(I / "host_hour_users.parquet", index=False)
    print(f"wrote {len(e):,} login pairs with times and {len(h):,} computer-hours with user counts")


if __name__ == "__main__":
    main()
