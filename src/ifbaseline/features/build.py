"""Stage 4: build the (user, hour) feature table.

Everything that needs a notion of "usual" (rare values, first-time behaviour,
usual hours of the day) is learned from TRAINING days only, and hours that match
a red-team record are removed from those training references (training hygiene).
"""
from pathlib import Path
import numpy as np
import pandas as pd
from ..config import day_of_window, split_of_day
from ..normalise.accounts import account_type
from ..evaluate.labels import redteam_labels, flag

KEY = ["user", "window"]


def _common(df, val_col, thr):
    """Values seen in at least `thr` of the training windows (hours)."""
    total = df["window"].nunique()
    if total == 0:
        return set()
    f = df.groupby(val_col)["window"].nunique() / total
    return set(f[f >= thr].index)


def _md(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(f"{v:.3f}" if isinstance(v, float) else str(v) for v in r) + " |")
    return "\n".join(lines)


def build_features(cfg, data_dir, clean_train=True, out_name="features.parquet"):
    """clean_train=False keeps the red team hours in the training references (the label-free check of 6 Dec 2026):
    then the red team file is read only to attach the grading labels."""
    I, O = Path(cfg["data"]["interim_dir"]), Path(cfg["data"]["out_dir"])
    W, thr = cfg["data"]["window_seconds"], cfg["features"]["rare_threshold"]
    hmin, hod_per = cfg["features"]["active_hour_min_windows"], 86400 // cfg["data"]["window_seconds"]
    rd = lambda n: pd.read_parquet(I / f"{n}.parquet")
    auth_e, auth_l, proc_p, proc_h, uh = (rd(n) for n in ["auth_edges", "auth_logon", "proc_procs", "proc_hosts", "user_hosts"])
    fl_p, fl_o, dns_e = rd("flows_pairs"), rd("flows_ports"), rd("dns_edges")
    relaxed, strict = redteam_labels(data_dir, W, uh)

    lo, hi = cfg["split"]["train"]
    in_train = lambda df: day_of_window(df["window"], cfg).between(lo, hi).to_numpy()
    train_clean = (lambda df: df[in_train(df) & ~flag(df, relaxed)]) if clean_train else (lambda df: df[in_train(df)])
    # host-level tables: drop host-hours that belong to a red-team user-hour
    ah = uh.merge(relaxed, on=KEY)[["window", "host"]].drop_duplicates().rename(columns={"host": "src_host"})

    def train_clean_host(df):
        if not clean_train:
            return df[in_train(df)]
        d = df[in_train(df)].merge(ah.assign(_a=1), on=["window", "src_host"], how="left")
        return d[d["_a"].isna()]

    # ---- training references ----
    tr_ae, tr_pp, tr_al = train_clean(auth_e), train_clean(proc_p), train_clean(auth_l)
    hist_dst = tr_ae[["user", "dst_host"]].drop_duplicates().assign(_seen=1)
    hist_proc = tr_pp[["user", "process"]].drop_duplicates().assign(_seen=1)
    tr_al = tr_al.assign(hod=tr_al["window"] % hod_per)
    act = tr_al.groupby(["user", "hod"])["window"].nunique().reset_index(name="w")
    hist_hod = act[act["w"] >= hmin][["user", "hod"]].assign(_usual=1)
    users_with_hist = set(hist_hod["user"])
    n_tr = max(tr_pp[KEY].drop_duplicates().shape[0], 1)
    cnt = tr_pp.groupby("process").size()
    common_proc = set(cnt[cnt / n_tr >= thr].index)
    tr_dns, tr_fp = train_clean_host(dns_e), train_clean_host(fl_p)
    common_dns, common_flow, seen_flow = _common(tr_dns, "resolved_host", thr), _common(tr_fp, "dst_host", thr), set(tr_fp["dst_host"])

    # ---- authentication ----
    ae = auth_e.merge(hist_dst, on=["user", "dst_host"], how="left")
    ae["new_dst"] = ae["_seen"].isna()
    g = ae.groupby(KEY)
    fa = pd.DataFrame({"auth_total": g["n"].sum(), "auth_fail_cnt": g["n_fail"].sum(), "auth_net_cnt": g["n_net"].sum(),
                       "auth_dst_hosts": g["dst_host"].nunique(), "auth_src_hosts": g["src_host"].nunique()})
    fa["auth_new_dst_hosts"] = ae[ae["new_dst"]].groupby(KEY)["dst_host"].nunique().reindex(fa.index).fillna(0)
    fa["auth_fail_ratio"] = fa["auth_fail_cnt"] / fa["auth_total"]
    fa["auth_net_logon_ratio"] = fa["auth_net_cnt"] / fa["auth_total"]
    fa = fa.drop(columns="auth_net_cnt")
    al = auth_l.copy()
    p = al["n"] / al.groupby(KEY)["n"].transform("sum")
    al["h"] = -(p * np.log2(p))
    fa["auth_logon_type_entropy"] = al.groupby(KEY)["h"].sum().reindex(fa.index).fillna(0.0)
    al["hod"] = al["window"] % hod_per
    al = al.merge(hist_hod, on=["user", "hod"], how="left")
    off = al[al["user"].isin(users_with_hist) & al["_usual"].isna()]
    fa["auth_off_hours"] = off.groupby(KEY)["n"].sum().reindex(fa.index).fillna(0)

    # ---- process ----
    pe = proc_p.merge(hist_proc, on=["user", "process"], how="left")
    pe["new"] = pe["_seen"].isna()
    pe["rare"] = ~pe["process"].isin(common_proc)
    g = pe.groupby(KEY)
    fpr = pd.DataFrame({"proc_start_cnt": g["n"].sum(), "proc_distinct": g["process"].nunique()})
    fpr["proc_rare_cnt"] = pe[pe["rare"]].groupby(KEY)["n"].sum().reindex(fpr.index).fillna(0)
    fpr["proc_new_cnt"] = pe[pe["new"]].groupby(KEY)["n"].sum().reindex(fpr.index).fillna(0)
    fpr["proc_hosts"] = proc_h.groupby(KEY)["host"].nunique().reindex(fpr.index).fillna(0)

    # ---- DNS and flows ----
    # Summarise each computer-hour FIRST, then attach it to the users active on that computer.
    # (Joining every user-hour to every flow record explodes on shared computers.)
    # Distinct counts are summed over the user's computers in that hour.
    HK = ["window", "src_host"]
    dh = dns_e.groupby(HK).agg(q=("n", "sum"), dist=("resolved_host", "nunique")).reset_index()
    dr = dns_e[~dns_e["resolved_host"].isin(common_dns)].groupby(HK)["n"].sum().reset_index(name="rare")
    dh = dh.merge(dr, on=HK, how="left").fillna({"rare": 0})
    d = uh.merge(dh, left_on=["window", "host"], right_on=HK, how="inner")
    g = d.groupby(KEY)
    fd = pd.DataFrame({"dns_query_cnt": g["q"].sum(), "dns_distinct_resolved": g["dist"].sum(),
                       "dns_rare_cnt": g["rare"].sum(), "dns_per_host_max": g["q"].max()})

    fh = fl_p.groupby(HK).agg(cnt=("n", "sum"), dst=("dst_host", "nunique"),
                              byt=("bytes", "sum"), pkt=("packets", "sum")).reset_index()
    for name, mask in [("rare", ~fl_p["dst_host"].isin(common_flow)), ("unseen", ~fl_p["dst_host"].isin(seen_flow))]:
        r = fl_p[mask].groupby(HK)["n"].sum().reset_index(name=name)
        fh = fh.merge(r, on=HK, how="left")
    fh = fh.merge(fl_o.groupby(HK)["dst_port"].nunique().reset_index(name="ports"), on=HK, how="left").fillna(0)
    f = uh.merge(fh, left_on=["window", "host"], right_on=HK, how="inner")
    g = f.groupby(KEY)
    ff = pd.DataFrame({"flow_cnt": g["cnt"].sum(), "flow_dst_hosts": g["dst"].sum(),
                       "flow_bytes_sum": g["byt"].sum(), "flow_pkts_sum": g["pkt"].sum(),
                       "flow_dst_ports": g["ports"].sum()})
    ff["flow_rare_dst_ratio"] = g["rare"].sum() / ff["flow_cnt"]
    ff["flow_unseen_dst_ratio"] = g["unseen"].sum() / ff["flow_cnt"]
    ff["flow_bytes_per_flow"] = ff["flow_bytes_sum"] / ff["flow_cnt"]

    # ---- combine ----
    parts = {"auth": fa, "proc": fpr, "dns": fd, "flow": ff}
    inds = [pd.Series(1, index=v.index, name=f"has_{k}") for k, v in parts.items()]
    out = pd.concat(inds + list(parts.values()), axis=1).fillna(0).reset_index()
    out["account_type"] = account_type(out["user"])
    out["day"] = day_of_window(out["window"], cfg).astype(int)
    out["hod"] = out["window"] % hod_per
    out["split"] = out["day"].map(lambda x: split_of_day(int(x), cfg))
    out["label_relaxed"] = flag(out, relaxed).astype(int)
    out["label_strict"] = flag(out, strict).astype(int)
    out["train_ok"] = ((out["split"] == "train") & (out["label_relaxed"] == 0)).astype(int)
    out["has_history"] = out["user"].isin(users_with_hist).astype(int)
    out["n_sources_present"] = out[[f"has_{k}" for k in parts]].sum(axis=1)
    out = out.sort_values(["window", "user"]).reset_index(drop=True)
    O.mkdir(parents=True, exist_ok=True)
    out.to_parquet(O / out_name, index=False)
    if out_name == "features.parquet":
        out.head(1000).to_csv(O / "features_head.csv", index=False)
        _summary(out, parts, O / "feature_summary.md")
    print(f"features: {len(out):,} user-hours -> {O / out_name}")
    return out


def _summary(out, parts, path):
    L = ["# Feature table summary\n", f"Rows (user-hours): {len(out):,}\n", "## Rows per split and account type\n"]
    L.append(_md(out.groupby(["split", "account_type"]).size().reset_index(name="rows")))
    L.append("\n## Attack user-hours per split (positives)\n")
    pos = out.groupby("split")[["label_relaxed", "label_strict"]].sum().reset_index()
    pos["rows"] = out.groupby("split").size().values
    L.append(_md(pos))
    L.append(f"\nRed-team users with at least one positive hour: {out.loc[out.label_relaxed == 1, 'user'].nunique()}\n")
    L.append("## Share of rows that have data from each source\n")
    L.append(_md(out.groupby("split")[[f"has_{k}" for k in parts]].mean().reset_index()))
    feats = [c for k, v in parts.items() for c in v.columns]
    ev = out[(out.account_type == "human") & out.split.isin(["val", "test"])]
    if ev.label_relaxed.nunique() == 2:
        L.append("\n## Sanity check: median feature value, attack hours vs normal hours (human accounts, val+test)\n")
        med = ev.groupby("label_relaxed")[feats].median().T.reset_index()
        med.columns = ["feature", "normal", "attack"]
        L.append(_md(med))
    Path(path).write_text("\n".join(L))
