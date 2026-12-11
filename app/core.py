"""Data and model layer of the web application. No Streamlit code here, so it can be tested on its own."""
import csv
import io
import json
import os
import re
import sys
from pathlib import Path

from functools import lru_cache
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ifbaseline.evaluate.baseline import rule_scores  # noqa: E402
from ifbaseline.evaluate.linking import build_incidents  # noqa: E402
from ifbaseline.evaluate.metrics import evaluate_split_weighted, per_day_topk, population_weights  # noqa: E402
from ifbaseline.model.experiment import DEFAULT_PARAMS, NO_LOG, SOURCES, run_experiment, transform  # noqa: E402
from ifbaseline.profiles.behaviour import build_profiles, deviations, profile_score  # noqa: E402
from ifbaseline.reconstruct.graph import campaign_steps, evaluate, event_time, link_campaigns, link_pairs, mark_strong, RARE_USERS, SHARED_USERS  # noqa: E402

DATA = Path(os.environ.get("APP_DATA_DIR", ROOT / "app_data"))
RESULTS = Path(os.environ.get("APP_RESULTS_DIR", ROOT / "results"))
FEATURES = [c for s in ("auth", "proc", "dns", "flow") for c in SOURCES[s]]
PROFILE_FEATURES = [c for s in ("auth", "proc") for c in SOURCES[s]]

LABELS = {
    "auth_total": "logins", "auth_fail_cnt": "failed logins", "auth_fail_ratio": "share of failed logins",
    "auth_dst_hosts": "destination computers", "auth_src_hosts": "source computers",
    "auth_new_dst_hosts": "destination computers new to the user", "auth_net_logon_ratio": "share of network logons",
    "auth_logon_type_entropy": "variety of logon types", "auth_off_hours": "logins at unusual hours",
    "proc_start_cnt": "programs started", "proc_distinct": "distinct programs", "proc_rare_cnt": "rare programs",
    "proc_new_cnt": "programs new to the user", "proc_hosts": "computers with program starts",
    "dns_query_cnt": "DNS lookups", "dns_distinct_resolved": "distinct names looked up", "dns_rare_cnt": "rare names looked up",
    "dns_per_host_max": "lookups from the busiest computer", "flow_cnt": "network connections",
    "flow_dst_hosts": "connection destinations", "flow_dst_ports": "destination ports", "flow_bytes_sum": "bytes sent",
    "flow_pkts_sum": "packets sent", "flow_bytes_per_flow": "bytes per connection",
    "flow_unseen_dst_ratio": "share of connections to unseen destinations",
    "flow_rare_dst_ratio": "share of connections to rare destinations",
}
HOST_LABELS = {LABELS.get(c, c) for c in SOURCES["dns"] + SOURCES["flow"]}   # evidence measured per computer, not per user
SPLITS = {"val": "Validation (days 8 to 11)", "test": "Test (days 12 to 15)"}


def when(window) -> str:
    w = int(window)
    return f"Day {w // 24}, {w % 24:02d}:00"


def when_exact(t) -> str:
    """A second of the LANL clock (from the raw log), as day and time of day."""
    t = int(t)
    return f"Day {t // 86400}, {t % 86400 // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d}"


def fmt(v) -> str:
    v = float(v)
    if v == int(v) and abs(v) < 1e9:
        return f"{int(v):,}"
    return f"{v:.3g}"


# ---------------------------------------------------------------- data
def load_features() -> pd.DataFrame:
    return pd.read_parquet(DATA / "features.parquet")


def load_sample():
    sample = pd.read_csv(DATA / "sample_users.csv")
    meta = json.loads((DATA / "sample_meta.json").read_text(encoding="utf-8"))
    return sample, meta


def has_edges() -> bool:
    return all((DATA / n).exists() for n in ("incident_edges.parquet", "popularity.parquet", "redteam_edges.parquet"))


def load_edges():
    e = pd.read_parquet(DATA / "incident_edges.parquet")
    pop = pd.read_parquet(DATA / "popularity.parquet").set_index("dst_host")["train_users"]
    red = pd.read_parquet(DATA / "redteam_edges.parquet")
    return e, pop, red


# ---------------------------------------------------------------- models
def train(df: pd.DataFrame, seed: int = 42):
    """Forest scores for validation and test hours, the rule score, and the trained models."""
    sc, bundles = run_experiment(df, params=dict(DEFAULT_PARAMS), seed=seed)
    extra = df.set_index(["user", "window"])[["hod", "auth_new_dst_hosts"]]
    mi = pd.MultiIndex.from_frame(sc[["user", "window"]])
    sc = sc.assign(hod=extra["hod"].reindex(mi).to_numpy(), auth_new_dst_hosts=extra["auth_new_dst_hosts"].reindex(mi).to_numpy())
    sc["forest"] = sc["score"]
    sc["rule"] = rule_scores(sc, seed=seed)["score"].to_numpy()
    return sc, bundles


def alerts(scored: pd.DataFrame, split: str, method: str, k: int, account: str = "all") -> pd.DataFrame:
    d = scored[scored["split"] == split]
    if account != "all":
        d = d[d["account_type"] == account]
    d = d.assign(score=d["forest" if method == "forest" else "rule"])
    a = per_day_topk(d, k).sort_values(["day", "score"], ascending=[True, False])
    a["rank"] = a.groupby("day").cumcount() + 1
    return a


def reasons_model(rows: pd.DataFrame, df: pd.DataFrame, bundles, top: int = 3) -> pd.Series:
    """Features of each hour furthest from the training data of its account type (as the forest sees them)."""
    out = pd.Series("", index=rows.index, dtype=object)
    full = df.set_index(["user", "window"])
    for t, g in rows.groupby("account_type"):
        b = bundles.get(t)
        if b is None or g.empty:
            continue
        fr = full.loc[pd.MultiIndex.from_frame(g[["user", "window"]])]
        z = b.scaler.transform(transform(fr, b.cols))
        cols = np.array(b.cols)
        for (i, zr), (_, vals) in zip(enumerate(z), fr.iterrows()):
            idx = [j for j in np.argsort(-np.abs(zr)) if not cols[j].startswith("has_")][:top]
            out.loc[g.index[i]] = "; ".join(f"{LABELS.get(cols[j], cols[j])} {fmt(vals[cols[j]])} ({zr[j]:+.0f} sd)" for j in idx)
    return out


@lru_cache(maxsize=1)
def host_share():
    """Per flagged user-hour: how many users log in from the computers whose DNS and flow activity is counted for it
    (app_data/host_share.parquet, from scripts/scan_auth_times.py). None when the file is missing."""
    p = DATA / "host_share.parquet"
    return pd.read_parquet(p).set_index(["user", "window"]) if p.exists() else None


def shared_note(user, window) -> str:
    """DNS and flow logs have no user name, so a computer's activity in an hour counts for every user on it."""
    hs = host_share()
    if hs is None or (user, window) not in hs.index:
        return ""
    r = hs.loc[(user, window)]
    if r["users_max"] <= 1:
        return "DNS and flow evidence comes only from computers this user alone used in that hour."
    return (f"DNS and flow evidence comes from {int(r['dnsflow_hosts'])} computer{'s' if r['dnsflow_hosts'] != 1 else ''} that up to "
            f"{int(r['users_max']):,} users used in that hour, so part of it may belong to someone else.")


def shared_short(user, window) -> str:
    """The same as shared_note, short enough for a table cell."""
    hs = host_share()
    if hs is None or (user, window) not in hs.index:
        return ""
    m = int(hs.loc[(user, window), "users_max"])
    return "own computers" if m <= 1 else f"shared, up to {m:,} users"


def reasons_rule(rows: pd.DataFrame) -> pd.Series:
    n = rows["auth_new_dst_hosts"].fillna(0).astype(int)
    return n.map(lambda v: f"{v} destination computer{'s' if v != 1 else ''} new to this user")


def profiles(df: pd.DataFrame):
    return build_profiles(df, FEATURES, min_hours=10)


def reasons_user(rows: pd.DataFrame, df: pd.DataFrame, prof, tprof, top: int = 3) -> pd.Series:
    full = df.set_index(["user", "window"])
    fr = full.loc[pd.MultiIndex.from_frame(rows[["user", "window"]])].reset_index()
    z = deviations(fr, PROFILE_FEATURES, prof, tprof)
    texts = []
    for _, zr in z.iterrows():
        s = zr.sort_values(ascending=False).head(top)
        s = s[s > 1]
        texts.append("; ".join(f"{LABELS.get(k, k)} ({v:.1f}x usual spread)" for k, v in s.items()) or "within this user's usual range")
    return pd.Series(texts, index=rows.index)


def user_hours(df: pd.DataFrame, user: str, prof, tprof) -> pd.DataFrame:
    d = df[df["user"] == user].sort_values("window").reset_index(drop=True)
    z = deviations(d, PROFILE_FEATURES, prof, tprof)
    d["profile_score"] = profile_score(z, "top3")
    return d, z


# ---------------------------------------------------------------- reading the scores
def ceiling(bundles):
    """The shared top of the forest's scale (the same for human and machine accounts)."""
    b = next(iter(bundles.values()), None)
    return getattr(b, "ceiling", None)


def score_txt(s, top) -> str:
    """Forest scores at the shared top of the scale print as '4.90+': the forest still orders these hours, but only by small margins."""
    return f"{top:.2f}+" if top is not None and s >= top else f"{s:.2f}"


def rarity(rows: pd.DataFrame, bundles) -> list:
    """How rare each hour is, in plain words, measured against the training hours of its OWN account type
    (not the shared top of the scale): '1 in 2,300 normal hours', or 'beyond every training hour' when no
    training hour of that type scored as high."""
    out = []
    for raw, typ in zip(rows["raw"].to_numpy(dtype=float), rows["account_type"]):
        b = bundles.get(typ)
        if b is None:
            out.append("")
            continue
        n = len(b.train_scores)
        exceed = 1.0 - np.searchsorted(b.train_scores, raw, side="left") / n
        if exceed <= 0:
            out.append("beyond every training hour")
            continue
        k = 1.0 / exceed
        k = int(float(f"{k:.2g}")) if k >= 10 else max(1, int(round(k)))
        out.append(f"1 in {k:,} normal hours")
    return out


def agreement(scored: pd.DataFrame, rows: pd.DataFrame, split: str, method: str, k: int, account: str = "all") -> pd.Series:
    """True where the other method also puts the same hour in its top k of that day."""
    other = alerts(scored, split, "rule" if method == "forest" else "forest", k, account)
    keys = set(zip(other["user"], other["window"]))
    return pd.Series([(u, w) in keys for u, w in zip(rows["user"], rows["window"])], index=rows.index)


def workload(scored: pd.DataFrame, split: str, budgets) -> pd.DataFrame:
    """Share of attack hours found when a team reviews k alerts a day, with normal users weighted to the
    full network as in the report (a budget of k means k alerts of the real network, not of the sample)."""
    sample, meta = load_sample()
    d = scored[scored["split"] == split]
    w = population_weights(d, sample, meta)
    total = int(d["label_relaxed"].sum())
    rows = []
    for method in ("forest", "rule"):
        r = evaluate_split_weighted(d.assign(score=d[method]), w, budgets=tuple(budgets))
        for k in budgets:
            rec = r[f"w_recall@{k}/day"]
            rows.append({"method": method, "k": k, "recall": rec, "found": rec * total, "total": total,
                         "per_hit": r[f"w_alerts_per_hit@{k}/day"]})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- incidents and attack paths
def incidents(a: pd.DataFrame, gap: int):
    linked, inc = build_incidents(a, gap)
    inc = inc.reset_index()
    inc["start_txt"] = inc["start"].map(when)
    inc["end_txt"] = inc["end"].map(when)
    return linked, inc


def campaigns(linked: pd.DataFrame, edges: pd.DataFrame, pop: pd.Series, red: pd.DataFrame, split: str, gap: int, hub: int,
              join: str = "source", use: str = "strong"):
    """use="strong": incidents join only through strong edges (a new login pair that succeeded, to a computer that at most
    RARE_USERS users reached in training); use="new": through any new login pair, as before the external review."""
    e = linked[["user", "window", "incident"]].drop_duplicates().merge(edges, on=["user", "window"], how="inner")
    if "success" not in e.columns:                      # app_data exported before 6 Dec 2026
        e["success"] = True
    e = mark_strong(e, pop)
    camp = link_campaigns(e, gap, pop, hub, join=join, use=use)
    lo, hi = {"val": (8 * 24, 12 * 24 - 1), "test": (12 * 24, 16 * 24 - 1)}[split]
    m, ee, ct = evaluate(e, camp, red, (lo, hi))
    links = link_pairs(e, gap, pop, hub, join=join, use=use)       # the joins above, each with a confidence (7 Dec 2026)
    links["campaign"] = links["incident"].map(camp)
    n = links.groupby("campaign").agg(links=("confidence", "size"), lower_links=("confidence", lambda c: int((c == "lower").sum())))
    ct = ct.join(n).fillna({"links": 0, "lower_links": 0}).astype({"links": int, "lower_links": int}).reset_index()
    ct.attrs["links"] = links
    return m, ee, ct


def _path_theme(dark: bool) -> dict:
    # dark matches the web application's console; light is used for the PDF report and the documents
    if dark:
        return dict(bg="#0E1729", ink="#C7D3E3", muted="#8A9AB0", red="#EB6263", blue="#338CED", grey="#4F5F75",
                    red_fill="#3A1F2A", blue_fill="#16294A", grey_fill="#16233A", box_edge="#5B6B82")
    return dict(bg="#FFFFFF", ink="#191919", muted="#666666", red="#EC4647", blue="#257DE0", grey="#B4BCC6",
                red_fill="#FDECEC", blue_fill="#EEF4FC", grey_fill="#F4F6F9", box_edge="#9AA5B1")


def _path_kinds(steps: pd.DataFrame, show_red: bool) -> pd.DataFrame:
    s = steps.copy()
    red = s["red"].astype(bool) & show_red
    failed = ~s["success"].astype(bool) if "success" in s.columns else False   # every login of this pair failed: an attempt, not a move
    s["kind"] = np.where(red, "red", np.where(failed, "failed", np.where(s["new_pair"].astype(bool), "new", "usual")))
    s["h"] = (s["window"] - int(s["window"].min())).astype(int)
    et = event_time(s)                    # first successful login of the pair; first attempt when every login failed
    exact = et is not None and et.notna().all()
    s["t"] = (et - et.min()).astype(int) if exact else s["h"] * 3600   # seconds after the first login on the map
    s.attrs["exact"] = exact
    return s


def _path_legend(fig, th: dict, show_red: bool, folded: bool, failed: bool = False):
    from matplotlib.lines import Line2D
    items = ([("red", "-", "red team login")] if show_red else []) + [("blue", "-", "new login pair" + (", not labelled" if show_red else ""))]
    if folded:
        items.append(("grey", "--", "usual logins (folded)"))
    if failed:
        items.append(("grey", ":", "failed attempts (folded)"))
    # as many items a row as fit the figure, measured on the rendered legend (an estimate from letter counts was wrong both ways)
    handles = [Line2D([], [], color=th[c], lw=2.2, ls=ls, label=t) for c, ls, t in items]
    renderer = fig.canvas.get_renderer()
    for ncol in range(len(items), 0, -1):
        leg = fig.legend(handles=handles, loc="outside lower left", ncol=ncol, frameon=False, fontsize=7.5 * th["fs"],
                         labelcolor=th["ink"], handlelength=2.4, columnspacing=2.2)
        if ncol == 1 or leg.get_window_extent(renderer).width <= fig.get_figwidth() * fig.dpi * 0.97:
            break
        leg.remove()


def path_starts(s: pd.DataFrame, new: pd.DataFrame) -> tuple[pd.Series, list]:
    """When each computer is first reached by a new login, and which computers start paths. Uses the exact second
    (column t) when the steps have it, so a computer only continues a path after it was actually reached; a computer
    that logs in somewhere before it is reached (or is never reached) starts a path of its own."""
    reached = new.groupby("dst_host")["t"].min()
    first_out = s.groupby("src_host")["t"].min()
    return reached, [c for c in first_out.index if c not in reached.index or reached[c] > first_out[c]]


def onward_logins(new: pd.DataFrame, host: str, reached: pd.Series) -> pd.DataFrame:
    """New logins leaving a reached computer at or after the second it was reached: a later login cannot continue
    a path through a computer that had not been reached yet."""
    return new[(new["src_host"] == host) & (new["t"] >= reached[host])]


def draw_graph(steps: pd.DataFrame, title: str, show_red: bool = True, max_edges: int = 20, dark: bool = False, scale: float = 1.0,
               hops: int = 2):
    """Logins between computers as a hop map: the computer a login starts from, the new computers it reaches
    (with the time since the first successful login on the map), and where a reached computer goes on to after it was reached. A user's usual logins fold into
    one box. Campaigns with more than four starting computers get a summary instead (_campaign_summary).
    max_edges: most computers shown for one starting computer before the rest fold into "+N more" (fewer when
    there are several starting computers). scale: text size factor, for a figure printed smaller than it is drawn.
    hops=1 leaves out the third column (where a reached computer goes on to), for a one-column page."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
    if steps is None or steps.empty:
        return None
    th = dict(_path_theme(dark), fs=scale)
    s = _path_kinds(steps, show_red)
    if s.loc[s["kind"].isin(["red", "new"]), "src_host"].nunique() > 4:
        return _campaign_summary(s, title, show_red, th)
    many_users = s["user"].nunique() > 1
    pick = lambda k: next(x for x in ("red", "new", "usual", "failed") if x in set(k))
    agg = (s.sort_values("t").groupby(["src_host", "dst_host"])
           .agg(h=("h", "min"), t=("t", "min"), user=("user", "first"), n=("h", "size"), kind=("kind", pick)).reset_index())
    new = agg[agg["kind"].isin(["red", "new"])]
    reached, starts = path_starts(s, new)
    first_out = s.groupby("src_host")["t"].min()
    n_red = new[new["kind"] == "red"].groupby("src_host").size()
    n_new = new.groupby("src_host").size()
    starts.sort(key=lambda c: (-n_red.get(c, 0), -n_new.get(c, 0), first_out[c]))
    onward = set(n_new.index) - set(starts) if hops > 1 else set()
    quiet = [c for c in starts if not n_new.get(c, 0)]          # computers with only usual logins share one row at the bottom
    starts = [c for c in starts if n_new.get(c, 0)]
    # about 20 target rows in all, so a busy incident stays readable: the largest per-start limit that fits
    # (a start with few targets leaves its unused rows to the others), never below 4
    rows = lambda L: sum(min(n_new[c], L) + (n_new[c] > L) for c in starts)
    per = next((L for L in range(max_edges, 3, -1) if rows(L) <= 20), min(4, max_edges))
    exact = s.attrs.get("exact", False)
    when = (lambda r: f"+{int(r['t']) // 3600}h {int(r['t']) % 3600 // 60:02d}m") if exact else (lambda r: f"+{int(r['h'])}h")
    label = lambda r: f"{r['dst_host']}" + (f" · {r['user']}" if many_users else "") + f"  {when(r)}"
    plural = lambda n, w: f"{n:,} {w}{'s' if n != 1 else ''}"

    def listing(t, limit):
        """(text, box kind, link kind, computer) for each target, the rest folded into one box."""
        shown = t.head(limit)
        out = [(label(r), r["kind"], r["kind"], r["dst_host"]) for _, r in shown.iterrows()]
        rest = t.iloc[len(shown):]
        if len(rest):
            k = int((rest["kind"] == "red").sum())
            out.append((f"+{len(rest):,} more computer{'s' if len(rest) != 1 else ''}" + (f" ({k:,} red team)" if k else ""), "fold", "red" if k else "new", None))
        return out

    boxes, links = [], []                      # boxes: (column, y, text, kind, bold); links: (col0, y0, col1, y1, kind)
    lim2 = 8 if len(onward) <= 1 else 5        # second hop: a little shorter when several reached computers go on
    y, cur2 = 0.0, float("inf")              # next free row in column 1 and in column 2
    for c in starts:
        items = listing(new[new["src_host"] == c].sort_values(["t", "dst_host"]), per)
        for kind, word in (("usual", "usual login"), ("failed", "failed attempt")):
            part = agg[(agg["src_host"] == c) & (agg["kind"] == kind)]
            if len(part):
                items.append((f"{plural(int(part['n'].sum()), word)} to {plural(len(part), 'computer')}", kind, kind, None))
        groups = []                            # second hop: where a reached computer logs in to after it was reached
        for _, _, _, dst in items:
            if dst in onward:
                groups.append(listing(onward_logins(new, dst, reached).sort_values(["t", "dst_host"]), lim2))
                onward.discard(dst)
            else:
                groups.append([])
        ys, cur = [], y                        # a second-hop group is centred on its computer and kept below the group before it,
        for g in groups:                       # so links never cross and no space is wasted
            yy = cur if not g else min(cur, cur2 - (len(g) - 1) / 2)
            if g:
                cur2 = yy + (len(g) - 1) / 2 - len(g) - 0.35
            ys.append(yy)
            cur = yy - 1
        yc = (ys[0] + ys[-1]) / 2
        boxes.append((0, yc, c, "red" if n_red.get(c, 0) else "start", True))
        for (text, kind, lk, _), yy, g in zip(items, ys, groups):
            boxes.append((1, yy, text, kind, False))
            links.append((0, yc, 1, yy, lk))
            for k2, (text2, kind2, lk2, _) in enumerate(g):
                y2 = yy + (len(g) - 1) / 2 - k2
                boxes.append((2, y2, text2, kind2, False))
                links.append((1, yy, 2, y2, lk2))
        y = min(cur, cur2 + 0.35) - 0.6           # the next starting computer begins below both columns
    if quiet:
        q = agg[agg["src_host"].isin(quiet)]
        n, f = int(q.loc[q["kind"] == "usual", "n"].sum()), int(q.loc[q["kind"] == "failed", "n"].sum())
        what = " and ".join(x for x in (plural(n, "usual login") if n else "", plural(f, "failed attempt") if f else "") if x)
        kind = "usual" if n else "failed"
        boxes.append((0, y, quiet[0] if len(quiet) == 1 else f"{len(quiet):,}{' other' if starts else ''} computers", "start", True))
        boxes.append((1, y, f"{what} to {plural(q['dst_host'].nunique(), 'computer')}", kind, False))
        links.append((0, y, 1, y, kind))
    if not boxes:
        return None
    three = any(b[0] == 2 for b in boxes)
    xs, wd = {0: 0.9, 1: 3.6, 2: 6.6}, {0: 1.4, 1: 2.3, 2: 2.3}
    lo, hi = min(b[1] for b in boxes) - 0.8, max(b[1] for b in boxes) + 1.4
    fig, ax = plt.subplots(figsize=(8.6 if three else 6.2, max(2.6, 0.27 * (hi - lo) + 0.75)), dpi=130, layout="constrained")
    fig.patch.set_facecolor(th["bg"]); ax.set_facecolor(th["bg"])
    ax.set_xlim(0, 8.0 if three else 5.0); ax.set_ylim(lo, hi); ax.axis("off")
    for k, head in enumerate(["starts at", "new computers it reaches (+ time)" if exact else "new computers it reaches (+ hours)",
                              "where a reached computer goes on to"][:3 if three else 2]):
        ax.text(xs[k], hi - 0.55, head, ha="center", va="center", fontsize=7.2 * th["fs"], color=th["muted"])
    line = {"red": "red", "new": "blue", "usual": "grey", "failed": "grey"}
    for c0, y0, c1, y1, kind in links:
        ax.add_patch(FancyArrowPatch((xs[c0] + wd[c0] / 2, y0), (xs[c1] - wd[c1] / 2, y1), arrowstyle="-|>", mutation_scale=7,
                                     color=th[line[kind]], lw=1.5 if kind == "red" else 1.0,
                                     ls={"usual": "--", "failed": ":"}.get(kind, "-"),
                                     shrinkA=1, shrinkB=1, zorder=2))
    fill = {"red": "red_fill", "new": "blue_fill"}
    edge = {"red": th["red"], "new": th["blue"], "usual": th["grey"], "failed": th["grey"]}
    for col, yy, text, kind, bold in boxes:
        ax.add_patch(FancyBboxPatch((xs[col] - wd[col] / 2, yy - 0.37), wd[col], 0.74, boxstyle="round,pad=0.02,rounding_size=0.1",
                                    fc=th[fill.get(kind, "grey_fill")], ec=edge.get(kind, th["box_edge"]), lw=1.3 if bold else 0.9, zorder=3))
        ax.text(xs[col], yy, text, ha="center", va="center", fontsize=7.4 * th["fs"], zorder=4, weight="bold" if bold else "normal",
                color=th["muted"] if kind in ("usual", "fold", "failed") else th["ink"])
    if title:
        fig.suptitle(title, fontsize=9 * th["fs"], color=th["ink"], x=0.02, ha="left")
    _path_legend(fig, th, show_red, any(b[3] == "usual" for b in boxes), any(b[3] == "failed" for b in boxes))
    return fig


def _campaign_summary(s: pd.DataFrame, title: str, show_red: bool, th: dict, top_n: int = 8, hub_n: int = 6):
    """A campaign too large to draw login by login: where its new logins start (bars), and its busiest starting
    computer with the first computers it reaches (the rest folded)."""
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
    new = s[s["kind"].isin(["red", "new"])]
    g = (new.groupby("src_host").agg(red=("kind", lambda k: int((k == "red").sum())), logins=("kind", "size"), users=("user", "nunique"))
         .assign(other=lambda d: d["logins"] - d["red"]).sort_values(["red", "logins"], ascending=False))
    top, rest = g.head(top_n), g.iloc[top_n:]
    fig = plt.figure(figsize=(9.2, 4.6), dpi=130, layout="constrained")
    fig.patch.set_facecolor(th["bg"])
    gs = fig.add_gridspec(1, 2, width_ratios=[1, 1.1])
    ax = fig.add_subplot(gs[0]); ax.set_facecolor(th["bg"])
    names = list(top.index) + ([f"{len(rest):,} other computers"] if len(rest) else [])
    redv = list(top["red"]) + ([int(rest["red"].sum())] if len(rest) else [])
    othv = list(top["other"]) + ([int(rest["other"].sum())] if len(rest) else [])
    yy = list(range(len(names)))[::-1]
    ax.barh(yy, redv, color=th["red"], height=0.62, edgecolor=th["bg"], linewidth=1)
    ax.barh(yy, othv, left=redv, color=th["blue"], height=0.62, edgecolor=th["bg"], linewidth=1)
    ax.set_yticks(yy); ax.set_yticklabels(names, fontsize=7.5 * th["fs"], color=th["ink"])
    ax.set_xscale("symlog", linthresh=10)
    ax.set_xticks([0, 10, 100, 1000, 10000]); ax.set_xticklabels(["0", "10", "100", "1,000", "10,000"])
    ax.set_xlim(0, max(10, max(r + o for r, o in zip(redv, othv))) * 6)
    for y_, r, o in zip(yy, redv, othv):
        ax.text(r + o + 1, y_, f" {r + o:,}" + (f" ({r} red team)" if r else ""), va="center", fontsize=6.8 * th["fs"], color=th["ink"])
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color(th["box_edge"])
    ax.tick_params(colors=th["muted"], labelsize=7 * th["fs"])
    ax.set_xlabel("new logins from the computer (log scale)", color=th["muted"], fontsize=7.5 * th["fs"])
    ax.set_title("Where the campaign's new logins start", fontsize=8.3 * th["fs"], loc="left", color=th["ink"])
    hub = top.index[0]
    hs = new[new["src_host"] == hub].sort_values("window")
    firsts = hs.drop_duplicates("dst_host")
    pick = pd.concat([firsts[firsts["kind"] == "red"], firsts[firsts["kind"] != "red"]]).head(hub_n)
    ax2 = fig.add_subplot(gs[1]); ax2.axis("off"); ax2.set_xlim(0, 10); ax2.set_ylim(1.2, 9.6)

    def box(x, y, text, kind, w=3.1, h=0.78, bold=False):
        fc = {"red": th["red_fill"], "new": th["blue_fill"]}.get(kind, th["grey_fill"])
        ec = {"red": th["red"], "new": th["blue"]}.get(kind, th["box_edge"])
        ax2.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.02,rounding_size=0.12", fc=fc, ec=ec, lw=1.2))
        ax2.text(x, y, text, ha="center", va="center", fontsize=7.2 * th["fs"], color=th["ink"], weight="bold" if bold else "normal")

    def arrow(y1, kind, lw=1.3):
        ax2.add_patch(FancyArrowPatch((2.75, 5.2), (4.65, y1), arrowstyle="-|>", mutation_scale=7, lw=lw,
                                      color=th["red"] if kind == "red" else th["blue"], shrinkA=1, shrinkB=1))

    box(1.4, 5.2, f"{hub}\n{hs['user'].nunique()} account{'s' if hs['user'].nunique() != 1 else ''}", "red" if (hs["kind"] == "red").any() else "new", w=2.7, h=1.2, bold=True)
    ys = [9.0 - 1.0 * i for i in range(len(pick))]
    for (_, r), y_ in zip(pick.iterrows(), ys):
        arrow(y_, r["kind"])
        box(6.95, y_, f"{r['dst_host']} · {r['user']}  +{int(r['h'])}h", r["kind"], w=4.5)
    more = len(firsts) - len(pick)
    if more > 0:
        n_red = int((hs["kind"] == "red").sum())
        arrow(2.2, "red" if n_red else "new", lw=2.4)
        box(6.95, 2.2, f"+{more:,} more computers" + (f"\n({n_red:,} red team logins in all)" if n_red else ""), "fold", w=4.5, h=1.25)
    ax2.set_title(("Starting computer with the most red team logins" if (g["red"] > 0).any() else "Busiest starting computer")
                  + "\nand the first computers it reaches", fontsize=8.3 * th["fs"], color=th["ink"], loc="left", linespacing=1.3)
    head = title or "Campaign summary"
    fig.suptitle(f"{head} ({s['incident'].nunique() if 'incident' in s else '?'} incidents, {s['user'].nunique()} accounts, "
                 f"{s['dst_host'].nunique():,} computers logged in to, {len(s):,} logins)", fontsize=9 * th["fs"], x=0.02, ha="left", color=th["ink"])
    _path_legend(fig, th, show_red, False)
    return fig


# ---------------------------------------------------------------- scoring uploaded data
MAX_UPLOAD_ROWS = 5000   # keeps one upload to a few seconds of work in the shared app process (security review, 30 Nov 2026)
MAX_UPLOAD_COLS = 64     # the template has 30 columns; a much wider file is refused before pandas parses it


def read_csv_upload(f, max_rows: int = MAX_UPLOAD_ROWS, max_cols: int = MAX_UPLOAD_COLS, **kw) -> pd.DataFrame:
    """Read an uploaded CSV with bounded work: every record is checked for its number of fields, and the file for
    its number of rows, with the csv module before pandas parses it (a header check alone is not enough)."""
    text = f if isinstance(f, io.TextIOBase) else io.TextIOWrapper(f, encoding="utf-8-sig", newline="")
    try:
        for i, rec in enumerate(csv.reader(text)):
            if len(rec) > max_cols:
                raise ValueError(f"line {i + 1:,} has {len(rec):,} fields; at most {max_cols} are expected")
            if i > max_rows:
                raise ValueError(f"at most {max_rows:,} rows can be read at once")
    except csv.Error as err:                       # NUL bytes, oversized fields: not a CSV this app wrote
        raise ValueError(f"not a readable CSV file ({err})") from None
    finally:
        if text is not f:
            text.detach()                          # keep the uploaded file open for pandas
    f.seek(0)
    return pd.read_csv(f, **kw)


def csv_bytes(df: pd.DataFrame) -> bytes:
    """CSV for download. Text that a spreadsheet would run as a formula gets a leading apostrophe."""
    out = df.copy()
    for c in out.columns:
        if not pd.api.types.is_numeric_dtype(out[c]):
            out[c] = out[c].map(lambda v: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v)
    return out.to_csv(index=False).encode("utf-8")


def template(df: pd.DataFrame, n: int = 25) -> pd.DataFrame:
    t = df[df["split"] == "test"].sample(n, random_state=7)
    return t[["user", "account_type", "day", "hod"] + FEATURES].rename(columns={"hod": "hour"}).reset_index(drop=True)


RATIOS = ["auth_fail_ratio", "auth_net_logon_ratio", "flow_rare_dst_ratio", "flow_unseen_dst_ratio"]
NONNEG = ["auth_logon_type_entropy", "flow_bytes_per_flow"]
COUNTS = [c for c in FEATURES if c not in RATIOS + NONNEG]
# a part can never be larger than its whole; every pair holds in the real LANL feature table
LIMITS = [("auth_fail_cnt", "auth_total"), ("auth_new_dst_hosts", "auth_dst_hosts"), ("auth_off_hours", "auth_total"),
          ("proc_distinct", "proc_start_cnt"), ("proc_rare_cnt", "proc_start_cnt"), ("proc_new_cnt", "proc_start_cnt"),
          ("dns_distinct_resolved", "dns_query_cnt"), ("dns_per_host_max", "dns_query_cnt"), ("dns_rare_cnt", "dns_query_cnt"),
          ("flow_dst_hosts", "flow_cnt"), ("flow_pkts_sum", "flow_bytes_sum")]


def check_values(up: pd.DataFrame) -> list:
    """Problems with values that are numbers but cannot be real: one line per rule, with up to three row numbers."""
    rows = lambda m: ", ".join(str(i + 2) for i in np.flatnonzero(m.to_numpy())[:3]) + (" …" if m.sum() > 3 else "")   # +2: header line, 1-based
    out = []
    def rule(mask, text):
        if mask.any():
            out.append(f"{text} (row {rows(mask)})")
    for c in FEATURES:
        rule(~np.isfinite(up[c]), f"{c} must be a finite number")
    fin = up[FEATURES].apply(np.isfinite).all(axis=1)
    for c in COUNTS:
        rule(fin & ((up[c] < 0) | (up[c] != np.round(up[c]))), f"{c} is a count: a whole number, 0 or more")
    for c in RATIOS:
        rule(fin & ((up[c] < 0) | (up[c] > 1)), f"{c} is a share: between 0 and 1")
    for c in NONNEG:
        rule(fin & (up[c] < 0), f"{c} cannot be negative")
    for c in [f"has_{s}" for s in SOURCES if f"has_{s}" in up.columns]:
        v = pd.to_numeric(up[c], errors="coerce")
        rule(~v.isin([0, 1]), f"{c} is a flag: 0 or 1")
    for part, whole in LIMITS:
        rule(fin & (up[part] > up[whole]), f"{part} cannot be larger than {whole}")
    return out


def score_upload(up: pd.DataFrame, df: pd.DataFrame, bundles):
    missing = [c for c in ["user", "account_type"] + FEATURES if c not in up.columns]
    if missing:
        raise ValueError("missing columns: " + ", ".join(missing))
    up = up.copy()
    up["account_type"] = up["account_type"].astype(str).str.lower().str.strip()
    bad = sorted(set(up["account_type"]) - set(bundles))
    if bad:
        raise ValueError("account_type must be one of " + ", ".join(sorted(bundles)) + "; found " + ", ".join(bad))
    for c in FEATURES:
        up[c] = pd.to_numeric(up[c], errors="coerce")
    if up[FEATURES].isna().any().any():
        raise ValueError("some feature values are empty or not numbers")
    problems = check_values(up)
    if problems:
        raise ValueError("some values cannot be real: " + "; ".join(problems[:6]) + (f"; and {len(problems) - 6} more" if len(problems) > 6 else ""))
    for s, cols in SOURCES.items():
        if f"has_{s}" not in up.columns:
            up[f"has_{s}"] = (up[cols].abs().sum(axis=1) > 0).astype(int)
    up["score"] = np.nan
    up["reasons"] = ""
    for t, g in up.groupby("account_type"):
        b = bundles[t]
        cal, raw, z = b.score(g)
        up.loc[g.index, "score"] = cal
        up.loc[g.index, "raw"] = raw
        cols = np.array(b.cols)
        for i, zr in enumerate(z):
            idx = [j for j in np.argsort(-np.abs(zr)) if not cols[j].startswith("has_")][:3]
            up.loc[g.index[i], "reasons"] = "; ".join(f"{LABELS.get(cols[j], cols[j])} {fmt(g.iloc[i][cols[j]])} ({zr[j]:+.0f} sd)" for j in idx)
    up["new_destinations"] = up["auth_new_dst_hosts"]
    return up.sort_values("score", ascending=False)


# ---------------------------------------------------------------- saved results for the evaluation screen
def md_tables(path: Path):
    out, cur = [], []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("|"):
            cur.append(line.strip())
        elif cur:
            out.append(cur); cur = []
    if cur:
        out.append(cur)
    res = []
    for t in out:
        rows = [[c.strip() for c in l.strip("|").split("|")] for l in t if not re.match(r"^\|[-| ]+\|$", l)]
        res.append(pd.DataFrame(rows[1:], columns=rows[0]))
    return res


def five_seed_table():
    b = pd.read_csv(RESULTS / "step4_baseline_metrics.csv")
    rows = [("ROC-AUC", "roc_auc", 3, 1), ("True positive rate at 1% false positives", "tpr@1%fpr", 3, 1),
            ("Attack hours found at 100 alerts a day", "recall@100/day", 1, 100), ("Attack hours found at 1,000 alerts a day", "recall@1000/day", 1, 100),
            ("Scaled to the population: ROC-AUC", "w_roc_auc", 3, 1), ("Scaled to the population: found at 1,000 a day", "w_recall@1000/day", 1, 100),
            ("Scaled to the population: alerts for each real hit", "w_alerts_per_hit@1000/day", 0, 1)]
    t = b[b["split"] == "test"]
    out = []
    for name, c, d, m in rows:
        cell = {}
        for meth, lab in (("Isolation Forest (4 sources)", "Isolation Forest"), ("Rule: new destination hosts", "New-host rule")):
            x = t[t["method"] == meth][c] * m
            unit = "%" if m == 100 else ""
            cell[lab] = f"{x.mean():.{d}f}{unit} ± {x.std():.{d}f}"
        out.append({"Measure": name, **cell})
    return pd.DataFrame(out)


def ablation_table():
    r = pd.read_csv(RESULTS / "step3b_robustness_metrics.csv")
    names = {"MAIN: all 4 sources, separate human/machine models": "All four sources, separate models (main)", "auth only": "Logins only",
             "auth + proc": "Logins + processes", "auth + proc + flow": "Logins + processes + flows", "auth + proc + dns": "Logins + processes + DNS",
             "all sources, ONE combined model": "All four sources, one combined model",
             "all sources, training NOT purged of attack hours": "All four sources, attack hours kept in training"}
    t = r[(r["split"] == "test") & r[r.columns[0]].isin(names)]
    g = t.groupby(r.columns[0])[["roc_auc", "recall@1000/day", "w_recall@1000/day"]].mean()
    g = g.loc[[k for k in names if k in g.index]]
    return pd.DataFrame({"Variant": [names[k] for k in g.index], "ROC-AUC": g["roc_auc"].round(3).to_numpy(),
                         "Found at 1,000 a day (%)": (100 * g["recall@1000/day"]).round(1).to_numpy(),
                         "Population-scaled (%)": (100 * g["w_recall@1000/day"]).round(1).to_numpy()})


def feature_scan():
    return pd.read_csv(RESULTS / "step6_feature_scan.csv")


def profile_table():
    m = pd.read_csv(RESULTS / "step9_metrics.csv")
    t = m[m["split"] == "test"].groupby("method")[["roc_auc", "tpr@1%fpr", "recall@1000/day", "w_recall@1000/day", "w_alerts_per_hit@1000/day"]].mean()
    t = t.loc[["Isolation Forest", "New-host rule", "Behaviour profile"]]
    return pd.DataFrame({"Method": t.index, "ROC-AUC": t["roc_auc"].round(3).to_numpy(), "TPR at 1% FPR": t["tpr@1%fpr"].round(3).to_numpy(),
                         "Found at 1,000 a day (%)": (100 * t["recall@1000/day"]).round(1).to_numpy(),
                         "Population-scaled (%)": (100 * t["w_recall@1000/day"]).round(1).to_numpy(),
                         "Alerts per real hit (pop.)": t["w_alerts_per_hit@1000/day"].round(0).astype(int).to_numpy()})


def reconstruction_table():
    p = RESULTS / "step8_report.md"
    if not p.exists():
        return None
    t = md_tables(p)[0]
    t = t[t["split"] == "test"]
    return pd.DataFrame({"Method": t["method"], "Alerts a day": t["budget_per_day"],
                         "Red team logins found": [f"{f} of {r} ({100 * float(x):.1f}%)" for f, r, x in zip(t["red_edges_found"], t["red_edges"], t["edge_recall"])],
                         "Found logins that are new pairs": [f"{100 * float(x):.1f}%" for x in t["red_share_new_pair"]],
                         "Largest campaign (incidents)": t["largest_campaign_incidents"]}).reset_index(drop=True)


# ---------------------------------------------------------------- incident card: evidence, ATT&CK suggestions, story, PDF
# Each suggestion is tied to one piece of evidence. Flow features are deliberately not mapped: on this data they
# score at chance on their own (report Section 8.7), so tags built on them would look confident and mean nothing.
ATTACK_RULES = [
    # key, tactic, technique, test(ev) -> text or None
    ("lateral", "TA0008 Lateral Movement", "T1021 Remote Services",
     lambda ev: (f"logged in to {ev['new_dst_hour']} computers it had never used in training, within one hour"
                 if ev["new_dst_hour"] >= 2 and ev["z"].get("auth_new_dst_hosts", 0) >= 3 else None)),
    ("valid", "TA0001/TA0003/TA0004/TA0005", "T1078 Valid Accounts",
     lambda ev: ("those logins succeeded with an existing account, with few failures"
                 if ev["new_dst_hour"] >= 2 and ev["z"].get("auth_new_dst_hosts", 0) >= 3 and ev["z"].get("auth_fail_cnt", 0) < 3 else None)),
    ("spread", "TA0008 Lateral Movement", "(source side of T1021)",
     lambda ev: (f"logged in from {int(ev['val'].get('auth_src_hosts', 0))} different computers in one hour"
                 if ev["z"].get("auth_src_hosts", 0) >= 3 and ev["val"].get("auth_src_hosts", 0) >= 3 else None)),
    ("brute", "TA0006 Credential Access", "T1110 Brute Force",
     lambda ev: (f"{int(ev['val'].get('auth_fail_cnt', 0))} failed logins in one hour"
                 if ev["z"].get("auth_fail_cnt", 0) >= 3 and ev["val"].get("auth_fail_cnt", 0) >= 5 else None)),
    ("exec", "TA0002 Execution", "(no single technique)",
     lambda ev: (f"started {int(ev['val'].get('proc_new_cnt', 0))} programs new to the account"
                 if ev["z"].get("proc_new_cnt", 0) >= 3 and ev["val"].get("proc_new_cnt", 0) >= 1 else None)),
    ("discovery", "TA0007 Discovery", "T1018 Remote System Discovery",
     lambda ev: (f"looked up {int(ev['val'].get('dns_distinct_resolved', 0))} distinct names in one hour"
                 if ev["z"].get("dns_distinct_resolved", 0) >= 3 and ev["val"].get("dns_distinct_resolved", 0) >= 10 else None)),
]


def incident_evidence(rows: pd.DataFrame, df: pd.DataFrame, bundles, steps: pd.DataFrame = None) -> dict:
    """What the flagged hours of one incident show: per feature the largest value and the largest deviation (sd from the
    training hours of the account type, as in the reasons), plus the logins between computers when they are available."""
    full = df.set_index(["user", "window"])
    fr = full.loc[pd.MultiIndex.from_frame(rows[["user", "window"]])]
    typ = str(rows["account_type"].iloc[0])
    b = bundles[typ]
    z = pd.DataFrame(b.scaler.transform(transform(fr, b.cols)), columns=b.cols)
    ev = {"user": str(rows["user"].iloc[0]), "account_type": typ, "hours": len(rows),
          "start": int(rows["window"].min()), "end": int(rows["window"].max()),
          "z": {c: float(z[c].max()) for c in FEATURES if c in z}, "val": {c: float(fr[c].max()) for c in FEATURES},
          "logins": int(fr["auth_total"].sum()), "new_dst_hour": int(fr["auth_new_dst_hosts"].max())}
    ev["new_dst"] = ev["new_dst_hour"]
    top = rows.sort_values("score", ascending=False).iloc[0]
    ev["peak_window"], ev["peak_score"] = int(top["window"]), float(top["score"])
    forest = "forest" in rows.columns and float(top["score"]) == float(top["forest"])   # rule scores are counts, never "4.90+"
    ev["peak_txt"] = score_txt(ev["peak_score"], ceiling(bundles) if forest else None)
    ev["peak_rarity"] = rarity(rows.loc[[top.name]], bundles)[0] if "raw" in rows else ""
    if steps is not None and len(steps):
        ok = steps["success"].astype(bool) if "success" in steps.columns else pd.Series(True, index=steps.index)
        new = steps[steps["new_pair"].astype(bool) & ok]             # a failed attempt does not reach a computer
        ev["edges"] = {"logins": len(steps), "new_pairs": len(new), "sources": sorted(steps["src_host"].unique().tolist()),
                       "new_destinations": sorted(new["dst_host"].unique().tolist()), "failed_attempts": int((~ok).sum())}
        ev["new_dst"] = max(ev["new_dst"], len(ev["edges"]["new_destinations"]))
    return ev


# Attack association rate of each suggestion, measured once on the test days (forest, 1,000 alerts a day, 6-hour gap,
# seeds 42-46; scripts/check_after_review2.py): the share of incidents given the suggestion that held a red team hour.
# Base rate: 126 of 7,550 incidents (1.7%). This is an association with attack-containing incidents, not a measure of
# whether the technique itself was used: the red team file does not say which technique each event was.
TAG_RELIABILITY = {"lateral": "31% (15 of 48)", "valid": "0% (0 of 8)", "spread": "19% (41 of 219)", "brute": "3% (36 of 1,084)",
                   "exec": "4% (33 of 780)", "discovery": "3% (45 of 1,379)"}
TAG_CONFIDENCE = {"lateral": "higher", "spread": "higher", "valid": "low", "brute": "low", "exec": "low", "discovery": "low"}   # low: under 3x the base rate


def attack_suggestions(ev: dict) -> pd.DataFrame:
    rows = []
    for key, tactic, tech, test in ATTACK_RULES:
        why = test(ev)
        if why:
            rows.append({"Tactic": tactic, "Technique": tech, "Evidence in this incident": why,
                         "Attack association (test days)": TAG_RELIABILITY[key], "Confidence": TAG_CONFIDENCE[key]})
    return pd.DataFrame(rows, columns=["Tactic", "Technique", "Attack association (test days)", "Confidence", "Evidence in this incident"])


def incident_story(ev: dict, tags: pd.DataFrame) -> str:
    who = f"{'Machine account' if ev['account_type'] == 'machine' else 'User'} {ev['user']}"
    span = when(ev["start"]) if ev["start"] == ev["end"] else f"{when(ev['start'])} and {when(ev['end'])}"
    s = [f"{who} had {ev['hours']} flagged hour{'s' if ev['hours'] != 1 else ''} " + ("at " if ev["start"] == ev["end"] else "between ") + span + "."]
    peak_txt = ev.get("peak_txt", f"{ev['peak_score']:.2f}")      # Python 3.10/3.11 do not allow the same quotes nested in an f-string
    peak = f"The most unusual hour was {when(ev['peak_window'])}, with a score of {peak_txt}"
    s.append(peak + (f" ({ev['peak_rarity']})." if ev.get("peak_rarity") else "."))
    s.append(f"In these hours the account made {ev['logins']:,} logins.")
    if "edges" in ev:
        e = ev["edges"]
        src = ", ".join(e["sources"][:3]) + (f" and {len(e['sources']) - 3} more" if len(e["sources"]) > 3 else "")
        s.append(f"Between computers it logged in {e['logins']:,} times from {src}; {e['new_pairs']:,} of these logins were pairs it had never "
                 f"made in training, reaching {len(e['new_destinations'])} computer{'s' if len(e['new_destinations']) != 1 else ''} new to it.")
    if len(tags):
        name = tags["Technique"].where(~tags["Technique"].str.startswith("("), tags["Tactic"])
        hi = tags["Confidence"] != "low" if "Confidence" in tags else pd.Series(True, index=tags.index)
        if hi.any():
            s.append("What this resembles in MITRE ATT&CK: " + "; ".join(f"{t} ({w})" for t, w in zip(name[hi], tags.loc[hi, "Evidence in this incident"])) + ".")
        if (~hi).any():
            s.append("Weaker resemblances, common in incidents without a red team label as well (low confidence): " + "; ".join(name[~hi]) + ".")
    else:
        s.append("None of the evidence matches an ATT&CK pattern that this application can suggest; the alert rests on the overall score.")
    s.append("This is a suggestion for an analyst to check, not a confirmed attack: on this data about 160 alerts are raised for every real attack hour.")
    return " ".join(s)


def incident_pdf(ev: dict, story: str, tags: pd.DataFrame, hours: pd.DataFrame, graph_png: bytes = None, decision: str = "") -> bytes:
    import io
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape as esc
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title=f"Incident report {ev['user']}", author="Lateral console, MCA Project Work 25PRJ312")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName="Times-Roman", fontSize=10.5, leading=14)
    h = ParagraphStyle("h", parent=ss["Heading2"], fontName="Times-Bold", fontSize=12.5, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor("#1B2A41"))
    small = ParagraphStyle("s", parent=body, fontSize=8.5, leading=11, textColor=colors.HexColor("#5E6670"))
    cell = ParagraphStyle("c", parent=body, fontSize=8.5, leading=10.5)
    out = [Paragraph(f"Incident report: {esc(str(ev['user']))} ({esc(str(ev['account_type']))} account)", ParagraphStyle("t", parent=h, fontSize=16, spaceAfter=2)),
           Paragraph(f"{when(ev['start'])} to {when(ev['end'])} &nbsp;·&nbsp; {ev['hours']} flagged hour(s) &nbsp;·&nbsp; peak score {ev.get('peak_txt', format(ev['peak_score'], '.2f'))}", small),
           Spacer(1, 8), Paragraph("What happened", h), Paragraph(esc(story), body)]
    if len(tags):
        out += [Paragraph("Suggested ATT&amp;CK mapping (for review, not a detection)", h)]
        data = [[Paragraph(f"<b>{esc(str(c))}</b>", cell) for c in tags.columns]] + [[Paragraph(esc(str(v)), cell) for v in r] for r in tags.itertuples(index=False)]
        t = Table(data, colWidths=[3.2 * cm, 3.4 * cm, 2.9 * cm, 2.0 * cm, 5.5 * cm], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E7ECF3")), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9AA4B2")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out.append(t)
    if graph_png:
        from reportlab.lib.utils import ImageReader
        gw, gh = ImageReader(io.BytesIO(graph_png)).getSize()
        w = min(16 * cm, 22 * cm * gw / gh)                # keep the drawing's shape; a tall hop map is narrowed to fit the page
        out.append(KeepTogether([Paragraph("Logins between computers", h), Image(io.BytesIO(graph_png), width=w, height=w * gh / gw)]))
    out += [Paragraph("Flagged hours", h)]
    data = [[Paragraph(f"<b>{esc(str(c))}</b>", cell) for c in hours.columns]] + [[Paragraph(esc(str(v)), cell) for v in r] for r in hours.itertuples(index=False)]
    widths = {3: [3 * cm, 1.6 * cm, 12.4 * cm], 4: [3 * cm, 1.6 * cm, 9.4 * cm, 3 * cm],
              5: [3 * cm, 1.6 * cm, 1.6 * cm, 7.8 * cm, 3 * cm]}.get(len(hours.columns))
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E7ECF3")), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9AA4B2")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    out.append(t)
    if decision:
        out += [Paragraph("Analyst decision", h), Paragraph(esc(decision), body)]
    out += [Spacer(1, 10), Paragraph("Generated by the Lateral console, a research prototype (MCA Project Work 25PRJ312, AMC Engineering College), "
                                     "from the LANL Cyber1 data. Scores rank hours for review; they are not the probability of an attack.", small)]
    doc.build(out)
    return buf.getvalue()


# ---------------------------------------------------------------- analyst decisions (simulated response)
DECISIONS = ["Not reviewed", "Benign: close", "Suspicious: monitor", "Confirmed: add account to block list (simulated)"]
LOG_COLUMNS = ["recorded_at", "incident", "user", "account_type", "from", "to", "period", "method", "alerts_per_day", "gap_hours", "seed", "decision", "note"]


def block_list(log: pd.DataFrame) -> pd.DataFrame:
    """Accounts whose latest decision is 'Confirmed'. A later decision on the same account replaces an earlier one."""
    if log.empty:
        return pd.DataFrame(columns=["user", "account_type", "decided_at", "incident", "note"])
    last = log.sort_values("recorded_at").groupby("user").tail(1)
    b = last[last["decision"] == DECISIONS[3]]
    return b.rename(columns={"recorded_at": "decided_at"})[["user", "account_type", "decided_at", "incident", "note"]].reset_index(drop=True)


def read_log(f) -> pd.DataFrame:
    log = read_csv_upload(f, max_rows=10_000, max_cols=len(LOG_COLUMNS) + 8, dtype=str).fillna("")
    missing = [c for c in LOG_COLUMNS if c not in log.columns]
    if missing:
        raise ValueError("this is not a decision log from this application (missing: " + ", ".join(missing) + ")")
    bad = sorted(set(log["decision"]) - set(DECISIONS))
    if bad:
        raise ValueError("unknown decision values: " + ", ".join(bad))
    return log[LOG_COLUMNS]


# ---------------------------------------------------------------- live replay
# Each replayed period uses a threshold set on the period before it, so no replayed day helps to set its own threshold.
REPLAY_THRESHOLD_FROM = {"val": "train", "test": "val"}
REPLAY_SPLITS = tuple(REPLAY_THRESHOLD_FROM)


def score_training_days(df: pd.DataFrame, bundles, seed: int = 42) -> pd.DataFrame:
    """Forest and rule scores of the training hours (days 0 to 7), only to set the replay threshold of the validation
    days. The forests were fitted on these hours (minus the 24 red team hours), so their scores here are in-sample."""
    d = df[(df["split"] == "train") & df["account_type"].isin(list(bundles))]
    parts = [g[["user", "window", "day", "split", "account_type", "auth_new_dst_hosts"]].assign(forest=bundles[t].score(g)[0])
             for t, g in d.groupby("account_type")]
    s = pd.concat(parts, ignore_index=True)
    s["rule"] = rule_scores(s, seed=seed)["score"].to_numpy()
    return s


def live_threshold(scored: pd.DataFrame, method: str, k: int, ref: str = "val") -> float:
    """A fixed score threshold for live use: the median over the days of `ref` of the k-th highest score of each day.
    A live system cannot rank a whole day before it has ended, so it needs a threshold chosen in advance. It is fair only
    for days after `ref`: the test days with ref="val", the validation days with ref="train" (REPLAY_THRESHOLD_FROM)."""
    v = scored[scored["split"] == ref]
    kth = v.groupby("day")[method].apply(lambda s: np.sort(s.to_numpy())[::-1][min(k, len(s)) - 1])
    return float(kth.median())


def replay_threshold(scored: pd.DataFrame, train_scored: pd.DataFrame | None, split: str, method: str, k: int) -> float:
    """Threshold for replaying `split`, set on the period before it (REPLAY_THRESHOLD_FROM)."""
    ref = REPLAY_THRESHOLD_FROM[split]
    if ref == "train" and train_scored is None:
        raise ValueError("replaying the validation days needs the training-day scores (score_training_days)")
    return live_threshold(train_scored if ref == "train" else scored, method, k, ref)


def live_queue(scored: pd.DataFrame, split: str, method: str, k: int, threshold: float, adaptive: bool = False,
               max_wait: int = 24) -> pd.DataFrame:
    """Budget-aware live alerting, using only hours that have already happened.

    Every hour, user-hours scoring at or above the threshold join a waiting queue. The analyst team can take k alerts a
    day, k/24 an hour (unused capacity carries over within the day and is lost at midnight), and always takes the
    highest score waiting. An item that waits more than `max_wait` hours is dropped. So a day never raises more than k
    alerts. adaptive=True: each day's threshold is the median k-th highest daily score of all earlier days in the data
    (validation days included), instead of the threshold fixed on the validation days.
    Returns one row per user-hour that entered the queue, with raised_at (hour it was raised) or NaN and dropped_at."""
    import heapq
    d = scored[scored["split"] == split]
    hist = scored[scored["window"] < d["window"].min()]
    kth = lambda g: np.sort(g.to_numpy())[::-1][min(k, len(g)) - 1]
    past = list(hist.groupby("day")[method].apply(kth)) if adaptive else []
    rows, heap, out = d.sort_values("window"), [], []
    by_hour = {h: g for h, g in rows.groupby("window")}
    day_of = rows.groupby("window")["day"].first()
    raised, cur_day, thr = 0, None, threshold
    for h in range(int(rows["window"].min()), int(rows["window"].max()) + 1):
        day = day_of.get(h, cur_day)
        if day != cur_day:                                   # midnight: new capacity, and a new threshold if adaptive
            if adaptive and cur_day is not None:
                past.append(kth(d.loc[d["day"] == cur_day, method]))
            if adaptive and past:
                thr = float(np.median(past))
            cur_day, raised = day, 0
        g = by_hour.get(h)
        if g is not None:
            for r in g[g[method] >= thr].itertuples():
                heapq.heappush(heap, (-getattr(r, method), h, r.user, r.label_relaxed))
        allowed = k * (h % 24 + 1) // 24                    # whole alerts the team can have taken by the end of this hour
        while heap and raised < allowed:
            neg, h0, u, lab = heapq.heappop(heap)
            if h - h0 > max_wait:
                out.append((u, h0, np.nan, -neg, lab, h)); continue
            out.append((u, h0, h, -neg, lab, np.nan)); raised += 1
        keep = []
        for it in heap:                                      # drop what has waited too long
            if h - it[1] >= max_wait:
                out.append((it[2], it[1], np.nan, -it[0], it[3], h))
            else:
                keep.append(it)
        if len(keep) != len(heap):
            heap = keep; heapq.heapify(heap)
    out += [(it[2], it[1], np.nan, -it[0], it[3], h) for it in heap]
    return pd.DataFrame(out, columns=["user", "window", "raised_at", method, "label_relaxed", "dropped_at"])


def replay_frame(scored: pd.DataFrame, split: str, method: str, threshold: float, gap: int = 6, queue: pd.DataFrame = None) -> pd.DataFrame:
    """Every hour of the period in time order, with the alerts it raises, the running total of alerts and attack hours
    caught, and how many incidents are open (an incident closes `gap` hours after its last alert).
    queue=None: every hour at or above the fixed threshold is an alert in its own hour. queue (from live_queue): an alert
    counts in the hour it was raised, and the frame also says how many hours were waiting at the end of each hour."""
    d = scored[scored["split"] == split]
    if queue is None:
        hit = d[d[method] >= threshold]
    else:
        hit = queue[queue["raised_at"].notna()].assign(window=lambda q: q["raised_at"].astype(int))
    hours = np.arange(int(d["window"].min()), int(d["window"].max()) + 1)
    per = hit.groupby("window").agg(alerts=("user", "size"), attacks=("label_relaxed", "sum"))
    out = pd.DataFrame({"window": hours}).merge(per, left_on="window", right_index=True, how="left").fillna(0)
    out["alerts_so_far"] = out["alerts"].cumsum()
    out["attacks_so_far"] = out["attacks"].cumsum()
    last = hit.groupby("user")["window"].apply(np.array)
    open_inc = []
    for h in hours:
        n = 0
        for w in last:
            past = w[w <= h]
            if len(past) and h - past.max() <= gap:
                n += 1
        open_inc.append(n)
    out["open_incidents"] = open_inc
    out["total_attacks"] = int(d["label_relaxed"].sum())
    if queue is not None:
        came = queue.groupby("window").size().reindex(hours, fill_value=0).cumsum().to_numpy()
        gone = (queue["raised_at"].fillna(queue["dropped_at"])).astype(int).value_counts().reindex(hours, fill_value=0).cumsum().to_numpy()
        out["waiting"] = came - gone
        out["dropped_so_far"] = queue["dropped_at"].dropna().astype(int).value_counts().reindex(hours, fill_value=0).cumsum().to_numpy()
    return out
