"""Multi-step reconstruction: from flagged user-hours to login paths across computers.

Inputs are the incidents built by evaluate.linking (flagged hours of one user, joined by time) and
the interim table auth_edges (user, window, src_host, dst_host, n, ...), which stage 2 already wrote.

1. incident_edges: the logins between computers made by the incident's user in its flagged hours.
   A login pair (user, src_host, dst_host) never seen in the training days is marked new_pair.
2. link_campaigns: two incidents join one campaign when one of them arrives at a computer through a
   new login pair and the other leaves that computer through a new login pair at most `gap` hours later.
   Busy computers (logged in to by many users in the training days) are not used for joining, otherwise
   every incident would meet every other one at a domain controller or file server.
3. evaluate: red team login events are matched exactly (user, hour, source, destination) against the
   reconstructed edges.

Checks added after an external review (6 Dec 2026):
- a login that only failed (n == n_fail) is kept but marked success=False: it is an attempt, not a move;
- a "strong" edge is a new login pair that succeeded and reaches a computer that at most RARE_USERS users logged in
  to during the training days. RARE_USERS = 10 was chosen on the validation days (best F1 of attack-edge recall and
  precision for both methods). The exploratory run before that choice had also printed test numbers for two
  thresholds, so the test result for strong edges is not fully blind.
Reconstructed paths are candidates for an analyst, not confirmed attack sequences.

Time per link (7 Dec 2026): each link is checked in exact seconds when both of its logins carry one, and in whole hours
only when one of them does not; before, a single edge without an exact time sent every link to whole hours. On the
project's data every edge has an exact time, so the step 8 and step 8b results are unchanged (rerun and compared file
by file on 7 Dec 2026).

The labels are used only in evaluate().
"""
import numpy as np
import pandas as pd

KEY = ["user", "src_host", "dst_host"]
RARE_USERS = 10


def training_history(auth_edges: pd.DataFrame, train_last_window: int):
    """Login pairs and per-computer user counts seen in the training days."""
    tr = auth_edges.loc[auth_edges["window"] <= train_last_window, ["user", "src_host", "dst_host"]]
    pairs = tr.drop_duplicates()
    popularity = tr.groupby("dst_host")["user"].nunique().rename("train_users")
    return pairs, popularity


def incident_edges(alerts: pd.DataFrame, auth_edges: pd.DataFrame, pairs: pd.DataFrame, times: pd.DataFrame | None = None) -> pd.DataFrame:
    """Movement edges (src_host != dst_host) of each incident, with the new_pair flag.

    alerts: rows with user, window, incident (from linking.build_incidents).
    times: optional interim/edge_times.parquet (scripts/scan_auth_times.py): adds first_time (first attempt) and
    first_ok_time (first successful login) of each edge, so that campaigns can be joined on exact seconds."""
    a = alerts[["user", "window", "incident"]].drop_duplicates()
    cols = ["user", "window", "src_host", "dst_host"] + [c for c in ("n", "n_fail", "n_net") if c in auth_edges.columns]
    e = a.merge(auth_edges[cols], on=["user", "window"], how="inner")
    e = e[e["src_host"] != e["dst_host"]].copy()
    seen = e[KEY].merge(pairs.assign(_seen=1), on=KEY, how="left")["_seen"].fillna(0).to_numpy()
    e["new_pair"] = seen == 0
    e["success"] = (e["n"] - e["n_fail"] > 0) if {"n", "n_fail"} <= set(e.columns) else True
    if times is not None:
        tc = [c for c in ("first_time", "first_ok_time") if c in times.columns]
        e = e.merge(times[["user", "window", "src_host", "dst_host"] + tc], on=["user", "window", "src_host", "dst_host"], how="left")
    return e.reset_index(drop=True)


def event_time(e: pd.DataFrame) -> pd.Series | None:
    """Second at which an edge happened: its first successful login, or its first attempt when every login failed.
    None when the edges carry no exact times (then joining falls back to whole hours)."""
    if "first_time" not in e.columns:
        return None
    t = e["first_time"].astype("float64")
    if "first_ok_time" in e.columns:
        ok = e["success"].astype(bool) if "success" in e.columns else e["first_ok_time"].notna()
        t = t.where(~ok | e["first_ok_time"].isna(), e["first_ok_time"].astype("float64"))
    return t


def mark_strong(e: pd.DataFrame, popularity: pd.Series | None, rare_users: int = RARE_USERS) -> pd.DataFrame:
    """strong = new login pair, at least one successful login, and a destination few users reached in training."""
    pop = e["dst_host"].map(popularity).fillna(0) if popularity is not None else 0
    return e.assign(strong=e["new_pair"] & e["success"] & (pop <= rare_users))


def _find(parent, x):
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x


SHARED_USERS = 5     # a joining computer used by more users than this in training may link unrelated users (display rule, not tuned)


def link_pairs(edges: pd.DataFrame, gap: int = 6, popularity: pd.Series | None = None, hub_users: int = 50,
               join: str = "arrive", use: str = "new") -> pd.DataFrame:
    """Every link that joins two incidents, with the computer it goes through and how certain it is.
    Columns: incident, incident2, host, rule ("arrive" or "source"), t, t2, exact, confidence ("higher" or "lower") and
    reason.

    Time is decided for each link on its own (7 Dec 2026, requirement 5): when both of its logins carry an exact second,
    the link is checked in seconds; when either lacks one, that link alone is checked in whole hours (t and t2 are then
    hour*3600, and exact is False). A missing time on one edge never changes another link. An arrival is a successful
    login; a departure may be a successful login or only failed attempts. A link that is impossible in time is never
    made: the departure before the arrival (in seconds, or in an earlier hour), or more than `gap` hours later.

    A link is lower-confidence, with every reason listed, when: its times are whole hours (order inside the hour
    unknown); the arrival and the departure fall in the same second (order not certain); the departure was only failed
    attempts (weaker evidence that the same person was on the computer); or the computer was used by more than
    SHARED_USERS users in training (the two incidents may be unrelated users)."""
    cols = ["incident", "incident2", "host", "rule", "t", "t2", "exact", "confidence", "reason"]
    e = edges[edges["strong"]] if use == "strong" else edges[edges["new_pair"]]
    if popularity is not None and len(e):
        busy = set(popularity[popularity > hub_users].index)
        e = e[~e["dst_host"].isin(busy) & ~e["src_host"].isin(busy)]
    if join not in ("arrive", "source", "both"):
        raise ValueError("join must be arrive, source or both")
    if e.empty:
        return pd.DataFrame(columns=cols)
    t = event_time(e)
    ok = e["success"].astype(bool) if "success" in e.columns else pd.Series(True, index=e.index)
    e = e.assign(_t=t.to_numpy() if t is not None else np.nan, _h=e["window"].to_numpy() * 3600.0, _ok=ok.to_numpy())
    limit = gap * 3600.0
    arrive = e.loc[ok, ["incident", "_t", "_h", "dst_host"]].rename(columns={"dst_host": "host"}).drop_duplicates()
    leave = e[["incident", "_t", "_h", "_ok", "src_host"]].rename(columns={"src_host": "host"}).drop_duplicates()
    other = {"incident": "incident2", "_t": "_t2", "_h": "_h2", "_ok": "_ok2"}
    parts = []
    if join in ("arrive", "both"):
        m = arrive.assign(_ok=True).merge(leave.rename(columns=other), on="host")
        m = m[m["incident"] != m["incident2"]]
        ex = m["_t"].notna() & m["_t2"].notna()
        d = np.where(ex, m["_t2"] - m["_t"], m["_h2"] - m["_h"])
        parts.append(m[(d >= 0) & (d <= limit)].assign(rule="arrive"))
    if join in ("source", "both"):
        m = leave.merge(leave.rename(columns=other), on="host")
        m = m[m["incident"] < m["incident2"]]
        ex = m["_t"].notna() & m["_t2"].notna()
        d = np.where(ex, m["_t2"] - m["_t"], m["_h2"] - m["_h"])
        parts.append(m[np.abs(d) <= limit].assign(rule="source"))
    m = pd.concat(parts, ignore_index=True)
    if m.empty:
        return pd.DataFrame(columns=cols)
    m["exact"] = (m["_t"].notna() & m["_t2"].notna()).to_numpy()
    m["t"] = np.where(m["exact"], m["_t"], m["_h"])
    m["t2"] = np.where(m["exact"], m["_t2"], m["_h2"])
    attempts_only = ~m["_ok2"].astype(bool) | ((m["rule"] == "source") & ~m["_ok"].astype(bool))
    # one row per link: a departure seen both as a success and as failed attempts at the same second counts as a success
    m = (m.assign(_weak=attempts_only).sort_values("_weak", kind="stable")
          .drop_duplicates(["incident", "incident2", "host", "rule", "t", "t2"]).sort_index())
    users = popularity.reindex(m["host"]).fillna(0).to_numpy() if popularity is not None else np.zeros(len(m))
    flags = [(~m["exact"].to_numpy(), "whole-hour times"),
             (((m["rule"] == "arrive") & m["exact"] & (m["t"] == m["t2"])).to_numpy(), "same second"),
             (m["_weak"].to_numpy(), "failed attempts only"),
             (users > SHARED_USERS, "shared computer")]
    m["reason"] = ["; ".join(r for f, r in zip(row, (r for _, r in flags)) if f) for row in zip(*(f for f, _ in flags))]
    m["confidence"] = np.where(m["reason"] == "", "higher", "lower")
    return m[cols].reset_index(drop=True)


def link_campaigns(edges: pd.DataFrame, gap: int = 6, popularity: pd.Series | None = None,
                   hub_users: int = 50, join: str = "arrive", use: str = "new") -> pd.Series:
    """Map every incident to a campaign id. Joining uses new login pairs only and skips busy computers.
    join="arrive": one incident reaches a computer and another leaves it within `gap` hours (the step 8 rule).
    join="source": two incidents leave the same computer within `gap` hours (tested after Review-2, validation only).
    join="both": either.
    use="new": join through new login pairs (as in step 8); use="strong": only through strong edges.

    Time (6 Dec 2026, second review): when the edges carry exact times (incident_edges(times=...)), joining uses seconds.
    An arrival is the first SUCCESSFUL login to the computer (a failed attempt reaches nothing); a departure is the first
    login from it (its first success, or its first attempt when all failed). "arrive" needs the departure at or after the
    arrival and at most gap*3600 s later; "source" needs the two departures at most gap*3600 s apart. A link whose
    logins lack an exact time uses the hour of each login instead, so two logins in one hour count as simultaneous;
    this is decided link by link (see link_pairs).
    The links themselves, with a confidence for each, come from link_pairs (7 Dec 2026)."""
    incidents = pd.unique(edges["incident"]) if len(edges) else np.array([])
    parent = {i: i for i in incidents}
    m = link_pairs(edges, gap, popularity, hub_users, join, use)
    for a, b in zip(m["incident"], m["incident2"]):
        ra, rb = _find(parent, a), _find(parent, b)
        if ra != rb:
            parent[rb] = ra
    return pd.Series({i: _find(parent, i) for i in incidents}, name="campaign", dtype="int64")


def redteam_edges(red: pd.DataFrame, W: int = 3600) -> pd.DataFrame:
    """Red team events as movement edges: user (without domain), window, src_host, dst_host."""
    r = red.copy()
    r["user"] = r["user"].str.partition("@")[0]
    r["window"] = r["time"] // W
    r = r[r["src_host"] != r["dst_host"]]
    return r[["user", "window", "src_host", "dst_host"]].drop_duplicates().reset_index(drop=True)


def evaluate(edges: pd.DataFrame, campaign: pd.Series, red_edges: pd.DataFrame, windows: tuple) -> dict:
    """Edge-level and campaign-level comparison with the red team events in the windows [lo, hi]."""
    lo, hi = windows
    red = red_edges[(red_edges["window"] >= lo) & (red_edges["window"] <= hi)]
    k = ["user", "window", "src_host", "dst_host"]
    e = edges.merge(red.assign(red=1), on=k, how="left")
    e["red"] = e["red"].fillna(0).astype(int)
    found = red.merge(edges[k].drop_duplicates(), on=k, how="inner")
    n_red, n_found = len(red), len(found)
    new = e[e["new_pair"]]
    e["campaign"] = e["incident"].map(campaign)
    camp = e.groupby("campaign").agg(incidents=("incident", "nunique"), users=("user", "nunique"),
                                     hosts=("dst_host", "nunique"), red_edges=("red", "sum"),
                                     edges=("red", "size"))
    red_inc = e.loc[e["red"] == 1, "incident"].unique()
    red_camp = camp[camp["red_edges"] > 0]
    out = {
        "red_edges": n_red,
        "red_edges_found": n_found,
        "edge_recall": n_found / n_red if n_red else float("nan"),
        "edges": len(e),
        "new_pair_edges": int(e["new_pair"].sum()),
        "red_share_new_pair": float(e.loc[e["red"] == 1, "new_pair"].mean()) if (e["red"] == 1).any() else float("nan"),
        "precision_all_edges": float(e["red"].mean()) if len(e) else float("nan"),
        "precision_new_pair_edges": float(new["red"].mean()) if len(new) else float("nan"),
        "incidents": int(e["incident"].nunique()),
        "incidents_with_red": int(len(red_inc)),
        "campaigns": int(len(camp)),
        "campaigns_multi": int((camp["incidents"] > 1).sum()),
        "largest_campaign_incidents": int(camp["incidents"].max()) if len(camp) else 0,
        "campaigns_with_red": int(len(red_camp)),
        "red_incidents_in_multi_campaigns": int(e.loc[(e["red"] == 1) & e["campaign"].map(camp["incidents"] > 1), "incident"].nunique()),
        "red_campaign_purity": float(red_camp["red_edges"].sum() / red_camp["edges"].sum()) if len(red_camp) else float("nan"),
        "max_red_users_in_one_campaign": int(e[e["red"] == 1].groupby("campaign")["user"].nunique().max()) if (e["red"] == 1).any() else 0,
    }
    if "success" in e.columns:
        out["failed_only_edges"] = int((~e["success"]).sum())
        out["red_failed_only"] = int(((e["red"] == 1) & ~e["success"]).sum())
    if "strong" in e.columns:
        st = e[e["strong"]]
        f = red.merge(st[k].drop_duplicates(), on=k, how="inner")
        rc = st[st["campaign"].isin(red_camp.index)]
        out.update(strong_edges=int(len(st)), strong_recall=len(f) / n_red if n_red else float("nan"),
                   strong_precision=float(st["red"].mean()) if len(st) else float("nan"),
                   red_campaign_purity_strong=float(rc["red"].mean()) if len(rc) else float("nan"))
    return out, e, camp


def campaign_steps(e: pd.DataFrame, campaign_id) -> pd.DataFrame:
    """Ordered list of the movement steps in one campaign: by the second of the first login when the exact times are
    known (first successful login, or first attempt when all failed; from the raw log), otherwise by hour with new
    login pairs first (the order inside an hour is then unknown)."""
    c = e[e["campaign"] == campaign_id]
    t = event_time(c)
    c = c.assign(event_time=t).sort_values(["event_time", "window"]) if t is not None and t.notna().all() \
        else c.sort_values(["window", "new_pair"], ascending=[True, False])
    cols = ["window", "user", "src_host", "dst_host", "new_pair", "red", "incident"] + \
           [x for x in ("event_time", "first_time", "first_ok_time", "success", "strong") if x in c.columns]
    return c[cols].reset_index(drop=True)
