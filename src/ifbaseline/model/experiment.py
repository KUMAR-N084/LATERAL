"""Stage 5: train Isolation Forests on training days and score the later days."""
from dataclasses import dataclass
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

SOURCES = {
    "auth": ["auth_total", "auth_fail_cnt", "auth_fail_ratio", "auth_dst_hosts", "auth_src_hosts",
             "auth_new_dst_hosts", "auth_net_logon_ratio", "auth_logon_type_entropy", "auth_off_hours"],
    "proc": ["proc_start_cnt", "proc_distinct", "proc_rare_cnt", "proc_new_cnt", "proc_hosts"],
    "dns": ["dns_query_cnt", "dns_distinct_resolved", "dns_rare_cnt", "dns_per_host_max"],
    "flow": ["flow_cnt", "flow_dst_hosts", "flow_dst_ports", "flow_bytes_sum", "flow_pkts_sum",
             "flow_bytes_per_flow", "flow_rare_dst_ratio", "flow_unseen_dst_ratio"],
}
NO_LOG = {"auth_fail_ratio", "auth_net_logon_ratio", "auth_logon_type_entropy",
          "flow_rare_dst_ratio", "flow_unseen_dst_ratio"}
DEFAULT_PARAMS = {"n_estimators": 200, "max_samples": 1024}
EVAL_SPLITS = ("val", "test", "test2")


def feature_columns(sources, features=None):
    """Default: every feature of the given sources plus their has_* flags.
    With `features` (a list of feature names) only those features are used, plus the has_* flag of
    every source that one of them belongs to."""
    if features is not None:
        known = {c for cols in SOURCES.values() for c in cols}
        bad = [c for c in features if c not in known]
        assert not bad, f"unknown features: {bad}"
        srcs = [s for s, cols in SOURCES.items() if any(c in cols for c in features)]
        return list(features) + [f"has_{s}" for s in srcs]
    cols = [c for s in sources for c in SOURCES[s]]
    return cols + [f"has_{s}" for s in sources]


def transform(df, cols):
    """log1p on counts and byte totals; ratios, entropy and has_* flags are left as they are."""
    X = df[cols].astype(float).copy()
    for c in cols:
        if not c.startswith("has_") and c not in NO_LOG:
            X[c] = np.log1p(X[c])
    return X


@dataclass
class Bundle:
    cols: list
    scaler: StandardScaler
    model: IsolationForest
    train_scores: np.ndarray   # sorted raw anomaly scores of the training rows
    ceiling: float = None      # shared top of the scale when several account types are scored together

    def calibrate(self, raw):
        """Comparable across account types: -log10 of the share of training hours scoring at least this
        high. On its own a bundle saturates at log10(n+1), above every training score, and raw order breaks
        ties beyond it. With a shared `ceiling` every account type stops at the same value (the type with
        fewer training hours sets it), so no type can outrank another only because it had more training
        hours; beyond the ceiling, ties are broken by how far the raw score passes the ceiling point,
        relative to the bundle's own range of training scores."""
        raw = np.asarray(raw, dtype=float)
        n = len(self.train_scores)
        exceed = 1.0 - np.searchsorted(self.train_scores, raw, side="left") / n
        base = -np.log10(np.maximum(exceed, 1.0 / (n + 1)))
        if self.ceiling is None:
            top = self.train_scores[-1]
            return base + 1e-3 * np.maximum(raw - top, 0.0)
        k = min(n - 1, max(0, int(np.ceil(n * (1.0 - 10.0 ** -self.ceiling)))))
        point = self.train_scores[k]                     # first training score at the ceiling
        spread = max(float(np.ptp(self.train_scores)), 1e-12)
        past = np.where(base >= self.ceiling, np.maximum(raw - point, 0.0) / spread, 0.0)
        return np.minimum(base, self.ceiling) + 1e-3 * past

    def score(self, df):
        Z = self.scaler.transform(transform(df, self.cols))
        raw = -self.model.score_samples(Z)          # higher = more anomalous
        return self.calibrate(raw), raw, Z


def fit_bundle(train, cols, params, seed):
    sc = StandardScaler().fit(transform(train, cols))
    Z = sc.transform(transform(train, cols))
    m = IsolationForest(n_estimators=params["n_estimators"], max_samples=min(params["max_samples"], len(Z)),
                        contamination="auto", random_state=seed, n_jobs=-1).fit(Z)
    s = -m.score_samples(Z)
    return Bundle(cols, sc, m, np.sort(s))


def run_experiment(df, sources=("auth", "proc", "dns", "flow"), mode="separate", purge=True,
                   params=None, seed=42, min_train_rows=200, features=None, train_users=None):
    """mode: 'separate' (one model per account type) or 'combined' (one model for all).
    purge: train only on hours that do not match a red-team record (train_ok).
    train_users: if given, only these users' training hours are used (e.g. the randomly sampled users, so that
    the red team file does not decide who the model learns from)."""
    params = {**DEFAULT_PARAMS, **(params or {})}
    cols = feature_columns(sources, features)
    d = df[df["account_type"].isin(["human", "machine"])]
    train = d[d["train_ok"] == 1] if purge else d[d["split"] == "train"]
    if train_users is not None:
        train = train[train["user"].isin(set(train_users))]
    groups = {"all": d} if mode == "combined" else {t: d[d.account_type == t] for t in ("human", "machine")}
    bundles, evals, parts = {}, {}, []
    for name, g in groups.items():
        tr = train if mode == "combined" else train[train.account_type == name]
        ev = g[g["split"].isin(EVAL_SPLITS)]
        if len(tr) < min_train_rows or ev.empty:
            continue
        bundles[name] = fit_bundle(tr, cols, params, seed)
        evals[name] = ev
    if len(bundles) > 1:                                # one shared top of the scale for all account types
        ceiling = min(np.log10(len(b.train_scores) + 1) for b in bundles.values())
        for b in bundles.values():
            b.ceiling = ceiling
    for name, ev in evals.items():
        z, raw, _ = bundles[name].score(ev)
        parts.append(ev[["user", "window", "day", "split", "account_type", "label_relaxed", "label_strict"]]
                     .assign(score=z, raw=raw))
    scored = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()
    return scored, bundles


def explain(rows: pd.DataFrame, df: pd.DataFrame, bundles, mode="separate", top=3):
    """Text of the features that deviate most from training behaviour, for each row."""
    out = []
    full = df.set_index(["user", "window"])
    for _, r in rows.iterrows():
        b = bundles["all" if mode == "combined" else r["account_type"]]
        row = full.loc[[(r["user"], r["window"])]]
        z = b.scaler.transform(transform(row, b.cols))[0]
        idx = np.argsort(-np.abs(z))[:top]
        out.append("; ".join(f"{b.cols[i]}={row.iloc[0][b.cols[i]]:.4g} ({z[i]:+.1f} sd)" for i in idx))
    return out
