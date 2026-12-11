"""Per-user behaviour profiles and a profile-based anomaly score.

Each user's normal behaviour is summarised from the training days only: for every feature the median
and a robust spread (scaled median absolute deviation), plus the hours of the day the user is usually
active. A later hour is scored by how many robust spreads it lies above that user's own median.
Users with too few training hours borrow the profile of their account type.

min_unit: the robust spread is never smaller than one unit of the feature: one extra event for counts
(log1p(1) on the log scale) and 0.1 for ratios and entropy. Without it, features that are zero in every
training hour by construction (for example destinations new to the user) get a spread of zero and any
later value looks infinitely unusual.
"""
import numpy as np
import pandas as pd

from ..model.experiment import NO_LOG, transform

MAD_SCALE = 1.4826


def _robust(g: pd.DataFrame):
    med = g.median()
    mad = (g - med).abs().median() * MAD_SCALE
    return med, mad


def build_profiles(df: pd.DataFrame, cols, min_hours: int = 10, min_unit: bool = True):
    """Return (user_profiles, type_profiles, activity).

    user_profiles: index user, columns '<feature>_med' and '<feature>_scale', plus n_train_hours, account_type.
    activity: per user, share of training hours in each hour of the day (24 columns).
    """
    tr = df[(df["split"] == "train") & (df["train_ok"] == 1)]
    X = transform(tr, cols)
    X["user"], X["account_type"] = tr["user"].to_numpy(), tr["account_type"].to_numpy()
    types = {}
    for t, g in X.groupby("account_type"):
        med, mad = _robust(g[cols])
        floor = np.maximum(0.5 * mad, 0.1 * g[cols].std().fillna(0)).clip(lower=1e-3)
        if min_unit:
            unit = pd.Series({c: (0.1 if c in NO_LOG else float(np.log1p(1))) for c in cols})
            floor = np.maximum(floor, unit)
        types[t] = (med, mad, floor)
    rows = []
    for (u, t), g in X.groupby(["user", "account_type"]):
        tmed, tmad, floor = types[t]
        if len(g) >= min_hours:
            med, mad = _robust(g[cols])
        else:
            med, mad = tmed, tmad
        scale = np.maximum(mad, floor)
        rows.append({"user": u, "account_type": t, "n_train_hours": len(g),
                     **{f"{c}_med": med[c] for c in cols}, **{f"{c}_scale": scale[c] for c in cols}})
    prof = pd.DataFrame(rows).set_index("user")
    type_prof = pd.DataFrame({t: {**{f"{c}_med": v[0][c] for c in cols},
                                  **{f"{c}_scale": max(v[1][c], v[2][c]) for c in cols}} for t, v in types.items()}).T
    act = (tr.groupby(["user", "hod"]).size().unstack(fill_value=0)
           .reindex(columns=range(24), fill_value=0))
    act = act.div(act.sum(axis=1), axis=0)
    return prof, type_prof, act


def deviations(rows: pd.DataFrame, cols, prof: pd.DataFrame, type_prof: pd.DataFrame) -> pd.DataFrame:
    """Robust z of every feature against the row's own user profile (upward deviations only)."""
    X = transform(rows, cols)
    have = rows["user"].isin(prof.index).to_numpy()
    med = np.empty((len(rows), len(cols))); sc = np.empty_like(med)
    if have.any():
        p = prof.loc[rows.loc[have, "user"]]
        med[have] = p[[f"{c}_med" for c in cols]].to_numpy(dtype=float)
        sc[have] = p[[f"{c}_scale" for c in cols]].to_numpy(dtype=float)
    if (~have).any():
        tp = type_prof.reindex(rows.loc[~have, "account_type"].where(lambda s: s.isin(type_prof.index), "human"))
        med[~have] = tp[[f"{c}_med" for c in cols]].to_numpy(dtype=float)
        sc[~have] = tp[[f"{c}_scale" for c in cols]].to_numpy(dtype=float)
    z = (X.to_numpy(dtype=float) - med) / sc
    return pd.DataFrame(np.clip(z, 0, None), index=rows.index, columns=cols)


def profile_score(z: pd.DataFrame, how: str = "max") -> np.ndarray:
    a = z.to_numpy()
    if how == "max":
        return a.max(axis=1)
    if how == "top3":
        return np.sort(a, axis=1)[:, -3:].mean(axis=1)
    raise ValueError(how)


def explain(z_row: pd.Series, top: int = 3) -> str:
    s = z_row.sort_values(ascending=False).head(top)
    return "; ".join(f"{k} +{v:.1f}" for k, v in s.items() if v > 0) or "no upward deviation"
