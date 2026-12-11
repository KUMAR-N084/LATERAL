"""Linking of flagged hours.

Flagged user-hours of the same user are merged into one incident when the gap between two
consecutive flagged hours is at most `gap` hours. An analyst then reviews incidents, not hours.

Limit: this links by user and time only. It does not follow a user across hosts, which needs
the raw data and is a separate extension.
"""
import pandas as pd

from .metrics import per_day_topk


def build_incidents(alerts: pd.DataFrame, gap: int = 6, label: str = "label_relaxed"):
    a = alerts.sort_values(["user", "window"])
    new = (a["user"] != a["user"].shift()) | ((a["window"] - a["window"].shift()) > gap)
    a = a.assign(incident=new.cumsum())
    inc = a.groupby("incident").agg(
        user=("user", "first"), start=("window", "min"), end=("window", "max"),
        alerts=("window", "size"), attack_hours=(label, "sum"))
    inc["has_attack"] = inc["attack_hours"] > 0
    return a, inc


def link_summary(d: pd.DataFrame, k: int, gap: int = 6, label: str = "label_relaxed") -> dict:
    alerts = per_day_topk(d, k)
    _, inc = build_incidents(alerts, gap, label)
    tp = int(alerts[label].sum())
    n_att = int(inc["has_attack"].sum())
    attacked = d.loc[d[label] == 1, "user"].nunique()
    caught = alerts.loc[alerts[label] == 1, "user"].nunique()
    return {
        "budget_per_day": k, "gap_hours": gap,
        "alerts": len(alerts), "incidents": len(inc),
        "reduction": 1 - len(inc) / len(alerts) if len(alerts) else 0.0,
        "attack_incidents": n_att,
        "attacked_users_caught": caught / attacked if attacked else 0.0,
        "alerts_per_hit": len(alerts) / tp if tp else float("inf"),
        "incidents_per_attack_incident": len(inc) / n_att if n_att else float("inf"),
    }
