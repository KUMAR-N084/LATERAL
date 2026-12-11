"""Evaluation metrics for rare-attack detection (rows = user-hours, 'score' higher = more anomalous)."""
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score


def per_day_topk(d: pd.DataFrame, k: int) -> pd.DataFrame:
    """Alert budget: the k highest-scoring user-hours of each day."""
    return d.sort_values("score", ascending=False).groupby("day", sort=False).head(k)


def evaluate_split(d: pd.DataFrame, label="label_relaxed", budgets=(100, 1000)):
    y = d[label].to_numpy()
    P = int(y.sum())
    if P == 0 or P == len(y):
        return None
    out = {"rows": len(d), "positives": P, "prevalence": P / len(d),
           "roc_auc": roc_auc_score(y, d["score"]), "pr_auc": average_precision_score(y, d["score"])}
    attacked = d.loc[y == 1, "user"].nunique()
    for k in budgets:
        a = per_day_topk(d, k)
        tp = int(a[label].sum())
        out[f"recall@{k}/day"] = tp / P
        out[f"precision@{k}/day"] = tp / len(a)
        out[f"users_caught@{k}/day"] = a.loc[a[label] == 1, "user"].nunique() / attacked
        out[f"alerts_per_hit@{k}/day"] = len(a) / tp if tp else float("inf")
    k = budgets[0]
    p, r = out[f"precision@{k}/day"], out[f"recall@{k}/day"]
    out[f"f1@{k}/day"] = 2 * p * r / (p + r) if p + r else 0.0
    return out


def bootstrap_ci(d: pd.DataFrame, label="label_relaxed", n=100, seed=0):
    """95% interval for ROC-AUC and PR-AUC, resampling attack and normal rows separately."""
    y, s = d[label].to_numpy(), d["score"].to_numpy()
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    if len(pos) < 5:
        return None
    rng = np.random.default_rng(seed)
    roc, pr = [], []
    for _ in range(n):
        idx = np.concatenate([rng.choice(pos, len(pos)), rng.choice(neg, len(neg))])
        roc.append(roc_auc_score(y[idx], s[idx]))
        pr.append(average_precision_score(y[idx], s[idx]))
    q = lambda v: (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5)))
    return {"roc_auc_ci": q(roc), "pr_auc_ci": q(pr)}


def population_weights(rows: pd.DataFrame, sample: pd.DataFrame, meta: dict) -> pd.Series:
    """Weight of each row when the benign users are scaled up to the whole census population.
    Each randomly sampled benign user stands for pool/sampled users; red-team users were all included (weight 1)."""
    s = sample.set_index("user")
    rnd = s[s["origin"] == "random"]
    w_h = meta["human_pool"] / max(int((rnd.account_type == "human").sum()), 1)
    w_m = meta["machine_pool"] / max(int((rnd.account_type == "machine").sum()), 1)
    origin = rows["user"].map(s["origin"])
    w = pd.Series(1.0, index=rows.index)
    w[(origin == "random") & (rows["account_type"] == "human")] = w_h
    w[(origin == "random") & (rows["account_type"] == "machine")] = w_m
    return w


def evaluate_split_weighted(d: pd.DataFrame, w, label="label_relaxed", budgets=(100, 1000)):
    """Same metrics as evaluate_split, but benign rows are weighted to the full population.
    A budget of K alerts per day then means K population-sized alerts (cumulative weight <= K)."""
    y = d[label].to_numpy()
    w = np.asarray(w, dtype=float)
    if y.sum() == 0 or y.sum() == len(y):
        return None
    P = w[y == 1].sum()
    out = {"w_rows": w.sum(), "w_prevalence": P / w.sum(),
           "w_roc_auc": roc_auc_score(y, d["score"], sample_weight=w),
           "w_pr_auc": average_precision_score(y, d["score"], sample_weight=w)}
    dd = d.assign(_w=w).sort_values("score", ascending=False)
    dd["_cw"] = dd.groupby("day")["_w"].cumsum()
    for k in budgets:
        a = dd[dd["_cw"] <= k]
        tp, n = a.loc[a[label] == 1, "_w"].sum(), a["_w"].sum()
        out[f"w_recall@{k}/day"] = tp / P
        out[f"w_precision@{k}/day"] = tp / n if n else 0.0
        out[f"w_alerts_per_hit@{k}/day"] = n / tp if tp else float("inf")
    return out
