"""Rule baseline with no model: a user-hour is more suspicious the more destination hosts the
user had never logged in to before (feature auth_new_dst_hosts).

Many hours share the same count (mostly zero), so ties are broken with tiny random noise.
The noise is seeded, and results are averaged over several seeds so no single tie-break is favoured.
This is a destination-host rule. It is not the stricter source-and-destination pair rule.
"""
import numpy as np
import pandas as pd


def rule_scores(d: pd.DataFrame, seed: int = 0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    base = d["auth_new_dst_hosts"].fillna(0).to_numpy(dtype=float)
    return d.assign(score=base + rng.random(len(d)) * 1e-6)
