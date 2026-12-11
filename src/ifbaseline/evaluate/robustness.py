"""Repeat every experiment over several random seeds and also report population-weighted metrics."""
import numpy as np
import pandas as pd
from .metrics import evaluate_split, evaluate_split_weighted, population_weights
from ..model.experiment import run_experiment, EVAL_SPLITS

EXPERIMENTS = {
    "MAIN: all 4 sources, separate human/machine models": {},
    "auth only": dict(sources=("auth",)),
    "auth + proc": dict(sources=("auth", "proc")),
    "auth + proc + flow": dict(sources=("auth", "proc", "flow")),
    "auth + proc + dns": dict(sources=("auth", "proc", "dns")),
    "all sources, ONE combined model": dict(mode="combined"),
    "all sources, training NOT purged of attack hours": dict(purge=False),
}


def run_robustness(df, sample, meta, seeds, params, experiments=None, log=print):
    rows = []
    for name, kw in (experiments or EXPERIMENTS).items():
        for seed in seeds:
            log(f"{name} | seed {seed}")
            sc, _ = run_experiment(df, params=params, seed=seed, **kw)
            w = population_weights(sc, sample, meta)
            for sp in EVAL_SPLITS:
                d = sc[sc["split"] == sp]
                if d.empty:
                    continue
                m = evaluate_split(d)
                mw = evaluate_split_weighted(d, w.loc[d.index])
                if m and mw:
                    rows.append({"experiment": name, "split": sp, "seed": seed, **m, **mw})
    return pd.DataFrame(rows)


def summarise(res: pd.DataFrame, cols):
    """mean +/- standard deviation over seeds, as text."""
    g = res.groupby(["experiment", "split"], sort=False)
    out = g.size().reset_index(name="seeds")
    for c in cols:
        mean, sd = g[c].mean().to_numpy(), g[c].std(ddof=1).fillna(0.0).to_numpy()
        out[c] = ["no hits (in at least one seed)" if np.isinf(a) else
                  (f"{a:.4f} ± {b:.4f}" if abs(a) < 0.1 else f"{a:.3f} ± {b:.3f}") for a, b in zip(mean, sd)]
    return out
