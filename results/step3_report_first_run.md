# Step 3 results: Isolation Forest baseline

Features: outputs\features.parquet  |  parameters: {'n_estimators': 200, 'max_samples': 1024}

Main model fixed before looking at results: all four sources, one model per account type, trained only on training-day hours that do not match a red-team record.

## Main result

| experiment | split | positives | roc_auc | pr_auc | recall@100/day | recall@1000/day | users_caught@1000/day | alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|
| MAIN: all 4 sources, separate human/machine models | val | 81 | 0.751 | 0.015 | 0.086 | 0.346 | 0.349 | 142.857 |
| MAIN: all 4 sources, separate human/machine models | test | 135 | 0.755 | 0.013 | 0.133 | 0.319 | 0.359 | 93.023 |

95% bootstrap intervals (resampling attack and normal hours separately):

- val: ROC-AUC 0.683 to 0.817, PR-AUC 0.006 to 0.034
- test: ROC-AUC 0.708 to 0.811, PR-AUC 0.008 to 0.024

A model with no skill has PR-AUC equal to the attack rate (the `prevalence` in metrics.csv); compare PR-AUC against that, not against 1.0.

## Human and machine accounts separately

| experiment | split | positives | roc_auc | pr_auc | recall@100/day | recall@1000/day | users_caught@1000/day | alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|
| MAIN, human accounts only | val | 81 | 0.755 | 0.015 | 0.086 | 0.358 | 0.372 | 137.931 |
| MAIN, human accounts only | test | 135 | 0.751 | 0.013 | 0.126 | 0.326 | 0.359 | 90.909 |

## Source ablation and design checks

| experiment | split | positives | roc_auc | pr_auc | recall@100/day | recall@1000/day | users_caught@1000/day | alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|
| auth only | val | 81 | 0.827 | 0.005 | 0.062 | 0.123 | 0.163 | 400.000 |
| auth only | test | 135 | 0.792 | 0.008 | 0.067 | 0.104 | 0.094 | 285.714 |
| auth + proc | val | 81 | 0.823 | 0.004 | 0.025 | 0.272 | 0.279 | 181.818 |
| auth + proc | test | 135 | 0.782 | 0.005 | 0.037 | 0.215 | 0.281 | 137.931 |
| auth + proc + flow | val | 81 | 0.711 | 0.004 | 0.037 | 0.296 | 0.372 | 166.667 |
| auth + proc + flow | test | 135 | 0.704 | 0.004 | 0.044 | 0.193 | 0.266 | 153.846 |
| auth + proc + dns | val | 81 | 0.803 | 0.009 | 0.074 | 0.272 | 0.302 | 181.818 |
| auth + proc + dns | test | 135 | 0.780 | 0.008 | 0.074 | 0.259 | 0.297 | 114.286 |
| all sources, ONE combined model | val | 81 | 0.774 | 0.008 | 0.062 | 0.346 | 0.349 | 142.857 |
| all sources, ONE combined model | test | 135 | 0.753 | 0.008 | 0.074 | 0.289 | 0.312 | 102.564 |
| all sources, training NOT purged of attack hours | val | 81 | 0.720 | 0.012 | 0.074 | 0.358 | 0.372 | 137.931 |
| all sources, training NOT purged of attack hours | test | 135 | 0.725 | 0.010 | 0.089 | 0.319 | 0.359 | 93.023 |

## Hyper-parameter search (validation split only)

| n_estimators | max_samples | val_pr_auc | val_roc_auc |
|---|---|---|---|
| 100.000 | 256.000 | 0.008 | 0.716 |
| 200.000 | 1024.000 | 0.015 | 0.751 |
| 200.000 | 4096.000 | 0.011 | 0.772 |
| 400.000 | 1024.000 | 0.014 | 0.737 |

## Reading these results
- recall@K/day: share of all attack hours found when an analyst reviews the K highest-scoring user-hours each day.
- users_caught: share of attacked users with at least one attack hour inside that daily budget.
- alerts_per_hit: alerts reviewed for each real attack hour found.
- Strict and relaxed labels are in metrics.csv (they were identical in the feature summary).
