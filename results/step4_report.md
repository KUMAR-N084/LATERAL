# Step 4: rule baseline, TPR at 1% FPR and linking of flagged hours

Seeds: 5 (42 to 46). The seed changes the forest for the model and the tie-break for the rule; the user sample is fixed.

## A. Rule baseline against the Isolation Forest (mean ± standard deviation over seeds)

| method | split | roc_auc | pr_auc | tpr@1%fpr | recall@100/day | recall@1000/day | alerts_per_hit@1000/day | w_roc_auc | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Isolation Forest (4 sources) | test | 0.7185 ± 0.0312 | 0.0100 ± 0.0016 | 0.2195 ± 0.0170 | 0.0978 ± 0.0242 | 0.3170 ± 0.0184 | 93.7206 ± 5.6499 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 0.0062 ± 0.0006 | 163.1204 ± 16.3736 |
| Isolation Forest (4 sources) | val | 0.7317 ± 0.0230 | 0.0118 ± 0.0024 | 0.2543 ± 0.0270 | 0.0914 ± 0.0141 | 0.3284 ± 0.0187 | 150.7725 ± 8.6961 | 0.6858 ± 0.0579 | 0.2000 ± 0.0320 | 0.0041 ± 0.0006 | 250.7389 ± 39.5017 |
| Rule: new destination hosts | test | 0.8200 ± 0.0156 | 0.0218 ± 0.0003 | 0.2741 ± 0.0052 | 0.1363 ± 0.0041 | 0.4030 ± 0.0099 | 73.5653 ± 1.8193 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 0.0062 ± 0.0001 | 161.7891 ± 3.7338 |
| Rule: new destination hosts | val | 0.8649 ± 0.0229 | 0.0325 ± 0.0006 | 0.4691 ± 0.0195 | 0.3086 ± 0.0000 | 0.6148 ± 0.0268 | 80.4451 ± 3.5561 | 0.8665 ± 0.0230 | 0.3951 ± 0.0123 | 0.0081 ± 0.0003 | 124.2195 ± 3.9179 |

## B. Linking at a gap of 6 hours (seed 42)

| method | split | budget_per_day | alerts | incidents | reduction | attack_incidents | attacked_users_caught | alerts_per_hit | incidents_per_attack_incident |
|---|---|---|---|---|---|---|---|---|---|
| Isolation Forest (4 sources) | val | 100 | 400 | 147 | 0.633 | 6 | 0.14 | 57.143 | 24.5 |
| Isolation Forest (4 sources) | val | 1000 | 4000 | 1033 | 0.742 | 15 | 0.349 | 142.857 | 68.867 |
| Isolation Forest (4 sources) | test | 100 | 400 | 208 | 0.48 | 14 | 0.188 | 22.222 | 14.857 |
| Isolation Forest (4 sources) | test | 1000 | 4000 | 1518 | 0.62 | 25 | 0.359 | 93.023 | 60.72 |
| Rule: new destination hosts | val | 100 | 400 | 112 | 0.72 | 18 | 0.372 | 16.0 | 6.222 |
| Rule: new destination hosts | val | 1000 | 4000 | 1406 | 0.649 | 31 | 0.674 | 78.431 | 45.355 |
| Rule: new destination hosts | test | 100 | 400 | 94 | 0.765 | 12 | 0.172 | 22.222 | 7.833 |
| Rule: new destination hosts | test | 1000 | 4000 | 2005 | 0.499 | 33 | 0.438 | 72.727 | 60.758 |

## C. Effect of the gap size (test, 1000 alerts per day)

| method | gap_hours | alerts | incidents | reduction | attack_incidents |
|---|---|---|---|---|---|
| Isolation Forest (4 sources) | 3 | 4000 | 1782 | 0.554 | 26 |
| Isolation Forest (4 sources) | 6 | 4000 | 1518 | 0.62 | 25 |
| Isolation Forest (4 sources) | 12 | 4000 | 1395 | 0.651 | 25 |
| Rule: new destination hosts | 3 | 4000 | 2219 | 0.445 | 36 |
| Rule: new destination hosts | 6 | 4000 | 2005 | 0.499 | 33 |
| Rule: new destination hosts | 12 | 4000 | 1840 | 0.54 | 33 |

## Notes
- The rule uses destination hosts the user had never logged in to before. It is not the stricter source-and-destination pair rule.
- Population-scaled columns (w_) use the same weights as step 3b.
- Linking joins one user's flagged hours by time only. It does not follow a user across hosts.
- Seeds do not change the user sample, so the spreads understate the real uncertainty.
