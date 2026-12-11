# Step 7: Isolation Forest on the features with signal

Features are ranked by validation ROC-AUC. k is chosen on validation only. Test is read once, for the chosen k, for all 26 features and for the rule.

Seeds: 42 to 46. Mean ± standard deviation over seeds.

## A. Validation, by number of features

| k | roc_auc | w_recall@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|
| 4 | 0.7989 ± 0.0049 | 0.0963 ± 0.0183 | 522.3665 ± 96.3164 |
| 6 | 0.6747 ± 0.0094 | 0.0494 ± 0.0000 | 994.3928 ± 3.1594 |
| 8 | 0.7070 ± 0.0074 | 0.0074 ± 0.0110 | inf ± nan |
| 10 | 0.7004 ± 0.0087 | 0.0099 ± 0.0103 | inf ± nan |
| 14 | 0.7435 ± 0.0066 | 0.0000 ± 0.0000 | inf ± nan |
| 18 | 0.7537 ± 0.0083 | 0.0000 ± 0.0000 | inf ± nan |
| 22 | 0.7681 ± 0.0066 | 0.1136 ± 0.0548 | 555.0090 ± 322.2474 |
| all | 0.7317 ± 0.0230 | 0.2000 ± 0.0320 | 250.7389 ± 39.5017 |

Chosen on validation by w_recall@1000/day: all 26 features

## B. Test, read once

| method | roc_auc | tpr@1%fpr | recall@1000/day | w_roc_auc | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|
| Forest, all 26 features (as in step 4) | 0.7185 ± 0.0312 | 0.2195 ± 0.0170 | 0.3170 ± 0.0184 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 0.0062 ± 0.0006 | 163.1278 ± 16.3650 |
| Rule: new destination hosts | 0.8200 ± 0.0156 | 0.2741 ± 0.0052 | 0.4030 ± 0.0099 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 0.0062 ± 0.0001 | 161.7891 ± 3.7338 |

## Notes
- Validation has 81 attack hours and most red team events are on day 8, so the choice of k is noisy.
- The all-features row uses the default model, so it matches the step 4 forest.
- The rule here ranks raw counts of new destination hosts, as in step 4.
- Seeds change the forest and the tie-break, not the user sample, so the spreads understate the real uncertainty.
