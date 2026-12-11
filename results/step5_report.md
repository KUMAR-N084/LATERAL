# Step 5: blending the forest score with the new-host rule

Both scores are ranked inside each split and blended: (1 - a) * forest + a * rule. The weight a is chosen per seed on the validation split only. Test is used once at that weight.

## A. Validation, by weight (mean ± standard deviation over 5 seeds)

| alpha | w_recall@1000/day | w_roc_auc | recall@1000/day |
|---|---|---|---|
| 0.0 | 0.2000 ± 0.0320 | 0.6858 ± 0.0579 | 0.3284 ± 0.0187 |
| 0.25 | 0.3259 ± 0.0187 | 0.7427 ± 0.0439 | 0.4568 ± 0.0338 |
| 0.5 | 0.3432 ± 0.0103 | 0.8072 ± 0.0307 | 0.5185 ± 0.0579 |
| 0.75 | 0.3383 ± 0.0396 | 0.8490 ± 0.0243 | 0.5556 ± 0.0370 |
| 1.0 | 0.3951 ± 0.0123 | 0.8665 ± 0.0230 | 0.6148 ± 0.0268 |

## B. Weight chosen on validation, per seed

| seed | chosen_alpha |
|---|---|
| 42.0 | 1.0 |
| 43.0 | 0.75 |
| 44.0 | 1.0 |
| 45.0 | 1.0 |
| 46.0 | 1.0 |

## C. Test results (mean ± standard deviation over 5 seeds)

| method | roc_auc | tpr@1%fpr | recall@1000/day | w_roc_auc | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|
| Blend at the weight chosen on validation | 0.8201 ± 0.0154 | 0.2711 ± 0.0041 | 0.4193 ± 0.0317 | 0.8241 ± 0.0187 | 0.1896 ± 0.0144 | 0.0064 ± 0.0005 | 156.0600 ± 10.8889 |
| Isolation Forest alone (a=0) | 0.7185 ± 0.0312 | 0.2195 ± 0.0170 | 0.3170 ± 0.0184 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 0.0062 ± 0.0006 | 163.1278 ± 16.3650 |
| New-host rule alone (a=1) | 0.8200 ± 0.0156 | 0.2741 ± 0.0052 | 0.4030 ± 0.0099 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 0.0062 ± 0.0001 | 161.7891 ± 3.7338 |

## Notes
- Validation has only 81 attack hours, so the choice of weight is noisy.
- The rule counts new destination hosts. It is not the source-and-destination pair rule.
- Seeds change the forest and the tie-break, not the user sample, so the spreads understate the real uncertainty.
