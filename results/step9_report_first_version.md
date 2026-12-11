# Step 9: per-user behaviour profiles

Profiles are built from the training days only (users with fewer than 10 training hours borrow the profile of their account type). A later hour is scored by how many robust spreads it lies above the user's own median. The scoring variant is chosen on validation by w_recall@1000/day; test is read once. Seeds 42 to 46 (they change the forest and all tie-breaks).

## A. Validation: choice of the scoring variant (mean over seeds)

| features | aggregate | w_recall@1000/day | roc_auc | w_roc_auc |
|---|---|---|---|---|
| all 26 features | max | 0.0247 | 0.8909 | 0.897 |
| all 26 features | top3 | 0.1235 | 0.8972 | 0.9039 |
| logins + processes | max | 0.0247 | 0.921 | 0.9278 |
| logins + processes | top3 | 0.1235 | 0.928 | 0.9348 |

Chosen: all 26 features, top3

## B. Forest, rule and behaviour profile (mean ± standard deviation over seeds)

| method | split | roc_auc | pr_auc | tpr@1%fpr | recall@100/day | recall@1000/day | alerts_per_hit@1000/day | w_roc_auc | w_recall@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|---|---|
| Behaviour profile | test | 0.8505 ± 0.0000 | 0.0070 ± 0.0000 | 0.1333 ± 0.0000 | 0.0593 ± 0.0000 | 0.3111 ± 0.0000 | 95.2381 ± 0.0000 | 0.8583 ± 0.0000 | 0.0741 ± 0.0000 | 395.4689 ± 0.0000 |
| Behaviour profile | val | 0.8972 ± 0.0000 | 0.0133 ± 0.0000 | 0.2840 ± 0.0000 | 0.0741 ± 0.0000 | 0.5062 ± 0.0000 | 97.5610 ± 0.0000 | 0.9039 ± 0.0000 | 0.1235 ± 0.0000 | 398.9143 ± 0.0000 |
| Isolation Forest | test | 0.7185 ± 0.0312 | 0.0100 ± 0.0016 | 0.2195 ± 0.0170 | 0.0963 ± 0.0216 | 0.3170 ± 0.0184 | 93.7206 ± 5.6499 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 163.1278 ± 16.3650 |
| Isolation Forest | val | 0.7317 ± 0.0230 | 0.0118 ± 0.0024 | 0.2543 ± 0.0270 | 0.0914 ± 0.0141 | 0.3284 ± 0.0187 | 150.7725 ± 8.6961 | 0.6858 ± 0.0579 | 0.2000 ± 0.0320 | 250.7389 ± 39.5017 |
| New-host rule | test | 0.8200 ± 0.0156 | 0.0218 ± 0.0003 | 0.2741 ± 0.0052 | 0.1363 ± 0.0041 | 0.4030 ± 0.0099 | 73.5653 ± 1.8193 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 161.7891 ± 3.7338 |
| New-host rule | val | 0.8649 ± 0.0229 | 0.0325 ± 0.0006 | 0.4691 ± 0.0195 | 0.3086 ± 0.0000 | 0.6148 ± 0.0268 | 80.4451 ± 3.5561 | 0.8665 ± 0.0230 | 0.3951 ± 0.0123 | 124.2195 ± 3.9179 |

## C. Paired user-level bootstrap on the test split (seed 42, 300 resamples; positive = profile higher)

| comparison | ROC-AUC diff | 95% CI | TPR@1%FPR diff | 95% CI  |
|---|---|---|---|---|
| profile - forest | 0.096 | 0.038 to 0.177 | -0.088 | -0.191 to 0.007 |
| profile - rule | 0.006 | -0.044 to 0.058 | -0.137 | -0.242 to -0.048 |

## D. Profile cards: highest-scoring hours on the test split

| user | day | hour | attack | training hours | usual hours | logins (usual, now) | reasons |
|---|---|---|---|---|---|---|---|
| C1260$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 37, 158 | proc_new_cnt +6929.5; auth_new_dst_hosts +1098.6; proc_rare_cnt +77.1 |
| C15804$ | 14 | 5 | 0 | 13 | 15, 16, 20 | 49, 160 | proc_new_cnt +6928.5; auth_new_dst_hosts +693.1; proc_rare_cnt +77.0 |
| U5828 | 15 | 10 | 0 | 95 | 13, 14, 15 | 29, 304 | proc_new_cnt +6192.4; auth_new_dst_hosts +1386.3; proc_rare_cnt +104.5 |
| C534$ | 15 | 2 | 0 | 192 | 0, 1, 2 | 65, 137 | proc_new_cnt +6855.4; auth_new_dst_hosts +693.1; proc_rare_cnt +76.1 |
| C1788$ | 15 | 2 | 0 | 192 | 0, 1, 2 | 69, 158 | proc_new_cnt +6794.6; auth_new_dst_hosts +693.1; proc_rare_cnt +75.2 |
| C1513$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 52, 74 | proc_new_cnt +6559.6; auth_new_dst_hosts +693.1; proc_rare_cnt +73.1 |
| U5900 | 15 | 15 | 0 | 132 | 2, 8, 13 | 16, 136 | proc_new_cnt +5786.9; auth_new_dst_hosts +1386.3; proc_rare_cnt +97.5 |
| C151$ | 14 | 7 | 0 | 192 | 0, 1, 2 | 36, 16 | proc_new_cnt +6656.7; flow_rare_dst_ratio +285.7; flow_unseen_dst_ratio +285.7 |

## Notes
- Only upward deviations count; an hour that is unusually quiet for its user is not flagged.
- The profile of each user is written to user_profiles.csv (medians shown as counts per hour).
