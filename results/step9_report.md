# Step 9: per-user behaviour profiles

Variant: minimum spread of one unit per feature (post-hoc fix of the first version, see notes).

Profiles are built from the training days only (users with fewer than 10 training hours borrow the profile of their account type). A later hour is scored by how many robust spreads it lies above the user's own median. The scoring variant is chosen on validation by w_recall@1000/day; test is read once. Seeds 42 to 46 (they change the forest and all tie-breaks).

## A. Validation: choice of the scoring variant (mean over seeds)

| features | aggregate | w_recall@1000/day | roc_auc | w_roc_auc |
|---|---|---|---|---|
| all 26 features | max | 0.0123 | 0.827 | 0.8488 |
| all 26 features | top3 | 0.0 | 0.8563 | 0.8789 |
| logins + processes | max | 0.0123 | 0.824 | 0.8471 |
| logins + processes | top3 | 0.037 | 0.8554 | 0.8797 |

Chosen: logins + processes, top3

## B. Forest, rule and behaviour profile (mean ± standard deviation over seeds)

| method | split | roc_auc | pr_auc | tpr@1%fpr | recall@100/day | recall@1000/day | alerts_per_hit@1000/day | w_roc_auc | w_recall@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|---|---|
| Behaviour profile | test | 0.7830 ± 0.0003 | 0.0028 ± 0.0000 | 0.0519 ± 0.0000 | 0.0222 ± 0.0000 | 0.1259 ± 0.0000 | 235.2941 ± 0.0000 | 0.8090 ± 0.0002 | 0.0296 ± 0.0000 | 992.4560 ± 0.0000 |
| Behaviour profile | val | 0.8554 ± 0.0000 | 0.0035 ± 0.0000 | 0.0988 ± 0.0000 | 0.0123 ± 0.0000 | 0.1728 ± 0.0000 | 285.7143 ± 0.0000 | 0.8797 ± 0.0000 | 0.0370 ± 0.0000 | 1329.3383 ± 0.0000 |
| Isolation Forest | test | 0.7185 ± 0.0312 | 0.0100 ± 0.0016 | 0.2195 ± 0.0170 | 0.0963 ± 0.0216 | 0.3170 ± 0.0184 | 93.7206 ± 5.6499 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 163.1278 ± 16.3650 |
| Isolation Forest | val | 0.7317 ± 0.0230 | 0.0118 ± 0.0024 | 0.2543 ± 0.0270 | 0.0914 ± 0.0141 | 0.3284 ± 0.0187 | 150.7725 ± 8.6961 | 0.6858 ± 0.0579 | 0.2000 ± 0.0320 | 250.7389 ± 39.5017 |
| New-host rule | test | 0.8200 ± 0.0156 | 0.0218 ± 0.0003 | 0.2741 ± 0.0052 | 0.1363 ± 0.0041 | 0.4030 ± 0.0099 | 73.5653 ± 1.8193 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 161.7891 ± 3.7338 |
| New-host rule | val | 0.8649 ± 0.0229 | 0.0325 ± 0.0006 | 0.4691 ± 0.0195 | 0.3086 ± 0.0000 | 0.6148 ± 0.0268 | 80.4451 ± 3.5561 | 0.8665 ± 0.0230 | 0.3951 ± 0.0123 | 124.2195 ± 3.9179 |

## C. Paired user-level bootstrap on the test split (seed 42, 300 resamples; positive = profile higher)

| comparison | ROC-AUC diff | 95% CI | TPR@1%FPR diff | 95% CI  |
|---|---|---|---|---|
| profile - forest | 0.028 | -0.030 to 0.105 | -0.176 | -0.284 to -0.077 |
| profile - rule | -0.062 | -0.120 to -0.005 | -0.224 | -0.350 to -0.125 |

## D. Profile cards: highest-scoring hours on the test split

| user | day | hour | attack | training hours | usual hours | logins (usual, now) | reasons |
|---|---|---|---|---|---|---|---|
| C5065$ | 14 | 6 | 0 | 192 | 0, 1, 2 | 41, 82 | proc_start_cnt +9.4; proc_new_cnt +9.4; proc_rare_cnt +9.3 |
| U5828 | 15 | 10 | 0 | 95 | 13, 14, 15 | 29, 304 | proc_start_cnt +9.3; proc_new_cnt +8.9; proc_rare_cnt +8.9 |
| C1374$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 54, 153 | proc_new_cnt +10.1; proc_rare_cnt +10.1; proc_start_cnt +5.8 |
| C1275$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 37, 137 | proc_new_cnt +10.1; proc_rare_cnt +10.1; proc_start_cnt +5.9 |
| U679 | 12 | 12 | 0 | 192 | 0, 1, 2 | 52, 333 | proc_new_cnt +9.0; proc_rare_cnt +8.9; proc_start_cnt +8.0 |
| C239$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 33, 149 | proc_new_cnt +10.0; proc_rare_cnt +10.0; proc_start_cnt +5.8 |
| C1260$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 37, 158 | proc_new_cnt +10.0; proc_rare_cnt +10.0; proc_start_cnt +5.8 |
| C1190$ | 14 | 5 | 0 | 192 | 0, 1, 2 | 38, 169 | proc_new_cnt +10.0; proc_rare_cnt +10.0; proc_start_cnt +5.8 |

## Notes
- The first version had no minimum spread. Features that are zero in every training hour by construction (destinations and programs new to the user) then got a spread of zero, and any later value looked infinitely unusual. The minimum spread was added after the first test results had been seen, so the corrected run is a post-hoc fix, not a pre-planned result. Run with --no-min-unit to reproduce the first version.
- Only upward deviations count; an hour that is unusually quiet for its user is not flagged.
- The profile of each user is written to user_profiles.csv (medians shown as counts per hour).
