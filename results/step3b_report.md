# Step 3b: robustness over seeds and population-weighted evaluation

Seeds: 5 (vary the model only; the user sample is fixed). Parameters: {'n_estimators': 200, 'max_samples': 1024}

Population: 7,774 benign human and 9,011 machine accounts active on day 0. Sample: 2,000 human and 500 machine plus all red-team users. Each sampled benign human therefore stands for about 3.9 users, each machine for about 18.0.

## A. Sample as evaluated before (mean � standard deviation over seeds)

| experiment | split | seeds | roc_auc | pr_auc | recall@100/day | recall@1000/day | users_caught@1000/day |
|---|---|---|---|---|---|---|---|
| MAIN: all 4 sources, separate human/machine models | val | 5 | 0.732 � 0.023 | 0.0118 � 0.0024 | 0.0914 � 0.0141 | 0.328 � 0.019 | 0.335 � 0.021 |
| MAIN: all 4 sources, separate human/machine models | test | 5 | 0.718 � 0.031 | 0.0100 � 0.0016 | 0.0978 � 0.0242 | 0.317 � 0.018 | 0.359 � 0.022 |
| auth only | val | 5 | 0.822 � 0.004 | 0.0039 � 0.0005 | 0.0346 � 0.0203 | 0.131 � 0.011 | 0.172 � 0.013 |
| auth only | test | 5 | 0.790 � 0.003 | 0.0055 � 0.0018 | 0.0563 � 0.0124 | 0.107 � 0.011 | 0.100 � 0.014 |
| auth + proc | val | 5 | 0.819 � 0.003 | 0.0037 � 0.0003 | 0.0222 � 0.0103 | 0.259 � 0.015 | 0.270 � 0.013 |
| auth + proc | test | 5 | 0.777 � 0.004 | 0.0043 � 0.0004 | 0.0341 � 0.0084 | 0.197 � 0.013 | 0.256 � 0.018 |
| auth + proc + flow | val | 5 | 0.733 � 0.022 | 0.0043 � 0.0003 | 0.0420 � 0.0068 | 0.309 � 0.017 | 0.372 � 0.037 |
| auth + proc + flow | test | 5 | 0.710 � 0.012 | 0.0050 � 0.0006 | 0.0563 � 0.0154 | 0.213 � 0.014 | 0.316 � 0.037 |
| auth + proc + dns | val | 5 | 0.807 � 0.005 | 0.0085 � 0.0007 | 0.0667 � 0.0068 | 0.279 � 0.011 | 0.302 � 0.000 |
| auth + proc + dns | test | 5 | 0.780 � 0.004 | 0.0081 � 0.0005 | 0.0785 � 0.0112 | 0.274 � 0.009 | 0.303 � 0.009 |
| all sources, ONE combined model | val | 5 | 0.763 � 0.013 | 0.0074 � 0.0010 | 0.0617 � 0.0151 | 0.326 � 0.017 | 0.335 � 0.013 |
| all sources, ONE combined model | test | 5 | 0.743 � 0.009 | 0.0075 � 0.0005 | 0.0800 � 0.0142 | 0.270 � 0.012 | 0.291 � 0.014 |
| all sources, training NOT purged of attack hours | val | 5 | 0.727 � 0.007 | 0.0107 � 0.0020 | 0.0889 � 0.0135 | 0.336 � 0.025 | 0.349 � 0.016 |
| all sources, training NOT purged of attack hours | test | 5 | 0.721 � 0.006 | 0.0088 � 0.0010 | 0.0844 � 0.0066 | 0.293 � 0.021 | 0.319 � 0.041 |

## B. Benign users scaled up to the population (budget of K alerts per day, population sized)

| experiment | split | seeds | w_prevalence | w_roc_auc | w_pr_auc | w_recall@100/day | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|---|
| MAIN: all 4 sources, separate human/machine models | val | 5 | 0.0001 � 0.0000 | 0.686 � 0.058 | 0.0034 � 0.0011 | 0.0296 � 0.0068 | 0.200 � 0.032 | 0.0041 � 0.0006 | 250.739 � 39.502 |
| MAIN: all 4 sources, separate human/machine models | test | 5 | 0.0001 � 0.0000 | 0.682 � 0.069 | 0.0026 � 0.0008 | 0.0341 � 0.0154 | 0.182 � 0.018 | 0.0062 � 0.0006 | 163.120 � 16.374 |
| auth only | val | 5 | 0.0001 � 0.0000 | 0.824 � 0.005 | 0.0006 � 0.0001 | 0.0000 � 0.0000 | 0.0667 � 0.0224 | 0.0014 � 0.0005 | 814.954 � 310.039 |
| auth only | test | 5 | 0.0001 � 0.0000 | 0.794 � 0.003 | 0.0009 � 0.0004 | 0.0178 � 0.0162 | 0.0726 � 0.0081 | 0.0025 � 0.0003 | 409.927 � 50.323 |
| auth + proc | val | 5 | 0.0001 � 0.0000 | 0.819 � 0.003 | 0.0005 � 0.0000 | 0.0000 � 0.0000 | 0.0321 � 0.0110 | 0.0007 � 0.0002 | 1658.854 � 467.705 |
| auth + proc | test | 5 | 0.0001 � 0.0000 | 0.781 � 0.005 | 0.0006 � 0.0001 | 0.0030 � 0.0041 | 0.0489 � 0.0124 | 0.0017 � 0.0004 | 642.868 � 206.418 |
| auth + proc + flow | val | 5 | 0.0001 � 0.0000 | 0.693 � 0.043 | 0.0008 � 0.0001 | 0.0049 � 0.0068 | 0.0642 � 0.0203 | 0.0013 � 0.0004 | 815.634 � 203.739 |
| auth + proc + flow | test | 5 | 0.0001 � 0.0000 | 0.684 � 0.031 | 0.0010 � 0.0002 | 0.0074 � 0.0052 | 0.0756 � 0.0062 | 0.0026 � 0.0002 | 392.873 � 33.133 |
| auth + proc + dns | val | 5 | 0.0001 � 0.0000 | 0.808 � 0.005 | 0.0012 � 0.0001 | 0.0099 � 0.0055 | 0.0914 � 0.0141 | 0.0019 � 0.0003 | 547.193 � 84.543 |
| auth + proc + dns | test | 5 | 0.0001 � 0.0000 | 0.786 � 0.004 | 0.0012 � 0.0001 | 0.0089 � 0.0062 | 0.110 � 0.014 | 0.0037 � 0.0005 | 272.678 � 37.952 |
| all sources, ONE combined model | val | 5 | 0.0001 � 0.0000 | 0.763 � 0.018 | 0.0010 � 0.0001 | 0.0049 � 0.0068 | 0.128 � 0.019 | 0.0026 � 0.0004 | 387.506 � 49.637 |
| all sources, ONE combined model | test | 5 | 0.0001 � 0.0000 | 0.746 � 0.013 | 0.0011 � 0.0001 | 0.0030 � 0.0041 | 0.114 � 0.008 | 0.0039 � 0.0003 | 259.812 � 18.687 |
| all sources, training NOT purged of attack hours | val | 5 | 0.0001 � 0.0000 | 0.677 � 0.016 | 0.0030 � 0.0011 | 0.0247 � 0.0000 | 0.180 � 0.026 | 0.0037 � 0.0005 | 276.743 � 35.347 |
| all sources, training NOT purged of attack hours | test | 5 | 0.0001 � 0.0000 | 0.682 � 0.022 | 0.0021 � 0.0005 | 0.0267 � 0.0112 | 0.172 � 0.015 | 0.0058 � 0.0005 | 172.684 � 15.407 |

## Notes
- Weighting assumes the benign population is the set of users active on the census day; users first seen later are not represented.
- ROC-AUC changes only slightly with weighting (benign humans and machines get different weights); PR-AUC and precision change a lot.
- Seeds change only the random forest, not the user sample, so these spreads do not capture sampling variation of users.
