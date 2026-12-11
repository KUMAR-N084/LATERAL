# Label-free check (mean ± standard deviation over five seeds)

A: as delivered. B: references rebuilt with the 24 red team training hours kept, the forest trained only on the
2,500 randomly chosen users with nothing removed, and only the 87 red team users active on the census day graded.
C: as B, but all 98 red team users graded.
D: label-free random sample: in each of 20 draws, red team users enter only with the chance any user of the census
population has (about 1 in 4), the model learns from every drawn user with nothing removed, and the references keep
the red team hours. This is the closest emulation of a study that never opened the red team file before grading.
Columns starting w_ are scaled to the population.

| setup | method | split | roc_auc | tpr@1%fpr | recall@100/day | recall@1000/day | w_roc_auc | w_recall@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|---|---|
| A. as delivered | Isolation Forest | test | 0.7185 ± 0.0312 | 0.2195 ± 0.0170 | 0.0963 ± 0.0216 | 0.3170 ± 0.0184 | 0.6819 ± 0.0695 | 0.1822 ± 0.0178 | 163.1278 ± 16.3650 |
| A. as delivered | Isolation Forest | val | 0.7317 ± 0.0230 | 0.2543 ± 0.0270 | 0.0914 ± 0.0141 | 0.3284 ± 0.0187 | 0.6858 ± 0.0579 | 0.2000 ± 0.0320 | 250.7389 ± 39.5017 |
| A. as delivered | New-host rule | test | 0.8200 ± 0.0156 | 0.2741 ± 0.0052 | 0.1363 ± 0.0041 | 0.4030 ± 0.0099 | 0.8260 ± 0.0159 | 0.1822 ± 0.0041 | 161.7891 ± 3.7338 |
| A. as delivered | New-host rule | val | 0.8649 ± 0.0229 | 0.4691 ± 0.0195 | 0.3086 ± 0.0000 | 0.6148 ± 0.0268 | 0.8665 ± 0.0230 | 0.3951 ± 0.0123 | 124.2195 ± 3.9179 |
| B. label-free | Isolation Forest | test | 0.7725 ± 0.0085 | 0.1884 ± 0.0188 | 0.0760 ± 0.0069 | 0.2860 ± 0.0199 | 0.7403 ± 0.0204 | 0.1058 ± 0.0159 | 317.9118 ± 51.5769 |
| B. label-free | Isolation Forest | val | 0.7667 ± 0.0164 | 0.2344 ± 0.0271 | 0.0938 ± 0.0156 | 0.3156 ± 0.0131 | 0.7174 ± 0.0240 | 0.1313 ± 0.0237 | 488.4247 ± 104.5680 |
| B. label-free | New-host rule | test | 0.8084 ± 0.0112 | 0.2760 ± 0.0074 | 0.1421 ± 0.0069 | 0.4099 ± 0.0150 | 0.8144 ± 0.0117 | 0.1917 ± 0.0069 | 171.8237 ± 6.1782 |
| B. label-free | New-host rule | val | 0.8422 ± 0.0082 | 0.4813 ± 0.0131 | 0.3031 ± 0.0086 | 0.5750 ± 0.0131 | 0.8438 ± 0.0082 | 0.4250 ± 0.0070 | 146.2757 ± 2.2494 |
| C. label-free training, all 98 red team users graded | Isolation Forest | test | 0.7508 ± 0.0090 | 0.1763 ± 0.0169 | 0.0681 ± 0.0033 | 0.2652 ± 0.0177 | 0.7175 ± 0.0207 | 0.1022 ± 0.0142 | 294.0893 ± 43.9856 |
| C. label-free training, all 98 red team users graded | Isolation Forest | val | 0.7299 ± 0.0175 | 0.2049 ± 0.0256 | 0.0864 ± 0.0123 | 0.2716 ± 0.0087 | 0.6823 ± 0.0248 | 0.1160 ± 0.0187 | 433.5521 ± 81.0607 |
| C. label-free training, all 98 red team users graded | New-host rule | test | 0.8197 ± 0.0155 | 0.2741 ± 0.0052 | 0.1363 ± 0.0041 | 0.3956 ± 0.0099 | 0.8258 ± 0.0158 | 0.1822 ± 0.0041 | 161.7891 ± 3.7338 |
| C. label-free training, all 98 red team users graded | New-host rule | val | 0.8649 ± 0.0229 | 0.4691 ± 0.0195 | 0.3086 ± 0.0000 | 0.6148 ± 0.0268 | 0.8665 ± 0.0230 | 0.3951 ± 0.0123 | 124.2195 ± 3.9179 |
| D. label-free random sample (20 draws) | Isolation Forest | test | 0.7736 ± 0.0442 | 0.1818 ± 0.0792 | 0.0680 ± 0.0381 | 0.2818 ± 0.0940 | 0.7357 ± 0.0591 | 0.1131 ± 0.0524 | 440.8329 ± 319.1080 |
| D. label-free random sample (20 draws) | Isolation Forest | val | 0.7619 ± 0.0663 | 0.2266 ± 0.0911 | 0.0705 ± 0.0892 | 0.3133 ± 0.1083 | 0.7071 ± 0.0812 | 0.1018 ± 0.1026 | inf ± nan |
| D. label-free random sample (20 draws) | New-host rule | test | 0.7967 ± 0.0699 | 0.2640 ± 0.0838 | 0.1504 ± 0.1016 | 0.3896 ± 0.0820 | 0.8016 ± 0.0697 | 0.1762 ± 0.0991 | 307.6409 ± 269.9266 |
| D. label-free random sample (20 draws) | New-host rule | val | 0.8385 ± 0.0567 | 0.4608 ± 0.0800 | 0.3317 ± 0.0781 | 0.5736 ± 0.0857 | 0.8398 ± 0.0566 | 0.3999 ± 0.1074 | 186.5262 ± 103.5142 |
