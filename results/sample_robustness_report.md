# Sample robustness: ten random 80% subsets of the benign users (test days, mean ± sd over runs)

| setup | method | roc_auc | recall@1000/day | w_roc_auc | w_recall@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|
| as delivered | Isolation Forest | 0.7121 ± 0.0206 | 0.3089 ± 0.0277 | 0.6670 ± 0.0488 | 0.1644 ± 0.0120 | 179.8886 ± 13.1860 |
| as delivered | New-host rule | 0.8295 ± 0.0115 | 0.4430 ± 0.0104 | 0.8360 ± 0.0120 | 0.1793 ± 0.0115 | 164.5561 ± 10.1661 |
| label-free | Isolation Forest | 0.7900 ± 0.0491 | 0.2763 ± 0.1414 | 0.7564 ± 0.0645 | 0.1110 ± 0.1176 | inf ± nan |
| label-free | New-host rule | 0.8265 ± 0.0660 | 0.4543 ± 0.0920 | 0.8316 ± 0.0663 | 0.1770 ± 0.1297 | 347.7606 ± 276.8669 |
