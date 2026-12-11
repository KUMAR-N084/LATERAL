# One queue fed by both methods at the same budget (population-scaled share of attack hours found)

| setup | split | method | w_recall@100/day | w_recall@1000/day |
|---|---|---|---|---|
| as delivered | test | Isolation Forest | 0.0311 ± 0.0122 | 0.1822 ± 0.0178 |
| as delivered | test | New-host rule | 0.0074 ± 0.0000 | 0.1822 ± 0.0041 |
| as delivered | test | both, taking turns | 0.0074 ± 0.0000 | 0.1926 ± 0.0105 |
| as delivered | val | Isolation Forest | 0.0296 ± 0.0068 | 0.2000 ± 0.0320 |
| as delivered | val | New-host rule | 0.0123 ± 0.0000 | 0.3951 ± 0.0123 |
| as delivered | val | both, taking turns | 0.0222 ± 0.0055 | 0.3630 ± 0.0141 |
| label-free (D) | test | Isolation Forest | 0.0047 ± 0.0098 | 0.1131 ± 0.0524 |
| label-free (D) | test | New-host rule | 0.0060 ± 0.0127 | 0.1762 ± 0.0991 |
| label-free (D) | test | both, taking turns | 0.0060 ± 0.0127 | 0.1674 ± 0.0939 |
| label-free (D) | val | Isolation Forest | 0.0106 ± 0.0278 | 0.1018 ± 0.1026 |
| label-free (D) | val | New-host rule | 0.0000 ± 0.0000 | 0.3999 ± 0.1074 |
| label-free (D) | val | both, taking turns | 0.0079 ± 0.0196 | 0.3345 ± 0.1055 |
