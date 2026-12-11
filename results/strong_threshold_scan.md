# Threshold for strong edges (seed 42, 1,000 alerts a day)

Strong edge: new login pair, at least one successful login, destination logged in to by at most max_users users in the training days. The threshold is chosen by the best F1 on the validation days, for each method.

Note: the exploratory run that led to this check also printed test numbers for 5 and 20 users before the choice.

## Isolation Forest: chosen on validation = 10

| max_users | val recall | val precision | val F1 | test recall | test precision | test F1 | test edges |
|---|---|---|---|---|---|---|---|
| 0 | 3.6% | 7.0% | 0.047 | 7.5% | 13.2% | 0.095 | 152 |
| 1 | 16.1% | 12.0% | 0.137 | 12.7% | 10.1% | 0.113 | 336 |
| 2 | 26.8% | 10.6% | 0.152 | 19.8% | 9.3% | 0.126 | 570 |
| 3 | 32.1% | 11.1% | 0.165 | 23.5% | 8.7% | 0.127 | 724 |
| 5 | 35.7% | 11.1% | 0.169 | 30.6% | 9.5% | 0.145 | 864 |
| 10 (chosen) | 39.7% | 11.4% | 0.178 | 37.7% | 9.3% | 0.149 | 1,088 |
| 20 | 41.5% | 11.2% | 0.176 | 39.2% | 8.6% | 0.141 | 1,222 |
| 50 | 44.6% | 3.5% | 0.066 | 43.7% | 3.8% | 0.069 | 3,115 |
| 100 | 46.4% | 3.6% | 0.067 | 45.5% | 3.8% | 0.070 | 3,218 |
| any | 48.7% | 1.7% | 0.034 | 50.7% | 1.4% | 0.026 | 10,069 |

## New-host rule: chosen on validation = 10

| max_users | val recall | val precision | val F1 | test recall | test precision | test F1 | test edges |
|---|---|---|---|---|---|---|---|
| 0 | 5.8% | 6.0% | 0.059 | 7.5% | 5.2% | 0.061 | 383 |
| 1 | 25.9% | 13.2% | 0.175 | 14.2% | 5.8% | 0.083 | 651 |
| 2 | 40.6% | 13.7% | 0.205 | 23.1% | 6.6% | 0.103 | 940 |
| 3 | 46.9% | 14.1% | 0.217 | 28.4% | 6.9% | 0.111 | 1,098 |
| 5 | 53.1% | 14.1% | 0.223 | 35.1% | 7.4% | 0.123 | 1,262 |
| 10 (chosen) | 58.0% | 14.2% | 0.228 | 43.7% | 8.0% | 0.136 | 1,454 |
| 20 | 60.7% | 13.4% | 0.219 | 45.5% | 7.3% | 0.126 | 1,665 |
| 50 | 67.9% | 4.5% | 0.084 | 51.5% | 3.5% | 0.065 | 3,986 |
| 100 | 70.5% | 4.1% | 0.078 | 53.7% | 3.2% | 0.061 | 4,437 |
| any | 75.4% | 1.4% | 0.028 | 61.6% | 1.0% | 0.020 | 16,436 |
