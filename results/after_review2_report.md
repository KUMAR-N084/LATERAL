# Checks added after Review-2

Forest alerts, 6-hour linking gap, seeds 42, 43, 44, 45, 46. Choices made on validation. Added after Review-2, when the test days had already been seen, so the test numbers are not blind. Campaigns are joined on exact seconds when app_data holds the login times.

## 1. ATT&CK suggestions (forest, 1,000 alerts a day)

**val**: 5124 incidents, 72 with a red team hour (base rate 1.4%).

| tag | tagged incidents | with attack | share | times base rate |
|---|---|---|---|---|
| T1021 Remote Services | 30 | 9 | 30.0% | 21.3 |
| (source side of T1021) | 124 | 45 | 36.3% | 25.8 |
| T1078 Valid Accounts | 0 | 0 | nan% | nan |
| T1110 Brute Force | 557 | 25 | 4.5% | 3.2 |
| T1018 Remote System Discovery | 632 | 30 | 4.7% | 3.4 |
| TA0002 Execution (tactic only) | 299 | 10 | 3.3% | 2.4 |

**test**: 7550 incidents, 126 with a red team hour (base rate 1.7%).

| tag | tagged incidents | with attack | share | times base rate |
|---|---|---|---|---|
| T1021 Remote Services | 48 | 15 | 31.2% | 18.7 |
| (source side of T1021) | 219 | 41 | 18.7% | 11.2 |
| T1078 Valid Accounts | 8 | 0 | 0.0% | 0.0 |
| T1110 Brute Force | 1084 | 36 | 3.3% | 2.0 |
| T1018 Remote System Discovery | 1379 | 45 | 3.3% | 2.0 |
| TA0002 Execution (tactic only) | 780 | 33 | 4.2% | 2.5 |

## 2. Joining incidents into campaigns (mean of seeds)

| split | method | alerts a day | join | red incidents | red incidents in shared campaigns | red team share of logins in red campaigns | largest campaign | most red team users in one campaign |
|---|---|---|---|---|---|---|---|---|
| test | forest | 100 | arrive | 10.4 | 1.8 | 3.1% | 3.2 | 1.0 |
| test | forest | 100 | both | 10.4 | 9.4 | 2.5% | 9.8 | 5.6 |
| test | forest | 100 | source | 10.4 | 9.4 | 3.2% | 7.6 | 5.6 |
| test | forest | 1000 | arrive | 25.2 | 5.2 | 1.3% | 14.6 | 2.8 |
| test | forest | 1000 | both | 25.2 | 24.0 | 0.9% | 66.0 | 21.8 |
| test | forest | 1000 | source | 25.2 | 24.0 | 1.0% | 52.8 | 21.8 |
| test | rule | 100 | arrive | 11.8 | 3.0 | 4.0% | 7.0 | 2.0 |
| test | rule | 100 | both | 11.8 | 10.8 | 1.8% | 20.6 | 8.8 |
| test | rule | 100 | source | 11.8 | 10.8 | 2.1% | 14.6 | 8.8 |
| test | rule | 1000 | arrive | 32.4 | 8.6 | 2.2% | 61.2 | 8.6 |
| test | rule | 1000 | both | 32.4 | 30.4 | 1.5% | 132.0 | 26.8 |
| test | rule | 1000 | source | 32.4 | 30.4 | 1.6% | 83.6 | 26.8 |
| val | forest | 100 | arrive | 5.4 | 0.2 | 0.9% | 1.2 | 1.0 |
| val | forest | 100 | both | 5.4 | 5.4 | 0.9% | 5.4 | 4.4 |
| val | forest | 100 | source | 5.4 | 5.4 | 0.9% | 5.4 | 4.4 |
| val | forest | 1000 | arrive | 14.4 | 2.0 | 1.5% | 4.0 | 1.2 |
| val | forest | 1000 | both | 14.4 | 14.4 | 1.3% | 19.0 | 13.6 |
| val | forest | 1000 | source | 14.4 | 14.4 | 1.3% | 16.4 | 13.4 |
| val | rule | 100 | arrive | 18.0 | 3.0 | 2.4% | 3.0 | 2.0 |
| val | rule | 100 | both | 18.0 | 18.0 | 2.4% | 18.0 | 16.0 |
| val | rule | 100 | source | 18.0 | 18.0 | 2.7% | 17.0 | 16.0 |
| val | rule | 1000 | arrive | 29.0 | 4.6 | 3.3% | 10.0 | 3.0 |
| val | rule | 1000 | both | 29.0 | 29.0 | 2.1% | 70.2 | 26.8 |
| val | rule | 1000 | source | 29.0 | 29.0 | 2.4% | 64.8 | 26.8 |

## 3. Live use: threshold fixed on validation (mean ± sd of seeds)

| method | aimed alerts a day | split | alerts a day | attack hours caught |
|---|---|---|---|---|
| forest | 100 | test | 240 ± 14 | 23.4 of 135 |
| forest | 100 | val (in-sample) | 105 ± 5 | 12.2 of 81 |
| forest | 1000 | test | 2045 ± 214 | 50.2 of 135 |
| forest | 1000 | val (in-sample) | 1063 ± 59 | 28.0 of 81 |
| rule | 100 | test | 210 ± 0 | 27.0 of 135 |
| rule | 100 | val (in-sample) | 154 ± 0 | 30.0 of 81 |
| rule | 1000 | test | 2253 ± 25 | 76.4 of 135 |
| rule | 1000 | val (in-sample) | 1110 ± 7 | 54.2 of 81 |

The threshold is the median of the validation days' k-th highest daily score, so the validation rows are in-sample (they hit about k a day by construction). Only the test rows show how the fixed threshold carries over.

## 4. Brute-force tag: one alternative, validation days only

Made before any test result was read (script `scripts/check_brute_variant.py`, forest, 1,000 alerts a day, five seeds).
The rule as designed (A: at least 5 failed logins, at least 3 sd above normal) against an alternative
(B: A plus a share of failed logins at least 3 sd above normal).

| variant | tagged incidents | with attack | share | times base rate (1.41%) |
|---|---|---|---|---|
| A (kept) | 557 | 25 | 4.5% | 3.2 |
| B | 291 | 5 | 1.7% | 1.2 |

B was worse on validation, so the rule was kept as designed. The test days were not used for this choice.
