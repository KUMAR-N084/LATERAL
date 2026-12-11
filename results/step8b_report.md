# Step 8b: failed logins, strong edges and campaign purity (mean ± sd over five seeds)

Strong edge: new login pair, at least one successful login, destination reached by at most 10 users in the training days.
Campaigns are joined on exact seconds: an arrival is the first successful login to a computer, and a departure must start at or after it and within 6 hours (or within 6 hours of another departure, for the shared source rule).
Recall: share of the red team logins between computers that appear among the edges. Precision: red team share of the edges.

## A. Edges

| method | split | alerts_a_day | edge_recall | precision_new_pair_edges | precision_new_successful | failed_only_edges | red_failed_only | strong_recall | strong_precision |
|---|---|---|---|---|---|---|---|---|---|
| Isolation Forest | test | 100 | 0.222 ± 0.038 | 0.016 ± 0.002 | 0.019 ± 0.003 | 954.400 ± 408.259 | 0.000 ± 0.000 | 0.176 ± 0.028 | 0.128 ± 0.024 |
| Isolation Forest | test | 1000 | 0.498 ± 0.011 | 0.012 ± 0.000 | 0.014 ± 0.000 | 2575.400 ± 276.154 | 0.000 ± 0.000 | 0.377 ± 0.007 | 0.088 ± 0.003 |
| Isolation Forest | val | 100 | 0.135 ± 0.055 | 0.010 ± 0.004 | 0.012 ± 0.005 | 739.000 ± 226.646 | 0.000 ± 0.000 | 0.101 ± 0.046 | 0.128 ± 0.053 |
| Isolation Forest | val | 1000 | 0.471 ± 0.016 | 0.016 ± 0.001 | 0.019 ± 0.001 | 1877.000 ± 157.169 | 0.000 ± 0.000 | 0.384 ± 0.015 | 0.117 ± 0.004 |
| New-host rule | test | 100 | 0.406 ± 0.012 | 0.018 ± 0.001 | 0.027 ± 0.001 | 2422.400 ± 1.517 | 0.000 ± 0.000 | 0.314 ± 0.005 | 0.148 ± 0.001 |
| New-host rule | test | 1000 | 0.619 ± 0.008 | 0.009 ± 0.000 | 0.010 ± 0.000 | 2576.000 ± 2.828 | 0.000 ± 0.000 | 0.435 ± 0.006 | 0.079 ± 0.001 |
| New-host rule | val | 100 | 0.371 ± 0.000 | 0.017 ± 0.000 | 0.023 ± 0.000 | 1579.800 ± 1.789 | 0.000 ± 0.000 | 0.286 ± 0.000 | 0.133 ± 0.001 |
| New-host rule | val | 1000 | 0.754 ± 0.031 | 0.013 ± 0.001 | 0.014 ± 0.001 | 1704.800 ± 2.683 | 0.000 ± 0.000 | 0.580 ± 0.023 | 0.142 ± 0.004 |

## B. Campaigns at 1,000 alerts a day

purity: red team share of all logins in campaigns that hold red team logins; purity_strong: the same over strong edges only.

| method | split | join | joined_through | incidents_with_red | red_incidents_in_multi_campaigns | largest_campaign_incidents | red_campaign_purity | red_campaign_purity_strong |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest | test | arrive | new | 25.200 ± 1.483 | 5.200 ± 0.447 | 14.600 ± 1.817 | 0.013 ± 0.002 | 0.254 ± 0.043 |
| Isolation Forest | test | arrive | strong | 25.200 ± 1.483 | 1.800 ± 0.837 | 3.800 ± 0.837 | 0.018 ± 0.002 | 0.387 ± 0.024 |
| Isolation Forest | test | source | new | 25.200 ± 1.483 | 24.000 ± 1.225 | 52.800 ± 2.950 | 0.010 ± 0.001 | 0.268 ± 0.023 |
| Isolation Forest | test | source | strong | 25.200 ± 1.483 | 20.800 ± 1.643 | 23.600 ± 0.894 | 0.016 ± 0.002 | 0.389 ± 0.025 |
| Isolation Forest | val | arrive | new | 14.400 ± 0.894 | 2.000 ± 0.000 | 4.000 ± 0.707 | 0.015 ± 0.003 | 0.192 ± 0.020 |
| Isolation Forest | val | arrive | strong | 14.400 ± 0.894 | 1.000 ± 0.000 | 2.200 ± 0.447 | 0.017 ± 0.001 | 0.460 ± 0.003 |
| Isolation Forest | val | source | new | 14.400 ± 0.894 | 14.400 ± 0.894 | 16.400 ± 1.517 | 0.013 ± 0.002 | 0.335 ± 0.047 |
| Isolation Forest | val | source | strong | 14.400 ± 0.894 | 13.400 ± 0.894 | 14.600 ± 1.140 | 0.017 ± 0.001 | 0.459 ± 0.003 |
| New-host rule | test | arrive | new | 32.400 ± 0.894 | 8.600 ± 0.548 | 61.200 ± 1.483 | 0.022 ± 0.000 | 0.168 ± 0.003 |
| New-host rule | test | arrive | strong | 32.400 ± 0.894 | 2.000 ± 0.000 | 3.800 ± 0.447 | 0.029 ± 0.001 | 0.177 ± 0.002 |
| New-host rule | test | source | new | 32.400 ± 0.894 | 30.400 ± 0.894 | 83.600 ± 3.782 | 0.016 ± 0.000 | 0.146 ± 0.005 |
| New-host rule | test | source | strong | 32.400 ± 0.894 | 25.600 ± 0.894 | 15.000 ± 0.000 | 0.022 ± 0.000 | 0.249 ± 0.007 |
| New-host rule | val | arrive | new | 29.000 ± 2.121 | 4.600 ± 0.548 | 10.000 ± 1.581 | 0.033 ± 0.002 | 0.228 ± 0.005 |
| New-host rule | val | arrive | strong | 29.000 ± 2.121 | 0.200 ± 0.447 | 3.000 ± 0.000 | 0.042 ± 0.002 | 0.654 ± 0.006 |
| New-host rule | val | source | new | 29.000 ± 2.121 | 29.000 ± 2.121 | 64.800 ± 2.588 | 0.024 ± 0.001 | 0.376 ± 0.006 |
| New-host rule | val | source | strong | 29.000 ± 2.121 | 26.600 ± 2.074 | 29.000 ± 2.345 | 0.042 ± 0.002 | 0.644 ± 0.006 |
