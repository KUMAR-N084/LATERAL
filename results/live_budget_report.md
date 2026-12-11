# Live alerting within the alert budget (mean ± sd over five seeds)

Validation days replayed with a threshold set on the training days; test days with one set on the validation days. The training-day scores are in-sample for the forest (it was fitted on those hours).

| split | method | k | policy | alerts_a_day | busiest_day | days_over_budget | attack_hours_caught | of | mean_wait_hours |
|---|---|---|---|---|---|---|---|---|---|
| test | forest | 100 | fixed threshold | 240.1 ± 13.5 | 265.6 ± 16.6 | 4.0 ± 0.0 | 23.4 ± 2.7 | 135 | nan ± nan |
| test | forest | 100 | queue, k a day | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 14.0 ± 2.8 | 135 | 3.6 ± 0.8 |
| test | forest | 100 | queue, threshold from earlier days | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 14.0 ± 2.8 | 135 | 3.6 ± 0.8 |
| test | forest | 100 | daily top k (after the day) | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 13.0 ± 2.9 | 135 | nan ± nan |
| test | forest | 1000 | fixed threshold | 2045.0 ± 214.3 | 2292.2 ± 302.1 | 4.0 ± 0.0 | 50.2 ± 5.1 | 135 | nan ± nan |
| test | forest | 1000 | queue, k a day | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 42.4 ± 2.7 | 135 | 2.9 ± 0.1 |
| test | forest | 1000 | queue, threshold from earlier days | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 42.4 ± 2.7 | 135 | 2.9 ± 0.1 |
| test | forest | 1000 | daily top k (after the day) | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 42.8 ± 2.5 | 135 | nan ± nan |
| test | rule | 100 | fixed threshold | 209.5 ± 0.0 | 220.0 ± 0.0 | 4.0 ± 0.0 | 27.0 ± 0.0 | 135 | nan ± nan |
| test | rule | 100 | queue, k a day | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 17.8 ± 0.4 | 135 | 2.1 ± 0.1 |
| test | rule | 100 | queue, threshold from earlier days | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 17.8 ± 0.4 | 135 | 2.1 ± 0.1 |
| test | rule | 100 | daily top k (after the day) | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 18.4 ± 0.5 | 135 | nan ± nan |
| test | rule | 1000 | fixed threshold | 2253.0 ± 24.8 | 2462.8 ± 16.1 | 4.0 ± 0.0 | 76.4 ± 4.5 | 135 | nan ± nan |
| test | rule | 1000 | queue, k a day | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 53.8 ± 1.3 | 135 | 3.4 ± 0.0 |
| test | rule | 1000 | queue, threshold from earlier days | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 53.8 ± 1.3 | 135 | 3.4 ± 0.0 |
| test | rule | 1000 | daily top k (after the day) | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 54.4 ± 1.3 | 135 | nan ± nan |
| val | forest | 100 | fixed threshold | 368.4 ± 143.4 | 512.2 ± 218.6 | 4.0 ± 0.0 | 21.0 ± 2.7 | 81 | nan ± nan |
| val | forest | 100 | queue, k a day | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 7.0 ± 1.4 | 81 | 4.5 ± 0.5 |
| val | forest | 100 | queue, threshold from earlier days | 73.5 ± 2.5 | 100.0 ± 0.0 | 0.0 ± 0.0 | 7.0 ± 1.4 | 81 | 2.3 ± 0.5 |
| val | forest | 100 | daily top k (after the day) | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 7.4 ± 1.1 | 81 | nan ± nan |
| val | forest | 1000 | fixed threshold | 6117.9 ± 3210.0 | 7869.4 ± 3965.4 | 4.0 ± 0.0 | 41.8 ± 10.4 | 81 | nan ± nan |
| val | forest | 1000 | queue, k a day | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 25.8 ± 0.8 | 81 | 2.6 ± 0.2 |
| val | forest | 1000 | queue, threshold from earlier days | 902.1 ± 12.2 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 25.8 ± 0.8 | 81 | 2.0 ± 0.2 |
| val | forest | 1000 | daily top k (after the day) | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 26.6 ± 1.5 | 81 | nan ± nan |
| val | rule | 100 | fixed threshold | 1745.8 ± 4.2 | 2376.8 ± 2.5 | 4.0 ± 0.0 | 62.0 ± 0.0 | 81 | nan ± nan |
| val | rule | 100 | queue, k a day | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 23.6 ± 0.5 | 81 | 3.4 ± 0.1 |
| val | rule | 100 | queue, threshold from earlier days | 74.2 ± 0.4 | 100.0 ± 0.0 | 0.0 ± 0.0 | 23.8 ± 0.8 | 81 | 1.5 ± 0.1 |
| val | rule | 100 | daily top k (after the day) | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 25.0 ± 0.0 | 81 | nan ± nan |
| val | rule | 1000 | fixed threshold | 2510.2 ± 15.3 | 3173.2 ± 21.7 | 4.0 ± 0.0 | 62.4 ± 0.5 | 81 | nan ± nan |
| val | rule | 1000 | queue, k a day | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 48.4 ± 1.3 | 81 | 3.9 ± 0.0 |
| val | rule | 1000 | queue, threshold from earlier days | 841.4 ± 3.4 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 48.4 ± 1.3 | 81 | 3.7 ± 0.0 |
| val | rule | 1000 | daily top k (after the day) | 1000.0 ± 0.0 | 1000.0 ± 0.0 | 0.0 ± 0.0 | 49.8 ± 2.2 | 81 | nan ± nan |
