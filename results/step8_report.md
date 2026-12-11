# Step 8: multi-step reconstruction across computers

Seed 42. Linking gap 6 h. Computers logged in to by more than 50 users in the training days are not used to join incidents.
Campaigns are joined on exact seconds (an arrival is the first successful login; the departure starts at or after it and within the gap).
An edge is one login from a source computer to a different destination computer by the incident's user in a flagged hour.
A new login pair is a (user, source, destination) never seen in the training days. Red team events are matched exactly on user, hour, source and destination.

## A. Edge and campaign results

| method | split | budget_per_day | red_edges | red_edges_found | edge_recall | red_share_new_pair | precision_new_pair_edges | incidents | campaigns | campaigns_multi | largest_campaign_incidents | campaigns_with_red | red_incidents_in_multi_campaigns | max_red_users_in_one_campaign | red_campaign_purity |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Isolation Forest | val | 100 | 224 | 21 | 0.094 | 1.0 | 0.008 | 137 | 137 | 0 | 1 | 6 | 0 | 1 | 0.007 |
| Isolation Forest | val | 1000 | 224 | 109 | 0.487 | 1.0 | 0.015 | 966 | 957 | 5 | 4 | 15 | 2 | 1 | 0.013 |
| Isolation Forest | test | 100 | 268 | 63 | 0.235 | 1.0 | 0.017 | 207 | 200 | 5 | 3 | 13 | 3 | 1 | 0.022 |
| Isolation Forest | test | 1000 | 268 | 136 | 0.507 | 1.0 | 0.012 | 1442 | 1416 | 6 | 12 | 23 | 5 | 3 | 0.01 |
| New-host rule | val | 100 | 224 | 83 | 0.371 | 1.0 | 0.017 | 111 | 108 | 2 | 3 | 17 | 3 | 2 | 0.024 |
| New-host rule | val | 1000 | 224 | 169 | 0.754 | 1.0 | 0.013 | 1381 | 1365 | 5 | 10 | 27 | 5 | 3 | 0.032 |
| New-host rule | test | 100 | 268 | 105 | 0.392 | 1.0 | 0.017 | 94 | 88 | 2 | 6 | 11 | 3 | 2 | 0.039 |
| New-host rule | test | 1000 | 268 | 166 | 0.619 | 0.994 | 0.009 | 1979 | 1913 | 6 | 62 | 25 | 9 | 9 | 0.022 |

## B. Largest red team campaigns on the test split (highest budget)

### Isolation Forest

| campaign_id | incidents | users | hosts | red_edges | edges |
|---|---|---|---|---|---|
| 1326 | 11 | 11 | 317 | 75 | 6775 |
| 511 | 1 | 1 | 32 | 21 | 54 |
| 334 | 1 | 1 | 24 | 6 | 32 |
| 112 | 1 | 1 | 25 | 4 | 1004 |

Campaign 1: 6775 logins, 75 red team logins, users NETWORK SERVICE, U1549, U162, U1653, U1723, U180, U24, U2969 (graph: graphs/isolation_campaign_1.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 288 | U24 | C583 | U24 | False | 0 | 386 | 1036801.0 | 1036801 | 1036801.0 | True |
| 288 | U66 | C1823 | C2867 | False | 0 | 1200 | 1036802.0 | 1036802 | 1036802.0 | True |
| 288 | U24 | C1697 | U24 | False | 0 | 386 | 1036807.0 | 1036807 | 1036807.0 | True |
| 288 | U24 | C2663 | TGT | False | 0 | 386 | 1036813.0 | 1036813 | 1036813.0 | True |
| 288 | U24 | C2663 | U24 | False | 0 | 386 | 1036813.0 | 1036813 | 1036813.0 | True |
| 288 | U66 | C1823 | C1732 | False | 0 | 1200 | 1036815.0 | 1036815 | 1036815.0 | True |
| 288 | U66 | C1823 | C1952 | False | 0 | 1200 | 1036815.0 | 1036815 | 1036815.0 | True |
| 288 | U66 | C1823 | C2516 | False | 0 | 1200 | 1036815.0 | 1036815 | 1036815.0 | True |
| 288 | U66 | C1823 | C1940 | False | 0 | 1200 | 1036819.0 | 1036819 | 1036819.0 | True |
| 288 | U24 | C2198 | TGT | False | 0 | 386 | 1036829.0 | 1036829 | 1036829.0 | True |
| 288 | U24 | C2198 | U24 | False | 0 | 386 | 1036829.0 | 1036829 | 1036829.0 | True |
| 288 | U24 | C1697 | TGT | False | 0 | 386 | 1036833.0 | 1036833 | 1036833.0 | True |


Campaign 2: 54 logins, 21 red team logins, users U3005 (graph: graphs/isolation_campaign_2.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 301 | U3005 | C8209 | C457 | False | 0 | 511 | 1084916.0 | 1084916 | 1084916.0 | True |
| 301 | U3005 | C8209 | C2327 | False | 0 | 511 | 1084927.0 | 1084927 | 1084927.0 | True |
| 301 | U3005 | C8209 | C467 | False | 0 | 511 | 1086181.0 | 1086181 | 1086181.0 | True |
| 301 | U3005 | C8209 | C612 | False | 0 | 511 | 1086181.0 | 1086181 | 1086181.0 | True |
| 301 | U3005 | C8209 | TGT | False | 0 | 511 | 1086181.0 | 1086181 | 1086181.0 | True |
| 301 | U3005 | C280 | C625 | True | 0 | 511 | 1087026.0 | 1087026 | 1087026.0 | True |
| 301 | U3005 | C17693 | C1737 | True | 1 | 511 | 1087158.0 | 1087158 | 1087158.0 | True |
| 301 | U3005 | C17693 | C1936 | True | 1 | 511 | 1087189.0 | 1087189 | 1087189.0 | True |
| 302 | U3005 | C17693 | C423 | True | 1 | 511 | 1087878.0 | 1087878 | 1087878.0 | True |
| 302 | U3005 | C17693 | C2079 | True | 1 | 511 | 1087928.0 | 1087928 | 1087928.0 | True |
| 302 | U3005 | C17693 | C1936 | True | 1 | 511 | 1088437.0 | 1088437 | 1088437.0 | True |
| 302 | U3005 | C8209 | TGT | False | 0 | 511 | 1088795.0 | 1088795 | 1088795.0 | True |


Campaign 3: 32 logins, 6 red team logins, users U218 (graph: graphs/isolation_campaign_3.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 298 | U218 | C824 | C612 | False | 0 | 334 | 1072821.0 | 1072821 | 1072821.0 | True |
| 298 | U218 | C824 | C529 | False | 0 | 334 | 1073121.0 | 1073121 | 1073121.0 | True |
| 298 | U218 | C824 | C1790 | False | 0 | 334 | 1073852.0 | 1073852 | 1073852.0 | True |
| 298 | U218 | C824 | C586 | False | 0 | 334 | 1073891.0 | 1073891 | 1073891.0 | True |
| 298 | U218 | C824 | C2327 | False | 0 | 334 | 1073913.0 | 1073913 | 1073913.0 | True |
| 298 | U218 | C824 | C2525 | False | 0 | 334 | 1073913.0 | 1073913 | 1073913.0 | True |
| 298 | U218 | C17693 | C92 | True | 1 | 334 | 1074519.0 | 1074519 | 1074519.0 | True |
| 298 | U218 | C17693 | C5653 | True | 1 | 334 | 1074590.0 | 1074590 | 1074590.0 | True |
| 298 | U218 | C17693 | C815 | True | 0 | 334 | 1074605.0 | 1074605 | 1074605.0 | True |
| 298 | U218 | C824 | C1065 | False | 0 | 334 | 1074689.0 | 1074689 | 1074689.0 | True |
| 298 | U218 | C824 | TGT | False | 0 | 334 | 1074689.0 | 1074689 | 1074689.0 | True |
| 298 | U218 | C17693 | C2186 | True | 0 | 334 | 1074694.0 | 1074694 | 1074694.0 | True |


Campaign 4: 1004 logins, 4 red team logins, users U12 (graph: graphs/isolation_campaign_4.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 288 | U12 | C366 | C529 | False | 0 | 112 | 1036801.0 | 1036801 | 1036801.0 | True |
| 288 | U12 | C366 | C1640 | False | 0 | 112 | 1036802.0 | 1036802 | 1036802.0 | True |
| 288 | U12 | C366 | U12 | False | 0 | 112 | 1036802.0 | 1036802 | 1036802.0 | True |
| 288 | U12 | C366 | C467 | False | 0 | 112 | 1036804.0 | 1036804 | 1036804.0 | True |
| 288 | U12 | C366 | C586 | False | 0 | 112 | 1036816.0 | 1036816 | 1036816.0 | True |
| 288 | U12 | C366 | C2106 | False | 0 | 112 | 1036843.0 | 1036843 | 1036843.0 | True |
| 288 | U12 | C3639 | C1065 | False | 0 | 112 | 1037287.0 | 1037287 | 1037287.0 | True |
| 288 | U12 | C3639 | C586 | False | 0 | 112 | 1037287.0 | 1037287 | 1037287.0 | True |
| 288 | U12 | C3639 | C457 | False | 0 | 112 | 1037288.0 | 1037288 | 1037288.0 | True |
| 288 | U12 | C3639 | C612 | False | 0 | 112 | 1037288.0 | 1037288 | 1037288.0 | True |
| 288 | U12 | C3639 | C2106 | False | 0 | 112 | 1037290.0 | 1037290 | 1037290.0 | True |
| 288 | U12 | C1370 | C528 | False | 0 | 112 | 1037980.0 | 1037980 | 1037980.0 | True |

### New-host rule

| campaign_id | incidents | users | hosts | red_edges | edges |
|---|---|---|---|---|---|
| 1909 | 62 | 61 | 481 | 81 | 6327 |
| 1012 | 1 | 1 | 33 | 19 | 55 |
| 1643 | 1 | 1 | 85 | 12 | 133 |
| 667 | 1 | 1 | 24 | 8 | 35 |

Campaign 1: 6327 logins, 81 red team logins, users C10390$, C1084$, C11171$, C11504$, C11673$, C11987$, C12616$, C13092$ (graph: graphs/new-host_campaign_1.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 288 | C395$ | C395 | C467 | False | 0 | 318 | 1036803.0 | 1036803 | 1036803.0 | True |
| 288 | C395$ | C395 | C528 | False | 0 | 318 | 1036803.0 | 1036803 | 1036803.0 | True |
| 288 | C395$ | C395 | C529 | False | 0 | 318 | 1036803.0 | 1036803 | 1036803.0 | True |
| 288 | C395$ | C395 | C2106 | False | 0 | 318 | 1036846.0 | 1036846 | 1036846.0 | True |
| 288 | C395$ | C395 | C231 | False | 0 | 318 | 1036897.0 | 1036897 | 1036897.0 | True |
| 288 | C395$ | C395 | C706 | False | 0 | 318 | 1036906.0 | 1036906 | 1036906.0 | True |
| 288 | C4969$ | C4969 | C625 | False | 0 | 366 | 1037339.0 | 1037339 | 1037339.0 | True |
| 288 | C4969$ | C1798 | C4969 | False | 0 | 366 | 1037340.0 | 1037340 | 1037340.0 | True |
| 288 | C4969$ | C4969 | C1640 | False | 0 | 366 | 1037341.0 | 1037341 | 1037341.0 | True |
| 288 | C4969$ | C4969 | C467 | False | 0 | 366 | 1037342.0 | 1037342 | 1037342.0 | True |
| 288 | C4969$ | C4969 | C528 | False | 0 | 366 | 1037342.0 | 1037342 | 1037342.0 | True |
| 288 | C4969$ | C4969 | C586 | False | 0 | 366 | 1037342.0 | 1037342 | 1037342.0 | True |


Campaign 2: 55 logins, 19 red team logins, users U3005 (graph: graphs/new-host_campaign_2.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 300 | U3005 | C8209 | C457 | False | 0 | 1012 | 1080658.0 | 1080658 | 1080658.0 | True |
| 300 | U3005 | C8209 | C467 | False | 0 | 1012 | 1080659.0 | 1080659 | 1080659.0 | True |
| 300 | U3005 | C8209 | C612 | False | 0 | 1012 | 1080659.0 | 1080659 | 1080659.0 | True |
| 300 | U3005 | C8209 | C2327 | False | 0 | 1012 | 1082102.0 | 1082102 | 1082102.0 | True |
| 300 | U3005 | C1619 | C599 | True | 0 | 1012 | 1082182.0 | 1082182 | 1082182.0 | True |
| 300 | U3005 | C8209 | C92 | False | 0 | 1012 | 1082973.0 | 1082973 | 1082973.0 | True |
| 300 | U3005 | C8209 | TGT | False | 0 | 1012 | 1082973.0 | 1082973 | 1082973.0 | True |
| 300 | U3005 | C8209 | U7 | False | 0 | 1012 | 1082973.0 | 1082973 | 1082973.0 | True |
| 300 | U3005 | C8209 | C423 | False | 0 | 1012 | 1082974.0 | 1082974 | 1082974.0 | True |
| 302 | U3005 | C17693 | C423 | True | 1 | 1012 | 1087878.0 | 1087878 | 1087878.0 | True |
| 302 | U3005 | C17693 | C2079 | True | 1 | 1012 | 1087928.0 | 1087928 | 1087928.0 | True |
| 302 | U3005 | C17693 | C1936 | True | 1 | 1012 | 1088437.0 | 1088437 | 1088437.0 | True |


Campaign 3: 133 logins, 12 red team logins, users U66 (graph: graphs/new-host_campaign_3.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 323 | U66 | C1823 | C2867 | False | 0 | 1643 | 1162801.0 | 1162801 | 1162801.0 | True |
| 323 | U66 | C1823 | C1732 | False | 0 | 1643 | 1162815.0 | 1162815 | 1162815.0 | True |
| 323 | U66 | C1823 | C1952 | False | 0 | 1643 | 1162818.0 | 1162818 | 1162818.0 | True |
| 323 | U66 | C1823 | C2368 | False | 0 | 1643 | 1162820.0 | 1162820 | 1162820.0 | True |
| 323 | U66 | C1823 | C1940 | False | 0 | 1643 | 1162821.0 | 1162821 | 1162821.0 | True |
| 323 | U66 | C1823 | C2516 | False | 0 | 1643 | 1162822.0 | 1162822 | 1162822.0 | True |
| 323 | U66 | C1823 | C72 | False | 0 | 1643 | 1162844.0 | 1162844 | 1162844.0 | True |
| 323 | U66 | C1823 | C2890 | False | 0 | 1643 | 1162846.0 | 1162846 | 1162846.0 | True |
| 323 | U66 | C1823 | C2907 | False | 0 | 1643 | 1162875.0 | 1162875 | 1162875.0 | True |
| 323 | U66 | C1823 | C1597 | False | 0 | 1643 | 1162901.0 | 1162901 | 1162901.0 | True |
| 323 | U66 | C1823 | C2359 | False | 0 | 1643 | 1162904.0 | 1162904 | 1162904.0 | True |
| 323 | U66 | C1823 | C2084 | False | 0 | 1643 | 1162909.0 | 1162909 | 1162909.0 | True |


Campaign 4: 35 logins, 8 red team logins, users U1145 (graph: graphs/new-host_campaign_4.png)

| window | user | src_host | dst_host | new_pair | red | incident | event_time | first_time | first_ok_time | success |
|---|---|---|---|---|---|---|---|---|---|---|
| 298 | U1145 | C2877 | C1640 | False | 0 | 667 | 1072828.0 | 1072828 | 1072828.0 | True |
| 298 | U1145 | C2877 | C585 | False | 0 | 667 | 1072828.0 | 1072828 | 1072828.0 | True |
| 298 | U1145 | C2877 | C625 | False | 0 | 667 | 1072828.0 | 1072828 | 1072828.0 | True |
| 298 | U1145 | C2877 | C743 | False | 0 | 667 | 1072828.0 | 1072828 | 1072828.0 | True |
| 298 | U1145 | C2877 | TGT | False | 0 | 667 | 1072828.0 | 1072828 | 1072828.0 | True |
| 298 | U1145 | C2877 | C3173 | False | 0 | 667 | 1072938.0 | 1072938 | 1072938.0 | True |
| 298 | U1145 | C2877 | C2106 | False | 0 | 667 | 1072963.0 | 1072963 | 1072963.0 | True |
| 298 | U1145 | C2877 | C2327 | False | 0 | 667 | 1073146.0 | 1073146 | 1073146.0 | True |
| 298 | U1145 | C2877 | C467 | False | 0 | 667 | 1073333.0 | 1073333 | 1073333.0 | True |
| 298 | U1145 | C17693 | C8410 | True | 0 | 667 | 1074157.0 | 1074157 | nan | False |
| 298 | U1145 | C17693 | C2388 | True | 1 | 667 | 1075096.0 | 1075096 | 1075096.0 | True |
| 298 | U1145 | C1879 | C1065 | True | 0 | 667 | 1075151.0 | 1075151 | 1075151.0 | True |

## Notes
- Edge recall can only be as high as the share of red team hours that were flagged at all (the alert budget limits it).
- Joining uses new login pairs only, so ordinary logins of busy users do not join incidents.
- Labels are not an input to the scorer or the joining; they grade the result. The user sample includes every red team user (see labelfree_report.md). Nothing here was tuned on the test split; the gap and the busy-computer threshold were fixed in advance.
