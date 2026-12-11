# Step 6: single-feature scan and a combined score of the best features

Each feature is ranked inside (split, account type). Direction, the best features and k are chosen on validation only. Test is read once.

## A. Single-feature ROC-AUC (direction fixed on validation). Rank correlation between validation and test: 0.90

| feature | direction | auc_val | auc_test |
|---|---|---|---|
| auth_src_hosts | higher | 0.875 | 0.79 |
| auth_new_dst_hosts | higher | 0.837 | 0.786 |
| auth_dst_hosts | higher | 0.832 | 0.745 |
| auth_total | higher | 0.742 | 0.699 |
| flow_cnt | higher | 0.736 | 0.676 |
| flow_dst_ports | higher | 0.726 | 0.646 |
| proc_rare_cnt | higher | 0.724 | 0.726 |
| flow_bytes_sum | higher | 0.703 | 0.681 |
| flow_pkts_sum | higher | 0.697 | 0.657 |
| flow_dst_hosts | higher | 0.689 | 0.614 |
| proc_hosts | higher | 0.687 | 0.674 |
| proc_distinct | higher | 0.663 | 0.652 |
| proc_start_cnt | higher | 0.656 | 0.641 |
| auth_fail_cnt | higher | 0.656 | 0.588 |
| auth_fail_ratio | higher | 0.654 | 0.587 |
| dns_rare_cnt | higher | 0.63 | 0.416 |
| auth_logon_type_entropy | higher | 0.611 | 0.581 |
| auth_off_hours | lower | 0.595 | 0.602 |
| flow_bytes_per_flow | lower | 0.579 | 0.481 |
| flow_unseen_dst_ratio | lower | 0.534 | 0.505 |
| flow_rare_dst_ratio | lower | 0.53 | 0.501 |
| auth_net_logon_ratio | lower | 0.527 | 0.5 |
| dns_distinct_resolved | higher | 0.513 | 0.538 |
| dns_query_cnt | higher | 0.513 | 0.537 |
| dns_per_host_max | higher | 0.512 | 0.536 |
| proc_new_cnt | lower | 0.505 | 0.472 |

## B. Validation: top-k features combined by mean rank

| k | roc_auc | tpr@1%fpr | recall@1000/day | w_roc_auc | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|
| 1 | 0.8716 | 0.3457 | 0.4074 | 0.8751 | 0.2469 | 0.0051 | 197.6571 |
| 2 | 0.9408 | 0.4815 | 0.6543 | 0.9413 | 0.3210 | 0.0066 | 152.5381 |
| 3 | 0.9129 | 0.4691 | 0.6296 | 0.9142 | 0.3210 | 0.0065 | 153.0411 |
| 5 | 0.8714 | 0.4074 | 0.4444 | 0.8713 | 0.1852 | 0.0038 | 264.0431 |
| 8 | 0.8375 | 0.2346 | 0.2963 | 0.8382 | 0.2222 | 0.0045 | 220.6377 |
| 12 | 0.8043 | 0.2469 | 0.2593 | 0.8048 | 0.1852 | 0.0038 | 264.9563 |

Chosen on validation by w_recall@1000/day: k = 2

## C. Test, read once

| score | roc_auc | tpr@1%fpr | recall@1000/day | w_roc_auc | w_recall@1000/day | w_precision@1000/day | w_alerts_per_hit@1000/day |
|---|---|---|---|---|---|---|---|
| auth_new_dst_hosts alone (the rule) | 0.7765 | 0.2815 | 0.4074 | 0.7351 | 0.1704 | 0.0058 | 172.4847 |
| top 2 features chosen on validation | 0.8607 | 0.3926 | 0.5185 | 0.8625 | 0.1259 | 0.0043 | 232.6257 |

## Notes
- Validation holds 81 attack hours and most of its red team events are on one day (day 8), so the choice of features and k is noisy.
- The same tie-break noise seed is used for every score. The rule's value can differ slightly from the five-seed mean in step 4.
- Single features are scored with no model; this is a diagnostic, not a new detector.
