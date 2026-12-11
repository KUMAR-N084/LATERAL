# Clean-environment check (6 Dec 2026)

Environment: a new virtual environment with Python 3.13.18 and exactly the packages of `requirements-lock.txt`
(`pip freeze` equal to the lock file). The code zip and the demo zip were unpacked into empty folders.

- Tests: `python -m pytest -q` in the code zip: **73 passed** on 6 Dec; after the corrections of 7 Dec, **77 passed**
  in the same environment, and also in fresh environments on Python 3.11.18 and 3.12.3 built from requirements.txt.
  Python 3.10 cannot install the requirements (Streamlit 1.67 needs Python 3.11 or newer).
- Web application: `streamlit run streamlit_app.py` in the demo zip; all ten pages opened without an error. Repeated on 7 Dec with the
  final demo zip: again all ten pages without an error.
- Main experiment: steps 3b, 4, 5, 6, 7 and 9 were run again from the demo zip's `app_data/` and compared cell by
  cell with the delivered reports in this folder (script logic: every cell of every table).

Result: steps 5, 6 and 7 are identical. In steps 3b, 4 and 9, every result of the rule, every ROC-AUC and every
share of attack hours found at 1,000 alerts a day on the sample is identical to four decimals. The 35 cells
below differ; all of them belong to the forest. Most are shares found at 100 alerts a day, where 6 to 17 hours tie
at the 100th place of each test day and the sort decides which of them make the list. The order of tied hours
differs between the laptop on which the November results were made and this environment; the small PR-AUC changes
(which do not depend on that order) suggest that the last digits of some scores differ too. The report keeps the
November values and discloses the visible changes (Section 8.18).

| step | table | row | column | delivered | clean environment |
|---|---|---|---|---|---|
| 3b | A. Sample as evaluated before | MAIN: all 4 sources, separate human/machine models / val / 5 | pr_auc | 0.0118 ± 0.0024 | 0.0117 ± 0.0024 |
| 3b | A. Sample as evaluated before | MAIN: all 4 sources, separate human/machine models / test / 5 | recall@100/day | 0.0978 ± 0.0242 | 0.0963 ± 0.0216 |
| 3b | A. Sample as evaluated before | auth only / val / 5 | recall@100/day | 0.0346 ± 0.0203 | 0.0321 ± 0.0187 |
| 3b | A. Sample as evaluated before | all sources, ONE combined model / val / 5 | recall@100/day | 0.0617 ± 0.0151 | 0.0642 ± 0.0161 |
| 3b | A. Sample as evaluated before | all sources, training NOT purged of attack hours / val / 5 | recall@100/day | 0.0889 ± 0.0135 | 0.0914 ± 0.0110 |
| 3b | A. Sample as evaluated before | all sources, training NOT purged of attack hours / test / 5 | recall@100/day | 0.0844 ± 0.0066 | 0.0815 ± 0.0074 |
| 3b | B. Benign users scaled up to the population | MAIN: all 4 sources, separate human/machine models / val / 5 | w_pr_auc | 0.0034 ± 0.0011 | 0.0032 ± 0.0012 |
| 3b | B. Benign users scaled up to the population | MAIN: all 4 sources, separate human/machine models / test / 5 | w_pr_auc | 0.0026 ± 0.0008 | 0.0025 ± 0.0007 |
| 3b | B. Benign users scaled up to the population | MAIN: all 4 sources, separate human/machine models / test / 5 | w_recall@100/day | 0.0341 ± 0.0154 | 0.0311 ± 0.0122 |
| 3b | B. Benign users scaled up to the population | MAIN: all 4 sources, separate human/machine models / test / 5 | w_alerts_per_hit@1000/day | 163.120 ± 16.374 | 163.128 ± 16.365 |
| 3b | B. Benign users scaled up to the population | auth + proc + flow / val / 5 | w_recall@100/day | 0.0049 ± 0.0068 | 0.0025 ± 0.0055 |
| 3b | B. Benign users scaled up to the population | auth + proc + flow / val / 5 | w_alerts_per_hit@1000/day | 815.634 ± 203.739 | 815.594 ± 203.743 |
| 3b | B. Benign users scaled up to the population | auth + proc + flow / test / 5 | w_recall@1000/day | 0.0756 ± 0.0062 | 0.0741 ± 0.0052 |
| 3b | B. Benign users scaled up to the population | auth + proc + flow / test / 5 | w_precision@1000/day | 0.0026 ± 0.0002 | 0.0025 ± 0.0002 |
| 3b | B. Benign users scaled up to the population | auth + proc + flow / test / 5 | w_alerts_per_hit@1000/day | 392.873 ± 33.133 | 400.079 ± 28.682 |
| 3b | B. Benign users scaled up to the population | auth + proc + dns / test / 5 | w_alerts_per_hit@1000/day | 272.678 ± 37.952 | 272.665 ± 37.962 |
| 3b | B. Benign users scaled up to the population | all sources, ONE combined model / val / 5 | w_alerts_per_hit@1000/day | 387.506 ± 49.637 | 387.544 ± 49.649 |
| 3b | B. Benign users scaled up to the population | all sources, ONE combined model / test / 5 | w_alerts_per_hit@1000/day | 259.812 ± 18.687 | 259.758 ± 18.843 |
| 3b | B. Benign users scaled up to the population | all sources, training NOT purged of attack hours / val / 5 | w_recall@100/day | 0.0247 ± 0.0000 | 0.0272 ± 0.0055 |
| 3b | B. Benign users scaled up to the population | all sources, training NOT purged of attack hours / test / 5 | w_pr_auc | 0.0021 ± 0.0005 | 0.0020 ± 0.0004 |
| 3b | B. Benign users scaled up to the population | all sources, training NOT purged of attack hours / test / 5 | w_recall@100/day | 0.0267 ± 0.0112 | 0.0252 ± 0.0099 |
| 3b | B. Benign users scaled up to the population | all sources, training NOT purged of attack hours / test / 5 | w_alerts_per_hit@1000/day | 172.684 ± 15.407 | 172.675 ± 15.406 |
| 4 | A. Rule baseline against the Isolation Forest | Isolation Forest (4 sources) / test | recall@100/day | 0.0978 ± 0.0242 | 0.0963 ± 0.0216 |
| 4 | A. Rule baseline against the Isolation Forest | Isolation Forest (4 sources) / test | w_alerts_per_hit@1000/day | 163.1204 ± 16.3736 | 163.1278 ± 16.3650 |
| 4 | A. Rule baseline against the Isolation Forest | Isolation Forest (4 sources) / val | pr_auc | 0.0118 ± 0.0024 | 0.0117 ± 0.0024 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / val / 1000 | incidents | 1033 | 1032 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / val / 1000 | incidents_per_attack_incident | 68.867 | 68.8 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | incidents | 208 | 209 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | reduction | 0.48 | 0.478 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | attack_incidents | 14 | 13 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | attacked_users_caught | 0.188 | 0.172 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | alerts_per_hit | 22.222 | 23.529 |
| 4 | B. Linking at a gap of 6 hours | Isolation Forest (4 sources) / test / 100 | incidents_per_attack_incident | 14.857 | 16.077 |
| 4 | C. Effect of the gap size | Isolation Forest (4 sources) / 3 | incidents | 1782 | 1783 |
| 9 | B. Forest, rule and behaviour profile | Isolation Forest / val | pr_auc | 0.0118 ± 0.0024 | 0.0117 ± 0.0024 |
