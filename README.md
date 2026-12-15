# AI-Assisted Multisource Cybersecurity Event Correlation and Multi-Step Attack Reconstruction Using Behavioural Analytics

MCA Project Work (25PRJ312), AMC Engineering College, Bengaluru.
Student: Pavan Kumar N. Guide: Dr. G. Kadiravan.
Version 1.0 (8 Dec 2026), in two editions built by `scripts/make_release.py`:

- **Academic Edition v1.0**: the research project described below, on the public LANL Cyber1 dataset.
- **Operational Edition v1.0 beta**: the same research project plus LATERAL's live part, which watches a demo employee
  intranet and one Windows computer on your own network, detects with 19 rules and a behaviour model (an Isolation
  Forest), and helps an analyst investigate. It is a
  research prototype for a controlled demonstration, not a production security product.

Release 1.0.0 (7 Dec 2026, research only) is kept unchanged. The SHA-256 checksums of delivered files are kept beside
the zips, not inside them.

| Document | For |
|---|---|
| `INSTALLATION.md` | installing and running the live part on Windows, and what to do when something goes wrong |
| `USER_GUIDE.md` | the console's live pages, roles, incidents, the intranet, the historical replay |
| `ARCHITECTURE.md` | how the live part fits together, its data and its detection rules |
| `SECURITY.md` | what is protected, how, and the known gaps |
| `API_DOCUMENTATION.md` | the API's routes and the event format |
| `operational/LAN_GUIDE.md` | the phone test on your own network, and the Windows collector |
| `LIVE_DEMO_GUIDE.md` | a demo script and the end-to-end checklist |
| `TEST_REPORT.md` | what was tested, where, and the results |
| `RESEARCH_LIMITATIONS.md` | every known limit of the research results and of the live beta |
| `CHANGELOG.md` | what changed in each version |
| `DEVELOPMENT_PROGRESS.md` | the 42-point corrections list, point by point |

The Academic Edition carries `README.md`, `RESEARCH_LIMITATIONS.md`, `TEST_REPORT.md` and `CHANGELOG.md`; the other
documents come with the Operational Edition.

The rest of this file is about the research part.

This project reads four kinds of enterprise security logs (logins, program starts, DNS lookups and
network flows) from the public LANL Cyber1 dataset, turns them into one record per user and hour,
and ranks the hours with an unsupervised Isolation Forest. Flagged hours are linked into incidents,
incidents are joined across computers into attack paths, and each user is compared with their own
normal behaviour. The red team file is never an input to the model, but the main experiment used it before
grading in two ways: every red team user was put into the user sample, and the 24 training hours that match red
team records were left out of training and of the usual-behaviour references. `scripts/run_labelfree.py` repeats
the experiment without either. The new-host rule keeps its result there; the forest falls from 18.2% to about 11%
of the attack hours found at real-network scale (`results/labelfree_report.md`).

## What the code does

| Step | Script | What it does |
|---|---|---|
| 1 | `inspect_data.py` | Checks the format and size of the raw files |
| 2 | `run_step2.py` | Samples users, groups events by user and hour, builds 26 features |
| 3 | `run_step3.py` | Trains one Isolation Forest for human and one for machine accounts, scores, source ablation |
| pop | `count_population.py` | Counts the user population for population scaling |
| 3b | `run_step3b.py` | Repeats step 3 over five seeds and scales the results to the full population |
| 4 | `run_step4.py` | Rule baseline (destination computers new to the user), TPR at 1% FPR, linking of flagged hours into incidents |
| 5 | `run_step5.py` | Blend of the forest score and the rule |
| 6 | `run_step6.py` | Scores each feature on its own |
| 7 | `run_step7.py` | Forest trained only on the strongest features |
| 8 | `run_step8.py` | Multi-step reconstruction: logins between computers inside each incident, incidents joined into campaigns across computers, attack path graphs |
| 9 | `run_step9.py` | Per-user behaviour profiles and a profile-based score |
| paper | `paper_analyses.py` | User-level bootstrap and alert-list comparison used in the research paper |
| app | `export_app_data.py` | Copies the files the web application needs into `app_data/` |
| check | `check_brute_variant.py` | One alternative for the brute-force tag, compared on the validation days only (read by `check_after_review2.py`) |
| check | `check_after_review2.py` | Checks added after Review-2, on `app_data/` only: attack association rate of the ATT&CK suggestions, joining incidents on a shared source computer, and a live threshold fixed on the validation days |
| review | `run_labelfree.py` | Label-free check: the experiment repeated without putting every red team user into the sample and without removing red team hours from training (setups A to D) |
| review | `scan_auth_times.py` | Reads the raw auth file once more for the exact second of each login between computers and for how many users share each computer |
| review | `run_step8b.py` | Failed-only login pairs, strong edges (new, successful, rare destination) and campaign purity |
| review | `check_strong_threshold.py` | How few training-day users a destination may have for a strong edge, chosen on the validation days |
| review | `check_live_budget.py` | Score replay with a daily alert budget (queue) against the fixed threshold |
| review | `check_combined_queue.py` | One alert queue fed by the forest and the rule in turn, at the same budget |
| review | `check_sample_robustness.py` | The results on ten random 80% subsets of the normal users |

The rows marked *review* were added on 6 Dec 2026 after an external review of the project.

Every choice (feature set, blend weight, scoring variant) is made on the validation days only, and each step of the
main experiment then reads the test days once, for the choice it has made. Steps 5 to 9 were designed after the test
results of steps 3 and 4 were known, so they are blind only in the sense that nothing was tuned on the test days.
The checks added after Review-2 and on 6 Dec 2026 reuse the test days, so their test numbers are not blind.

## Setup

Python 3.11 or newer (Streamlit 1.67, which the app needs, does not install on 3.10). The test suite passes on
Python 3.11, 3.12 and 3.13 on Linux (results in `TEST_REPORT.md`); the lock file was made with 3.13. The live part ran
on the Windows 11 laptop with Python 3.14.5, where the suite also passes (8 and 9 Dec 2026).

    pip install -r requirements.txt

`requirements.txt` gives the lowest versions that work. `requirements-lock.txt` gives the exact versions of the
clean environment in which the tests and the main experiment were last checked (6 Dec 2026, see
`results/clean_env_check.md`); use it to repeat the results as closely as possible:

    pip install -r requirements-lock.txt

Optional, so `import ifbaseline` works everywhere:

    pip install -e .

The scripts also run without installing; each one finds the `src` folder by itself.

## Data

Download from https://csr.lanl.gov/data/cyber1/ and put the files in one folder, for example
`D:\Downloads\project_data`, named `auth.txt.gz` (or `auth.txt`), `proc.txt.gz`, `flows.txt.gz`,
`dns.txt.gz` and `redteam.txt.gz`. Only days 0 to 15 are used (see `config/default.yaml`).

## Run everything with one command

    python scripts/run_all.py --data-dir "D:\Downloads\project_data"

Step 2 reads hundreds of millions of log lines and takes several hours; run it overnight. It caches
its work in `interim/`, so an interrupted run continues where it stopped. Each cached table is written with a
manifest (`*.manifest.json`) that records the size and date of the raw files, the sampled users, the day range and
the code version that made it. A cached table is reused only when its manifest matches the current run; when the
settings or the raw files have changed, step 2 makes the table again, so a cache built from other users or other
data is never mixed in. Folders made before the manifests existed (6 Dec 2026) have none, and step 2 stops on them
rather than guess. To use such a folder knowingly, add `--reuse-unverified` (to `run_all.py` or `run_step2.py`);
to rebuild it, give `run_step2.py` the option `--force`. The other steps take
seconds to a few minutes each on a laptop with 16 GB of memory.

To run part of the pipeline, for example only the last two steps:

    python scripts/run_all.py --data-dir "D:\Downloads\project_data" --from 8 --to 9

Each step can also be run alone, for example `python scripts/run_step8.py --data-dir "D:\Downloads\project_data"`.

## Web application

The folder `app/` and the file `streamlit_app.py` hold a web application with ten pages: overview,
alert queue (with the behavioural deviation indicators of each hour, how rare it is in plain words, and whether
the rule flags it too), score replay (a replay of the recorded test days hour by hour, with a daily alert budget),
incidents (each with a story in plain words, suggested MITRE ATT&CK tags as hypotheses with their attack
association rate, a PDF report and a simulated analyst decision with a downloadable block list), candidate attack
paths (a hop map for each incident or small campaign with the time of each login to the minute, failed attempts
folded apart, and a summary for a large campaign), user profiles, analyst workload (how many
attack hours a team of a given size catches each day, at real-network scale), evaluation, a page that scores
a CSV file uploaded by the user, and a guide that explains every number and holds the model card.
It is a research prototype for analyst-assisted investigation, not a production system. The application never
blocks an account by itself; the block list is a simulation for the analyst. It reads only the folder `app_data/`, so it can run on a computer or server
that does not have the raw LANL files. The code zip carries no data tables: unpacked alone, the application shows a
message pointing to `MCA_Project_Demo_with_app_data.zip` (or to `scripts/export_app_data.py`) instead of starting.

1. Prepare `app_data/` once, on the computer that holds the data and the outputs of steps 2 and 3:

       python scripts/export_app_data.py --data-dir "D:\Downloads\project_data"

   It takes several minutes (it reads the login table of step 2 and trains the forests for all five seeds) and prints the size of the folder.

2. Run it on your own computer:

       streamlit run streamlit_app.py

   The browser opens at http://localhost:8501. The first visit trains the forests (about ten seconds);
   later visits reuse them.

   For a demonstration on shared Wi-Fi (for example in college), start it so that only this computer
   can open it:

       streamlit run streamlit_app.py --server.address localhost

   The interface is a dark console: the pages are grouped as Monitor, Investigate and Model in the
   sidebar, each page has a one-line subtitle, and the full explanations are on the Guide page. For
   screenshots that print well, start the light version of the same interface with the command written
   at the top of `.streamlit/config.toml` (it sets `CONSOLE_THEME=print` and a light theme; nothing else
   changes). The IBM Plex fonts are bundled in `static/fonts/` (SIL Open Font License), so the app looks
   the same without an internet connection. Tested with Streamlit 1.67 and Altair 5.5 and 6.3.

3. Publish it on Streamlit Community Cloud (free):
   - push the project folder, including `app_data/`, to a public GitHub repository. The data files in
     `app_data/` (about 26 MB, largest file 24.8 MB, within GitHub's 100 MB limit per file) are left out
     of the code zip on purpose and come in the separate demo zip, so build the repository from the full
     project folder or from the demo zip;
   - sign in at https://share.streamlit.io with the same GitHub account;
   - choose *Create app*, pick the repository, branch `main` and main file `streamlit_app.py`;
   - under *Advanced settings* choose Python 3.12, then *Deploy*.

   The first build takes a few minutes. The app gets an address of the form
   `https://<name>.streamlit.app`, which can be opened from any phone or laptop. An app that nobody
   opens for several days goes to sleep; the first visitor after that wakes it with one click.

The forests are trained when the app starts, not loaded from a saved file, so the numbers on the
screen are produced by the same code as the reports in `results/`.

Measured memory use: about 1.1 GB after every page has been opened, with a peak of 1.6 GB (30 Nov 2026);
Community Cloud allows an app up to 2.7 GB. Uploads are limited to 5,000 rows and 64 columns, and the
file is checked row by row before pandas reads it, so one visitor's upload cannot use up that memory or
keep the app busy for long: the largest file allowed takes about 3 seconds to score. Errors on the published app show only their type, not file paths or code.

## Reproducing the checks added after Review-2 and on 6 Dec 2026

Each check below writes the file named in the last column. They need the outputs of steps 2 and 3 (`interim/`
and `outputs/features.parquet`); only `scan_auth_times.py` reads the raw logs again. Run them in this order,
because some read what an earlier one wrote. Times are wall-clock times measured on 6 Dec 2026 on a two-core
cloud machine (`scan_auth_times` on the laptop that holds the raw files); a laptop with more cores is faster.

| # | Command | Reads | Writes | Time |
|---|---|---|---|---|
| 1 | `python scripts/run_step2.py --data-dir D:\Downloads\project_data --stage features --labelfree` | `interim/` | `outputs/features_labelfree.parquet` (and `features.parquet` again, unchanged) | 40 s |
| 2 | `python scripts/scan_auth_times.py --data-dir D:\Downloads\project_data` | raw `auth.txt`, `outputs/` | `interim/edge_times.parquet`, `interim/host_hour_users.parquet` | about 7 min with `scan_auth_times.awk` (mawk), longer in Python |
| 3 | `python scripts/export_app_data.py --data-dir D:\Downloads\project_data` | `interim/`, `outputs/` | `app_data/` (now with the exact login times) | 33 s |
| 4 | `python scripts/run_labelfree.py` | both feature tables | `results/labelfree_report.md`, `labelfree_metrics.csv` | 4 min |
| 5 | `python scripts/run_step8.py --data-dir D:\Downloads\project_data` | `interim/`, `outputs/features.parquet` | `outputs/step8/` (copied to `results/step8_report.md` and `results/step8_graphs/`) | 13 s |
| 6 | `python scripts/run_step8b.py --data-dir D:\Downloads\project_data` | `interim/`, `outputs/features.parquet` | `results/step8b_report.md`, `step8b_metrics.csv` | 1 min |
| 7 | `python scripts/check_strong_threshold.py` | `interim/auth_edges.parquet`, `outputs/features.parquet` | `results/strong_threshold_scan.md`, `.csv` | 10 s |
| 8 | `python scripts/check_brute_variant.py val 42,43,44,45,46` | `app_data/` | `results/brute_variant_val.csv` | 4 min |
| 9 | `python scripts/check_after_review2.py` | `app_data/`, `results/brute_variant_val.csv` | `results/after_review2_report.md` and three CSV files | 11 min |
| 10 | `python scripts/check_live_budget.py` | `app_data/` | `results/live_budget_report.md`, `live_budget.csv` | 1 min |
| 11 | `python scripts/check_combined_queue.py` | both feature tables | `results/combined_queue_report.md`, `.csv` | 3 min |
| 12 | `python scripts/check_sample_robustness.py` | both feature tables | `results/sample_robustness_report.md`, `.csv` | 2 min |

Steps 1, 3 to 8, 11 and 12 were run a second time on 6 Dec 2026 with these commands (step 3 into a separate
folder). Every report and CSV file came out byte-for-byte the same as the delivered one, and the feature tables
and the `app_data/` tables are equal in every value (`app_data/pipeline.png` is a fixed picture that the export
does not write). Steps 9 and 10 wrote the delivered reports in their last run that day; the numbers their code
change did not touch equal the run before. Step 2 needs the raw auth file and was run once, on the laptop; its
login counts match the hourly login table for all 153,115 edges.

Which results are blind: in the main experiment each step chose its settings on the validation days and then
read the test days once. The checks in this table were added after the test results were known, so their test
numbers are not blind, even where their own choices were made on the validation days.

## Outputs

| Folder | Contents |
|---|---|
| `outputs/` | `features.parquet`, `sample_users.csv`, `sample_meta.json` |
| `outputs/step3/` | `step3_report.md`, `step3b_report.md`, metrics, top-300 alert lists with reasons |
| `outputs/step4/` to `outputs/step7/` | report and metrics of each step |
| `outputs/step8/` | `step8_report.md`, campaign timelines (`campaign_*.csv`), attack path graphs (`graphs/*.png`) |
| `outputs/step9/` | `step9_report.md`, `user_profiles.csv` |
| `interim/` | aggregated tables from step 2 (safe to delete; re-created by step 2) |

The folder `results/` holds the reports produced on the real data for this submission.

## Main results (test days 12 to 15, mean over five seeds)

| Measure | Isolation Forest | New-host rule |
|---|---|---|
| ROC-AUC | 0.718 ± 0.031 | 0.820 ± 0.016 |
| Attack hours found at 1,000 alerts a day | 31.7% | 40.3% |
| Same, scaled to the full population | 18.2% | 18.2% |
| Alerts for each real hit, population-scaled | 163 | 162 |
| Same as row 3, label-free check (20 random draws, an emulation) | 11.3% | 17.6% |

* The forest does not detect better than a one-line rule that counts destination computers new to
  the user. Its added value is one score from four sources and a list of what is unusual about each hour.
* The equal 18.2% depends on how the sample was prepared. Without the label file before grading (every
  red team user put into the sample, called label-informed sampling here, and red team hours removed from
  training, called training purification), the forest finds about 11% and the rule about 18%
  (`results/labelfree_report.md`). The label-free random sample is an emulation inside the existing sample,
  not a fully independent experiment: each draw keeps the same 2,500 randomly chosen users and only decides
  at random which red team users stay in. The forest's ROC-AUC goes up in the same check, so the
  forest ranks the whole test period better there but puts fewer attack hours into the top of each day.
  The spread between random samples is wide (standard deviation 5 points for the forest, 10 for the rule).
* Using all four sources finds more attack hours at the top of the ranking than logins alone.
* Linking flagged hours of one user into incidents cuts the items to review by 62% (seed 42).
* Inside the flagged incidents, the reconstruction recovers about half of the red team logins between
  computers at 1,000 alerts a day with the forest (49.8%, five seeds; 51% with seed 42) and 62% with the rule,
  and every recovered attack login is a login pair never seen in training. No red team login pair failed every
  time. Keeping only strong edges (new pair, at least one success, a destination at most 10 users reached in
  training) keeps 38% of the red team logins and raises their share of the edges from 1.2% to 8.8%; joining
  incidents through strong edges halves the largest campaign (`results/step8b_report.md`). These are candidate
  attack paths for an analyst, not confirmed attack sequences. The first joining rule (one incident reaches a computer that another leaves)
  mixed benign and attack incidents. Joining on a shared source computer, tested after Review-2 on the
  validation days first, puts 24 of the 25 red team incidents into shared campaigns on the test days
  (forest, 1,000 alerts a day, mean of five seeds), but only about 1% of the logins in those campaigns are
  red team logins (`results/after_review2_report.md`). Campaigns are joined on the exact second of the first
  successful login (`interim/edge_times.parquet`). Since that change, the shared-source rule on its own lowers
  the red team share of the logins on the validation days at 1,000 alerts a day, so it passes the validation
  test it was adopted on only together with strong edges, which is what the application uses by default
  (report Section 8.13). On the hop maps, a computer continues a path only from the second it was reached;
  before 7 Dec 2026 a same-hour login that left it earlier could be drawn as a continuation.
* Per-user behaviour profiles alone are a weak detector here (3.0% of attack hours found at
  population scale). A first version without a minimum spread found 7.4%; the minimum spread was
  added after that result had been seen, so both are reported.
* Neither training on the strongest features nor blending the forest with the rule helped.
* Of the suggested ATT&CK tags, only the two lateral movement tags have a high attack association rate (19%
  and 31% of tagged test incidents held a red team hour, against 1.7% of all incidents). This is an association
  with attack-containing incidents; the data does not say which technique each red team event used.
* A score threshold fixed on the validation days gives 1.4 to 2.3 times as many alerts on the test days as on
  the validation days (2.0 to 2.4 times the aim). A queue that takes at most the budget each day, highest score
  first, keeps every day within budget and catches as many attack hours as the daily top list picked after
  each day had ended (42.4 against 42.8 of 135 for the forest at 1,000 a day, `results/live_budget_report.md`).
* One queue fed by both methods in turn at the same budget gives no consistent gain (19.3% against 18.2% on
  the test days, less than the rule alone on the validation days and in the label-free check).
* On ten random 80% subsets of the normal users the results hold (forest 16.4% ± 1.2, rule 17.9% ± 1.2 at
  population scale).

## Tests

    python -m pytest -q

The research part has 82 tests (the Operational edition adds the live part's tests; `TEST_REPORT.md` has the full
list and results). On small synthetic data they cover the readers, features, model, metrics, baseline, linking,
feature subsets, reconstruction (including the shared-source join, failed-only pairs and strong edges),
profiles, the shared top of the score scale, the cache manifests, the live alert queue, the incident card
(ATT&CK suggestions with their confidence, story, PDF, decision log and the shared-computer note), the attack
path drawing (hop map, folded boxes, failed attempts, exact minutes, row limit and campaign summary) and the
upload checks (size limits, values that cannot be real such as negative counts or shares above 1, and CSV
downloads that a spreadsheet cannot run as formulas). Four regression tests guard the corrections of 6 and
7 Dec 2026: the order of steps on a hop map (two tests), the replay period and the ATT&CK tag check.
`python scripts/make_sample_data.py --out data/sample`
writes a small fake dataset in the LANL format for a quick trial of the whole pipeline.

## Limitations

* Only 135 attack hours (64 attacked users) fall in the test days, and attacks are concentrated on a
  few days, so all numbers carry real uncertainty.
* Only the red team events are labelled; unlabelled suspicious activity counts as a false alert.
* The downloaded login file ends at day 22, so no later test period was possible.
* Population scaling assumes that the users active on day 0 form the population.
* The main experiment used the red team file before grading (see the top of this file); the label-free check
  shows how much that matters.
* Fresh user samples were not drawn from the raw logs again (that needs step 2 to be rerun for hours);
  random subsets of the existing sample stand in for that check.
* Human and machine accounts are told apart by the account name (names ending in `$` and a few built-in
  service names are machine accounts). This is a naming convention of the dataset, not something learned.
* DNS and flow logs carry no user name. A computer's DNS and flow activity in an hour counts for every user
  who logs in from it in that hour; in 99% of the flagged hours with such evidence, the computer was shared
  with other users, so this evidence is host-level, not user-level.
* The score replay is a replay of recorded days, not a live feed.
* Many hours share the top score, and hours tied at the daily cut-off are ordered by the sort, which differs
  between environments. In a clean environment built from `requirements-lock.txt` all 77 research tests of that day passed, steps 5 to 7
  are identical, and every rule result, ROC-AUC and share found at 1,000 alerts a day is the same; 35 cells of
  forest results move slightly, the largest visible one being the share found at 100 alerts a day (9.6% instead
  of the reported 9.8%). The full list is in `results/clean_env_check.md`.

## Dataset

A. D. Kent, "Comprehensive, Multi-Source Cyber-Security Events," Los Alamos National Laboratory, 2015.
