# Research limitations (and what the live part does not prove)

This file collects every known limit of the research results and of the live beta in one place (requirement 38). The
figures come from `README.md` and the files in `results/`; nothing here is new measurement.

## How the research results were obtained

- **Label-informed sampling.** The red team file was never an input to the model, but the main experiment used it
  before grading in two ways: every red team user was put into the user sample, and the 24 training hours that match red
  team records were left out of training and of the usual-behaviour references. Both make the forest look better.
- **The label-free check is an emulation.** `scripts/run_labelfree.py` repeats the experiment without either step, inside
  the same sample of 2,500 users: each of 20 draws decides at random which red team users stay in, with the chance any
  user had. It is the closest emulation of a study that never opened the red team file before grading, not an
  independent experiment. There the forest finds 11.3% of the attack hours at real-network scale (18.2% in the main
  experiment) and the rule 17.6%, with a wide spread between draws.
- **"Blind" means "not tuned on".** Every choice was made on the validation days, and each step of the main experiment
  read the test days once for its choice. Steps 5 to 9 were designed after the test results of steps 3 and 4 were known,
  and the checks added after Review-2 and on 6 Dec reuse the test days, so those numbers are not blind tests.
- **Few attacks.** Only 135 attack hours (64 attacked users) fall in the test days, concentrated on a few days, so every
  number carries real uncertainty. Only red team events are labelled; other suspicious activity counts as a false alarm.
- **Data limits.** The downloaded login file ends at day 22, so no later test period was possible. Population scaling
  assumes the users active on day 0 are the population. Human and machine accounts are told apart by their names (a
  dataset convention, not something learned).
- **Fresh samples.** New user samples were not drawn from the raw logs again; random 80% subsets of the existing sample
  stand in for that check (the results held).
- **Ties.** Many hours share the top score; the order of tied hours at a daily cut-off depends on the environment. In a
  clean environment 35 cells of forest results move slightly (the largest visible change: 9.6% instead of 9.8%);
  rule results, ROC-AUC and the 1,000-a-day shares do not (`results/clean_env_check.md`).

## What the results say, and what they do not

- **Negative results are kept.** The forest does not detect better than a one-line rule that counts destination
  computers new to the user (ROC-AUC 0.718 against 0.820; the same 18.2% at real-network scale only with label-informed
  sampling). Per-user profiles alone are weak (3.0%). Training on the strongest features and blending forest and rule
  did not help. A threshold fixed on the validation days gave 1.4 to 2.3 times as many alerts on the test days; on the
  validation replay it raised 368 alerts a day for an aim of 100. One queue fed by both methods gave no consistent gain.
- **Behaviour explanations are not model attributions.** The "behavioural deviation" shown for an hour is the three
  features furthest from the average training hour, in standard deviations. It says what is unusual about the hour, not
  why the forest scored it as it did: the forest uses all 26 features together.
- **Candidate attack paths, not confirmed attacks.** The reconstruction links flagged hours into incidents, incidents
  into campaigns and logins into paths. These are candidates for an analyst. Joining on a shared source computer puts 24
  of the 25 red team incidents into shared campaigns, but only about 1% of the logins in those campaigns are red team
  logins.
- **ATT&CK tags are suggestions.** Only the two lateral movement tags have a high association with attack-containing
  incidents (19% and 31% of tagged test incidents held a red team hour, against 1.7% of all). The data does not say which
  technique each red team event used, so no tag is a validated classification.
- **Shared computers.** DNS and flow logs carry no user name. A computer's DNS and flow activity in an hour counts for
  every user who logged in from it in that hour; in 99% of the flagged hours with such evidence, the computer was shared,
  so that evidence is host-level, not user-level.

## Corrections made for v1 (requirement 38)

| Point | State |
|---|---|
| Mixed-timestamp reconstruction | Fixed (requirement 5): each link is timed on its own; impossible orders are never linked. |
| Chronological linking verified | Tests for mixed exact and hourly times, impossible order in hours, failed-only departures. |
| Affected evaluations rerun | Step 8 and step 8b were rerun with the old and new code on the project's data: every output file is byte-identical, because every edge in the data has an exact time. |
| Rule baseline preserved | Unchanged; it is reported beside the forest everywhere. |
| Negative results preserved | Yes (above). |
| Label-informed sampling disclosed | At the top of `README.md`, in the console's Guide, and here. |
| Label-free experiment described as an emulation | Here and in `README.md` and `results/labelfree_report.md`. |
| Blind-test wording | "Not tuned on the test days", with the exceptions listed. |
| Explanations vs attribution | Stated in the console's Guide and here. |
| Candidate vs confirmed | Every reconstruction page, the live graph and the reports say "candidate". |
| ATT&CK suggestions vs classification | Stated in the console and here. |
| Shared-host uncertainty | Stated in the console's alert panel, the live incident page and here. |
| Research and operational results separate | Separate pages, separate provenance, separate documents; no research number is used for the live part or the other way round. |

Steps that need the raw LANL files (step 2 onwards) were not rerun for v1, because the raw files are not in the
project package (they are downloaded from LANL). Their results are unchanged from release 1.0.0.

## The live beta

- **Live behaviour model tested on LANL only.** Since 13 Dec 2026 the live part runs an Isolation Forest behaviour
  model beside the 19 rules (requirement 10). It is trained on LANL training days, not on the monitored network: the
  only real normal activity available is the author's own laptop, which he does not want used as training data, so
  learning from the monitored network is a setting, off by default. On a replay of LANL days 6 to 15 (every red-team user and 150 other users; graded on days 12 to 15, `results/live_replay_report.md`) the rules found 33.3% of the 135 attack hours, the model 22.2% and either 43.7% (14 hours only by the model); per normal user and day the rules raised 0.855 alerts and the model 0.093.
  Precision is low for both (3.8% of rule alerts and 10.7% of model alerts covered an attack hour). LANL is not a
  Windows network and its times are hourly, so these figures do not carry over to a real network.
- **Not validated on a real network.** The live rules and the model have been tested for correct behaviour with
  controlled and synthetic events and on the LANL replay. There is no labelled data from a real network, so there is
  no detection or false-alarm rate there. Thresholds are starting values an administrator can change.
- **Small scale.** One laptop, one intranet, one Windows collector. Performance figures, when measured with
  `operational/scripts/measure_performance.py`, hold for that laptop and that load only.
- **Coarse replay.** The historical replay sends one event per account, source and destination computer per hour (the
  grain of the project's exported data), so it shows fewer repeated sign-ins than the raw log had.
- **Sysmon is not a flow record.** Connection rules see that a program connected to an address and port, not how much
  data moved; no rule claims bytes, packets or volume.
- **Who did it.** Activity on a computer used by several accounts cannot be put down to one person without more
  evidence; the console says so where it applies. People are joined across sources only through links an administrator
  verified.
- **Tried on one laptop.** The test suite and the real-MongoDB tests pass there (8 and 9 Dec); the end-to-end checklist,
  the performance measurement and the collector with Sysmon were run there on 9 Dec (see `TEST_REPORT.md`). That shows
  LATERAL working on that laptop, not on other computers or at a larger scale.
