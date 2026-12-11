"""Run the whole pipeline in order, from the raw LANL files to every report.

  python scripts/run_all.py --data-dir "D:\\Downloads\\project_data"

Steps (each writes its own report under outputs/):
  2   sample users, aggregate logs into user-hours, build the 26 features   (slow: hours)
  3   train and score the Isolation Forests, source ablation
  pop count the census population for population scaling
  3b  five seeds and population-scaled evaluation
  4   rule baseline, TPR at 1% FPR, linking of flagged hours
  5   blend of the forest and the rule
  6   single-feature scan
  7   forest trained on the strongest features
  8   multi-step reconstruction across computers (attack paths)
  9   per-user behaviour profiles

Use --from / --to to run part of it, for example --from 8 --to 9. Finished stages of step 2 are cached; a folder
cached before 6 Dec 2026 has no manifest, so add --reuse-unverified to use it.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse
import subprocess
import time

ORDER = ["2", "3", "pop", "3b", "4", "5", "6", "7", "8", "9"]


def commands(a):
    py, cfg, here = sys.executable, ["--config", a.config], pathlib.Path(__file__).resolve().parent
    s = lambda name: str(here / name)
    seeds = ["--seeds", str(a.seeds)]
    return {
        "2": [py, s("run_step2.py"), "--data-dir", a.data_dir] + cfg + (["--reuse-unverified"] if a.reuse_unverified else []),
        "3": [py, s("run_step3.py")] + cfg,
        "pop": [py, s("count_population.py"), "--data-dir", a.data_dir] + cfg,
        "3b": [py, s("run_step3b.py")] + seeds + cfg,
        "4": [py, s("run_step4.py")] + seeds + cfg,
        "5": [py, s("run_step5.py")] + seeds + cfg,
        "6": [py, s("run_step6.py")] + cfg,
        "7": [py, s("run_step7.py")] + seeds + cfg,
        "8": [py, s("run_step8.py"), "--data-dir", a.data_dir] + cfg,
        "9": [py, s("run_step9.py")] + seeds + cfg,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True, help="folder with auth, proc, flows, dns and redteam files")
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--from", dest="start", default="2", choices=ORDER)
    ap.add_argument("--to", dest="end", default="9", choices=ORDER)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--reuse-unverified", action="store_true",
                    help="step 2: reuse cached tables made before the cache manifests existed (6 Dec 2026)")
    a = ap.parse_args()
    steps = ORDER[ORDER.index(a.start): ORDER.index(a.end) + 1]
    cmd = commands(a)
    t_all = time.time()
    for st in steps:
        print(f"\n===== step {st} =====", flush=True)
        t0 = time.time()
        r = subprocess.run(cmd[st])
        if r.returncode != 0:
            print(f"\nstep {st} failed (exit code {r.returncode}). Fix the error above, then continue with --from {st}.")
            sys.exit(r.returncode)
        print(f"step {st} finished in {time.time() - t0:.0f} s", flush=True)
    print(f"\nall steps finished in {(time.time() - t_all) / 60:.1f} min")


if __name__ == "__main__":
    main()
