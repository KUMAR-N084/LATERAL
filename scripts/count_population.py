"""Count the benign users that the random sample represents (needs day 0 of auth only; quick).
  python scripts/count_population.py --data-dir "D:\\Downloads\\project_data"
Writes outputs/sample_meta.json
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ifbaseline.config import load_config
from ifbaseline.sampling import population_counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/default.yaml")
    ap.add_argument("--data-dir", default=None)
    a = ap.parse_args()
    cfg = load_config(a.config)
    meta = population_counts(a.data_dir or cfg["data"]["raw_dir"], cfg)
    out = Path(cfg["data"]["out_dir"]); out.mkdir(parents=True, exist_ok=True)
    (out / "sample_meta.json").write_text(json.dumps(meta, indent=2))
    print(meta)


if __name__ == "__main__":
    main()
