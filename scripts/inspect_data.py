"""STEP 1: inspect the dataset before modelling.

Answers: how big is each source per day, and WHEN does red-team activity happen?
Usage:
  python scripts/inspect_data.py --data-dir data/raw --day-range 0 9
Writes outputs/inspection_report.md, inspection.json and redteam_users.txt.
"""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))  # run without installing
import argparse, json, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ifbaseline.ingest.readers import iter_events, read_redteam
from ifbaseline.ingest.schemas import SECONDS_PER_DAY as D
from ifbaseline.normalise.accounts import split_user, account_type


def scan(data_dir, kind, day_range, chunksize):
    stats, per_day, extra = Counter(), Counter(), Counter()
    for ch in iter_events(data_dir, kind, chunksize, day_range, stats):
        per_day.update((ch["time"] // D).value_counts().to_dict())
        if kind == "auth":
            extra["fail"] += int((ch["outcome"].str.lower().str.startswith("fail")).sum())
            at = account_type(split_user(ch["src_user"])["user"])
            extra["machine_src"] += int((at == "machine").sum())
            extra["human_src"] += int((at == "human").sum())
    return dict(stats), {int(k): int(v) for k, v in sorted(per_day.items())}, dict(extra)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data/raw")
    ap.add_argument("--out-dir", default="outputs")
    ap.add_argument("--day-range", nargs=2, type=int, default=None, metavar=("FIRST", "LAST"))
    ap.add_argument("--sources", nargs="+", default=["auth", "proc", "flows", "dns"],
                    choices=["auth", "proc", "flows", "dns"], help="log sources to scan (redteam is always read)")
    ap.add_argument("--chunksize", type=int, default=1_000_000)
    a = ap.parse_args()
    out = Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    dr = tuple(a.day_range) if a.day_range else None
    rep, md = {}, ["# Dataset inspection report\n", f"Day range scanned: {dr or 'ALL'}\n"]

    red = read_redteam(a.data_dir)
    red["day"] = red["time"] // D
    ru = split_user(red["user"])["user"]
    rep["redteam"] = {"events": len(red), "users": int(ru.nunique()),
                      "src_hosts": int(red["src_host"].nunique()),
                      "dst_hosts": int(red["dst_host"].nunique()),
                      "first_day": int(red["day"].min()), "last_day": int(red["day"].max()),
                      "events_per_day": {int(k): int(v) for k, v in red["day"].value_counts().sort_index().items()}}
    (out / "redteam_users.txt").write_text("\n".join(sorted(ru.unique())))
    md += ["## Red team (ground truth)\n", f"- events: {len(red)}, users: {ru.nunique()}",
           f"- first day: {rep['redteam']['first_day']}, last day: {rep['redteam']['last_day']}",
           f"- events per day: {rep['redteam']['events_per_day']}",
           f"- top source computers: {red['src_host'].value_counts().head(5).to_dict()}\n"]

    for kind in a.sources:
        print(f"scanning {kind} ...", flush=True)
        stats, per_day, extra = scan(a.data_dir, kind, dr, a.chunksize)
        if stats.get("truncated"): print(f"NOTE: {kind} file is truncated; analysed the readable part only")
        stats["days_covered"] = f"0..{stats.get('max_time', 0) // D}"
        rep[kind] = {"stats": stats, "per_day": per_day, "extra": extra}
        md += [f"## {kind}\n", f"- rows read/kept/rejected: {stats}", f"- per day: {per_day}"]
        if extra: md.append(f"- extra: {extra}")
        md.append("")
    (out / "inspection.json").write_text(json.dumps(rep, indent=2))
    (out / "inspection_report.md").write_text("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
