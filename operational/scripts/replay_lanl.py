"""Historical replay mode (requirement 31): recorded LANL Cyber1 sign-ins, sent in time order through the same API, worker
and rules as live events, under a replay source, so every result carries the provenance "replay-lanl" and is never
mixed with live results.

This is the quick demonstration replay: a few hours of sign-ins, to show replayed incidents in the console. It is not a
test of the live part. For that, scripts/replay_test.py replays every event of a random sample of users and grades the
results (results/live_replay_report.md).

What is replayed, and at what grain:
  - flagged-hour sign-ins: app_data/incident_edges.parquet, the project's export of LANL sign-ins between computers for
    hours 192 to 383, taken only from the user-hours that the research forest or the rule flagged (scripts/export_app_data.py),
    one record per (account, source computer, destination computer, hour) with the first time it was seen and whether it
    succeeded. Each record becomes one Windows sign-in event at that first time. Because these hours were already picked
    out by the research detectors, what the live rules find in them says nothing about how often the live part would
    alarm on ordinary activity. The grain is coarser than the raw log (repeated sign-ins of the same pair within an hour
    are one event), and every event says so in its details.
  - red team: data/raw/redteam.txt, LANL's list of red-team sign-ins (time, account, source, destination), each one event
    with details.label "red team", if you put the file there (it is not shipped: download it from LANL). Otherwise
    app_data/redteam_edges.parquet, the same sign-ins by hour, each at the middle of its hour (grain "hour").
    These labels are LANL's; the rules never read them.
Times keep their spacing; they are shifted so that the first replayed hour starts at --anchor (default: --hours before now).

  python scripts\\replay_lanl.py --key <replay source key> --from-hour 200 --hours 6
  python scripts\\replay_lanl.py --dry-run --from-hour 200 --hours 6

Create the key in the console (Sources page, kind "replay"). Running it twice stores nothing twice: event ids are fixed.
"""
import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EDGES = ROOT / "app_data" / "incident_edges.parquet"
REDTEAM = ROOT / "data" / "raw" / "redteam.txt"          # LANL's own file, if you downloaded it (it is not shipped)
REDTEAM_EDGES = ROOT / "app_data" / "redteam_edges.parquet"   # shipped: the same sign-ins, by hour
GRAIN = "one event per account, source and destination computer per hour, at its first time, from the hours the research detectors flagged (incident_edges)"


def _user(u: str) -> str:
    return u.split("@")[0]


def _sid(text: str) -> str:
    """An event id the API accepts (letters, digits and . _ : - only), the same every run."""
    import re
    return re.sub(r"[^A-Za-z0-9._:-]", "_", text)[:128]


def build_events(from_hour: int, hours: int, anchor: datetime, edges_path: Path = EDGES, redteam_path: Path = REDTEAM,
                 limit: int | None = None) -> list[dict]:
    """The replay's events, oldest first."""
    import pandas as pd
    start, end = from_hour * 3600, (from_hour + hours) * 3600
    out = []
    e = pd.read_parquet(edges_path, columns=["user", "window", "src_host", "dst_host", "success", "first_time"])
    e = e[(e["first_time"] >= start) & (e["first_time"] < end)]
    for r in e.itertuples(index=False):
        t = int(r.first_time)
        out.append((t, {"source_event_id": _sid(f"lanl-bg-{t}-{r.user}-{r.src_host}-{r.dst_host}"),
                        "event_type": "windows.logon.success" if r.success else "windows.logon.failure",
                        "outcome": "success" if r.success else "failure", "account": r.user, "host": r.dst_host,
                        "details": {"src_host": r.src_host, "lanl_time": t, "label": "flagged hour", "replay": "LANL Cyber1",
                                    "grain": "hourly edge"}}))
    if not redteam_path.exists() and REDTEAM_EDGES.exists():
        rt = pd.read_parquet(REDTEAM_EDGES)
        rt = rt[(rt["window"] >= from_hour) & (rt["window"] < from_hour + hours)]
        for r in rt.itertuples(index=False):
            t = int(r.window) * 3600 + 1800
            out.append((t, {"source_event_id": _sid(f"lanl-rth-{r.window}-{r.user}-{r.src_host}-{r.dst_host}"),
                            "event_type": "windows.logon.success", "outcome": "success", "account": r.user, "host": r.dst_host,
                            "details": {"src_host": r.src_host, "lanl_time": t, "label": "red team", "replay": "LANL Cyber1",
                                        "grain": "hour (exact time not shipped)"}}))
    if redteam_path.exists():
        for line in redteam_path.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(",")
            if len(parts) != 4 or not parts[0].isdigit():
                continue
            t, user, src, dst = int(parts[0]), _user(parts[1]), parts[2], parts[3]
            if start <= t < end:
                out.append((t, {"source_event_id": _sid(f"lanl-rt-{t}-{user}-{src}-{dst}"), "event_type": "windows.logon.success",
                                "outcome": "success", "account": user, "host": dst,
                                "details": {"src_host": src, "lanl_time": t, "label": "red team", "replay": "LANL Cyber1",
                                            "grain": "single sign-in"}}))
    out.sort(key=lambda x: (x[0], x[1]["source_event_id"]))
    if limit:
        out = out[:limit]
    return [{**ev, "ts": (anchor + timedelta(seconds=t - start)).isoformat()} for t, ev in out]


def send(events: list[dict], post, batch: int = 500, pause: float = 0.0) -> dict:
    """Send in time order, a batch at a time; `post(batch)` returns the API's data. Stops at the first refused request."""
    total = {"accepted": 0, "duplicates": 0, "rejected": 0}
    for i in range(0, len(events), batch):
        data = post(events[i:i + batch])
        total["accepted"] += data["accepted"]
        total["duplicates"] += data["duplicates"]
        total["rejected"] += len(data["rejected"])
        if pause:
            time.sleep(pause)
    return total


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-hour", type=int, default=200, help="first LANL hour to replay (192 to 383 have background data)")
    ap.add_argument("--hours", type=int, default=6)
    ap.add_argument("--anchor", help="ISO time for the start of the first hour (default: --hours before now)")
    ap.add_argument("--key", help="the replay source's key (or LATERAL_REPLAY_SOURCE_KEY in .env)")
    ap.add_argument("--pause", type=float, default=0.5, help="seconds between batches of 500, to keep the laptop responsive")
    ap.add_argument("--dry-run", action="store_true", help="only count what would be sent")
    a = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from lateral_ops import config
    anchor = datetime.fromisoformat(a.anchor) if a.anchor else datetime.now(timezone.utc) - timedelta(hours=a.hours)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=timezone.utc)
    events = build_events(a.from_hour, a.hours, anchor)
    red = sum(e["details"]["label"] == "red team" for e in events)
    print(f"{len(events):,} events for LANL hours {a.from_hour} to {a.from_hour + a.hours - 1} ({red} red-team sign-ins); {GRAIN}.")
    if a.dry_run or not events:
        return 0
    key = a.key or config.get("LATERAL_REPLAY_SOURCE_KEY")
    if not key:
        print("No replay key: create a source of kind 'replay' in the console and pass --key, or set LATERAL_REPLAY_SOURCE_KEY.")
        return 1
    import httpx
    with httpx.Client(timeout=30) as http:
        def post(b):
            r = http.post(f"{config.API_URL}/api/v1/events/batch", headers={"X-Source-Key": key}, json={"events": b})
            r.raise_for_status()
            return r.json()["data"]
        res = send(events, post, pause=a.pause)
    print(f"Done: {res['accepted']:,} stored, {res['duplicates']:,} already there, {res['rejected']:,} refused. Results appear in "
          "the console marked 'LANL replay', apart from live activity.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
