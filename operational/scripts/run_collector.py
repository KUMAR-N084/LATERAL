"""Start the Windows collector (Windows only). Run it in a Command Prompt opened with "Run as administrator":

  python scripts\\run_collector.py

It reads the Security log (and Sysmon, if installed) and sends logons, failed logons and program starts to LATERAL.
It changes no Windows setting. Ctrl+C stops it; it carries on from where it stopped next time.
"""
import logging
import pathlib
import signal
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from lateral_ops import config  # noqa: E402
from lateral_ops.sender import HEARTBEAT_SECONDS, Emitter  # noqa: E402


def main() -> int:
    if sys.platform != "win32":
        print("The collector reads Windows event logs, so it runs on Windows only.")
        return 2
    if not config.COLLECTOR_SOURCE_KEY:
        print("Set LATERAL_COLLECTOR_SOURCE_KEY in operational\\.env first (setup.bat writes it, or create a 'windows' source "
              "on the console's Devices and sources page).")
        return 2
    from collector import winlog
    from collector.agent import AlreadyRunning, Collector
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=config.LOG_DIR / "collector.log", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    em = Emitter(config.API_URL, config.COLLECTOR_SOURCE_KEY, config.OUTBOX_DIR, start=False, name="collector",
                 version="collector-1", channels={}, legacy_spool=config.LOG_DIR / "spool" / "collector_spool.jsonl")
    try:
        c = Collector(em, config.RUN_DIR / "collector_checkpoint.json", winlog)
    except AlreadyRunning as e:
        print(f"Not started: {e}. Stop the other one first (or close its window).")
        em.close()
        return 3
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(now=True))
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, lambda *_: stop.update(now=True))      # stop.bat
    print("Windows collector running. Ctrl+C stops it.")
    shown, last_beat = None, 0.0
    while not stop["now"]:
        try:
            n = c.poll_once()
        except Exception as e:                              # keep running; say what went wrong
            c.failed(e)
            logging.exception("poll failed")
            n = 0
        if c.status != shown:
            shown = dict(c.status)
            print("  " + " | ".join(f"{k}: {v}" for k, v in shown.items()), flush=True)
        if time.monotonic() - last_beat > HEARTBEAT_SECONDS:
            last_beat = time.monotonic()
            em.heartbeat()
        if n < 500:
            time.sleep(2)
    em.close()                                              # sends what it can; the rest stays in the outbox
    c.close()
    print("Collector stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
