"""Start the Corvane demo intranet (the employee portal).

  python scripts\\run_portal.py

Listens on LATERAL_PORTAL_HOST:LATERAL_PORTAL_PORT (127.0.0.1:5000 unless .env says otherwise; use 0.0.0.0 only to let
the phone and other devices on your own network reach it). Served by Waitress, which runs on Windows without extras.
"""
import logging
import pathlib
import signal
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from waitress import serve  # noqa: E402

from lateral_ops import config  # noqa: E402
from portal.app import create_app  # noqa: E402

if __name__ == "__main__":
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=config.LOG_DIR / "portal.log", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    app = create_app()

    def _interrupt(*_):                            # stop.bat sends Ctrl+Break: stop like Ctrl+C, so queued events are sent
        raise KeyboardInterrupt
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _interrupt)
    print(f"Corvane intranet on http://{config.PORTAL_HOST}:{config.PORTAL_PORT}  (Ctrl+C stops it)")
    try:
        serve(app, host=config.PORTAL_HOST, port=config.PORTAL_PORT, threads=8, ident="corvane")
    except KeyboardInterrupt:
        pass
    finally:
        app.extensions["emitter"].close()          # send what is queued before stopping
