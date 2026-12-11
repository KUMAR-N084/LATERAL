"""Create LATERAL's MongoDB collections, validation rules and indexes, and the default detection rules.
Safe to run again: nothing existing is dropped or overwritten (a rule an administrator changed keeps its settings).

  python scripts\\init_db.py            (from the operational folder; setup.bat runs it)
"""
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pymongo.errors import PyMongoError  # noqa: E402

from lateral_ops import config  # noqa: E402
from lateral_ops.db import get_db, init_db  # noqa: E402


def main() -> int:
    try:
        db = get_db()
        db.command("ping")
    except PyMongoError as exc:
        print(f"Cannot reach MongoDB at {config.MONGO_URI}: {type(exc).__name__}. Is the MongoDB service running?")
        return 1
    report = init_db(db)
    print(f"Database '{config.MONGO_DB}': validators on {', '.join(report['validators']) or 'none'}")
    if report["validator_skipped"]:
        print("  (validators not supported here for:", ", ".join(report["validator_skipped"]) + ")")
    try:
        from lateral_ops.rules import seed_rules
        added = seed_rules(db)
        print(f"Detection rules: {added} added, existing ones kept as they are.")
    except ImportError:
        pass
    print("Collections and indexes are ready.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
