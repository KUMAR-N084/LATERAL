"""Create the first console administrator. Refuses when an active administrator already exists (use the console's
user management for more accounts). The password is typed in and never written to any file.

  python scripts\\create_admin.py
"""
import getpass
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pymongo.errors import PyMongoError  # noqa: E402

from lateral_ops import security  # noqa: E402
from lateral_ops.db import audit, get_db, init_db, now  # noqa: E402


def main() -> int:
    try:
        db = get_db()
        db.command("ping")
    except PyMongoError as exc:
        print(f"Cannot reach MongoDB: {type(exc).__name__}. Start the MongoDB service first.")
        return 1
    init_db(db)
    if db.users.count_documents({"role": "admin", "disabled": False}):
        print("An active administrator already exists. Sign in to the console and use User management instead.")
        return 1
    name = input("Administrator username (letters, digits, . _ -): ").strip().lower()
    if not name or not all(ch.isalnum() or ch in "._-" for ch in name) or not 3 <= len(name) <= 32:
        print("Use 3 to 32 letters, digits, '.', '_' or '-'.")
        return 1
    pw = getpass.getpass("Password (not shown): ")
    problem = security.password_problem(pw, name)
    if problem:
        print("Password refused:", problem)
        return 1
    if getpass.getpass("Repeat the password: ") != pw:
        print("The two passwords differ.")
        return 1
    db.users.insert_one({"username": name, "password_hash": security.hash_password(pw), "role": "admin", "disabled": False,
                         "display_name": name, "created_at": now(), "created_by": "create_admin.py"})
    audit(db, "create_admin.py", "user.create", name, {"role": "admin"})
    print(f"Administrator '{name}' created. Sign in to the console with it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
