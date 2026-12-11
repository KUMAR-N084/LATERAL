"""Set a new password for a LATERAL console account, from the computer LATERAL runs on (for a forgotten password).
Shows the console usernames first, so a forgotten username can be found too. The password is typed in, never shown,
and never written to a file. The account's open sessions end and its sign-in lock is lifted.

  .venv\\Scripts\\python.exe operational\\scripts\\reset_console_password.py
"""
import getpass
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pymongo.errors import PyMongoError  # noqa: E402

from lateral_ops import security  # noqa: E402
from lateral_ops.db import audit, get_db  # noqa: E402


def main(ask=input, secret=getpass.getpass) -> int:
    try:
        db = get_db()
        db.command("ping")
    except PyMongoError as exc:
        print(f"Cannot reach MongoDB: {type(exc).__name__}. Start the MongoDB service first.")
        return 1
    users = list(db.users.find({}, {"username": 1, "role": 1, "disabled": 1}).sort("username", 1))
    if not users:
        print("There are no console accounts yet. Run setup.bat (it asks for the first administrator).")
        return 1
    print("Console accounts:")
    for u in users:
        print(f"  {u['username']:<20} {u['role']}{'  (disabled)' if u.get('disabled') else ''}")
    name = ask("Username to set a new password for: ").strip().lower()
    user = db.users.find_one({"username": name})
    if user is None:
        print("No such account.")
        return 1
    pw = secret("New password (not shown): ")
    problem = security.password_problem(pw, name)
    if problem:
        print("Password refused:", problem)
        return 1
    if secret("Repeat the new password: ") != pw:
        print("The two passwords differ. Nothing changed.")
        return 1
    db.users.update_one({"_id": user["_id"]}, {"$set": {"password_hash": security.hash_password(pw)}})
    db.sessions.delete_many({"username": name})
    # console sign-ins reach the API from the console's computer, so the address locks are lifted too (intranet locks,
    # kept under "portal:", are left alone)
    db.login_attempts.delete_many({"ok": False, "$or": [{"key": f"user:{name}"}, {"key": {"$regex": "^ip:"}}]})
    audit(db, "reset_console_password.py", "user.password_reset", name, {"by": "local script"})
    print(f"New password set for '{name}'. Sign in to the console with it." +
          ("  Note: this account is disabled; an administrator must enable it." if user.get("disabled") else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
