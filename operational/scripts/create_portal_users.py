"""Accounts for the Corvane demo intranet (the employee portal). These are separate from the LATERAL console accounts.

  python scripts\\create_portal_users.py --demo                   six made-up employees, random passwords shown once
  python scripts\\create_portal_users.py --add priya --name "Priya Das" --department finance [--admin]
                                                                   asks for the password
  python scripts\\create_portal_users.py --reset asha              a new random password, shown once
  python scripts\\create_portal_users.py --disable asha            signs the person out and blocks sign-in

Passwords are never written to a file. Write the demo ones down when they are shown.
"""
import argparse
import getpass
import pathlib
import secrets
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pymongo.errors import DuplicateKeyError, PyMongoError  # noqa: E402

from lateral_ops import security  # noqa: E402
from lateral_ops.db import audit, get_db, init_db, now  # noqa: E402
from portal.documents import DEPARTMENTS  # noqa: E402

DEMO = [("asha", "Asha Rao", "finance", "employee"), ("vikram", "Vikram Shetty", "production", "employee"),
        ("meera", "Meera Pillai", "hr", "employee"), ("rahul", "Rahul Nair", "procurement", "employee"),
        ("dev", "Dev Kulkarni", "production", "employee"), ("sana", "Sana Qureshi", "it", "admin")]


def random_password(username: str) -> str:
    while True:
        pw = secrets.token_urlsafe(9)                    # 12 characters
        if security.password_problem(pw, username) is None:
            return pw


def add(db, username, name, dept, role, password) -> bool:
    try:
        db.portal_users.insert_one({"username": username, "full_name": name, "department": dept, "role": role,
                                    "password_hash": security.hash_password(password), "disabled": False, "created_at": now()})
    except DuplicateKeyError:
        return False
    audit(db, "script", "portal_user.create", username, {"role": role, "department": dept})
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--demo", action="store_true")
    g.add_argument("--add", metavar="USERNAME")
    g.add_argument("--reset", metavar="USERNAME")
    g.add_argument("--disable", metavar="USERNAME")
    ap.add_argument("--name", default="")
    ap.add_argument("--department", choices=sorted(DEPARTMENTS))
    ap.add_argument("--admin", action="store_true")
    a = ap.parse_args(argv)
    try:
        db = get_db()
        db.command("ping")
    except PyMongoError as exc:
        print(f"Cannot reach MongoDB: {type(exc).__name__}. Start the MongoDB service first.")
        return 1
    init_db(db)

    if a.demo:
        print("\nDemo accounts (write the passwords down now; they are not stored anywhere readable):\n")
        for username, name, dept, role in DEMO:
            pw = random_password(username)
            if add(db, username, name, dept, role, pw):
                print(f"  {username:<8} {pw}   {name}, {DEPARTMENTS[dept]}{' (administrator)' if role == 'admin' else ''}")
            else:
                print(f"  {username:<8} already exists, left as it is (use --reset {username} for a new password)")
        print()
        return 0

    if a.add:
        username = a.add.strip().lower()
        if not a.department:
            print("--department is needed with --add.")
            return 2
        pw = getpass.getpass(f"Password for {username}: ")
        problem = security.password_problem(pw, username)
        if problem or pw != getpass.getpass("Again: "):
            print(problem or "The two passwords differ.")
            return 2
        ok = add(db, username, a.name.strip() or username, a.department, "admin" if a.admin else "employee", pw)
        print("Created." if ok else "That username is taken.")
        return 0 if ok else 1

    username = (a.reset or a.disable).strip().lower()
    if a.reset:
        pw = random_password(username)
        r = db.portal_users.update_one({"username": username}, {"$set": {"password_hash": security.hash_password(pw), "disabled": False}})
        if r.matched_count:
            audit(db, "script", "portal_user.reset", username)
            print(f"New password for {username}: {pw}")
    else:
        r = db.portal_users.update_one({"username": username}, {"$set": {"disabled": True}})
        if r.matched_count:
            audit(db, "script", "portal_user.disable", username)
            print(f"{username} is disabled and is signed out at their next click.")
    if not r.matched_count:
        print("No such account.")
    return 0 if r.matched_count else 1


if __name__ == "__main__":
    sys.exit(main())
