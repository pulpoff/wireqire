"""
WireQire user administration from the shell.

Run it from the install directory, as the user that owns the database:
    cd /opt/wireqire && sudo venv/bin/python -m app.cli <command>

Commands:
    list-users                     list users and roles
    add-user NAME [--admin]        add a user (normal unless --admin); asks for the password
    passwd NAME                    set a user's password (signs them out everywhere)
    set-role NAME admin|user       make a user an admin or a normal user
    del-user NAME                  delete a user and their peers
    unblock [IP]                   lift sign-in blocks (all addresses, or one)

Passwords are read from the terminal, or from the first line of stdin when it is not a terminal.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path


def load_env():
    """Read the install's .env like the systemd unit does (variables already set win)."""
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def read_password() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    return password


def main():
    load_env()
    from app import main as wq  # after load_env: it reads the configuration at import

    parser = argparse.ArgumentParser(prog="python -m app.cli", description="WireQire user administration")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list-users")
    p = sub.add_parser("add-user")
    p.add_argument("name")
    p.add_argument("--admin", action="store_true")
    p = sub.add_parser("passwd")
    p.add_argument("name")
    p = sub.add_parser("set-role")
    p.add_argument("name")
    p.add_argument("role", choices=wq.ROLES)
    p = sub.add_parser("del-user")
    p.add_argument("name")
    p = sub.add_parser("unblock")
    p.add_argument("ip", nargs="?")
    args = parser.parse_args()

    db = wq.SessionLocal()
    try:
        def find(name):
            user = db.query(wq.User).filter(wq.User.username == wq.normalize_username(name)).first()
            if not user:
                sys.exit(f"No user '{name}'")
            return user

        if args.command == "list-users":
            for u in db.query(wq.User).order_by(wq.User.username):
                print(f"{u.username}\t{u.role}")
        elif args.command == "add-user":
            user = wq.create_user(db, args.name, read_password(), "admin" if args.admin else "user")
            print(f"Added {user.role} '{user.username}'")
        elif args.command == "passwd":
            wq.set_password(db, find(args.name), read_password())
            print("Password changed")
        elif args.command == "set-role":
            user = find(args.name)
            if user.role == "admin" and args.role != "admin" and wq.admin_count(db) <= 1:
                sys.exit("Keep at least one admin")
            user.role = args.role
            db.commit()
            print(f"'{user.username}' is now {'an admin' if user.role == 'admin' else 'a normal user'}")
        elif args.command == "del-user":
            user = find(args.name)
            if user.role == "admin" and wq.admin_count(db) <= 1:
                sys.exit("Keep at least one admin")
            removed = wq.delete_user(db, user)
            print(f"Deleted '{args.name}' and {removed} peer(s)")
        elif args.command == "unblock":
            q = db.query(wq.LoginFailure)
            if args.ip:
                q = q.filter(wq.LoginFailure.ip == args.ip)
            count = q.delete(synchronize_session=False)
            db.commit()
            print(f"Cleared {count} address(es)")
    except ValueError as e:
        sys.exit(str(e))
    finally:
        db.close()


if __name__ == "__main__":
    main()
