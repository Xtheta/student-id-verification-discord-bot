"""Database administration for the verification bot.

    uv run python scripts/manage_db.py init
    uv run python scripts/manage_db.py stats
    uv run python scripts/manage_db.py purge --before 2026     (or --keep-current)
    uv run python scripts/manage_db.py check
    uv run python scripts/manage_db.py unregister

Run it from the project folder. It reads PEPPER and DB_PATH from the same env
file as the bot (ENV_FILE, default .env). It never prints student numbers or
hashes. `check` and `unregister` ask for the student number with a hidden
prompt so it does not land in shell history; `--stdin` reads it from stdin.
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.store import Registry, academic_year  # noqa: E402

DEFAULT_DB = "data/students.sqlite3"
AM_RE = re.compile(r"\d{4,10}")  # same shape the parser accepts


def _load_env() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:  # python-dotenv is a bot dependency; env vars still work without it
        return
    load_dotenv(os.environ.get("ENV_FILE", ".env"))


def _pepper() -> bytes:
    raw = os.environ.get("PEPPER", "").strip()
    if not raw:
        sys.exit("PEPPER is not set (put it in .env, or point ENV_FILE at your env file)")
    try:
        pepper = bytes.fromhex(raw)
    except ValueError:
        sys.exit("PEPPER must be hex")
    if len(pepper) < 32:
        sys.exit("PEPPER must be at least 32 bytes (64 hex characters)")
    return pepper


def _open(create: bool) -> Registry:
    path = os.environ.get("DB_PATH", DEFAULT_DB)
    if not create and not os.path.exists(path):
        sys.exit(f"No database at {path} (check DB_PATH, or run: manage_db.py init)")
    if create:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    try:
        return Registry(path, _pepper())
    except ValueError as e:
        sys.exit(str(e))


def _ask_am(from_stdin: bool) -> str:
    if from_stdin:
        am = sys.stdin.readline().strip()
    else:
        am = getpass.getpass("Student number (AM, input hidden): ").strip()
    if not AM_RE.fullmatch(am):
        sys.exit("A student number is 4 to 10 digits")
    return am


def _confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def cmd_init(args) -> int:
    reg = _open(create=True)
    print(f"database ready: {reg.count()} registration(s)")
    reg.close()
    return 0


def cmd_stats(args) -> int:
    reg = _open(create=False)
    counts = reg.counts_by_year()
    print(f"total: {sum(counts.values())}")
    for year, n in counts.items():
        print(f"  {year}-{year + 1}: {n}")
    print(f"current academic year: {academic_year(date.today())}")
    reg.close()
    return 0


def cmd_purge(args) -> int:
    before = academic_year(date.today()) if args.keep_current else args.before
    reg = _open(create=False)
    n = sum(c for y, c in reg.counts_by_year().items() if y < before)
    if n == 0:
        print(f"nothing to purge before {before}")
        reg.close()
        return 0
    if not _confirm(f"Delete {n} registration(s) from academic years before {before}?", args.yes):
        print("cancelled")
        reg.close()
        return 1
    print(f"deleted: {reg.purge_before(before)}")
    reg.close()
    return 0


def cmd_check(args) -> int:
    reg = _open(create=False)
    found = reg.is_registered(_ask_am(args.stdin))
    print("registered: yes" if found else "registered: no")
    reg.close()
    return 0 if found else 1


def cmd_unregister(args) -> int:
    reg = _open(create=False)
    am = _ask_am(args.stdin)
    if not reg.is_registered(am):
        print("not registered: nothing to do")
        reg.close()
        return 1
    if not _confirm("Remove this student number so it can verify again?", args.yes):
        print("cancelled")
        reg.close()
        return 1
    reg.unregister(am)
    print("removed (the Discord role, if any, is unchanged)")
    reg.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database (0600)").set_defaults(func=cmd_init)
    sub.add_parser("stats", help="registrations per academic year").set_defaults(func=cmd_stats)

    p = sub.add_parser("purge", help="delete registrations from older academic years")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--before", type=int, metavar="YEAR",
                   help="delete academic years before YEAR (2026 means 2026-2027)")
    g.add_argument("--keep-current", action="store_true",
                   help="keep only the current academic year")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p.set_defaults(func=cmd_purge)

    for name, func, text in (
        ("check", cmd_check, "is a student number registered?"),
        ("unregister", cmd_unregister, "free a student number so it can verify again"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--stdin", action="store_true", help="read the student number from stdin")
        if name == "unregister":
            p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
        p.set_defaults(func=func)

    args = parser.parse_args(argv)
    _load_env()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
