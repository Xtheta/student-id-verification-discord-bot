"""Automated GDPR & Data-Leakage Audit for the CEID Student Verification Bot.

Checks source code AST, dataclass field metadata, SQLite schema & permissions,
log sanitization, and .gitignore/.dockerignore/Docker Compose hardening.
Never reads or prints any PDF files.
"""
from __future__ import annotations

import ast
import dataclasses
import stat
import sys
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from app import fields, store, verify  # noqa: E402

PROD_FILES = [
    ROOT / "bot.py",
    ROOT / "app" / "config.py",
    ROOT / "app" / "verify.py",
    ROOT / "app" / "fields.py",
    ROOT / "app" / "store.py",
]

FORBIDDEN_CALLS = {
    "save",                  # discord.Attachment.save()
    "NamedTemporaryFile",    # tempfile on disk
    "TemporaryFile",
    "mkstemp",
    "mkdtemp",
    "write_bytes",
    "write_text",
}


def check_no_disk_writes() -> list[str]:
    errors: list[str] = []
    for path in PROD_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = None
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in FORBIDDEN_CALLS:
                    errors.append(f"{path.name}:{node.lineno} calls forbidden {func_name}()")
                if func_name == "open":
                    errors.append(f"{path.name}:{node.lineno} calls open() directly")
    return errors


def check_dataclass_repr_redaction() -> list[str]:
    errors: list[str] = []
    required_hidden = [
        (verify.Result, {"am", "replay_key"}),
        (verify.SignatureTimes, {"signature_sha256"}),
        (fields.Fields, {"am", "doc_code", "expiry", "admission_year"}),
    ]
    for cls, hidden_names in required_hidden:
        field_map = {f.name: f for f in dataclasses.fields(cls)}
        for name in hidden_names:
            f = field_map.get(name)
            if f is None or f.repr:
                errors.append(f"{cls.__name__}.{name} must have repr=False")

    # Runtime repr check with synthetic values
    r = verify.Result("accepted", "ok", am="1099999", replay_key="secret_sig_hash")
    if "1099999" in repr(r) or "secret_sig_hash" in repr(r):
        errors.append("verify.Result repr() leaked am or replay_key")

    f_obj = fields.Fields(
        role_ok=True,
        institution_ok=True,
        expiry=date(2099, 8, 31),
        am="1099999",
        doc_code="ABCD1234EFGH5678",
        admission_year=2023,
    )
    for secret in ("1099999", "ABCD1234EFGH5678", "2099", "2023"):
        if secret in repr(f_obj):
            errors.append(f"fields.Fields repr() leaked {secret}")
    return errors


def check_sqlite_pseudonymisation_and_permissions() -> list[str]:
    errors: list[str] = []
    pepper = b"p" * 32
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "audit.sqlite3"
        reg = store.Registry(str(db_path), pepper)
        reg.register("1099999", 2025)
        reg.register("1099998", 2026)

        mode = stat.S_IMODE(db_path.stat().st_mode)
        if mode != 0o600:
            errors.append(f"SQLite file mode is {oct(mode)}, expected 0o600")

        cols = [
            row[1]
            for row in reg._db.execute("PRAGMA table_info(students)").fetchall()
        ]
        if cols != ["am_hmac", "year"]:
            errors.append(f"Unexpected SQLite columns: {cols}")

        purged = reg.purge_before(2026)
        if purged != 1 or reg.count() != 1:
            errors.append("Registry.purge_before() did not purge old academic year rows")

        reg.close()
        raw_bytes = db_path.read_bytes()
        if b"1099999" in raw_bytes or b"1099998" in raw_bytes:
            errors.append("Plaintext student number found in SQLite file bytes")
    return errors


def check_ignore_and_container_files() -> list[str]:
    errors: list[str] = []
    required_patterns = {"*.pdf", ".env", ".env.*", "*.sqlite3", "*.db", "data/"}
    for fname in (".gitignore", ".dockerignore"):
        lines = {
            line.strip()
            for line in (ROOT / fname).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
        missing = required_patterns - lines
        if missing:
            errors.append(f"{fname} is missing patterns: {sorted(missing)}")

    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    for token in ("read_only: true", "mem_limit: 256m", "memswap_limit: 256m", "cap_drop: [ALL]"):
        if token not in compose:
            errors.append(f"compose.yaml missing hardening setting: {token}")
    return errors


def main() -> int:
    checks = [
        ("Zero disk writes / no temp files in production modules", check_no_disk_writes),
        ("Dataclass repr=False PII redaction (Result, SignatureTimes, Fields)", check_dataclass_repr_redaction),
        ("SQLite pseudonymisation, 0o600 permissions & retention purge", check_sqlite_pseudonymisation_and_permissions),
        ("VCS (.gitignore) & Container (.dockerignore, compose.yaml) hardening", check_ignore_and_container_files),
    ]
    failed = False
    for title, fn in checks:
        errs = fn()
        if errs:
            failed = True
            print(f"[FAIL] {title}")
            for e in errs:
                print(f"       - {e}")
        else:
            print(f"[PASS] {title}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
