"""Persistent and in-memory state: HMAC(AM) + year on disk, replay keys in memory.

No Discord user IDs are stored next to the student number HMAC, and no document
contents are stored anywhere.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import time
from datetime import date
from typing import Callable


def hmac_hex(pepper: bytes, value: str) -> str:
    """Compute a keyed SHA-256 digest of `value`."""
    return hmac.new(pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()


def academic_year(d: date) -> int:
    """Return the academic year starting in September (e.g. 2026-11-12 -> 2026)."""
    return d.year if d.month >= 9 else d.year - 1


class Registry:
    """SQLite registry of verified student number HMACs."""

    def __init__(self, path: str, pepper: bytes):
        if len(pepper) < 32:
            raise ValueError("PEPPER must be at least 32 bytes")
        self._pepper = pepper
        old_umask = os.umask(0o077)  # a new database file is created owner-only (0600)
        try:
            self._db = sqlite3.connect(path)
        finally:
            os.umask(old_umask)
        if path != ":memory:":
            os.chmod(path, 0o600)  # also tighten files created by older versions
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS students ("
            "  am_hmac TEXT PRIMARY KEY,"
            "  year INTEGER NOT NULL"
            ")"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._check_pepper()
        self._db.commit()

    def _check_pepper(self) -> None:
        """Refuse to open the database with a different PEPPER than the one it was made with.

        With the wrong PEPPER every lookup misses, so duplicates would slip through silently.
        Stores HMAC(pepper, fixed string), which reveals nothing about any student.
        """
        check = hmac_hex(self._pepper, "pepper-check")
        row = self._db.execute("SELECT value FROM meta WHERE key = 'pepper_check'").fetchone()
        if row is None:
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES ('pepper_check', ?)", (check,)
            )
        elif not hmac.compare_digest(row[0], check):
            self._db.close()
            raise ValueError("PEPPER does not match the one this database was created with")

    def _digest(self, am: str) -> str:
        return hmac_hex(self._pepper, am)

    def register(self, am: str, year: int) -> bool:
        """Record HMAC(AM). Returns False if this student number is already registered."""
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO students (am_hmac, year) VALUES (?, ?)",
                    (self._digest(am), year),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def unregister(self, am: str) -> None:
        """Remove HMAC(AM), used to roll back if Discord role assignment fails."""
        with self._db:
            self._db.execute(
                "DELETE FROM students WHERE am_hmac = ?",
                (self._digest(am),),
            )

    def purge_before(self, min_year: int) -> int:
        """Delete registrations older than `min_year` (GDPR Art. 5(1)(e) storage limitation)."""
        with self._db:
            cur = self._db.execute("DELETE FROM students WHERE year < ?", (min_year,))
            return cur.rowcount

    def count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM students").fetchone()[0]

    def is_registered(self, am: str) -> bool:
        """True if HMAC(AM) is in the registry (used by the admin script)."""
        row = self._db.execute(
            "SELECT 1 FROM students WHERE am_hmac = ?", (self._digest(am),)
        ).fetchone()
        return row is not None

    def counts_by_year(self) -> dict[int, int]:
        """Number of registrations per academic year, oldest first."""
        rows = self._db.execute(
            "SELECT year, COUNT(*) FROM students GROUP BY year ORDER BY year"
        ).fetchall()
        return {year: n for year, n in rows}

    def close(self) -> None:
        self._db.close()


class UsedCodes:
    """In-memory TTL set of used signature hashes (stored as HMACs) to prevent replay.

    The TTL must outlive the PDF freshness window (`config.replay_ttl_seconds()`):
    once an entry expires here, the PDF itself is already rejected as stale.
    """

    def __init__(
        self,
        pepper: bytes,
        ttl: float = 30 * 60,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._pepper = pepper
        self._ttl = ttl
        self._clock = clock
        self._seen: dict[str, float] = {}

    def _digest(self, code: str) -> str:
        return hmac_hex(self._pepper, f"doc:{code}")

    def _purge_expired(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]

    def claim(self, code: str) -> bool:
        """Mark `code` as used. Returns False if it was already used within the TTL."""
        now = self._clock()
        self._purge_expired(now)
        key = self._digest(code)
        if key in self._seen:
            return False
        self._seen[key] = now + self._ttl
        return True

    def release(self, code: str) -> None:
        """Unmark `code`, used to roll back if Discord role assignment fails."""
        self._seen.pop(self._digest(code), None)
