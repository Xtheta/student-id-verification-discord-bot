import sqlite3
from datetime import date

import pytest

from app.store import Registry, UsedCodes, academic_year, hmac_hex

PEPPER = b"p" * 32


def test_register_once_per_student_number(tmp_path):
    r = Registry(str(tmp_path / "s.db"), PEPPER)
    assert r.register("1099999", 2026)
    assert not r.register("1099999", 2026)
    assert r.register("1099998", 2026)
    assert r.count() == 2


def test_db_holds_only_hmac_and_year(tmp_path):
    path = tmp_path / "s.db"
    r = Registry(str(path), PEPPER)
    r.register("1099999", 2026)
    r.close()
    raw = path.read_bytes()
    assert b"1099999" not in raw
    db = sqlite3.connect(path)
    cols = [row[1] for row in db.execute("PRAGMA table_info(students)")]
    assert cols == ["am_hmac", "year"]
    (h, y), = db.execute("SELECT am_hmac, year FROM students").fetchall()
    assert h == hmac_hex(PEPPER, "1099999") and y == 2026


def test_different_pepper_gives_different_hmac():
    assert hmac_hex(PEPPER, "1") != hmac_hex(b"q" * 32, "1")


def test_unregister(tmp_path):
    r = Registry(str(tmp_path / "s.db"), PEPPER)
    r.register("1", 2026)
    r.unregister("1")
    assert r.register("1", 2026)


def test_short_pepper_refused(tmp_path):
    with pytest.raises(ValueError):
        Registry(str(tmp_path / "s.db"), b"short")


def test_used_codes_replay_and_ttl():
    t = [0.0]
    u = UsedCodes(PEPPER, ttl=60, clock=lambda: t[0])
    assert u.claim("CODE1")
    assert not u.claim("CODE1")
    assert u.claim("CODE2")
    t[0] = 61
    assert u.claim("CODE1")
    u.release("CODE1")
    assert u.claim("CODE1")


def test_academic_year():
    assert academic_year(date(2026, 11, 12)) == 2026
    assert academic_year(date(2027, 3, 1)) == 2026
    assert academic_year(date(2027, 9, 1)) == 2027


def test_db_file_is_owner_only(tmp_path):
    import os
    import stat
    path = tmp_path / "s.db"
    Registry(str(path), PEPPER).close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_wrong_pepper_refused(tmp_path):
    path = str(tmp_path / "s.db")
    Registry(path, PEPPER).close()
    with pytest.raises(ValueError):
        Registry(path, b"q" * 32)
    Registry(path, PEPPER).close()  # the right one still opens


def test_is_registered_and_counts_by_year(tmp_path):
    r = Registry(str(tmp_path / "s.db"), PEPPER)
    r.register("1099999", 2025)
    r.register("1099998", 2026)
    r.register("1099997", 2026)
    assert r.is_registered("1099999") and not r.is_registered("1000000")
    assert r.counts_by_year() == {2025: 1, 2026: 2}
    assert r.purge_before(2026) == 1
    assert r.counts_by_year() == {2026: 2}
