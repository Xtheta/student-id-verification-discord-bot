"""Tests for scripts/manage_db.py. All student numbers here are invented."""
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import manage_db  # noqa: E402
from app.store import Registry  # noqa: E402

PEPPER_HEX = "ab" * 32


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "students.sqlite3"
    monkeypatch.setenv("DB_PATH", str(path))
    monkeypatch.setenv("PEPPER", PEPPER_HEX)
    monkeypatch.setenv("ENV_FILE", str(tmp_path / "none.env"))  # no real env file
    return path


def run(args, stdin=""):
    old = sys.stdin
    sys.stdin = io.StringIO(stdin)
    try:
        return manage_db.main(args)
    finally:
        sys.stdin = old


def test_init_then_stats(db, capsys):
    assert run(["init"]) == 0 and db.exists()
    assert run(["stats"]) == 0
    assert "total: 0" in capsys.readouterr().out


def test_stats_without_db_exits(db):
    with pytest.raises(SystemExit):
        run(["stats"])


def test_check_and_unregister(db, capsys):
    r = Registry(str(db), bytes.fromhex(PEPPER_HEX))
    r.register("1099999", 2026)
    r.close()
    assert run(["check", "--stdin"], "1099999\n") == 0
    assert run(["check", "--stdin"], "1000000\n") == 1
    assert run(["unregister", "--stdin", "--yes"], "1099999\n") == 0
    assert run(["check", "--stdin"], "1099999\n") == 1
    out = capsys.readouterr().out
    assert "1099999" not in out  # the student number is never echoed


def test_bad_student_number_rejected(db):
    run(["init"])
    with pytest.raises(SystemExit):
        run(["check", "--stdin"], "12ab\n")


def test_purge_before(db, capsys):
    r = Registry(str(db), bytes.fromhex(PEPPER_HEX))
    r.register("1099999", 2024)
    r.register("1099998", 2026)
    r.close()
    assert run(["purge", "--before", "2026", "--yes"]) == 0
    assert "deleted: 1" in capsys.readouterr().out
    r = Registry(str(db), bytes.fromhex(PEPPER_HEX))
    assert r.counts_by_year() == {2026: 1}


def test_purge_needs_confirmation(db, capsys):
    r = Registry(str(db), bytes.fromhex(PEPPER_HEX))
    r.register("1099999", 2024)
    r.close()
    assert run(["purge", "--before", "2026"], "n\n") == 1
    assert Registry(str(db), bytes.fromhex(PEPPER_HEX)).count() == 1


def test_wrong_pepper_exits(db, monkeypatch):
    run(["init"])
    monkeypatch.setenv("PEPPER", "cd" * 32)
    with pytest.raises(SystemExit):
        run(["stats"])
