import hashlib

import pytest

from hashtool.core import crack, hash_word, identify
from hashtool.cli import main


def test_identify_by_length():
    assert identify(hashlib.md5(b"x").hexdigest()) == ["md5", "ntlm"]
    assert identify(hashlib.sha1(b"x").hexdigest()) == ["sha1"]
    assert "sha256" in identify(hashlib.sha256(b"x").hexdigest())


def test_identify_rejects_non_hex_and_empty():
    assert identify("") == []
    assert identify("not-a-hash!!") == []
    assert identify("z" * 32) == []


def test_crack_finds_word(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("alpha\nhunter2\ngamma\n", encoding="utf-8")
    target = hashlib.sha256(b"hunter2").hexdigest()
    assert crack(target, str(wl)) == ("hunter2", "sha256")


def test_crack_returns_none_when_absent(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("alpha\nbeta\n", encoding="utf-8")
    assert crack(hash_word("secret", "md5"), str(wl)) is None


def test_crack_respects_explicit_algorithm(tmp_path):
    # Same length as md5, but ask only for md5 and it should still match.
    wl = tmp_path / "words.txt"
    wl.write_text("rockyou\n", encoding="utf-8")
    assert crack(hash_word("rockyou", "md5"), str(wl), ["md5"]) == ("rockyou", "md5")


def test_cli_identify(capsys):
    assert main(["identify", hash_word("x", "sha1")]) == 0
    assert "sha1" in capsys.readouterr().out


def test_cli_crack(tmp_path, capsys):
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    assert main(["crack", hash_word("password", "sha256"), str(wl)]) == 0
    assert "password" in capsys.readouterr().out
