"""Identify a hash by its shape, and recover a known test hash from a wordlist."""

from __future__ import annotations

import hashlib

# Algorithms that take no length/variant arguments, so we can hash a word
# and compare in one line. hashlib guarantees these on every platform.
SUPPORTED = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
             "sha3_256", "sha3_512"]

# Hex-digest length -> algorithms that produce it. Several algorithms share a
# length (e.g. MD5 and NTLM are both 32 hex chars), so identify() returns a list.
_BY_LENGTH = {
    32: ["md5", "ntlm"],
    40: ["sha1"],
    56: ["sha224"],
    64: ["sha256", "sha3_256"],
    96: ["sha384"],
    128: ["sha512", "sha3_512"],
}


def identify(value: str) -> list[str]:
    """Return the algorithms that could have produced `value`, best guess first.

    Judged only by length and hex charset, which is all a bare hash reveals, so
    the answer is a shortlist of candidates, not a single certain type.
    """
    v = value.strip()
    if not v or any(c not in "0123456789abcdefABCDEF" for c in v):
        return []
    return _BY_LENGTH.get(len(v), [])


def hash_word(word: str, algorithm: str) -> str:
    """Hex digest of `word` (UTF-8) under a hashlib algorithm name."""
    return hashlib.new(algorithm, word.encode("utf-8")).hexdigest()


def crack(target: str, wordlist_path: str, algorithms: list[str] | None = None):
    """Find a wordlist entry whose hash equals `target`.

    Returns (word, algorithm) on the first match, or None if the wordlist is
    exhausted. Intended for recovering a known CTF/test hash you are allowed to.
    """
    target = target.strip().lower()
    algorithms = algorithms or identify(target) or SUPPORTED
    algorithms = [a for a in algorithms if a in SUPPORTED]
    if not algorithms:
        raise ValueError(f"no supported algorithm to try (got {algorithms})")

    with open(wordlist_path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            word = line.rstrip("\n")
            for algo in algorithms:
                if hash_word(word, algo) == target:
                    return word, algo
    return None
