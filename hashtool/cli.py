"""Command-line interface: python -m hashtool <command> ..."""

from __future__ import annotations

import argparse
import sys

from .core import SUPPORTED, crack, identify

DISCLAIMER = "Only use on hashes from your own systems, lab VMs or CTF challenges."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashtool",
        description="Identify a hash and recover it from a wordlist. " + DISCLAIMER,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_id = sub.add_parser("identify", help="guess the algorithm of a hash")
    p_id.add_argument("hash", help="the hash string to identify")

    p_crack = sub.add_parser("crack", help="find a wordlist entry matching a hash")
    p_crack.add_argument("hash", help="the target hash")
    p_crack.add_argument("wordlist", help="path to a newline-separated wordlist")
    p_crack.add_argument(
        "-a", "--algorithm", choices=SUPPORTED, action="append",
        help="algorithm to try (repeatable; default: inferred from the hash length)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "identify":
        candidates = identify(args.hash)
        if not candidates:
            print("Not a recognized hex hash.")
            return 1
        print("Likely:", ", ".join(candidates))
        return 0

    try:
        result = crack(args.hash, args.wordlist, args.algorithm)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if result is None:
        print("Not found in wordlist.")
        return 1
    word, algo = result
    print(f"Found ({algo}): {word}")
    return 0
