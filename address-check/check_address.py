#!/usr/bin/env python3
# check_address.py — lookalike / address-poisoning check for one destination.
#
# Offline. Compares a Solana base58 or EVM 0x destination against a known
# set. Does not sign, does not read a key, and does not call a network.
#
# Exit codes match scripts/check-url.sh:
#   0 ALLOW   1 REVIEW   2 BLOCK   3 usage or internal error
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: i for i, ch in enumerate(_B58)}
_HEX = set("0123456789abcdefABCDEF")

HELP = """usage: check-address.sh --destination ADDR (--known ADDR ... | --known-file FILE)
                       [--policy FILE] [--json] [--quiet]

Compare one Solana (base58) or EVM (0x hex) destination against known,
allowlisted, or recent addresses. A destination that is not identical to a
known address but shares a suspicious prefix and/or suffix is a lookalike.

ALLOW means the destination is not a lookalike of the supplied known set.
It does not prove the destination is trusted.
"""

RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}

NOT_CHECKED = (
    "whether a destination that is not a lookalike is the intended recipient",
    "homoglyphs outside the address alphabet",
    "addresses that share only a short prefix or suffix below the configured lengths",
    "poisoned addresses that do not resemble any address in the known set",
)


class PolicyError(Exception):
    """The policy file or an operator flag is not usable."""


@dataclass(frozen=True)
class Policy:
    prefix_len: int = 4
    suffix_len: int = 4
    on_lookalike: str = "BLOCK"
    on_partial: str = "REVIEW"


@dataclass(frozen=True)
class Address:
    chain: str
    raw: str
    comparable: str


def b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        try:
            digit = _B58_INDEX[char]
        except KeyError as exc:
            raise ValueError("bad base58") from exc
        number = number * 58 + digit
    pad = 0
    for char in text:
        if char == "1":
            pad += 1
        else:
            break
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * pad + body


def parse_address(text: str) -> Address:
    value = text.strip()
    if not value:
        raise PolicyError("empty address")
    if value.startswith(("0x", "0X")):
        hex_part = value[2:]
        if len(hex_part) != 40 or any(ch not in _HEX for ch in hex_part):
            raise PolicyError("EVM address must be 0x followed by 40 hex characters")
        lowered = hex_part.lower()
        return Address("evm", "0x" + lowered, lowered)
    try:
        raw = b58decode(value)
    except ValueError as exc:
        raise PolicyError("address is not EVM hex or Solana base58") from exc
    if len(raw) != 32:
        raise PolicyError("Solana address must decode to 32 bytes")
    return Address("solana", value, value)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def load_policy(text: str) -> Policy:
    if len(text) > 64 * 1024:
        raise PolicyError("policy file is too large")
    prefix_len = 4
    suffix_len = 4
    on_lookalike = "BLOCK"
    on_partial = "REVIEW"
    seen: set[str] = set()
    known_keys = {"prefix_len", "suffix_len", "on_lookalike", "on_partial"}
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            raise PolicyError(f"line {line_no}: expected key = value")
        key, value = line.split("=", 1)
        key = key.strip()
        value = _unquote(value.strip())
        if key not in known_keys:
            raise PolicyError(f"line {line_no}: unknown key {key}")
        if key in seen:
            raise PolicyError(f"line {line_no}: {key} is set more than once")
        seen.add(key)
        if key in ("prefix_len", "suffix_len"):
            if not value.isdigit():
                raise PolicyError(f"line {line_no}: {key} must be a positive integer")
            number = int(value)
            if number < 1 or number > 20:
                raise PolicyError(f"line {line_no}: {key} must be between 1 and 20")
            if key == "prefix_len":
                prefix_len = number
            else:
                suffix_len = number
        elif key == "on_lookalike":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_lookalike must be REVIEW or BLOCK")
            on_lookalike = value
        else:
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_partial must be REVIEW or BLOCK")
            on_partial = value
    return Policy(prefix_len, suffix_len, on_lookalike, on_partial)


def read_policy_file(path: str) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return load_policy(handle.read())
    except OSError as exc:
        raise PolicyError(f"cannot read policy file: {exc.strerror}") from exc


def read_known_file(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        raise PolicyError(f"cannot read known-file: {exc.strerror}") from exc
    known: list[str] = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if line:
            known.append(line)
    return known


def lookalike_kind(
    dest: Address, known: Address, prefix_len: int, suffix_len: int
) -> str | None:
    if dest.chain != known.chain:
        return None
    if dest.comparable == known.comparable:
        return "exact"
    left = dest.comparable
    right = known.comparable
    if len(left) < prefix_len + suffix_len or len(right) < prefix_len + suffix_len:
        return None
    prefix = left[:prefix_len] == right[:prefix_len]
    suffix = left[-suffix_len:] == right[-suffix_len:]
    if prefix and suffix:
        return "both"
    longer_prefix = min(len(left), len(right), prefix_len + 2)
    longer_suffix = min(len(left), len(right), suffix_len + 2)
    if prefix and left[:longer_prefix] == right[:longer_prefix] and longer_prefix > prefix_len:
        return "prefix"
    if suffix and left[-longer_suffix:] == right[-longer_suffix:] and longer_suffix > suffix_len:
        return "suffix"
    if prefix:
        return "prefix"
    if suffix:
        return "suffix"
    return None


def evaluate(destination: str, known_texts: list[str], policy: Policy) -> dict[str, object]:
    dest = parse_address(destination)
    if not known_texts:
        raise PolicyError("at least one known address is required")
    known_parsed = [parse_address(item) for item in known_texts]
    reasons: list[dict[str, str]] = []
    exact = False
    for known in known_parsed:
        kind = lookalike_kind(dest, known, policy.prefix_len, policy.suffix_len)
        if kind == "exact":
            exact = True
            break
        if kind == "both":
            reasons.append(
                {
                    "id": "A1",
                    "verdict": policy.on_lookalike,
                    "detail": (
                        f"destination {dest.raw} matches prefix and suffix of known "
                        f"{known.raw} with a different middle"
                    ),
                }
            )
        elif kind == "prefix":
            reasons.append(
                {
                    "id": "A2",
                    "verdict": policy.on_partial,
                    "detail": (
                        f"destination {dest.raw} shares a {policy.prefix_len}-character "
                        f"prefix with known {known.raw}"
                    ),
                }
            )
        elif kind == "suffix":
            reasons.append(
                {
                    "id": "A3",
                    "verdict": policy.on_partial,
                    "detail": (
                        f"destination {dest.raw} shares a {policy.suffix_len}-character "
                        f"suffix with known {known.raw}"
                    ),
                }
            )
    if exact:
        reasons = []
        verdict = "ALLOW"
    else:
        verdict = "ALLOW"
        for reason in reasons:
            if RANK[reason["verdict"]] > RANK[verdict]:
                verdict = reason["verdict"]
    return {
        "chain": dest.chain,
        "destination": dest.raw,
        "exit_code": RANK[verdict],
        "known_count": len(known_parsed),
        "not_checked": list(NOT_CHECKED),
        "reasons": reasons,
        "verdict": verdict,
    }


def _emit(result: dict[str, object], json_mode: bool, quiet: bool) -> None:
    if json_mode:
        sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
        return
    verdict = result["verdict"]
    if quiet:
        sys.stdout.write(f"{verdict}\n")
        return
    sys.stdout.write(f"{verdict}\n")
    sys.stdout.write("reasons:\n")
    reasons = result["reasons"]
    if not isinstance(reasons, list) or not reasons:
        sys.stdout.write("- none\n")
    else:
        for reason in reasons:
            if isinstance(reason, dict):
                sys.stdout.write(f"- {reason['id']}: {reason['detail']}\n")
    sys.stdout.write("not checked:\n")
    for item in result["not_checked"]:  # type: ignore[union-attr]
        sys.stdout.write(f"- {item}\n")


def _usage(message: str) -> int:
    sys.stderr.write(f"check-address: {message}\n")
    sys.stderr.write(HELP)
    return 3


def main(argv: list[str]) -> int:
    json_mode = False
    quiet = False
    destination: str | None = None
    policy_path: str | None = None
    known_file: str | None = None
    known: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--json":
            json_mode = True
        elif arg == "--quiet":
            quiet = True
        elif arg in ("-h", "--help"):
            sys.stdout.write(HELP)
            return 0
        elif arg in ("--destination", "--known", "--known-file", "--policy"):
            index += 1
            if index >= len(argv):
                return _usage(f"{arg} needs a value")
            if arg == "--destination":
                destination = argv[index]
            elif arg == "--known":
                known.append(argv[index])
            elif arg == "--known-file":
                known_file = argv[index]
            else:
                policy_path = argv[index]
        elif arg.startswith("-"):
            return _usage(f"unknown argument: {arg}")
        else:
            return _usage(f"unexpected argument: {arg}")
        index += 1
    if destination is None:
        return _usage("missing --destination")
    try:
        policy = read_policy_file(policy_path) if policy_path else Policy()
        if known_file is not None:
            known.extend(read_known_file(known_file))
        result = evaluate(destination, known, policy)
    except PolicyError as exc:
        sys.stderr.write(f"check-address: {exc}\n")
        return 3
    _emit(result, json_mode, quiet)
    exit_code = result["exit_code"]
    return exit_code if isinstance(exit_code, int) else 3


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except BrokenPipeError:
        sys.exit(0)
    except Exception:
        sys.stderr.write("check-address: internal error\n")
        if os.environ.get("AGENT_SECURITY_DEBUG") == "1":
            raise
        sys.exit(3)
