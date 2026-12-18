#!/usr/bin/env python3
"""Print synthetic transactions and pubkeys for the pre-sign acceptance tests.

No keys. Addresses are repeated-byte patterns from solana-presign/check_tx.py.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MOD = runpy.run_path(str(ROOT / "solana-presign" / "check_tx.py"))

SIGNER = MOD["SYNTHETIC_SIGNER"]
OTHER = MOD["SYNTHETIC_OTHER"]
TOKEN_ACCOUNT = MOD["SYNTHETIC_TOKEN_ACCOUNT"]
NONCE = MOD["SYNTHETIC_NONCE"]
UNKNOWN = MOD["SYNTHETIC_UNKNOWN_PROGRAM"]
TABLE = MOD["SYNTHETIC_TABLE"]
SYSTEM = MOD["SYSTEM_PROGRAM"]
TOKEN = MOD["TOKEN_PROGRAM"]
build = MOD["build_transaction_b64"]
b58encode = MOD["b58encode"]


def _transfer(lamports: int, version: int | None = None, lookups: list | None = None) -> str:
    keys = [
        (SIGNER, True, True),
        (OTHER, False, True),
        (SYSTEM, False, False),
    ]
    data = (2).to_bytes(4, "little") + lamports.to_bytes(8, "little")
    return build(keys, [(2, [0, 1], data)], version=version, lookups=lookups)


def _assign(target_is_signer: bool) -> str:
    owner = bytes([0x77]) * 32
    data = (1).to_bytes(4, "little") + owner
    if target_is_signer:
        keys = [(SIGNER, True, True), (SYSTEM, False, False)]
        return build(keys, [(1, [0], data)])
    keys = [
        (SIGNER, True, True),
        (OTHER, True, True),
        (SYSTEM, False, False),
    ]
    return build(keys, [(2, [1], data)])


def _set_authority(new_authority: bytes) -> str:
    # authority type 2 = AccountOwner, COption::Some
    data = bytes([6, 2, 1]) + new_authority
    keys = [
        (SIGNER, True, True),
        (TOKEN_ACCOUNT, False, True),
        (TOKEN, False, False),
    ]
    return build(keys, [(2, [1, 0], data)])


def _approve(amount: int) -> str:
    data = bytes([4]) + amount.to_bytes(8, "little")
    keys = [
        (SIGNER, True, True),
        (TOKEN_ACCOUNT, False, True),
        (OTHER, False, False),
        (TOKEN, False, False),
    ]
    return build(keys, [(3, [1, 2, 0], data)])


def _token_transfer() -> str:
    data = bytes([3]) + (10).to_bytes(8, "little")
    keys = [
        (SIGNER, True, True),
        (TOKEN_ACCOUNT, False, True),
        (OTHER, False, True),
        (TOKEN, False, False),
    ]
    return build(keys, [(3, [1, 2, 0], data)])


def _close(destination_index: int) -> str:
    data = bytes([9])
    if destination_index == 0:
        keys = [
            (SIGNER, True, True),
            (TOKEN_ACCOUNT, False, True),
            (TOKEN, False, False),
        ]
        accounts = [1, 0, 0]
        program = 2
    else:
        keys = [
            (SIGNER, True, True),
            (TOKEN_ACCOUNT, False, True),
            (OTHER, False, True),
            (TOKEN, False, False),
        ]
        accounts = [1, 2, 0]
        program = 3
    return build(keys, [(program, accounts, data)])


def _nonce() -> str:
    data = (4).to_bytes(4, "little")
    keys = [
        (SIGNER, True, True),
        (NONCE, False, True),
        (SYSTEM, False, False),
    ]
    return build(keys, [(2, [1], data)])


def _unknown() -> str:
    keys = [(SIGNER, True, True), (UNKNOWN, False, False)]
    return build(keys, [(1, [], b"")])


def _create(lamports: int) -> str:
    data = (0).to_bytes(4, "little") + lamports.to_bytes(8, "little")
    data += (0).to_bytes(8, "little") + SYSTEM
    keys = [
        (SIGNER, True, True),
        (OTHER, True, True),
        (SYSTEM, False, False),
    ]
    return build(keys, [(2, [0, 1], data)])


def fixture(name: str) -> str:
    if name == "sol-at-cap":
        return _transfer(5000)
    if name == "sol-over":
        return _transfer(5001)
    if name == "sol-small":
        return _transfer(1000)
    if name == "unknown-program":
        return _unknown()
    if name == "assign-signer":
        return _assign(True)
    if name == "assign-other":
        return _assign(False)
    if name == "set-authority-away":
        return _set_authority(OTHER)
    if name == "set-authority-self":
        return _set_authority(SIGNER)
    if name == "approve":
        return _approve(100)
    if name == "approve-zero":
        return _approve(0)
    if name == "token-transfer":
        return _token_transfer()
    if name == "close-other":
        return _close(2)
    if name == "close-signer":
        return _close(0)
    if name == "nonce":
        return _nonce()
    if name == "v0-lookup":
        return _transfer(1000, version=0, lookups=[(TABLE, [0], [])])
    if name == "v0-plain":
        return _transfer(1000, version=0, lookups=[])
    if name == "create-over":
        return _create(9000)
    if name == "signer":
        return b58encode(SIGNER)
    if name == "truncated":
        return MOD["base64"].b64encode(b"\x01\x02\x03\x04").decode("ascii")
    raise SystemExit(f"unknown fixture {name}")


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("usage: solana_presign_fixtures.py NAME\n")
        return 3
    sys.stdout.write(fixture(sys.argv[1]) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
