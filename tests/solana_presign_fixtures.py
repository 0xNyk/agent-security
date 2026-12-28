#!/usr/bin/env python3
"""Print synthetic transactions and pubkeys for the pre-sign acceptance tests.

No keys. Addresses are repeated-byte patterns from solana-presign/check_tx.py.
"""
from __future__ import annotations

import base64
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
TOKEN_2022 = MOD["TOKEN_2022_PROGRAM"]
STAKE = MOD["STAKE_PROGRAM"]
BPF_LOADER = MOD["BPF_UPGRADEABLE_LOADER"]
COMPUTE_BUDGET = MOD["COMPUTE_BUDGET_PROGRAM"]
JITO_TIP = MOD["pubkey_from_b58"]("96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5")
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




def _authorize_nonce(new_auth: bytes) -> str:
    data = (7).to_bytes(4, "little") + new_auth
    keys = [
        (SIGNER, True, True),
        (NONCE, False, True),
        (SYSTEM, False, False),
    ]
    return build(keys, [(2, [1, 0], data)])


def _stake_authorize(new_auth: bytes, checked: bool = False) -> str:
    clock = bytes([0x33]) * 32
    stake_acc = bytes([0x51]) * 32
    if checked:
        data = (10).to_bytes(4, "little") + (1).to_bytes(4, "little")
        keys = [
            (SIGNER, True, True),
            (stake_acc, False, True),
            (clock, False, False),
            (new_auth, False, False),
            (STAKE, False, False),
        ]
        return build(keys, [(4, [1, 2, 0, 3], data)])
    data = (1).to_bytes(4, "little") + new_auth + (1).to_bytes(4, "little")
    keys = [
        (SIGNER, True, True),
        (stake_acc, False, True),
        (clock, False, False),
        (STAKE, False, False),
    ]
    return build(keys, [(3, [1, 2, 0], data)])


def _stake_withdraw(recipient: bytes) -> str:
    clock = bytes([0x33]) * 32
    hist = bytes([0x34]) * 32
    stake_acc = bytes([0x51]) * 32
    data = (4).to_bytes(4, "little") + (1000).to_bytes(8, "little")
    if recipient == SIGNER:
        keys = [
            (SIGNER, True, True),
            (stake_acc, False, True),
            (clock, False, False),
            (hist, False, False),
            (STAKE, False, False),
        ]
        return build(keys, [(4, [1, 0, 2, 3, 0], data)])
    keys = [
        (SIGNER, True, True),
        (stake_acc, False, True),
        (recipient, False, True),
        (clock, False, False),
        (hist, False, False),
        (STAKE, False, False),
    ]
    return build(keys, [(5, [1, 2, 3, 4, 0], data)])


def _bpf(disc: int) -> str:
    prog = bytes([0x61]) * 32
    data = disc.to_bytes(4, "little")
    keys = [
        (SIGNER, True, True),
        (prog, False, True),
        (BPF_LOADER, False, False),
    ]
    return build(keys, [(2, [1, 0], data)])


def _token2022_ext(disc: int) -> str:
    data = bytes([disc]) + bytes(32)
    keys = [
        (SIGNER, True, True),
        (TOKEN_ACCOUNT, False, True),
        (TOKEN_2022, False, False),
    ]
    return build(keys, [(2, [1, 0], data)])


def _compute_budget(cu_limit: int, cu_price_micro: int) -> str:
    ix_limit = bytes([2]) + cu_limit.to_bytes(4, "little")
    ix_price = bytes([3]) + cu_price_micro.to_bytes(8, "little")
    keys = [
        (SIGNER, True, True),
        (COMPUTE_BUDGET, False, False),
    ]
    return build(keys, [(1, [], ix_limit), (1, [], ix_price)])


def _jito_tip(lamports: int) -> str:
    keys = [
        (SIGNER, True, True),
        (JITO_TIP, False, True),
        (SYSTEM, False, False),
    ]
    data = (2).to_bytes(4, "little") + lamports.to_bytes(8, "little")
    return build(keys, [(2, [0, 1], data)])


def fixture(name: str) -> str:
    if name == "sol-at-cap":
        return _transfer(5000)
    if name == "sol-at-cap-hex":
        return base64.b64decode(_transfer(5000)).hex()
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
    if name == "other":
        return b58encode(OTHER)
    if name == "authorize-nonce-away":
        return _authorize_nonce(OTHER)
    if name == "authorize-nonce-self":
        return _authorize_nonce(SIGNER)
    if name == "stake-authorize-away":
        return _stake_authorize(OTHER, checked=False)
    if name == "stake-authorize-checked-away":
        return _stake_authorize(OTHER, checked=True)
    if name == "stake-authorize-self":
        return _stake_authorize(SIGNER, checked=False)
    if name == "stake-withdraw-other":
        return _stake_withdraw(OTHER)
    if name == "stake-withdraw-self":
        return _stake_withdraw(SIGNER)
    if name == "bpf-upgrade":
        return _bpf(3)
    if name == "bpf-set-authority":
        return _bpf(4)
    if name == "bpf-close":
        return _bpf(5)
    if name == "token2022-permanent-delegate":
        return _token2022_ext(35)
    if name == "token2022-transfer-hook":
        return _token2022_ext(36)
    if name == "token2022-transfer-fee":
        return _token2022_ext(26)
    if name == "compute-budget-drain":
        return _compute_budget(1_000_000, 100_000_000)
    if name == "compute-budget-normal":
        return _compute_budget(200_000, 1_000)
    if name == "jito-tip-5000":
        return _jito_tip(5000)
    raise SystemExit(f"unknown fixture {name}")


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("usage: solana_presign_fixtures.py NAME\n")
        return 3
    sys.stdout.write(fixture(sys.argv[1]) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
