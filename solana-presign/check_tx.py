#!/usr/bin/env python3
# check_tx.py — pre-sign policy check for one serialized Solana transaction.
#
# Offline unless the policy asks for simulation and the operator supplies an
# RPC URL (--rpc, SOLANA_RPC_URL, or policy rpc_url). No URL is built in.
# The check does not sign, does not read a keypair, and does not call a model.
#
# Exit codes match scripts/check-url.sh:
#   0 ALLOW   1 REVIEW   2 BLOCK   3 usage or internal error
from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ALPHABET_INDEX = {ch: i for i, ch in enumerate(_ALPHABET)}

SYSTEM_PROGRAM = bytes(32)
UNLIMITED = 2**64 - 1
MAX_TX_BYTES = 1232
MAX_TX_CHARS = 4096
SIMULATION_TIMEOUT_SECONDS = 5
MAX_RPC_BYTES = 2_000_000
LOOKUP_META_SIZE = 56

TOKEN_PROGRAM_B58 = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_B58 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
STAKE_PROGRAM_B58 = "Stake11111111111111111111111111111111111111"
BPF_UPGRADEABLE_LOADER_B58 = "BPFLoaderUpgradeab1e11111111111111111111111"
COMPUTE_BUDGET_B58 = "ComputeBudget111111111111111111111111111111"

# Canonical mainnet Jito MEV tip accounts.
JITO_TIP_ACCOUNTS_B58 = (
    "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5",
    "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
    "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY",
    "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
    "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh",
    "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
    "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL",
    "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT",
)

# Synthetic addresses used by the example policy and the fixture builder.
# Repeated bytes, so they are obviously not a real wallet.
SYNTHETIC_SIGNER = bytes([0x11]) * 32
SYNTHETIC_OTHER = bytes([0x22]) * 32
SYNTHETIC_TOKEN_ACCOUNT = bytes([0x44]) * 32
SYNTHETIC_NONCE = bytes([0x55]) * 32
SYNTHETIC_UNKNOWN_PROGRAM = bytes([0x99]) * 32
SYNTHETIC_TABLE = bytes([0x66]) * 32

HELP = """usage: check-solana-tx.sh --policy FILE (--tx BASE64 | --tx-file FILE) [--json] [--quiet] [--rpc URL]

Read one serialized Solana transaction (legacy or v0) and a policy file.
Print ALLOW, REVIEW, or BLOCK. Exit 0, 1, 2. Usage and internal errors exit 3.

Static rules run with no network. Simulation runs only when the policy sets
simulation to optional or required AND an RPC URL is provided, in this order:
  --rpc, then SOLANA_RPC_URL, then policy rpc_url.
There is no built-in endpoint. Proxy environment variables are ignored.

ALLOW means the configured rules did not fire. It does not prove the
transaction is safe. Every result lists what was not checked.
"""

RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}


class TxDecodeError(Exception):
    """The bytes are not a transaction this checker can read."""


class PolicyError(Exception):
    """The policy file or an operator flag is not usable."""


class SimulationUnavailable(Exception):
    """The operator's RPC could not be used. The message must not include the URL."""


class RpcInvalidParams(SimulationUnavailable):
    """JSON-RPC -32602. Safe to retry without optional fields."""


@dataclass(frozen=True)
class Instruction:
    program_index: int
    account_indexes: tuple[int, ...]
    data: bytes


@dataclass(frozen=True)
class Lookup:
    table: bytes
    writable: tuple[int, ...]
    readonly: tuple[int, ...]


@dataclass(frozen=True)
class Message:
    version: int | None
    num_required_signatures: int
    accounts: tuple[bytes, ...]
    instructions: tuple[Instruction, ...]
    lookups: tuple[Lookup, ...]


@dataclass(frozen=True)
class Policy:
    signer: bytes
    allowed_programs: frozenset[bytes]
    max_outflow_lamports: int
    max_outflow_tokens: dict[bytes, int]
    on_unknown: str
    simulation: str
    rpc_url: str | None
    max_approve_raw: int
    on_durable_nonce: str = "REVIEW"
    max_priority_fee_lamports: int | None = None
    max_jito_tip_lamports: int | None = None
    allowed_recipients: frozenset[bytes] = frozenset()
    known_recipients: frozenset[bytes] = frozenset()
    lookalike_prefix_len: int = 4
    lookalike_suffix_len: int = 4


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    chars: list[str] = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(_ALPHABET[rem])
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    encoded = "1" * pad + "".join(reversed(chars))
    return encoded or "1"


def b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        try:
            digit = _ALPHABET_INDEX[char]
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


def pubkey_from_b58(text: str) -> bytes | None:
    try:
        raw = b58decode(text)
    except ValueError:
        return None
    if len(raw) != 32:
        return None
    return raw


def _must_pubkey(text: str) -> bytes:
    raw = pubkey_from_b58(text)
    if raw is None:
        raise RuntimeError("builtin pubkey is not 32 bytes")
    return raw


TOKEN_PROGRAM = _must_pubkey(TOKEN_PROGRAM_B58)
TOKEN_2022_PROGRAM = _must_pubkey(TOKEN_2022_B58)
STAKE_PROGRAM = _must_pubkey(STAKE_PROGRAM_B58)
BPF_UPGRADEABLE_LOADER = _must_pubkey(BPF_UPGRADEABLE_LOADER_B58)
COMPUTE_BUDGET_PROGRAM = _must_pubkey(COMPUTE_BUDGET_B58)
JITO_TIP_ACCOUNTS = frozenset(_must_pubkey(a) for a in JITO_TIP_ACCOUNTS_B58)
TOKEN_PROGRAMS = frozenset({TOKEN_PROGRAM, TOKEN_2022_PROGRAM})
INSPECTED_PROGRAMS = (
    frozenset({SYSTEM_PROGRAM, STAKE_PROGRAM, BPF_UPGRADEABLE_LOADER, COMPUTE_BUDGET_PROGRAM})
    | TOKEN_PROGRAMS
)


def write_shortvec(value: int) -> bytes:
    if value < 0 or value > 0xFFFF:
        raise ValueError("shortvec out of range")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def read_shortvec(buf: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in (0, 7, 14):
        if offset >= len(buf):
            raise TxDecodeError("undecodable")
        byte = buf[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            if value > 0xFFFF:
                raise TxDecodeError("undecodable")
            return value, offset
    raise TxDecodeError("undecodable")


def _take(buf: bytes, offset: int, size: int) -> tuple[bytes, int]:
    end = offset + size
    if size < 0 or end > len(buf):
        raise TxDecodeError("undecodable")
    return buf[offset:end], end


def decode_transaction(raw: bytes) -> Message:
    if not raw or len(raw) > MAX_TX_BYTES:
        raise TxDecodeError("undecodable")
    offset = 0
    sig_count, offset = read_shortvec(raw, offset)
    if sig_count > 64:
        raise TxDecodeError("undecodable")
    offset += sig_count * 64
    if offset > len(raw):
        raise TxDecodeError("undecodable")
    if offset >= len(raw):
        raise TxDecodeError("undecodable")

    version: int | None = None
    if raw[offset] & 0x80:
        version = raw[offset] & 0x7F
        if version != 0:
            raise TxDecodeError("undecodable")
        offset += 1
    header, offset = _take(raw, offset, 3)
    num_required = header[0]
    num_readonly_signed = header[1]
    num_readonly_unsigned = header[2]

    account_count, offset = read_shortvec(raw, offset)
    if account_count > 64 or num_required > account_count:
        raise TxDecodeError("undecodable")
    if num_readonly_signed > num_required:
        raise TxDecodeError("undecodable")
    if num_readonly_unsigned > account_count - num_required:
        raise TxDecodeError("undecodable")

    accounts: list[bytes] = []
    for _ in range(account_count):
        account, offset = _take(raw, offset, 32)
        accounts.append(account)
    _blockhash, offset = _take(raw, offset, 32)

    ix_count, offset = read_shortvec(raw, offset)
    if ix_count > 64:
        raise TxDecodeError("undecodable")
    instructions: list[Instruction] = []
    for _ in range(ix_count):
        if offset >= len(raw):
            raise TxDecodeError("undecodable")
        program_index = raw[offset]
        offset += 1
        n_accounts, offset = read_shortvec(raw, offset)
        if n_accounts > 64:
            raise TxDecodeError("undecodable")
        account_bytes, offset = _take(raw, offset, n_accounts)
        data_len, offset = read_shortvec(raw, offset)
        if data_len > MAX_TX_BYTES:
            raise TxDecodeError("undecodable")
        data, offset = _take(raw, offset, data_len)
        instructions.append(
            Instruction(program_index, tuple(account_bytes), data)
        )

    lookups: list[Lookup] = []
    if version == 0:
        lookup_count, offset = read_shortvec(raw, offset)
        if lookup_count > 16:
            raise TxDecodeError("undecodable")
        for _ in range(lookup_count):
            table, offset = _take(raw, offset, 32)
            n_writable, offset = read_shortvec(raw, offset)
            if n_writable > 64:
                raise TxDecodeError("undecodable")
            writable, offset = _take(raw, offset, n_writable)
            n_readonly, offset = read_shortvec(raw, offset)
            if n_readonly > 64:
                raise TxDecodeError("undecodable")
            readonly, offset = _take(raw, offset, n_readonly)
            lookups.append(Lookup(table, tuple(writable), tuple(readonly)))
    if offset != len(raw):
        raise TxDecodeError("undecodable")
    return Message(
        version,
        num_required,
        tuple(accounts),
        tuple(instructions),
        tuple(lookups),
    )


def _validate_key_order(keys: list[tuple[bytes, bool, bool]]) -> None:
    stage = 0
    for _pubkey, is_signer, is_writable in keys:
        if is_signer and is_writable:
            expect = 0
        elif is_signer and not is_writable:
            expect = 1
        elif not is_signer and is_writable:
            expect = 2
        else:
            expect = 3
        if expect < stage:
            raise ValueError("account metas are not in Solana order")
        stage = expect


def encode_transaction(
    keys: list[tuple[bytes, bool, bool]],
    instructions: list[tuple[int, list[int], bytes]],
    version: int | None = None,
    lookups: list[tuple[bytes, list[int], list[int]]] | None = None,
    blockhash: bytes | None = None,
) -> bytes:
    """Build a serialized transaction. Signature slots are zeroed."""
    if blockhash is None:
        blockhash = bytes(32)
    if len(blockhash) != 32:
        raise ValueError("blockhash")
    _validate_key_order(keys)
    num_required = sum(1 for _pk, is_signer, _w in keys if is_signer)
    num_readonly_signed = sum(
        1 for _pk, is_signer, is_writable in keys if is_signer and not is_writable
    )
    num_readonly_unsigned = sum(
        1 for _pk, is_signer, is_writable in keys if not is_signer and not is_writable
    )
    out = bytearray()
    out += write_shortvec(num_required)
    out += bytes(64) * num_required
    if version is not None:
        if version != 0:
            raise ValueError("only legacy and v0 are supported")
        out.append(0x80 | version)
    out.append(num_required & 0xFF)
    out.append(num_readonly_signed & 0xFF)
    out.append(num_readonly_unsigned & 0xFF)
    out += write_shortvec(len(keys))
    for pubkey, _is_signer, _is_writable in keys:
        if len(pubkey) != 32:
            raise ValueError("pubkey")
        out += pubkey
    out += blockhash
    out += write_shortvec(len(instructions))
    for program_index, accounts, data in instructions:
        if not 0 <= program_index <= 255:
            raise ValueError("program index")
        out.append(program_index)
        out += write_shortvec(len(accounts))
        for index in accounts:
            if not 0 <= index <= 255:
                raise ValueError("account index")
            out.append(index)
        out += write_shortvec(len(data))
        out += data
    if version == 0:
        table_lookups = lookups or []
        out += write_shortvec(len(table_lookups))
        for table, writable, readonly in table_lookups:
            if len(table) != 32:
                raise ValueError("lookup table")
            out += table
            out += write_shortvec(len(writable))
            out += bytes(index & 0xFF for index in writable)
            out += write_shortvec(len(readonly))
            out += bytes(index & 0xFF for index in readonly)
    elif lookups:
        raise ValueError("lookups require a v0 transaction")
    return bytes(out)


def build_transaction_b64(
    keys: list[tuple[bytes, bool, bool]],
    instructions: list[tuple[int, list[int], bytes]],
    version: int | None = None,
    lookups: list[tuple[bytes, list[int], list[int]]] | None = None,
    blockhash: bytes | None = None,
) -> str:
    raw = encode_transaction(keys, instructions, version, lookups, blockhash)
    return base64.b64encode(raw).decode("ascii")


def _u64(buf: bytes) -> int:
    return int.from_bytes(buf, "little")


def _take_rust_string(buf: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 8 > len(buf):
        return None
    length = _u64(buf[offset : offset + 8])
    offset += 8
    # System-program seeds are at most 32 bytes. Longer values are not that layout.
    if length > 32 or offset + length > len(buf):
        return None
    return buf[offset : offset + length], offset + length


def _unparsed(program_id: bytes) -> dict[str, object]:
    return {"kind": "unparsed", "program_id": program_id}


def _other(program_id: bytes) -> dict[str, object]:
    return {"kind": "other", "program_id": program_id}


def parse_system(data: bytes, accounts: list[bytes]) -> dict[str, object]:
    """SystemInstruction layouts follow solana-program bincode (u32 disc, LE)."""
    program_id = SYSTEM_PROGRAM
    if len(data) < 4:
        return _unparsed(program_id)
    disc = int.from_bytes(data[:4], "little")
    rest = data[4:]

    if disc == 0:  # CreateAccount { lamports, space, owner }
        if len(rest) != 48 or len(accounts) < 1:
            return _unparsed(program_id)
        return {
            "kind": "create",
            "program_id": program_id,
            "lamports": _u64(rest[:8]),
            "from": accounts[0],
            "to": accounts[1] if len(accounts) >= 2 else None,
        }
    if disc == 1:  # Assign { owner }
        if len(rest) != 32 or len(accounts) < 1:
            return _unparsed(program_id)
        return {
            "kind": "assign",
            "program_id": program_id,
            "account": accounts[0],
            "owner": rest,
        }
    if disc == 2:  # Transfer { lamports }
        if len(rest) != 8 or len(accounts) < 1:
            return _unparsed(program_id)
        return {
            "kind": "transfer",
            "program_id": program_id,
            "lamports": _u64(rest),
            "from": accounts[0],
            "to": accounts[1] if len(accounts) >= 2 else None,
        }
    if disc == 3:  # CreateAccountWithSeed { base, seed, lamports, space, owner }
        if len(rest) < 32 or len(accounts) < 1:
            return _unparsed(program_id)
        taken = _take_rust_string(rest, 32)
        if taken is None:
            return _unparsed(program_id)
        _seed, offset = taken
        if offset + 8 + 8 + 32 != len(rest):
            return _unparsed(program_id)
        return {
            "kind": "create",
            "program_id": program_id,
            "lamports": _u64(rest[offset : offset + 8]),
            "from": accounts[0],
            "to": accounts[1] if len(accounts) >= 2 else None,
        }
    if disc == 4:  # AdvanceNonceAccount
        if len(rest) != 0:
            return _unparsed(program_id)
        return {"kind": "advance_nonce", "program_id": program_id}
    if disc == 5:  # WithdrawNonceAccount(u64) — debits the nonce account, index 0
        if len(rest) != 8 or len(accounts) < 1:
            return _unparsed(program_id)
        return {
            "kind": "transfer",
            "program_id": program_id,
            "lamports": _u64(rest),
            "from": accounts[0],
        }
    if disc == 6:  # InitializeNonceAccount(Pubkey)
        if len(rest) != 32:
            return _unparsed(program_id)
        return _other(program_id)
    if disc == 7:  # AuthorizeNonceAccount(Pubkey) — accounts: [nonce, current_authority]
        if len(rest) != 32 or len(accounts) < 2:
            return _unparsed(program_id)
        return {
            "kind": "authorize_nonce",
            "program_id": program_id,
            "authority": accounts[1],
            "new_authority": rest,
        }
    if disc == 8:  # Allocate { space }
        if len(rest) != 8:
            return _unparsed(program_id)
        return _other(program_id)
    if disc == 9:  # AllocateWithSeed { base, seed, space, owner }
        if len(rest) < 32:
            return _unparsed(program_id)
        taken = _take_rust_string(rest, 32)
        if taken is None:
            return _unparsed(program_id)
        _seed, offset = taken
        if offset + 8 + 32 != len(rest):
            return _unparsed(program_id)
        return _other(program_id)
    if disc == 10:  # AssignWithSeed { base, seed, owner }
        if len(rest) < 32 or len(accounts) < 1:
            return _unparsed(program_id)
        taken = _take_rust_string(rest, 32)
        if taken is None:
            return _unparsed(program_id)
        _seed, offset = taken
        if offset + 32 != len(rest):
            return _unparsed(program_id)
        return {
            "kind": "assign",
            "program_id": program_id,
            "account": accounts[0],
            "owner": rest[offset : offset + 32],
        }
    if disc == 11:  # TransferWithSeed { lamports, from_seed, from_owner }
        if len(rest) < 8 or len(accounts) < 1:
            return _unparsed(program_id)
        taken = _take_rust_string(rest, 8)
        if taken is None:
            return _unparsed(program_id)
        _seed, offset = taken
        if offset + 32 != len(rest):
            return _unparsed(program_id)
        return {
            "kind": "transfer",
            "program_id": program_id,
            "lamports": _u64(rest[:8]),
            "from": accounts[0],
            "to": accounts[2] if len(accounts) >= 3 else None,
        }
    if disc == 12:  # UpgradeNonceAccount
        if len(rest) != 0:
            return _unparsed(program_id)
        return _other(program_id)
    return {"kind": "unrecognized", "program_id": program_id}


def parse_token(data: bytes, accounts: list[bytes], program_id: bytes) -> dict[str, object]:
    """SPL Token and Token-2022 share the base instruction numbers."""
    if not data:
        return _unparsed(program_id)
    disc = data[0]
    rest = data[1:]
    if disc == 3:  # Transfer { amount } accounts: source, destination, authority
        if len(rest) != 8 or len(accounts) < 3:
            return _unparsed(program_id)
        return {
            "kind": "token_transfer",
            "program_id": program_id,
            "amount": _u64(rest),
            "mint": None,
            "authority": accounts[2],
        }
    if disc == 4:  # Approve { amount } accounts: source, delegate, owner
        if len(rest) != 8 or len(accounts) < 3:
            return _unparsed(program_id)
        return {
            "kind": "approve",
            "program_id": program_id,
            "amount": _u64(rest),
            "authority": accounts[2],
        }
    if disc == 6:  # SetAuthority. COption<Pubkey> is a 1-byte tag, not bincode's u32.
        if len(accounts) < 2 or len(rest) < 2:
            return _unparsed(program_id)
        tag = rest[1]
        if tag == 0 and len(rest) == 2:
            new_authority = None
        elif tag == 1 and len(rest) == 34:
            new_authority = rest[2:34]
        else:
            return _unparsed(program_id)
        return {
            "kind": "set_authority",
            "program_id": program_id,
            "authority": accounts[1],
            "new_authority": new_authority,
        }
    if disc == 9:  # CloseAccount accounts: account, destination, owner
        if len(rest) != 0 or len(accounts) < 3:
            return _unparsed(program_id)
        return {
            "kind": "close",
            "program_id": program_id,
            "destination": accounts[1],
        }
    if disc == 12:  # TransferChecked { amount, decimals } source, mint, destination, authority
        if len(rest) != 9 or len(accounts) < 4:
            return _unparsed(program_id)
        return {
            "kind": "token_transfer",
            "program_id": program_id,
            "amount": _u64(rest[:8]),
            "mint": accounts[1],
            "authority": accounts[3],
        }
    if disc == 13:  # ApproveChecked { amount, decimals }
        if len(rest) != 9 or len(accounts) < 4:
            return _unparsed(program_id)
        return {
            "kind": "approve",
            "program_id": program_id,
            "amount": _u64(rest[:8]),
            "authority": accounts[3],
        }
    # High-risk Token-2022 extensions decoded explicitly (P13).
    if disc == 25:  # InitializeMintCloseAuthority
        return {"kind": "token2022_review", "program_id": program_id, "ext": "InitializeMintCloseAuthority"}
    if disc == 26:  # TransferFeeExtension
        return {"kind": "token2022_review", "program_id": program_id, "ext": "TransferFeeExtension"}
    if disc == 27:  # ConfidentialTransferExtension
        return {"kind": "token2022_review", "program_id": program_id, "ext": "ConfidentialTransferExtension"}
    if disc == 34:  # CpiGuardExtension
        return {"kind": "token2022_review", "program_id": program_id, "ext": "CpiGuardExtension"}
    if disc == 35:  # InitializePermanentDelegate
        return {"kind": "token2022_block", "program_id": program_id, "ext": "InitializePermanentDelegate"}
    if disc == 36:  # TransferHookExtension
        return {"kind": "token2022_block", "program_id": program_id, "ext": "TransferHookExtension"}
    # Other discriminants above the base set are unrecognized Token-2022 extensions.
    if disc > 25:
        return {"kind": "unrecognized", "program_id": program_id}
    return _other(program_id)


def parse_stake(data: bytes, accounts: list[bytes]) -> dict[str, object]:
    """StakeInstruction layouts (u32 LE discriminant)."""
    program_id = STAKE_PROGRAM
    if len(data) < 4:
        return _unparsed(program_id)
    disc = int.from_bytes(data[:4], "little")
    rest = data[4:]
    if disc == 1:  # Authorize(Pubkey, StakeAuthorize) — accounts: [stake, clock, authority, ...]
        if len(rest) != 36 or len(accounts) < 3:
            return _unparsed(program_id)
        return {
            "kind": "stake_authorize",
            "program_id": program_id,
            "new_authority": rest[:32],
            "auth_type": int.from_bytes(rest[32:36], "little"),
        }
    if disc == 4:  # Withdraw(u64) — accounts: [stake, recipient, clock, stake_history, authority]
        if len(rest) != 8 or len(accounts) < 5:
            return _unparsed(program_id)
        return {
            "kind": "stake_withdraw",
            "program_id": program_id,
            "lamports": _u64(rest),
            "recipient": accounts[1],
            "authority": accounts[4],
        }
    if disc in (6, 12):  # SetLockup / SetLockupChecked
        return {"kind": "stake_lockup", "program_id": program_id}
    if disc == 8:  # AuthorizeWithSeed — reassigns stake authority using a derived seed
        if len(rest) < 32 or len(accounts) < 2:
            return _unparsed(program_id)
        return {
            "kind": "stake_authorize",
            "program_id": program_id,
            "new_authority": rest[:32],
            "auth_type": -1,
        }
    if disc == 10:  # AuthorizeChecked(StakeAuthorize) — accounts: [stake, clock, old_auth, new_auth]
        if len(rest) != 4 or len(accounts) < 4:
            return _unparsed(program_id)
        return {
            "kind": "stake_authorize",
            "program_id": program_id,
            "new_authority": accounts[3],
            "auth_type": int.from_bytes(rest, "little"),
        }
    if disc == 11:  # AuthorizeCheckedWithSeed — accounts: [stake, base, clock, new_auth]
        if len(accounts) < 4:
            return _unparsed(program_id)
        return {
            "kind": "stake_authorize",
            "program_id": program_id,
            "new_authority": accounts[3],
            "auth_type": -1,
        }
    if disc in (16, 17):  # MoveStake / MoveLamports — accounts: [source, destination, authority]
        if len(rest) != 8 or len(accounts) < 3:
            return _unparsed(program_id)
        return {
            "kind": "stake_move",
            "program_id": program_id,
            "lamports": _u64(rest),
            "destination": accounts[1],
            "op": "MoveStake" if disc == 16 else "MoveLamports",
        }
    if disc in (0, 2, 3, 5, 7, 9, 13, 14):  # benign: init/delegate/split/deactivate/merge/...
        return _other(program_id)
    return {"kind": "unrecognized", "program_id": program_id}


def parse_bpf_upgradeable(data: bytes, accounts: list[bytes]) -> dict[str, object]:
    """UpgradeableLoaderInstruction layouts (u32 LE discriminant)."""
    program_id = BPF_UPGRADEABLE_LOADER
    if len(data) < 4:
        return _unparsed(program_id)
    disc = int.from_bytes(data[:4], "little")
    if disc == 3:
        return {"kind": "bpf_danger", "program_id": program_id, "op": "Upgrade"}
    if disc == 4:
        return {"kind": "bpf_danger", "program_id": program_id, "op": "SetAuthority"}
    if disc == 5:
        return {"kind": "bpf_danger", "program_id": program_id, "op": "Close"}
    if disc == 7:
        return {"kind": "bpf_danger", "program_id": program_id, "op": "SetAuthorityChecked"}
    if disc in (0, 1, 2, 6, 8):
        return _other(program_id)
    return _unparsed(program_id)


def parse_compute_budget(data: bytes) -> dict[str, object]:
    """ComputeBudgetInstruction layouts (u8 discriminant)."""
    program_id = COMPUTE_BUDGET_PROGRAM
    if len(data) < 1:
        return _unparsed(program_id)
    disc = data[0]
    if disc == 2:  # SetComputeUnitLimit(u32)
        if len(data) != 5:
            return _unparsed(program_id)
        return {
            "kind": "compute_unit_limit",
            "program_id": program_id,
            "units": int.from_bytes(data[1:5], "little"),
        }
    if disc == 3:  # SetComputeUnitPrice(u64 micro-lamports per CU)
        if len(data) != 9:
            return _unparsed(program_id)
        return {
            "kind": "compute_unit_price",
            "program_id": program_id,
            "micro_lamports": _u64(data[1:9]),
        }
    if disc in (0, 1, 4):
        return _other(program_id)
    return _unparsed(program_id)


def parse_raw(program_id: bytes, accounts: list[bytes], data: bytes) -> dict[str, object]:
    if program_id == SYSTEM_PROGRAM:
        return parse_system(data, accounts)
    if program_id in TOKEN_PROGRAMS:
        return parse_token(data, accounts, program_id)
    if program_id == STAKE_PROGRAM:
        return parse_stake(data, accounts)
    if program_id == BPF_UPGRADEABLE_LOADER:
        return parse_bpf_upgradeable(data, accounts)
    if program_id == COMPUTE_BUDGET_PROGRAM:
        return parse_compute_budget(data)
    return _other(program_id)


def _as_u64(value: object) -> int | None:
    if isinstance(value, bool) or isinstance(value, float):
        return None
    if isinstance(value, int) and 0 <= value <= UNLIMITED:
        return value
    if isinstance(value, str) and value.isdigit():
        number = int(value)
        if 0 <= number <= UNLIMITED:
            return number
    return None


def _info_pubkey(info: dict[str, object], *names: str) -> bytes | None:
    for name in names:
        value = info.get(name)
        if isinstance(value, str):
            pubkey = pubkey_from_b58(value)
            if pubkey is not None:
                return pubkey
    return None


def _token_amount(info: dict[str, object]) -> int | None:
    token_amount = info.get("tokenAmount")
    if isinstance(token_amount, dict):
        return _as_u64(token_amount.get("amount"))
    return _as_u64(info.get("amount"))


def parse_parsed_instruction(obj: dict[str, object]) -> dict[str, object]:
    program_text = obj.get("programId")
    if not isinstance(program_text, str):
        return {"kind": "unparsed", "program_id": None}
    program_id = pubkey_from_b58(program_text)
    if program_id is None:
        return {"kind": "unparsed", "program_id": None}
    parsed = obj.get("parsed")
    if not isinstance(parsed, dict):
        return _unparsed(program_id)
    kind_name = parsed.get("type")
    info = parsed.get("info")
    if not isinstance(kind_name, str) or not isinstance(info, dict):
        return _unparsed(program_id)

    if program_id == SYSTEM_PROGRAM:
        if kind_name in ("transfer", "transferWithSeed", "withdrawNonceAccount"):
            lamports = _as_u64(info.get("lamports"))
            source = _info_pubkey(info, "source", "nonceAccount")
            if lamports is None or source is None:
                return _unparsed(program_id)
            return {
                "kind": "transfer",
                "program_id": program_id,
                "lamports": lamports,
                "from": source,
                "to": _info_pubkey(info, "destination"),
            }
        if kind_name in ("createAccount", "createAccountWithSeed"):
            lamports = _as_u64(info.get("lamports"))
            source = _info_pubkey(info, "source")
            if lamports is None or source is None:
                return _unparsed(program_id)
            return {
                "kind": "create",
                "program_id": program_id,
                "lamports": lamports,
                "from": source,
                "to": _info_pubkey(info, "newAccount"),
            }
        if kind_name in ("assign", "assignWithSeed"):
            account = _info_pubkey(info, "account")
            owner = _info_pubkey(info, "owner")
            if account is None or owner is None:
                return _unparsed(program_id)
            return {
                "kind": "assign",
                "program_id": program_id,
                "account": account,
                "owner": owner,
            }
        if kind_name in ("advanceNonce", "advanceNonceAccount"):
            return {"kind": "advance_nonce", "program_id": program_id}
        if kind_name in ("authorizeNonce", "authorizeNonceAccount"):
            return {
                "kind": "authorize_nonce",
                "program_id": program_id,
                "authority": _info_pubkey(info, "nonceAuthority"),
                "new_authority": _info_pubkey(info, "newAuthorized", "newAuthority"),
            }
        return {"kind": "unrecognized", "program_id": program_id}

    if program_id in TOKEN_PROGRAMS:
        if kind_name in ("transfer", "transferChecked"):
            amount = _token_amount(info)
            authority = _info_pubkey(info, "authority", "multisigAuthority", "owner")
            mint = _info_pubkey(info, "mint") if kind_name == "transferChecked" else None
            if amount is None or authority is None:
                return _unparsed(program_id)
            if kind_name == "transferChecked" and mint is None:
                return _unparsed(program_id)
            return {
                "kind": "token_transfer",
                "program_id": program_id,
                "amount": amount,
                "mint": mint,
                "authority": authority,
            }
        if kind_name in ("approve", "approveChecked"):
            amount = _token_amount(info)
            authority = _info_pubkey(info, "owner", "authority", "multisigOwner")
            if amount is None or authority is None:
                return _unparsed(program_id)
            return {
                "kind": "approve",
                "program_id": program_id,
                "amount": amount,
                "authority": authority,
            }
        if kind_name == "setAuthority":
            authority = _info_pubkey(info, "authority", "multisigAuthority")
            if authority is None:
                return _unparsed(program_id)
            if "newAuthority" not in info or info.get("newAuthority") in (None, ""):
                new_authority = None
            else:
                new_authority = _info_pubkey(info, "newAuthority")
                if new_authority is None:
                    return _unparsed(program_id)
            return {
                "kind": "set_authority",
                "program_id": program_id,
                "authority": authority,
                "new_authority": new_authority,
            }
        if kind_name == "closeAccount":
            destination = _info_pubkey(info, "destination")
            if destination is None:
                return _unparsed(program_id)
            return {
                "kind": "close",
                "program_id": program_id,
                "destination": destination,
            }
        return {"kind": "unrecognized", "program_id": program_id}

    if program_id == STAKE_PROGRAM:
        if kind_name in ("authorize", "authorizeChecked", "authorizeWithSeed", "authorizeCheckedWithSeed"):
            return {
                "kind": "stake_authorize",
                "program_id": program_id,
                "new_authority": _info_pubkey(info, "newAuthority", "newAuthorized"),
                "auth_type": -1,
            }
        if kind_name == "withdraw":
            return {
                "kind": "stake_withdraw",
                "program_id": program_id,
                "lamports": _as_u64(info.get("lamports")),
                "recipient": _info_pubkey(info, "destination"),
                "authority": _info_pubkey(info, "withdrawAuthority"),
            }
        if kind_name in ("setLockup", "setLockupChecked"):
            return {"kind": "stake_lockup", "program_id": program_id}
        if kind_name in ("moveStake", "moveLamports"):
            return {
                "kind": "stake_move",
                "program_id": program_id,
                "lamports": _as_u64(info.get("lamports")),
                "destination": _info_pubkey(info, "destination"),
                "op": kind_name,
            }
        if kind_name in ("initialize", "initializeChecked", "delegate", "split", "deactivate",
                         "merge", "getMinimumDelegation", "deactivateDelinquent"):
            return _other(program_id)
        return {"kind": "unrecognized", "program_id": program_id}

    if program_id == BPF_UPGRADEABLE_LOADER:
        if kind_name in ("upgrade", "setAuthority", "setAuthorityChecked", "close"):
            return {"kind": "bpf_danger", "program_id": program_id, "op": kind_name}
        if kind_name in ("initializeBuffer", "write", "deployWithMaxDataLen", "extendProgram", "extendProgramChecked"):
            return _other(program_id)
        return {"kind": "unrecognized", "program_id": program_id}

    return _other(program_id)


def resolve_accounts(
    message: Message, loaded_writable: list[bytes], loaded_readonly: list[bytes]
) -> list[bytes]:
    return list(message.accounts) + loaded_writable + loaded_readonly


def instruction_from_message(ix: Instruction, keys: list[bytes]) -> dict[str, object]:
    if ix.program_index >= len(keys):
        return {"kind": "unparsed", "program_id": None}
    accounts: list[bytes] = []
    for index in ix.account_indexes:
        if index >= len(keys):
            return _unparsed(keys[ix.program_index])
        accounts.append(keys[index])
    return parse_raw(keys[ix.program_index], accounts, ix.data)


def instruction_from_inner(obj: object, keys: list[bytes]) -> dict[str, object]:
    if not isinstance(obj, dict):
        return {"kind": "unparsed", "program_id": None}
    if "parsed" in obj and "programId" in obj:
        return parse_parsed_instruction(obj)
    if "programIdIndex" in obj:
        program_index = obj.get("programIdIndex")
        account_indexes = obj.get("accounts")
        data_text = obj.get("data")
        if not isinstance(program_index, int) or isinstance(program_index, bool):
            return {"kind": "unparsed", "program_id": None}
        if program_index < 0 or program_index >= len(keys):
            return {"kind": "unparsed", "program_id": None}
        if not isinstance(account_indexes, list) or not isinstance(data_text, str):
            return _unparsed(keys[program_index])
        accounts: list[bytes] = []
        for index in account_indexes:
            if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(keys):
                return _unparsed(keys[program_index])
            accounts.append(keys[index])
        try:
            data = b58decode(data_text)
        except ValueError:
            return _unparsed(keys[program_index])
        return parse_raw(keys[program_index], accounts, data)
    if "programId" in obj and "data" in obj and "accounts" in obj:
        program_text = obj.get("programId")
        data_text = obj.get("data")
        account_texts = obj.get("accounts")
        if not isinstance(program_text, str) or not isinstance(data_text, str):
            return {"kind": "unparsed", "program_id": None}
        program_id = pubkey_from_b58(program_text)
        if program_id is None or not isinstance(account_texts, list):
            return {"kind": "unparsed", "program_id": program_id}
        accounts = []
        for text in account_texts:
            if not isinstance(text, str):
                return _unparsed(program_id)
            pubkey = pubkey_from_b58(text)
            if pubkey is None:
                return _unparsed(program_id)
            accounts.append(pubkey)
        try:
            data = b58decode(data_text)
        except ValueError:
            return _unparsed(program_id)
        return parse_raw(program_id, accounts, data)
    return {"kind": "unparsed", "program_id": None}


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _parse_u64_token(text: str, line_no: int, label: str) -> int:
    if not text.isdigit():
        raise PolicyError(f"line {line_no}: {label} must be a non-negative integer")
    number = int(text)
    if number > UNLIMITED:
        raise PolicyError(f"line {line_no}: {label} does not fit in a u64")
    return number


def load_policy(text: str) -> Policy:
    if len(text) > 256 * 1024:
        raise PolicyError("policy file is too large")
    signer: bytes | None = None
    allowed: list[bytes] = []
    max_lamports: int | None = None
    token_caps: dict[bytes, int] = {}
    on_unknown = "REVIEW"
    simulation = "optional"
    rpc_url: str | None = None
    max_approve = 0
    on_durable_nonce = "REVIEW"
    max_priority_fee: int | None = None
    max_jito_tip: int | None = None
    allowed_recipients: list[bytes] = []
    known_recipients: list[bytes] = []
    lookalike_prefix_len = 4
    lookalike_suffix_len = 4
    seen_single: set[str] = set()
    lines = text.splitlines()
    if len(lines) > 10000:
        raise PolicyError("policy file is too large")
    single_keys = {
        "signer",
        "max_outflow_lamports",
        "on_unknown",
        "simulation",
        "rpc_url",
        "max_approve_raw",
        "on_durable_nonce",
        "max_priority_fee_lamports",
        "max_jito_tip_lamports",
        "lookalike_prefix_len",
        "lookalike_suffix_len",
    }
    for line_no, raw_line in enumerate(lines, 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            raise PolicyError(f"line {line_no}: expected key = value")
        key, value = line.split("=", 1)
        key = key.strip()
        value = _unquote(value.strip())
        if key in single_keys:
            if key in seen_single:
                raise PolicyError(f"line {line_no}: {key} is set more than once")
            seen_single.add(key)
        if key == "signer":
            signer = pubkey_from_b58(value)
            if signer is None:
                raise PolicyError(f"line {line_no}: signer is not a pubkey")
        elif key == "allowed_programs":
            program = pubkey_from_b58(value)
            if program is None:
                raise PolicyError(f"line {line_no}: allowed_programs entry is not a pubkey")
            allowed.append(program)
        elif key == "max_outflow_lamports":
            max_lamports = _parse_u64_token(value, line_no, "max_outflow_lamports")
        elif key == "max_outflow_tokens":
            parts = value.split()
            if len(parts) != 2:
                raise PolicyError(
                    f"line {line_no}: max_outflow_tokens must be 'MINT AMOUNT'"
                )
            mint = pubkey_from_b58(parts[0])
            if mint is None:
                raise PolicyError(f"line {line_no}: token mint is not a pubkey")
            token_caps[mint] = _parse_u64_token(parts[1], line_no, "token cap")
        elif key == "on_unknown":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_unknown must be REVIEW or BLOCK")
            on_unknown = value
        elif key == "simulation":
            if value not in ("off", "optional", "required"):
                raise PolicyError(
                    f"line {line_no}: simulation must be off, optional, or required"
                )
            simulation = value
        elif key == "rpc_url":
            rpc_url = value or None
        elif key == "max_approve_raw":
            max_approve = _parse_u64_token(value, line_no, "max_approve_raw")
        elif key == "on_durable_nonce":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_durable_nonce must be REVIEW or BLOCK")
            on_durable_nonce = value
        elif key == "max_priority_fee_lamports":
            max_priority_fee = _parse_u64_token(value, line_no, "max_priority_fee_lamports")
        elif key == "max_jito_tip_lamports":
            max_jito_tip = _parse_u64_token(value, line_no, "max_jito_tip_lamports")
        elif key == "allowed_recipients":
            recipient = pubkey_from_b58(value)
            if recipient is None:
                raise PolicyError(f"line {line_no}: allowed_recipients entry is not a pubkey")
            allowed_recipients.append(recipient)
        elif key == "known_recipients":
            recipient = pubkey_from_b58(value)
            if recipient is None:
                raise PolicyError(f"line {line_no}: known_recipients entry is not a pubkey")
            known_recipients.append(recipient)
        elif key == "lookalike_prefix_len":
            lookalike_prefix_len = _parse_u64_token(value, line_no, "lookalike_prefix_len")
            if lookalike_prefix_len < 1 or lookalike_prefix_len > 16:
                raise PolicyError(f"line {line_no}: lookalike_prefix_len must be between 1 and 16")
        elif key == "lookalike_suffix_len":
            lookalike_suffix_len = _parse_u64_token(value, line_no, "lookalike_suffix_len")
            if lookalike_suffix_len < 1 or lookalike_suffix_len > 16:
                raise PolicyError(f"line {line_no}: lookalike_suffix_len must be between 1 and 16")
        else:
            raise PolicyError(f"line {line_no}: unknown key {key}")
    if signer is None:
        raise PolicyError("policy is missing signer")
    if max_lamports is None:
        raise PolicyError("policy is missing max_outflow_lamports")
    return Policy(
        signer=signer,
        allowed_programs=frozenset(allowed),
        max_outflow_lamports=max_lamports,
        max_outflow_tokens=token_caps,
        on_unknown=on_unknown,
        simulation=simulation,
        rpc_url=rpc_url,
        max_approve_raw=max_approve,
        on_durable_nonce=on_durable_nonce,
        max_priority_fee_lamports=max_priority_fee,
        max_jito_tip_lamports=max_jito_tip,
        allowed_recipients=frozenset(allowed_recipients),
        known_recipients=frozenset(known_recipients),
        lookalike_prefix_len=lookalike_prefix_len,
        lookalike_suffix_len=lookalike_suffix_len,
    )


def read_policy_file(path: str) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read policy file: {exc.strerror}") from exc
    return load_policy(text)


def _lookalike_kind(dest: str, known: str, prefix_len: int = 4, suffix_len: int = 4) -> str | None:
    if dest == known:
        return "exact"
    if len(dest) < prefix_len + suffix_len or len(known) < prefix_len + suffix_len:
        return None
    prefix = dest[:prefix_len] == known[:prefix_len]
    suffix = dest[-suffix_len:] == known[-suffix_len:]
    if prefix and suffix:
        return "both"
    if prefix:
        return "prefix"
    if suffix:
        return "suffix"
    return None


def _flag_lookalike(
    dest: bytes, policy: Policy, reasons: list[tuple[str, str, str]]
) -> None:
    if not policy.known_recipients or dest in policy.known_recipients:
        return
    dest_b58 = b58encode(dest)
    for known in policy.known_recipients:
        kind = _lookalike_kind(
            dest_b58,
            b58encode(known),
            policy.lookalike_prefix_len,
            policy.lookalike_suffix_len,
        )
        if kind == "both":
            _add(
                reasons,
                "BLOCK",
                "P16",
                f"destination {dest_b58} matches prefix and suffix of known {b58encode(known)} with a different middle",
            )
        elif kind in ("prefix", "suffix"):
            _add(
                reasons,
                "REVIEW",
                "P16",
                f"destination {dest_b58} shares a prefix or suffix with known {b58encode(known)}",
            )


def _add(reasons: list[tuple[str, str, str]], verdict: str, rule_id: str, detail: str) -> None:
    item = (rule_id, verdict, detail)
    if item not in reasons:
        reasons.append(item)


def _consider(
    parsed: dict[str, object],
    policy: Policy,
    reasons: list[tuple[str, str, str]],
    flow: dict[str, object],
) -> None:
    program_id = parsed.get("program_id")
    if not isinstance(program_id, bytes):
        _add(
            reasons,
            policy.on_unknown,
            "P1",
            "program could not be resolved",
        )
        return
    if program_id not in policy.allowed_programs:
        _add(
            reasons,
            policy.on_unknown,
            "P1",
            f"program {b58encode(program_id)} is not on allowed_programs",
        )
    kind = parsed.get("kind")
    if kind in ("unparsed", "unrecognized") and program_id in INSPECTED_PROGRAMS:
        _add(
            reasons,
            "REVIEW",
            "IX",
            "system or token instruction is not a recognized layout",
        )
    if (
        kind == "assign"
        and parsed.get("account") == policy.signer
        and parsed.get("owner") != SYSTEM_PROGRAM
    ):
        _add(reasons, "BLOCK", "P2", "system assign changes the owner of the signer")
    if kind == "set_authority" and parsed.get("authority") == policy.signer:
        if parsed.get("new_authority") != policy.signer:
            _add(
                reasons,
                "BLOCK",
                "P3",
                "token set-authority moves authority away from the signer",
            )
    if kind == "approve" and parsed.get("authority") == policy.signer:
        amount = parsed.get("amount")
        if isinstance(amount, int) and (amount == UNLIMITED or amount > policy.max_approve_raw):
            _add(reasons, "REVIEW", "P4", "token approve grants a delegate")
    if kind == "close" and parsed.get("destination") != policy.signer:
        _add(
            reasons,
            "REVIEW",
            "P5",
            "close-account sends rent to an address other than the signer",
        )
    if kind == "advance_nonce":
        _add(
            reasons,
            policy.on_durable_nonce,
            "P6",
            "durable nonce advance is present; a signature can be held and submitted later",
        )
    if kind == "authorize_nonce" and parsed.get("authority") == policy.signer:
        if parsed.get("new_authority") != policy.signer:
            _add(
                reasons,
                "BLOCK",
                "P10",
                "system authorize-nonce moves nonce authority away from the signer",
            )
    if kind == "stake_authorize" and parsed.get("new_authority") != policy.signer:
        _add(
            reasons,
            "BLOCK",
            "P11",
            "stake authorize moves staker/withdrawer authority away from the signer",
        )
    if kind == "stake_withdraw" and parsed.get("recipient") != policy.signer:
        _add(
            reasons,
            "REVIEW",
            "P11",
            "stake withdraw sends SOL to an address other than the signer",
        )
    if kind == "stake_move" and parsed.get("destination") != policy.signer:
        _add(
            reasons,
            "REVIEW",
            "P11",
            f"stake {parsed.get('op')} moves stake or lamports to another stake account",
        )
    if kind == "stake_lockup":
        _add(
            reasons,
            "REVIEW",
            "P11",
            "stake set-lockup modifies lockup or custodian",
        )
    if kind == "bpf_danger":
        op = parsed.get("op")
        _add(
            reasons,
            "BLOCK",
            "P12",
            f"BPF Upgradeable Loader {op} changes or closes program authority/bytecode",
        )
    if kind == "token2022_block":
        ext = parsed.get("ext")
        _add(
            reasons,
            "BLOCK",
            "P13",
            f"Token-2022 dangerous extension {ext} grants unilateral transfer/hook control",
        )
    if kind == "token2022_review":
        ext = parsed.get("ext")
        _add(
            reasons,
            "REVIEW",
            "P13",
            f"Token-2022 extension {ext} requires manual review",
        )
    if kind == "compute_unit_limit":
        units = parsed.get("units")
        if isinstance(units, int):
            flow["cu_limit"] = units
    if kind == "compute_unit_price":
        price = parsed.get("micro_lamports")
        if isinstance(price, int):
            flow["cu_price"] = max(int(flow.get("cu_price") or 0), price)
    lamports_now = flow["lamports"]
    if not isinstance(lamports_now, int):
        raise RuntimeError("outflow accumulator")
    if kind in ("transfer", "create") and parsed.get("from") == policy.signer:
        amount = parsed.get("lamports")
        if isinstance(amount, int):
            flow["lamports"] = lamports_now + amount
            dest = parsed.get("to")
            if isinstance(dest, bytes):
                if dest in JITO_TIP_ACCOUNTS:
                    flow["jito_tip_lamports"] = int(flow.get("jito_tip_lamports") or 0) + amount
                if policy.allowed_recipients and dest not in policy.allowed_recipients:
                    _add(
                        reasons,
                        "BLOCK",
                        "P15",
                        f"sol transfer destination {b58encode(dest)} is not on allowed_recipients",
                    )
                _flag_lookalike(dest, policy, reasons)
    if kind == "token_transfer" and parsed.get("authority") == policy.signer:
        amount = parsed.get("amount")
        mint = parsed.get("mint")
        tokens = flow["tokens"]
        assert isinstance(tokens, list)
        if isinstance(amount, int) and (mint is None or isinstance(mint, bytes)):
            tokens.append((mint, amount))


def _signer_index(message: Message, signer: bytes) -> int | None:
    for index, account in enumerate(message.accounts):
        if account == signer:
            if index < message.num_required_signatures:
                return index
            return None
    return None


def _validate_rpc_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise PolicyError("rpc url must be an http or https URL")
    if parts.username is not None or parts.password is not None:
        raise PolicyError("rpc url must not include userinfo")
    return url.strip()


def _choose_rpc(policy: Policy, flag: str | None) -> str | None:
    if flag is not None:
        return flag.strip() or None
    env = os.environ.get("SOLANA_RPC_URL", "").strip()
    if env:
        return env
    return policy.rpc_url


def _read_limited(response: object) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(65536)  # type: ignore[attr-defined]
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_RPC_BYTES:
            raise SimulationUnavailable("simulation unavailable")
        chunks.append(chunk)
    return b"".join(chunks)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _rpc_call(url: str, method: str, params: list[object]) -> dict[str, object]:
    # Direct connection. Proxy env vars are not consulted, so the transaction
    # is not forwarded to an implicit proxy.
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "agent-security-solana-presign"},
        method="POST",
    )
    opener = urllib.request.build_opener(
        _NoRedirect,
        urllib.request.HTTPHandler,
        urllib.request.HTTPSHandler,
    )
    try:
        with opener.open(request, timeout=SIMULATION_TIMEOUT_SECONDS) as response:
            payload = _read_limited(response)
    except urllib.error.HTTPError as exc:
        # HTTPError is a file-like response. Read it only to classify -32602.
        try:
            payload = _read_limited(exc)
        except SimulationUnavailable:
            raise
        except Exception as inner:
            raise SimulationUnavailable("simulation unavailable") from inner
    except Exception as exc:
        raise SimulationUnavailable("simulation unavailable") from exc
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SimulationUnavailable("simulation unavailable") from exc
    if not isinstance(parsed, dict):
        raise SimulationUnavailable("simulation unavailable")
    error = parsed.get("error")
    if isinstance(error, dict):
        if error.get("code") == -32602:
            raise RpcInvalidParams("simulation unavailable")
        raise SimulationUnavailable("simulation unavailable")
    result = parsed.get("result")
    if not isinstance(result, dict):
        raise SimulationUnavailable("simulation unavailable")
    return result


def _simulate(url: str, tx_b64: str) -> dict[str, object]:
    config: dict[str, object] = {
        "encoding": "base64",
        "sigVerify": False,
        "replaceRecentBlockhash": True,
        "innerInstructions": True,
        "innerInstructionsEncoding": "json",
        "commitment": "processed",
    }
    try:
        result = _rpc_call(url, "simulateTransaction", [tx_b64, config])
    except RpcInvalidParams:
        config.pop("innerInstructionsEncoding")
        result = _rpc_call(url, "simulateTransaction", [tx_b64, config])
    value = result.get("value")
    if not isinstance(value, dict):
        raise SimulationUnavailable("simulation unavailable")
    return value


def _lookup_addresses(data: bytes) -> list[bytes] | None:
    if len(data) < LOOKUP_META_SIZE or len(data) % 32 != (LOOKUP_META_SIZE % 32):
        return None
    # ProgramState::LookupTable is bincode discriminant 1. Addresses are 32-byte
    # records starting at the fixed 56-byte metadata size.
    if int.from_bytes(data[:4], "little") != 1:
        return None
    body = data[LOOKUP_META_SIZE:]
    if len(body) % 32 != 0:
        return None
    return [body[i : i + 32] for i in range(0, len(body), 32)]


def _fetch_lookup_tables(url: str, message: Message) -> tuple[list[bytes], list[bytes]] | None:
    writable: list[bytes] = []
    readonly: list[bytes] = []
    for lookup in message.lookups:
        result = _rpc_call(
            url,
            "getAccountInfo",
            [b58encode(lookup.table), {"encoding": "base64"}],
        )
        value = result.get("value")
        if not isinstance(value, dict):
            return None
        data_field = value.get("data")
        if not isinstance(data_field, list) or not data_field or not isinstance(data_field[0], str):
            return None
        try:
            raw = base64.b64decode(data_field[0], validate=True)
        except (ValueError, TypeError):
            return None
        addresses = _lookup_addresses(raw)
        if addresses is None:
            return None
        for index in lookup.writable:
            if index >= len(addresses):
                return None
            writable.append(addresses[index])
        for index in lookup.readonly:
            if index >= len(addresses):
                return None
            readonly.append(addresses[index])
    return writable, readonly


def _loaded_from_simulation(
    value: dict[str, object], message: Message
) -> tuple[list[bytes], list[bytes]] | None:
    loaded = value.get("loadedAddresses")
    if not isinstance(loaded, dict):
        return None
    writable_text = loaded.get("writable")
    readonly_text = loaded.get("readonly")
    if not isinstance(writable_text, list) or not isinstance(readonly_text, list):
        return None
    expected_w = sum(len(item.writable) for item in message.lookups)
    expected_r = sum(len(item.readonly) for item in message.lookups)
    if len(writable_text) != expected_w or len(readonly_text) != expected_r:
        return None
    writable: list[bytes] = []
    readonly: list[bytes] = []
    for text in writable_text:
        if not isinstance(text, str):
            return None
        pubkey = pubkey_from_b58(text)
        if pubkey is None:
            return None
        writable.append(pubkey)
    for text in readonly_text:
        if not isinstance(text, str):
            return None
        pubkey = pubkey_from_b58(text)
        if pubkey is None:
            return None
        readonly.append(pubkey)
    return writable, readonly


def _sol_decrease(value: dict[str, object], index: int) -> int:
    pre = value.get("preBalances")
    post = value.get("postBalances")
    if not isinstance(pre, list) or not isinstance(post, list):
        raise SimulationUnavailable("simulation unavailable")
    if index >= len(pre) or index >= len(post):
        raise SimulationUnavailable("simulation unavailable")
    before = _as_u64(pre[index])
    after = _as_u64(post[index])
    if before is None or after is None:
        raise SimulationUnavailable("simulation unavailable")
    if before > after:
        return before - after
    return 0


def _token_decreases(
    value: dict[str, object], signer_b58: str
) -> tuple[dict[bytes, int], bool]:
    """Return per-mint decreases for token accounts owned by the signer.

    The bool is true when an entry could not be attributed (owner omitted).
    """

    def collect(entries: object) -> tuple[dict[tuple[int, str], tuple[str | None, int]], bool]:
        grouped: dict[tuple[int, str], tuple[str | None, int]] = {}
        missed = False
        if entries is None:
            return grouped, False
        if not isinstance(entries, list):
            raise SimulationUnavailable("simulation unavailable")
        for entry in entries:
            if not isinstance(entry, dict):
                missed = True
                continue
            index = entry.get("accountIndex")
            mint = entry.get("mint")
            owner = entry.get("owner")
            ui_amount = entry.get("uiTokenAmount")
            if not isinstance(index, int) or isinstance(index, bool) or not isinstance(mint, str):
                missed = True
                continue
            amount = None
            if isinstance(ui_amount, dict):
                amount = _as_u64(ui_amount.get("amount"))
            if amount is None:
                missed = True
                continue
            owner_text = owner if isinstance(owner, str) else None
            if owner_text is None:
                missed = True
            grouped[(index, mint)] = (owner_text, amount)
        return grouped, missed

    pre_map, miss_pre = collect(value.get("preTokenBalances"))
    post_map, miss_post = collect(value.get("postTokenBalances"))
    decreases: dict[bytes, int] = {}
    for key, (owner, before) in pre_map.items():
        after = 0
        post_entry = post_map.get(key)
        if post_entry is not None:
            after = post_entry[1]
        if after >= before or owner != signer_b58:
            continue
        mint = pubkey_from_b58(key[1])
        if mint is None:
            miss_pre = True
            continue
        decreases[mint] = decreases.get(mint, 0) + (before - after)
    return decreases, miss_pre or miss_post


def _aggregate_tokens(
    pairs: list[tuple[bytes | None, int]],
) -> tuple[dict[bytes, int], int]:
    known: dict[bytes, int] = {}
    unknown = 0
    for mint, amount in pairs:
        if mint is None:
            unknown += amount
        else:
            known[mint] = known.get(mint, 0) + amount
    return known, unknown


def _permanent_limits() -> list[str]:
    return [
        "does not prove the transaction is safe",
        "non-explicit Token-2022 extensions are not decoded beyond flagging REVIEW",
        "durable-nonce lifetime is not analyzed",
        "allowlisted programs other than System, Token, Stake, BPF Upgradeable Loader, and ComputeBudget are not decoded instruction by instruction",
        "accounts the signer controls, other than this address and token accounts owned by it, are outside the outflow cap",
        "lookalike destinations are compared only when known_recipients is set",
    ]


def _decode_input(text: str) -> bytes:
    compact = "".join(text.split())
    if not compact or len(compact) > MAX_TX_CHARS:
        raise TxDecodeError("undecodable")
    pad = (-len(compact)) % 4
    try:
        return base64.b64decode(compact + ("=" * pad), validate=True)
    except (ValueError, TypeError) as exc:
        raise TxDecodeError("undecodable") from exc


def _verdict_of(reasons: list[tuple[str, str, str]]) -> str:
    verdict = "ALLOW"
    for _rule_id, level, _detail in reasons:
        if RANK[level] > RANK[verdict]:
            verdict = level
    return verdict


def _result(
    policy: Policy,
    verdict: str,
    reasons: list[tuple[str, str, str]],
    not_checked: list[str],
    lamports: int,
    source: str,
    tokens: list[tuple[str, int]],
    programs: list[str],
    simulation: str,
) -> dict[str, object]:
    return {
        "exit_code": RANK[verdict],
        "not_checked": not_checked,
        "outflow": {
            "lamports": lamports,
            "lamports_source": source,
            "tokens": [{"mint": mint, "amount": amount} for mint, amount in tokens],
        },
        "programs": programs,
        "reasons": [
            {"detail": detail, "id": rule_id, "verdict": level}
            for rule_id, level, detail in reasons
        ],
        "signer": b58encode(policy.signer),
        "simulation": simulation,
        "verdict": verdict,
    }


def evaluate(tx_text: str, policy: Policy, rpc_flag: str | None) -> dict[str, object]:
    try:
        message = decode_transaction(_decode_input(tx_text))
    except TxDecodeError:
        reasons = [("P8", "BLOCK", "undecodable")]
        notes = _permanent_limits() + [
            "transaction bytes could not be decoded",
            "programs, authorities, and outflows were not evaluated",
            "simulation not run",
        ]
        return _result(policy, "BLOCK", reasons, notes, 0, "none", [], [], "not_run")

    reasons: list[tuple[str, str, str]] = []
    signer_index = _signer_index(message, policy.signer)
    if signer_index is None:
        _add(
            reasons,
            "REVIEW",
            "SIGNER",
            "policy signer is not a required signer on this transaction",
        )

    flow: dict[str, object] = {"lamports": 0, "tokens": [], "cu_limit": None, "cu_price": 0, "jito_tip_lamports": 0}
    keys = list(message.accounts)
    programs: list[str] = []
    simulation = "not_run"
    sim_value: dict[str, object] | None = None
    alt_resolved = not message.lookups
    inner_seen = False
    token_owner_missing = False
    sim_lamports = 0
    sim_tokens: dict[bytes, int] = {}
    rpc_url: str | None = None

    if policy.simulation != "off":
        rpc_url = _choose_rpc(policy, rpc_flag)
        if rpc_url:
            rpc_url = _validate_rpc_url(rpc_url)
        if not rpc_url:
            simulation = "unavailable" if policy.simulation == "required" else "not_run"
        else:
            try:
                sim_value = _simulate(rpc_url, "".join(tx_text.split()))
            except SimulationUnavailable:
                simulation = "unavailable"
                sim_value = None
            else:
                if sim_value.get("err") is not None:
                    simulation = "unavailable"
                    sim_value = None
                else:
                    simulation = "ok"

    if simulation == "ok" and sim_value is not None:
        if message.lookups:
            loaded = _loaded_from_simulation(sim_value, message)
            if loaded is None and rpc_url is not None:
                try:
                    loaded = _fetch_lookup_tables(rpc_url, message)
                except SimulationUnavailable:
                    loaded = None
            if loaded is not None:
                writable, readonly = loaded
                keys = resolve_accounts(message, writable, readonly)
                alt_resolved = True
        if signer_index is not None:
            try:
                sim_lamports = _sol_decrease(sim_value, signer_index)
                sim_tokens, token_owner_missing = _token_decreases(
                    sim_value, b58encode(policy.signer)
                )
            except SimulationUnavailable:
                simulation = "unavailable"
                sim_value = None

    # Outer instructions are read after lookup resolution so an index that
    # points at a loaded address is attributed to that address.
    for ix in message.instructions:
        parsed = instruction_from_message(ix, keys)
        program_id = parsed.get("program_id")
        if isinstance(program_id, bytes):
            text = b58encode(program_id)
            if text not in programs:
                programs.append(text)
        _consider(parsed, policy, reasons, flow)

    if simulation == "ok" and sim_value is not None:
        inner = sim_value.get("innerInstructions")
        if isinstance(inner, list):
            inner_seen = True
            for group in inner:
                if not isinstance(group, dict):
                    _add(
                        reasons,
                        "REVIEW",
                        "IX",
                        "system or token instruction is not a recognized layout",
                    )
                    continue
                nested = group.get("instructions")
                if not isinstance(nested, list):
                    continue
                for item in nested:
                    parsed = instruction_from_inner(item, keys)
                    _consider(parsed, policy, reasons, flow)

    if simulation == "unavailable" and policy.simulation == "required":
        _add(reasons, "REVIEW", "P9", "simulation unavailable")

    if message.lookups and not alt_resolved:
        _add(reasons, "REVIEW", "ALT", "lookup tables not resolved")

    # Solana charges fees to the first account (the fee payer) only.
    signer_pays_fee = bool(message.accounts) and message.accounts[0] == policy.signer
    cu_price = int(flow.get("cu_price") or 0)
    cu_limit_raw = flow.get("cu_limit")
    if cu_price > 0:
        cu_limit = (
            cu_limit_raw
            if isinstance(cu_limit_raw, int)
            else min(1_400_000, 200_000 * max(1, len(message.instructions)))
        )
        priority_fee_lamports = (cu_limit * cu_price + 999_999) // 1_000_000
    else:
        priority_fee_lamports = 0

    if (
        policy.max_priority_fee_lamports is not None
        and priority_fee_lamports > policy.max_priority_fee_lamports
    ):
        _add(
            reasons,
            "BLOCK",
            "P14",
            f"priority fee {priority_fee_lamports} lamports exceeds max_priority_fee_lamports {policy.max_priority_fee_lamports}",
        )
    elif signer_pays_fee and priority_fee_lamports > policy.max_outflow_lamports:
        _add(
            reasons,
            "BLOCK",
            "P14",
            f"priority fee {priority_fee_lamports} lamports exceeds max_outflow_lamports {policy.max_outflow_lamports}",
        )

    jito_tip_lamports = int(flow.get("jito_tip_lamports") or 0)
    if (
        policy.max_jito_tip_lamports is not None
        and jito_tip_lamports > policy.max_jito_tip_lamports
    ):
        _add(
            reasons,
            "BLOCK",
            "P14",
            f"jito tip {jito_tip_lamports} lamports exceeds max_jito_tip_lamports {policy.max_jito_tip_lamports}",
        )

    if simulation == "ok":
        lamports = sim_lamports
        known_tokens = sim_tokens
        unknown_tokens = 0
        source = "simulation"
    else:
        lamports_value = flow["lamports"]
        token_pairs = flow["tokens"]
        if not isinstance(lamports_value, int) or not isinstance(token_pairs, list):
            raise RuntimeError("outflow accumulator")
        fee_on_signer = priority_fee_lamports if signer_pays_fee else 0
        lamports = lamports_value + fee_on_signer
        known_tokens, unknown_tokens = _aggregate_tokens(token_pairs)
        source = "static_lower_bound"

    if lamports > policy.max_outflow_lamports:
        _add(
            reasons,
            "BLOCK",
            "P7",
            f"sol outflow {lamports} lamports exceeds cap {policy.max_outflow_lamports}",
        )
    token_report: list[tuple[str, int]] = []
    for mint, amount in sorted(known_tokens.items(), key=lambda item: b58encode(item[0])):
        token_report.append((b58encode(mint), amount))
        cap = policy.max_outflow_tokens.get(mint)
        if cap is not None and amount > cap:
            _add(
                reasons,
                "BLOCK",
                "P7",
                f"token outflow {amount} of {b58encode(mint)} exceeds cap {cap}",
            )
    if unknown_tokens and simulation != "ok":
        token_report.append(("unknown", unknown_tokens))
        if policy.max_outflow_tokens:
            _add(
                reasons,
                "REVIEW",
                "T1",
                "token mint not identified; per-mint caps were not applied",
            )
    if simulation == "ok" and token_owner_missing:
        _add(
            reasons,
            "REVIEW",
            "T1",
            "token balance owner was not reported; a token cap could not be applied",
        )

    notes = _permanent_limits()
    if message.lookups and not alt_resolved:
        notes.append("lookup tables not resolved")
    if simulation == "ok" and inner_seen:
        notes.append(
            "simulated lamport outflow includes the transaction fee; the cluster state at landing can differ"
        )
    elif simulation == "ok":
        notes.append("inner instructions not seen")
        notes.append(
            "simulated lamport outflow includes the transaction fee; the cluster state at landing can differ"
        )
    else:
        notes.append("inner instructions not seen")
        notes.append("static sol outflow is a lower bound and does not include the fee")
        if simulation == "unavailable":
            notes.append("simulation unavailable")
        else:
            notes.append("simulation not run")
    if unknown_tokens and simulation != "ok":
        notes.append("token mint not identified; per-mint caps were not applied")

    verdict = _verdict_of(reasons)
    return _result(
        policy,
        verdict,
        reasons,
        notes,
        lamports,
        source,
        token_report,
        programs,
        "not_run" if policy.simulation == "off" else simulation,
    )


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
    outflow = result["outflow"]
    if isinstance(outflow, dict):
        sys.stdout.write(
            f"outflow: {outflow['lamports']} lamports ({outflow['lamports_source']})\n"
        )


def _usage(message: str) -> int:
    sys.stderr.write(f"check-solana-tx: {message}\n")
    sys.stderr.write(HELP)
    return 3


def _read_tx_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read transaction file: {exc.strerror}") from exc


def main(argv: list[str]) -> int:
    json_mode = False
    quiet = False
    policy_path: str | None = None
    tx_text: str | None = None
    tx_file: str | None = None
    rpc_flag: str | None = None
    rpc_flag_set = False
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
        elif arg in ("--policy", "--tx", "--tx-file", "--rpc"):
            index += 1
            if index >= len(argv):
                return _usage(f"{arg} needs a value")
            if arg == "--policy":
                policy_path = argv[index]
            elif arg == "--tx":
                tx_text = argv[index]
            elif arg == "--tx-file":
                tx_file = argv[index]
            else:
                rpc_flag = argv[index]
                rpc_flag_set = True
        elif arg.startswith("-"):
            return _usage(f"unknown argument: {arg}")
        else:
            return _usage(f"unexpected argument: {arg}")
        index += 1
    if policy_path is None:
        return _usage("missing --policy")
    if tx_text is not None and tx_file is not None:
        return _usage("pass only one of --tx and --tx-file")
    try:
        policy = read_policy_file(policy_path)
        if tx_file is not None:
            tx_text = _read_tx_file(tx_file)
        elif tx_text is None:
            if sys.stdin.isatty():
                return _usage("missing transaction (pass --tx, --tx-file, or stdin)")
            tx_text = sys.stdin.read(MAX_TX_CHARS + 1)
        result = evaluate(tx_text, policy, rpc_flag if rpc_flag_set else None)
    except PolicyError as exc:
        sys.stderr.write(f"check-solana-tx: {exc}\n")
        return 3
    _emit(result, json_mode, quiet)
    exit_code = result["exit_code"]
    return exit_code if isinstance(exit_code, int) else 3


def _sanity() -> None:
    system = b58encode(SYSTEM_PROGRAM)
    if system != "1" * 32:
        raise RuntimeError("system program base58 mismatch")
    if b58decode(b58encode(bytes(range(32)))) != bytes(range(32)):
        raise RuntimeError("base58 roundtrip mismatch")
    keys = [
        (SYNTHETIC_SIGNER, True, True),
        (SYNTHETIC_OTHER, False, True),
        (SYSTEM_PROGRAM, False, False),
    ]
    data = (2).to_bytes(4, "little") + (5).to_bytes(8, "little")
    raw = base64.b64decode(build_transaction_b64(keys, [(2, [0, 1], data)]))
    message = decode_transaction(raw)
    if message.accounts[0] != SYNTHETIC_SIGNER or message.instructions[0].data != data:
        raise RuntimeError("transaction roundtrip mismatch")
    if len(TOKEN_PROGRAM) != 32 or len(TOKEN_2022_PROGRAM) != 32:
        raise RuntimeError("token program pubkey mismatch")


_sanity()


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except BrokenPipeError:
        sys.exit(0)
    except Exception:
        sys.stderr.write("check-solana-tx: internal error\n")
        if os.environ.get("AGENT_SECURITY_DEBUG") == "1":
            raise
        sys.exit(3)
