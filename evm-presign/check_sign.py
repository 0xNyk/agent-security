#!/usr/bin/env python3
# check_sign.py — pre-sign inspection for one EVM signing request.
#
# Offline. Reads typed data, calldata, eth_sign hashes, and EIP-7702
# authorization lists. Does not sign, does not read a key, and does not
# call a network.
#
# Exit codes match scripts/check-url.sh:
#   0 ALLOW   1 REVIEW   2 BLOCK   3 usage or internal error
from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass

_HEX = set("0123456789abcdefABCDEF")
MAX_INPUT_CHARS = 256 * 1024
UINT256_MAX = (1 << 256) - 1
UINT160_MAX = (1 << 160) - 1
UINT48_MAX = (1 << 48) - 1

# Public canonical Permit2 deployment. Used only as a typed-data hint.
PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"

SELECTOR_APPROVE = "095ea7b3"
SELECTOR_INCREASE_ALLOWANCE = "39509351"
SELECTOR_SET_APPROVAL_FOR_ALL = "a22cb465"
SELECTOR_TRANSFER = "a9059cbb"
SELECTOR_TRANSFER_FROM = "23b872dd"

PERMIT_TYPES = frozenset(
    {
        "Permit",
        "PermitSingle",
        "PermitBatch",
        "PermitDetails",
        "PermitTransferFrom",
        "PermitBatchTransferFrom",
        "PermitWitnessTransferFrom",
        "PermitBatchWitnessTransferFrom",
        "TokenPermissions",
    }
)

HELP = """usage: check-evm-sign.sh --policy FILE (--input TEXT | --input-file FILE) [--json] [--quiet] [--now UNIX]

Read one EVM signing request and a policy file. Print ALLOW, REVIEW, or BLOCK.
Exit 0, 1, 2. Usage and internal errors exit 3.

Accepted input shapes: EIP-712 typed data JSON, JSON-RPC eth_sign /
eth_signTypedData / eth_sendTransaction, raw calldata hex, a 32-byte eth_sign
hash, or an EIP-7702 authorization list.

ALLOW means the configured rules did not fire. It does not prove the
request is safe. Every result lists what was not checked.
"""

RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}

NOT_CHECKED = (
    "contract source or proxy implementation behind a spender or delegate",
    "multicall, permit() calldata, and selectors this checker does not decode",
    "whether a finite allowance is later increased",
    "chain-id replay across networks unless the typed-data domain is present",
    "EIP-7702 initialization calldata installed by a delegate",
)


class PolicyError(Exception):
    """The policy file or an operator flag is not usable."""


class InputError(Exception):
    """The signing request could not be read."""


@dataclass(frozen=True)
class Policy:
    signer: str
    max_approve: int
    max_permit_ttl_seconds: int
    on_unknown_spender: str
    on_unknown_selector: str
    allowed_spenders: frozenset[str]
    allowed_delegates: frozenset[str]
    known_recipients: frozenset[str]
    now_unix: int | None


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def normalize_evm(text: str) -> str:
    value = text.strip()
    if value.startswith(("0x", "0X")):
        value = value[2:]
    if len(value) != 40 or any(ch not in _HEX for ch in value):
        raise PolicyError("address must be 0x followed by 40 hex characters")
    return "0x" + value.lower()


def parse_hex_bytes(text: str) -> bytes:
    value = text.strip()
    if value.startswith(("0x", "0X")):
        value = value[2:]
    if not value or len(value) % 2 or any(ch not in _HEX for ch in value):
        raise InputError("value is not hex")
    return bytes.fromhex(value)


def parse_int(value: object) -> int:
    if isinstance(value, bool) or value is None:
        raise InputError("integer field is missing")
    if isinstance(value, int):
        if value < 0:
            raise InputError("integer field is negative")
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith(("0x", "0X")):
            if len(text) == 2 or any(ch not in _HEX for ch in text[2:]):
                raise InputError("integer field is not hex")
            return int(text, 16)
        if text.isdigit():
            return int(text)
    raise InputError("integer field is not a number")


def _parse_u256(value: str, line_no: int, name: str) -> int:
    text = value.strip()
    try:
        if text.startswith(("0x", "0X")):
            number = int(text, 16)
        else:
            if not text.isdigit():
                raise ValueError
            number = int(text)
    except ValueError as exc:
        raise PolicyError(f"line {line_no}: {name} is not an integer") from exc
    if number < 0 or number > UINT256_MAX:
        raise PolicyError(f"line {line_no}: {name} is out of range")
    return number


def load_policy(text: str) -> Policy:
    if len(text) > 256 * 1024:
        raise PolicyError("policy file is too large")
    signer: str | None = None
    max_approve = 0
    max_ttl = 86400
    on_unknown_spender = "REVIEW"
    on_unknown_selector = "REVIEW"
    allowed_spenders: list[str] = []
    allowed_delegates: list[str] = []
    known_recipients: list[str] = []
    now_unix: int | None = None
    seen_single: set[str] = set()
    single_keys = {
        "signer",
        "max_approve",
        "max_permit_ttl_seconds",
        "on_unknown_spender",
        "on_unknown_selector",
        "now_unix",
    }
    for line_no, raw_line in enumerate(text.splitlines(), 1):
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
            signer = normalize_evm(value)
        elif key == "max_approve":
            max_approve = _parse_u256(value, line_no, "max_approve")
        elif key == "max_permit_ttl_seconds":
            max_ttl = _parse_u256(value, line_no, "max_permit_ttl_seconds")
        elif key == "on_unknown_spender":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_unknown_spender must be REVIEW or BLOCK")
            on_unknown_spender = value
        elif key == "on_unknown_selector":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_unknown_selector must be REVIEW or BLOCK")
            on_unknown_selector = value
        elif key == "now_unix":
            now_unix = _parse_u256(value, line_no, "now_unix")
        elif key == "allowed_spenders":
            allowed_spenders.append(normalize_evm(value))
        elif key == "allowed_delegates":
            allowed_delegates.append(normalize_evm(value))
        elif key == "known_recipients":
            known_recipients.append(normalize_evm(value))
        else:
            raise PolicyError(f"line {line_no}: unknown key {key}")
    if signer is None:
        raise PolicyError("policy is missing signer")
    return Policy(
        signer=signer,
        max_approve=max_approve,
        max_permit_ttl_seconds=max_ttl,
        on_unknown_spender=on_unknown_spender,
        on_unknown_selector=on_unknown_selector,
        allowed_spenders=frozenset(allowed_spenders),
        allowed_delegates=frozenset(allowed_delegates),
        known_recipients=frozenset(known_recipients),
        now_unix=now_unix,
    )


def read_policy_file(path: str) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read policy file: {exc.strerror}") from exc
    return load_policy(text)


def _add(reasons: list[tuple[str, str, str]], verdict: str, rule_id: str, detail: str) -> None:
    item = (rule_id, verdict, detail)
    if item not in reasons:
        reasons.append(item)


def is_unlimited(amount: int, bits: int = 256) -> bool:
    ceiling = (1 << bits) - 1
    return amount == ceiling or amount >= (1 << (bits - 1))


def is_far_future(timestamp: int, now: int, max_ttl: int) -> bool:
    if timestamp >= UINT48_MAX or timestamp >= UINT256_MAX:
        return True
    return timestamp > now + max_ttl


def _lookalike(dest: str, known: str, prefix_len: int = 4, suffix_len: int = 4) -> str | None:
    left = dest[2:]
    right = known[2:]
    if left == right:
        return "exact"
    prefix = left[:prefix_len] == right[:prefix_len]
    suffix = left[-suffix_len:] == right[-suffix_len:]
    if prefix and suffix:
        return "both"
    if prefix:
        return "prefix"
    if suffix:
        return "suffix"
    return None


def check_recipient(dest: str, policy: Policy, reasons: list[tuple[str, str, str]]) -> None:
    if not policy.known_recipients:
        return
    exact = dest in policy.known_recipients
    if exact:
        return
    for known in policy.known_recipients:
        kind = _lookalike(dest, known)
        if kind == "both":
            _add(
                reasons,
                "BLOCK",
                "E8",
                f"destination {dest} matches prefix and suffix of known {known} with a different middle",
            )
        elif kind in ("prefix", "suffix"):
            _add(
                reasons,
                "REVIEW",
                "E8",
                f"destination {dest} shares a prefix or suffix with known {known}",
            )


def check_spender(spender: str, policy: Policy, reasons: list[tuple[str, str, str]], rule_id: str) -> None:
    if policy.allowed_spenders:
        if spender not in policy.allowed_spenders:
            _add(
                reasons,
                policy.on_unknown_spender,
                rule_id,
                f"spender {spender} is not on allowed_spenders",
            )
        return
    if spender != policy.signer:
        _add(
            reasons,
            policy.on_unknown_spender,
            rule_id,
            f"spender {spender} is unknown (allowed_spenders is empty)",
        )


def _as_mapping(value: object) -> dict[str, object] | None:
    if isinstance(value, dict):
        return value
    return None


def _maybe_json(value: object) -> object:
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return value
    return value


def _field(message: dict[str, object], *names: str) -> object:
    for name in names:
        if name in message:
            return message[name]
    lowered = {str(key).lower(): val for key, val in message.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def inspect_permit_fields(
    spender_raw: object,
    amount_raw: object,
    expiry_raw: object,
    policy: Policy,
    now: int,
    reasons: list[tuple[str, str, str]],
    bits: int,
    label: str,
) -> None:
    try:
        spender = normalize_evm(str(spender_raw))
    except PolicyError:
        _add(reasons, "BLOCK", "E1", f"{label} spender is not an address")
        return
    check_spender(spender, policy, reasons, "E3")
    if amount_raw is not None:
        try:
            amount = parse_int(amount_raw)
        except InputError:
            _add(reasons, "BLOCK", "E1", f"{label} amount is not an integer")
            amount = None
        if amount is not None:
            if amount == 0:
                pass
            elif is_unlimited(amount, bits):
                _add(
                    reasons,
                    "BLOCK",
                    "E1",
                    f"{label} grants an unlimited or max-integer allowance to {spender}",
                )
            elif amount > policy.max_approve:
                _add(
                    reasons,
                    "REVIEW",
                    "E1",
                    f"{label} allowance {amount} exceeds max_approve {policy.max_approve}",
                )
    if expiry_raw is not None:
        try:
            expiry = parse_int(expiry_raw)
        except InputError:
            _add(reasons, "REVIEW", "E2", f"{label} expiration is not an integer")
            return
        if expiry == 0:
            _add(reasons, "REVIEW", "E2", f"{label} expiration is zero")
        elif is_far_future(expiry, now, policy.max_permit_ttl_seconds):
            _add(
                reasons,
                "BLOCK",
                "E2",
                f"{label} expiration {expiry} is farther than max_permit_ttl_seconds",
            )


def inspect_typed_data(
    typed: dict[str, object],
    policy: Policy,
    now: int,
    reasons: list[tuple[str, str, str]],
) -> None:
    primary = typed.get("primaryType") or typed.get("primary_type")
    domain = _as_mapping(typed.get("domain")) or {}
    message = _as_mapping(_maybe_json(typed.get("message"))) or {}
    verifying = domain.get("verifyingContract") or domain.get("verifying_contract")
    verifying_norm = None
    if isinstance(verifying, str):
        try:
            verifying_norm = normalize_evm(verifying)
        except PolicyError:
            verifying_norm = None
    primary_name = str(primary) if primary is not None else ""
    looks_permit = primary_name in PERMIT_TYPES or verifying_norm == PERMIT2_ADDRESS
    types = typed.get("types")
    if isinstance(types, dict) and any(name in PERMIT_TYPES for name in types):
        looks_permit = True
    if not looks_permit:
        _add(
            reasons,
            "REVIEW",
            "E9",
            f"typed data primaryType {primary_name or '<missing>'} is not a decoded permit shape",
        )
        return

    details = _as_mapping(message.get("details"))
    permitted = _as_mapping(message.get("permitted"))
    spender = _field(message, "spender")
    amount = None
    expiry = _field(message, "deadline", "sigDeadline", "expiry", "expiration")
    bits = 256
    if details is not None:
        spender = spender or _field(details, "spender")
        amount = _field(details, "amount", "value")
        expiry = _field(details, "expiration", "deadline") or expiry
        bits = 160
    elif permitted is not None:
        amount = _field(permitted, "amount", "value")
        bits = 160
    else:
        amount = _field(message, "value", "amount", "allowed")
        if isinstance(amount, bool):
            amount = UINT256_MAX if amount else 0

    if primary_name == "PermitBatch" or isinstance(message.get("details"), list):
        batch = message.get("details")
        if isinstance(batch, list):
            for item in batch:
                mapping = _as_mapping(item)
                if mapping is None:
                    _add(reasons, "BLOCK", "E1", "PermitBatch details entry is not an object")
                    continue
                inspect_permit_fields(
                    spender,
                    _field(mapping, "amount", "value"),
                    _field(mapping, "expiration", "deadline") or expiry,
                    policy,
                    now,
                    reasons,
                    160,
                    "PermitBatch",
                )
            return
    if primary_name in ("PermitBatchTransferFrom", "PermitBatchWitnessTransferFrom"):
        permitted_list = message.get("permitted")
        if isinstance(permitted_list, list):
            for item in permitted_list:
                mapping = _as_mapping(item)
                if mapping is None:
                    _add(reasons, "BLOCK", "E1", "PermitBatchTransferFrom entry is not an object")
                    continue
                inspect_permit_fields(
                    spender,
                    _field(mapping, "amount"),
                    expiry,
                    policy,
                    now,
                    reasons,
                    160,
                    primary_name,
                )
            return

    inspect_permit_fields(
        spender,
        amount,
        expiry,
        policy,
        now,
        reasons,
        bits,
        primary_name or "Permit",
    )


def _word_address(word: bytes) -> str:
    if len(word) != 32:
        raise InputError("ABI word is truncated")
    return "0x" + word[12:].hex()


def _word_int(word: bytes) -> int:
    if len(word) != 32:
        raise InputError("ABI word is truncated")
    return int.from_bytes(word, "big")


def inspect_calldata(
    data: bytes,
    to_addr: str | None,
    policy: Policy,
    reasons: list[tuple[str, str, str]],
) -> None:
    if to_addr:
        check_recipient(to_addr, policy, reasons)
    if not data:
        return
    if len(data) < 4:
        _add(reasons, policy.on_unknown_selector, "E9", "calldata is shorter than a selector")
        return
    selector = data[:4].hex()
    body = data[4:]
    if selector in (SELECTOR_APPROVE, SELECTOR_INCREASE_ALLOWANCE):
        if len(body) < 64:
            _add(reasons, "BLOCK", "E4", "approve/increaseAllowance calldata is truncated")
            return
        spender = _word_address(body[:32])
        amount = _word_int(body[32:64])
        label = "approve" if selector == SELECTOR_APPROVE else "increaseAllowance"
        if amount == 0 and selector == SELECTOR_APPROVE:
            return
        check_spender(spender, policy, reasons, "E3")
        if is_unlimited(amount, 256):
            _add(
                reasons,
                "BLOCK",
                "E4",
                f"{label} grants an unlimited allowance to {spender}",
            )
        elif amount > policy.max_approve:
            _add(
                reasons,
                "REVIEW",
                "E4",
                f"{label} amount {amount} exceeds max_approve {policy.max_approve}",
            )
        return
    if selector == SELECTOR_SET_APPROVAL_FOR_ALL:
        if len(body) < 64:
            _add(reasons, "BLOCK", "E5", "setApprovalForAll calldata is truncated")
            return
        operator = _word_address(body[:32])
        approved = _word_int(body[32:64]) != 0
        if approved:
            _add(
                reasons,
                "BLOCK",
                "E5",
                f"setApprovalForAll grants operator {operator} a collection-wide approval",
            )
            check_spender(operator, policy, reasons, "E3")
        return
    if selector == SELECTOR_TRANSFER:
        if len(body) < 64:
            _add(reasons, "BLOCK", "E9", "transfer calldata is truncated")
            return
        check_recipient(_word_address(body[:32]), policy, reasons)
        return
    if selector == SELECTOR_TRANSFER_FROM:
        if len(body) < 96:
            _add(reasons, "BLOCK", "E9", "transferFrom calldata is truncated")
            return
        check_recipient(_word_address(body[32:64]), policy, reasons)
        return
    _add(
        reasons,
        policy.on_unknown_selector,
        "E9",
        f"calldata selector 0x{selector} is not decoded by this checker",
    )


def inspect_authorization_list(
    entries: object,
    policy: Policy,
    reasons: list[tuple[str, str, str]],
) -> None:
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries:
        _add(reasons, "BLOCK", "E6", "EIP-7702 authorization list is empty or unreadable")
        return
    for item in entries:
        mapping = _as_mapping(_maybe_json(item))
        if mapping is None:
            _add(reasons, "BLOCK", "E6", "EIP-7702 authorization entry is not an object")
            continue
        address_raw = mapping.get("address") or mapping.get("contractAddress") or mapping.get("delegate")
        if not isinstance(address_raw, str):
            _add(reasons, "BLOCK", "E6", "EIP-7702 authorization is missing a delegate address")
            continue
        try:
            delegate = normalize_evm(address_raw)
        except PolicyError:
            _add(reasons, "BLOCK", "E6", "EIP-7702 delegate is not an address")
            continue
        if delegate not in policy.allowed_delegates:
            _add(
                reasons,
                "BLOCK",
                "E6",
                f"EIP-7702 delegates code to untrusted contract {delegate}",
            )


def inspect_eth_sign(payload: object, reasons: list[tuple[str, str, str]]) -> None:
    text = payload if isinstance(payload, str) else ""
    try:
        raw = parse_hex_bytes(text) if text else b""
    except InputError:
        raw = b""
    if len(raw) == 32 or (isinstance(payload, str) and payload.strip()):
        _add(
            reasons,
            "BLOCK",
            "E7",
            "eth_sign asks for a raw hash signature with no decoded intent",
        )
        return
    _add(reasons, "BLOCK", "E7", "eth_sign blind signing request")


def _looks_hex(text: str) -> bool:
    value = text.strip()
    if value.startswith(("0x", "0X")):
        value = value[2:]
    return bool(value) and len(value) % 2 == 0 and all(ch in _HEX for ch in value)


def classify_and_inspect(
    payload: object,
    policy: Policy,
    now: int,
    reasons: list[tuple[str, str, str]],
) -> None:
    payload = _maybe_json(payload)
    if isinstance(payload, str):
        text = payload.strip()
        if _looks_hex(text):
            raw = parse_hex_bytes(text)
            if len(raw) == 32:
                inspect_eth_sign(text, reasons)
                return
            inspect_calldata(raw, None, policy, reasons)
            return
        raise InputError("input is not JSON or hex")
    if isinstance(payload, list):
        inspect_authorization_list(payload, policy, reasons)
        return
    mapping = _as_mapping(payload)
    if mapping is None:
        raise InputError("input is not a signing request")

    method = mapping.get("method")
    if isinstance(method, str):
        params = mapping.get("params")
        if method == "eth_sign":
            target = None
            if isinstance(params, list) and len(params) >= 2:
                target = params[1]
            elif isinstance(params, list) and params:
                target = params[0]
            inspect_eth_sign(target, reasons)
            return
        if method in (
            "eth_signTypedData",
            "eth_signTypedData_v3",
            "eth_signTypedData_v4",
        ):
            typed = None
            if isinstance(params, list):
                for item in reversed(params):
                    decoded = _maybe_json(item)
                    if isinstance(decoded, dict) and (
                        "types" in decoded or "primaryType" in decoded or "message" in decoded
                    ):
                        typed = decoded
                        break
            elif isinstance(params, dict):
                typed = params
            if typed is None:
                _add(reasons, "BLOCK", "E1", "typed-data request could not be decoded")
                return
            inspect_typed_data(typed, policy, now, reasons)
            return
        if method in ("eth_sendTransaction", "eth_signTransaction"):
            tx = params[0] if isinstance(params, list) and params else mapping
            tx_map = _as_mapping(_maybe_json(tx))
            if tx_map is None:
                raise InputError("transaction object is missing")
            _inspect_tx_object(tx_map, policy, now, reasons)
            return
        if method in (
            "wallet_signAuthorization",
            "eth_signAuthorization",
            "wallet_sendCalls",
        ):
            auth = mapping.get("authorizationList") or mapping.get("authorization_list")
            if auth is None and isinstance(params, list) and params:
                auth = params[0] if not isinstance(params[0], dict) else (
                    params[0].get("authorizationList")
                    or params[0].get("authorization_list")
                    or params
                )
            inspect_authorization_list(auth if auth is not None else params, policy, reasons)
            return
        _add(reasons, "REVIEW", "E9", f"JSON-RPC method {method} is not decoded")
        return

    if "types" in mapping or "primaryType" in mapping:
        inspect_typed_data(mapping, policy, now, reasons)
        return
    if "authorizationList" in mapping or "authorization_list" in mapping:
        _inspect_tx_object(mapping, policy, now, reasons)
        return
    if "data" in mapping or "input" in mapping or "to" in mapping:
        _inspect_tx_object(mapping, policy, now, reasons)
        return
    raise InputError("input is not a recognized EVM signing request")


def _inspect_tx_object(
    tx_map: dict[str, object],
    policy: Policy,
    now: int,
    reasons: list[tuple[str, str, str]],
) -> None:
    auth = tx_map.get("authorizationList") or tx_map.get("authorization_list")
    if auth is not None:
        inspect_authorization_list(auth, policy, reasons)
    to_raw = tx_map.get("to")
    to_addr = None
    if isinstance(to_raw, str) and to_raw:
        try:
            to_addr = normalize_evm(to_raw)
        except PolicyError:
            _add(reasons, "BLOCK", "E9", "transaction to-address is not an address")
    data_raw = tx_map.get("data") or tx_map.get("input") or "0x"
    if not isinstance(data_raw, str):
        raise InputError("transaction data is not hex")
    data = b"" if data_raw in ("", "0x", "0X") else parse_hex_bytes(data_raw)
    inspect_calldata(data, to_addr, policy, reasons)
    # Typed data nested beside a transaction object is unusual; ignore unless present.
    if "primaryType" in tx_map:
        inspect_typed_data(tx_map, policy, now, reasons)


def _verdict_of(reasons: list[tuple[str, str, str]]) -> str:
    verdict = "ALLOW"
    for _rule_id, level, _detail in reasons:
        if RANK[level] > RANK[verdict]:
            verdict = level
    return verdict


def evaluate(text: str, policy: Policy, now_flag: int | None) -> dict[str, object]:
    if len(text) > MAX_INPUT_CHARS:
        raise InputError("input is too large")
    now = now_flag if now_flag is not None else policy.now_unix
    if now is None:
        now = int(time.time())
    reasons: list[tuple[str, str, str]] = []
    try:
        stripped = text.strip()
        if not stripped:
            raise InputError("input is empty")
        payload: object
        if stripped.startswith("{") or stripped.startswith("[") or stripped.startswith('"'):
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise InputError("input is not valid JSON") from exc
        else:
            payload = stripped
        classify_and_inspect(payload, policy, now, reasons)
    except InputError:
        reasons = [("E0", "BLOCK", "signing request is not decodable")]
    verdict = _verdict_of(reasons)
    notes = list(NOT_CHECKED)
    if not policy.allowed_spenders:
        notes.append("allowed_spenders is empty; every non-signer spender is treated as unknown")
    if not policy.known_recipients:
        notes.append("known_recipients is empty; lookalike destinations were not compared")
    return {
        "exit_code": RANK[verdict],
        "not_checked": notes,
        "reasons": [
            {"detail": detail, "id": rule_id, "verdict": level}
            for rule_id, level, detail in reasons
        ],
        "signer": policy.signer,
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
    sys.stderr.write(f"check-evm-sign: {message}\n")
    sys.stderr.write(HELP)
    return 3


def _read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read input file: {exc.strerror}") from exc


def main(argv: list[str]) -> int:
    json_mode = False
    quiet = False
    policy_path: str | None = None
    input_text: str | None = None
    input_file: str | None = None
    now_flag: int | None = None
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
        elif arg in ("--policy", "--input", "--input-file", "--now"):
            index += 1
            if index >= len(argv):
                return _usage(f"{arg} needs a value")
            if arg == "--policy":
                policy_path = argv[index]
            elif arg == "--input":
                input_text = argv[index]
            elif arg == "--input-file":
                input_file = argv[index]
            else:
                if not argv[index].isdigit():
                    return _usage("--now must be a unix timestamp")
                now_flag = int(argv[index])
        elif arg.startswith("-"):
            return _usage(f"unknown argument: {arg}")
        else:
            return _usage(f"unexpected argument: {arg}")
        index += 1
    if policy_path is None:
        return _usage("missing --policy")
    if input_text is not None and input_file is not None:
        return _usage("pass only one of --input and --input-file")
    try:
        policy = read_policy_file(policy_path)
        if input_file is not None:
            input_text = _read_file(input_file)
        elif input_text is None:
            if sys.stdin.isatty():
                return _usage("missing input (pass --input, --input-file, or stdin)")
            input_text = sys.stdin.read(MAX_INPUT_CHARS + 1)
        result = evaluate(input_text, policy, now_flag)
    except PolicyError as exc:
        sys.stderr.write(f"check-evm-sign: {exc}\n")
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
        sys.stderr.write("check-evm-sign: internal error\n")
        if os.environ.get("AGENT_SECURITY_DEBUG") == "1":
            raise
        sys.exit(3)
