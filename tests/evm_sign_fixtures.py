#!/usr/bin/env python3
"""Print synthetic EVM signing requests for acceptance tests. No real wallets."""
from __future__ import annotations

import json
import sys

SIGNER = "0x" + "11" * 20
OTHER = "0x" + "22" * 20
KNOWN = "0x" + "33" * 20
LOOKALIKE = "0x3333" + "aa" * 16 + "3333"
NOW = 1_700_000_000
UINT256_MAX = (1 << 256) - 1
UINT160_MAX = (1 << 160) - 1


def _word_addr(addr: str) -> str:
    return addr[2:].rjust(64, "0")


def _word_int(value: int) -> str:
    return format(value, "064x")


def approve(spender: str, amount: int) -> str:
    return "0x095ea7b3" + _word_addr(spender) + _word_int(amount)


def increase(spender: str, amount: int) -> str:
    return "0x39509351" + _word_addr(spender) + _word_int(amount)


def set_approval(operator: str, approved: bool) -> str:
    return "0xa22cb465" + _word_addr(operator) + _word_int(1 if approved else 0)


def transfer(dest: str, amount: int) -> str:
    return "0xa9059cbb" + _word_addr(dest) + _word_int(amount)


def permit_typed(spender: str, value: int, deadline: int) -> dict:
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "Permit": [
                {"name": "owner", "type": "address"},
                {"name": "spender", "type": "address"},
                {"name": "value", "type": "uint256"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "Permit",
        "domain": {
            "name": "SyntheticToken",
            "version": "1",
            "chainId": 1,
            "verifyingContract": OTHER,
        },
        "message": {
            "owner": SIGNER,
            "spender": spender,
            "value": str(value),
            "nonce": "0",
            "deadline": str(deadline),
        },
    }


def permit2_single(spender: str, amount: int, expiration: int) -> dict:
    return {
        "types": {
            "PermitSingle": [
                {"name": "details", "type": "PermitDetails"},
                {"name": "spender", "type": "address"},
                {"name": "sigDeadline", "type": "uint256"},
            ],
            "PermitDetails": [
                {"name": "token", "type": "address"},
                {"name": "amount", "type": "uint160"},
                {"name": "expiration", "type": "uint48"},
                {"name": "nonce", "type": "uint48"},
            ],
        },
        "primaryType": "PermitSingle",
        "domain": {
            "name": "Permit2",
            "chainId": 1,
            "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        },
        "message": {
            "details": {
                "token": OTHER,
                "amount": str(amount),
                "expiration": str(expiration),
                "nonce": "0",
            },
            "spender": spender,
            "sigDeadline": str(expiration),
        },
    }


def permit2_batch(spender: str, amount: int, expiration: int) -> dict:
    body = permit2_single(spender, amount, expiration)
    body["primaryType"] = "PermitBatch"
    details = body["message"]["details"]
    body["message"]["details"] = [details]
    return body


def permit_transfer_from(spender: str, amount: int, deadline: int) -> dict:
    return {
        "primaryType": "PermitTransferFrom",
        "domain": {
            "name": "Permit2",
            "chainId": 1,
            "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        },
        "message": {
            "permitted": {"token": OTHER, "amount": str(amount)},
            "spender": spender,
            "nonce": "0",
            "deadline": str(deadline),
        },
        "types": {"PermitTransferFrom": []},
    }


def rpc(method: str, params: list) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


def main() -> None:
    name = sys.argv[1]
    short = NOW + 3600
    far = NOW + 86400 * 400
    raw_hex = {
        "approve-unlimited": approve(KNOWN, UINT256_MAX),
        "approve-ok": approve(KNOWN, 1),
        "approve-zero": approve(KNOWN, 0),
        "increase-unlimited": increase(KNOWN, UINT256_MAX),
        "set-approval-true": set_approval(OTHER, True),
        "set-approval-false": set_approval(OTHER, False),
        "eth-sign-hash": "0x" + "ab" * 32,
    }
    if name in raw_hex:
        print(raw_hex[name])
        return
    if name == "signer":
        print(SIGNER)
        return
    if name == "other":
        print(OTHER)
        return
    if name == "known":
        print(KNOWN)
        return
    if name == "lookalike":
        print(LOOKALIKE)
        return
    if name == "now":
        print(NOW)
        return
    if name == "undecodable":
        print("not-a-request")
        return
    out: object
    if name == "permit-unlimited":
        out = permit_typed(KNOWN, UINT256_MAX, short)
    elif name == "permit-far":
        out = permit_typed(KNOWN, 1, far)
    elif name == "permit-unknown":
        out = permit_typed(OTHER, 1, short)
    elif name == "permit-ok":
        out = permit_typed(KNOWN, 1, short)
    elif name == "permit2-unlimited":
        out = permit2_single(KNOWN, UINT160_MAX, short)
    elif name == "permit2-batch-unlimited":
        out = permit2_batch(KNOWN, UINT160_MAX, short)
    elif name == "permit2-transfer-from":
        out = permit_transfer_from(KNOWN, UINT160_MAX, short)
    elif name == "permit2-ok":
        out = permit2_single(KNOWN, 1, short)
    elif name == "rpc-permit-unlimited":
        out = rpc("eth_signTypedData_v4", [SIGNER, json.dumps(permit_typed(KNOWN, UINT256_MAX, short))])
    elif name == "eth-sign":
        out = rpc("eth_sign", [SIGNER, "0x" + "ab" * 32])
    elif name == "auth-untrusted":
        out = [{"chainId": 1, "address": OTHER, "nonce": 0}]
    elif name == "auth-allowed":
        out = [{"chainId": 1, "address": KNOWN, "nonce": 0}]
    elif name == "tx-approve-unlimited":
        out = {"to": OTHER, "data": approve(KNOWN, UINT256_MAX), "value": "0x0"}
    elif name == "tx-transfer-lookalike":
        out = {"to": LOOKALIKE, "data": "0x", "value": "0x1"}
    elif name == "tx-transfer-known":
        out = {"to": KNOWN, "data": "0x", "value": "0x1"}
    elif name == "tx-transfer-clean":
        out = {"to": OTHER, "data": transfer(OTHER, 1), "value": "0x0"}
    else:
        raise SystemExit(f"unknown fixture {name}")
    print(json.dumps(out, separators=(",", ":")))


if __name__ == "__main__":
    main()
