#!/usr/bin/env python3
"""Local JSON-RPC stand-in for the pre-sign simulation tests.

Binds to 127.0.0.1 on an ephemeral port. Not an endpoint to keep, and it is
never imported by the checker. Scenarios return fixed simulateTransaction
results so the suite stays offline.
"""
from __future__ import annotations

import base64
import json
import runpy
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MOD = runpy.run_path(str(ROOT / "solana-presign" / "check_tx.py"))


def _b58(data: bytes) -> str:
    return MOD["b58encode"](data)


SIGNER = _b58(MOD["SYNTHETIC_SIGNER"])
OTHER = _b58(MOD["SYNTHETIC_OTHER"])
TOKEN_ACCOUNT = _b58(MOD["SYNTHETIC_TOKEN_ACCOUNT"])
TOKEN_PROGRAM = MOD["TOKEN_PROGRAM_B58"]


def _value_over_cap() -> dict[str, object]:
    # Outer fixture transfers 1000. This inner transfer is 50000.
    # The balance delta is 100000, which matches neither figure, so a test
    # can tell the cap was applied to the simulated delta.
    inner_data = (2).to_bytes(4, "little") + (50000).to_bytes(8, "little")
    return {
        "err": None,
        "fee": 5000,
        "logs": [],
        "preBalances": [200000, 0, 1],
        "postBalances": [100000, 100000, 1],
        "preTokenBalances": [],
        "postTokenBalances": [],
        "loadedAddresses": {"writable": [], "readonly": []},
        "innerInstructions": [
            {
                "index": 0,
                "instructions": [
                    {
                        "programIdIndex": 2,
                        "accounts": [0, 1],
                        "data": _b58(inner_data),
                        "stackHeight": 2,
                    }
                ],
            }
        ],
    }


def _value_set_authority() -> dict[str, object]:
    return {
        "err": None,
        "fee": 5000,
        "logs": [],
        "preBalances": [10000000, 0, 1],
        "postBalances": [9995000, 0, 1],
        "preTokenBalances": [],
        "postTokenBalances": [],
        "loadedAddresses": {"writable": [], "readonly": []},
        "innerInstructions": [
            {
                "index": 0,
                "instructions": [
                    {
                        "program": "spl-token",
                        "programId": TOKEN_PROGRAM,
                        "parsed": {
                            "type": "setAuthority",
                            "info": {
                                "account": TOKEN_ACCOUNT,
                                "authority": SIGNER,
                                "authorityType": "accountOwner",
                                "newAuthority": OTHER,
                            },
                        },
                        "stackHeight": 2,
                    }
                ],
            }
        ],
    }


def _value_balances(delta: int, loaded: object) -> dict[str, object]:
    return {
        "err": None,
        "fee": 5000,
        "logs": [],
        "preBalances": [500000, 0, 1],
        "postBalances": [500000 - delta, delta, 1],
        "preTokenBalances": [],
        "postTokenBalances": [],
        "innerInstructions": [],
        "loadedAddresses": loaded,
    }


def _lookup_account() -> dict[str, object]:
    # ProgramState::LookupTable discriminant, then 32 bytes of address at offset 56.
    raw = (1).to_bytes(4, "little") + bytes(52) + (bytes([0x77]) * 32)
    encoded = base64.b64encode(raw).decode("ascii")
    return {
        "data": [encoded, "base64"],
        "executable": False,
        "lamports": 1,
        "owner": "AddressLookupTab1e1111111111111111111111111",
        "rentEpoch": 0,
    }


class Handler(BaseHTTPRequestHandler):
    scenario = "over-cap"
    hit_path = ""

    def do_POST(self) -> None:  # noqa: N802 — stdlib handler name
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        if self.hit_path:
            with open(self.hit_path, "a", encoding="utf-8") as handle:
                handle.write("hit\n")
        if self.scenario == "sink":
            self._send(500, b"")
            return
        try:
            request = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send(400, b"")
            return
        method = request.get("method")
        if method == "simulateTransaction":
            value = self._simulate_value()
            self._result({"context": {"slot": 1}, "value": value})
            return
        if method == "getAccountInfo":
            value: object
            if self.scenario == "alt-account":
                value = _lookup_account()
            else:
                value = None
            self._result({"context": {"slot": 1}, "value": value})
            return
        self._error(-32601)

    def _simulate_value(self) -> dict[str, object]:
        if self.scenario == "over-cap":
            return _value_over_cap()
        if self.scenario == "set-authority":
            return _value_set_authority()
        if self.scenario == "alt-resolved":
            return _value_balances(0, {"writable": [_b58(bytes([0x77]) * 32)], "readonly": []})
        if self.scenario in ("alt-missing", "alt-account"):
            # Field omitted on purpose so the checker has to read the table
            # account, or admit it could not.
            value = _value_balances(0, None)
            value.pop("loadedAddresses")
            return value
        return {"err": "unknown-scenario"}

    def _result(self, result: dict[str, object]) -> None:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode("utf-8")
        self._send(200, payload)

    def _error(self, code: int) -> None:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": "mock"}}
        ).encode("utf-8")
        self._send(200, payload)

    def _send(self, status: int, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args: object) -> None:
        return


class Server(HTTPServer):
    allow_reuse_address = True


def main() -> int:
    if len(sys.argv) not in (3, 4):
        sys.stderr.write("usage: solana_presign_mock.py SCENARIO PORTFILE [HITFILE]\n")
        return 3
    Handler.scenario = sys.argv[1]
    if len(sys.argv) == 4:
        Handler.hit_path = sys.argv[3]
    server = Server(("127.0.0.1", 0), Handler)
    Path(sys.argv[2]).write_text(str(server.server_address[1]), encoding="utf-8")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
