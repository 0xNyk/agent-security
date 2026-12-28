#!/usr/bin/env python3
# check_message.py — pre-sign inspection for one off-chain Solana message.
#
# Offline. Inspects signMessage / SIWS / blind message-sign requests.
# Does not sign, does not read a keypair, and does not call a network.
#
# Exit codes match scripts/check-url.sh:
#   0 ALLOW   1 REVIEW   2 BLOCK   3 usage or internal error
from __future__ import annotations

import base64
import json
import os
import runpy
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TXMOD = runpy.run_path(str(HERE / "check_tx.py"))
b58decode = TXMOD["b58decode"]
b58encode = TXMOD["b58encode"]
decode_transaction = TXMOD["decode_transaction"]
pubkey_from_b58 = TXMOD["pubkey_from_b58"]
TxDecodeError = TXMOD["TxDecodeError"]

MAX_INPUT_CHARS = 64 * 1024
_HEX = set("0123456789abcdefABCDEF")
SIWS_HEADER = "wants you to sign in with your Solana account:"
OFFCHAIN_PREFIX = b"\xffsolana offchain"

HELP = """usage: check-solana-message.sh --policy FILE (--message TEXT | --message-file FILE)
                              [--json] [--quiet] [--now UNIX]

Read one off-chain Solana signMessage / SIWS request and a policy file.
Print ALLOW, REVIEW, or BLOCK. Exit 0, 1, 2. Usage and internal errors exit 3.

ALLOW means the configured rules did not fire. It does not prove the
message is safe. Every result lists what was not checked.
"""

RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}

NOT_CHECKED = (
    "whether the SIWS statement text is socially engineered",
    "wallet display of hardware-wallet off-chain envelopes beyond the prefix strip",
    "replay of a still-valid SIWS nonce after this check",
    "messages whose bytes are a transaction this decoder does not recognize",
)


class PolicyError(Exception):
    """The policy file or an operator flag is not usable."""


@dataclass(frozen=True)
class Policy:
    signer: bytes
    expected_domain: str | None
    expected_nonce: str | None
    max_siws_ttl_seconds: int
    max_message_bytes: int
    on_unstructured: str
    now_unix: int | None


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def load_policy(text: str) -> Policy:
    if len(text) > 64 * 1024:
        raise PolicyError("policy file is too large")
    signer: bytes | None = None
    expected_domain: str | None = None
    expected_nonce: str | None = None
    max_ttl = 600
    max_bytes = 4096
    on_unstructured = "REVIEW"
    now_unix: int | None = None
    seen: set[str] = set()
    known = {
        "signer",
        "expected_domain",
        "expected_nonce",
        "max_siws_ttl_seconds",
        "max_message_bytes",
        "on_unstructured",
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
        if key not in known:
            raise PolicyError(f"line {line_no}: unknown key {key}")
        if key in seen:
            raise PolicyError(f"line {line_no}: {key} is set more than once")
        seen.add(key)
        if key == "signer":
            signer = pubkey_from_b58(value)
            if signer is None:
                raise PolicyError(f"line {line_no}: signer is not a pubkey")
        elif key == "expected_domain":
            expected_domain = value.lower() or None
        elif key == "expected_nonce":
            expected_nonce = value or None
        elif key in ("max_siws_ttl_seconds", "max_message_bytes", "now_unix"):
            if not value.isdigit():
                raise PolicyError(f"line {line_no}: {key} must be an integer")
            number = int(value)
            if key == "max_siws_ttl_seconds":
                max_ttl = number
            elif key == "max_message_bytes":
                max_bytes = number
            else:
                now_unix = number
        elif key == "on_unstructured":
            if value not in ("REVIEW", "BLOCK"):
                raise PolicyError(f"line {line_no}: on_unstructured must be REVIEW or BLOCK")
            on_unstructured = value
    if signer is None:
        raise PolicyError("policy is missing signer")
    return Policy(
        signer=signer,
        expected_domain=expected_domain,
        expected_nonce=expected_nonce,
        max_siws_ttl_seconds=max_ttl,
        max_message_bytes=max_bytes,
        on_unstructured=on_unstructured,
        now_unix=now_unix,
    )


def read_policy_file(path: str) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return load_policy(handle.read())
    except OSError as exc:
        raise PolicyError(f"cannot read policy file: {exc.strerror}") from exc


def _add(reasons: list[tuple[str, str, str]], verdict: str, rule_id: str, detail: str) -> None:
    item = (rule_id, verdict, detail)
    if item not in reasons:
        reasons.append(item)


def _looks_hex(text: str) -> bool:
    value = text.strip()
    if value.startswith(("0x", "0X")):
        value = value[2:]
    return len(value) >= 2 and len(value) % 2 == 0 and all(ch in _HEX for ch in value)


def _try_b64(text: str) -> bytes | None:
    compact = "".join(text.split())
    if len(compact) < 16:
        return None
    try:
        raw = base64.b64decode(compact, validate=True)
    except Exception:
        return None
    return raw or None


def _try_b58(text: str) -> bytes | None:
    compact = text.strip()
    if len(compact) < 16 or any(ch.isspace() for ch in compact):
        return None
    try:
        raw = b58decode(compact)
    except ValueError:
        return None
    return raw or None


def _as_transaction(raw: bytes) -> bool:
    try:
        decode_transaction(raw)
        return True
    except (TxDecodeError, Exception):
        return False


def _strip_offchain(raw: bytes) -> bytes:
    if raw.startswith(OFFCHAIN_PREFIX):
        # Envelope: prefix, version, format, length, payload. Best-effort strip.
        if len(raw) > len(OFFCHAIN_PREFIX) + 4:
            return raw[len(OFFCHAIN_PREFIX) + 4 :]
    return raw


def decode_payload(text: str) -> tuple[bytes, str]:
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            for key in ("message", "msg", "data", "bytes"):
                value = parsed.get(key)
                if isinstance(value, str) and value:
                    return decode_payload(value)
            params = parsed.get("params")
            if isinstance(params, list):
                for item in params:
                    if isinstance(item, str) and item:
                        return decode_payload(item)
                    if isinstance(item, dict):
                        inner = item.get("message") or item.get("data")
                        if isinstance(inner, str) and inner:
                            return decode_payload(inner)
        if isinstance(parsed, list) and parsed and all(isinstance(x, int) for x in parsed):
            try:
                return bytes(int(x) & 0xFF for x in parsed), "byte-array"
            except Exception:
                pass
    if _looks_hex(stripped):
        value = stripped[2:] if stripped.startswith(("0x", "0X")) else stripped
        return bytes.fromhex(value), "hex"
    b64 = _try_b64(stripped)
    if b64 is not None and (
        _as_transaction(b64) or _as_transaction(_strip_offchain(b64)) or not _is_mostly_text(b64)
    ):
        return b64, "base64"
    b58 = _try_b58(stripped)
    if b58 is not None and (_as_transaction(b58) or _as_transaction(_strip_offchain(b58))):
        return b58, "base58"
    return stripped.encode("utf-8"), "utf-8"


def _is_mostly_text(raw: bytes) -> bool:
    if not raw:
        return True
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if "\x00" in text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return printable / len(text) >= 0.9


def _parse_siws_time(value: str) -> int | None:
    text = value.strip()
    if text.isdigit():
        return int(text)
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    except ValueError:
        return None


def parse_siws(text: str) -> dict[str, str] | None:
    if SIWS_HEADER not in text:
        return None
    lines = text.splitlines()
    if not lines:
        return None
    header = lines[0]
    domain = header.split(" wants you to sign in", 1)[0].strip()
    fields: dict[str, str] = {"domain": domain}
    if len(lines) >= 2:
        fields["address"] = lines[1].strip()
    key_map = {
        "uri": "uri",
        "version": "version",
        "chain id": "chain_id",
        "nonce": "nonce",
        "issued at": "issued_at",
        "expiration time": "expiration_time",
        "not before": "not_before",
        "request id": "request_id",
    }
    for line in lines[2:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        mapped = key_map.get(key.strip().lower())
        if mapped:
            fields[mapped] = value.strip()
    return fields


def inspect_siws(
    fields: dict[str, str],
    policy: Policy,
    now: int,
    reasons: list[tuple[str, str, str]],
) -> None:
    domain = fields.get("domain", "").lower()
    if policy.expected_domain:
        if domain != policy.expected_domain:
            _add(
                reasons,
                "BLOCK",
                "M3",
                f"SIWS domain {domain or '<missing>'} does not match expected_domain",
            )
    else:
        _add(reasons, "REVIEW", "M3", "SIWS domain was not verified (expected_domain unset)")
    uri = fields.get("uri", "")
    if policy.expected_domain and uri:
        host = uri
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/", 1)[0].split(":", 1)[0].lower()
        if host and host != policy.expected_domain and not host.endswith("." + policy.expected_domain):
            _add(
                reasons,
                "BLOCK",
                "M3",
                f"SIWS URI host {host} does not match expected_domain",
            )
    address = fields.get("address", "")
    signer_b58 = b58encode(policy.signer)
    if address and address != signer_b58:
        _add(reasons, "BLOCK", "M6", "SIWS account does not match policy signer")
    nonce = fields.get("nonce")
    if not nonce:
        _add(reasons, "REVIEW", "M4", "SIWS nonce is missing")
    elif policy.expected_nonce and nonce != policy.expected_nonce:
        _add(reasons, "BLOCK", "M4", "SIWS nonce does not match expected_nonce")
    expiration = fields.get("expiration_time")
    if expiration:
        expiry = _parse_siws_time(expiration)
        if expiry is None:
            _add(reasons, "REVIEW", "M5", "SIWS expiration time is not parseable")
        elif expiry < now:
            _add(reasons, "BLOCK", "M5", "SIWS expiration time is in the past")
        elif expiry > now + policy.max_siws_ttl_seconds:
            _add(
                reasons,
                "REVIEW",
                "M5",
                "SIWS expiration is farther than max_siws_ttl_seconds",
            )
    issued = fields.get("issued_at")
    if issued:
        issued_at = _parse_siws_time(issued)
        if issued_at is None:
            _add(reasons, "REVIEW", "M5", "SIWS issued-at is not parseable")
        elif issued_at > now + 60:
            _add(reasons, "REVIEW", "M5", "SIWS issued-at is in the future")
        elif now - issued_at > policy.max_siws_ttl_seconds:
            _add(reasons, "REVIEW", "M5", "SIWS issued-at is older than max_siws_ttl_seconds")
    version = fields.get("version")
    if version and version != "1":
        _add(reasons, "REVIEW", "M5", f"SIWS version {version} is not 1")


def evaluate(text: str, policy: Policy, now_flag: int | None) -> dict[str, object]:
    now = now_flag if now_flag is not None else policy.now_unix
    if now is None:
        now = int(time.time())
    reasons: list[tuple[str, str, str]] = []
    if len(text) > MAX_INPUT_CHARS:
        _add(reasons, "BLOCK", "M0", "message is too large")
        return _result(policy, reasons)
    raw, encoding = decode_payload(text)
    raw = _strip_offchain(raw)
    if len(raw) > policy.max_message_bytes:
        _add(reasons, "REVIEW", "M1", "message exceeds max_message_bytes")
    if _as_transaction(raw):
        _add(
            reasons,
            "BLOCK",
            "M7",
            "payload decodes as a serialized Solana transaction disguised as a message",
        )
        return _result(policy, reasons)
    if encoding in ("hex", "base64", "base58", "byte-array") and not _is_mostly_text(raw):
        _add(
            reasons,
            "BLOCK",
            "M1",
            f"blind {encoding} payload is opaque binary, not a readable message",
        )
        return _result(policy, reasons)
    if not _is_mostly_text(raw):
        _add(reasons, "BLOCK", "M1", "message bytes are opaque binary")
        return _result(policy, reasons)
    message_text = raw.decode("utf-8")
    siws = parse_siws(message_text)
    if siws is not None:
        inspect_siws(siws, policy, now, reasons)
        return _result(policy, reasons)
    if encoding in ("hex", "base64") and _looks_hex(text.strip()):
        _add(reasons, "REVIEW", "M1", "message was presented as hex rather than readable text")
    _add(
        reasons,
        policy.on_unstructured,
        "M2",
        "message is not a SIWS sign-in payload; intent is unstructured",
    )
    return _result(policy, reasons)


def _verdict_of(reasons: list[tuple[str, str, str]]) -> str:
    verdict = "ALLOW"
    for _rule_id, level, _detail in reasons:
        if RANK[level] > RANK[verdict]:
            verdict = level
    return verdict


def _result(policy: Policy, reasons: list[tuple[str, str, str]]) -> dict[str, object]:
    verdict = _verdict_of(reasons)
    notes = list(NOT_CHECKED)
    if policy.expected_domain is None:
        notes.append("expected_domain is unset; SIWS relying-party domain was not pinned")
    if policy.expected_nonce is None:
        notes.append("expected_nonce is unset; SIWS nonce was not compared to a server challenge")
    return {
        "exit_code": RANK[verdict],
        "not_checked": notes,
        "reasons": [
            {"detail": detail, "id": rule_id, "verdict": level}
            for rule_id, level, detail in reasons
        ],
        "signer": b58encode(policy.signer),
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
    sys.stderr.write(f"check-solana-message: {message}\n")
    sys.stderr.write(HELP)
    return 3


def _read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise PolicyError(f"cannot read message file: {exc.strerror}") from exc


def main(argv: list[str]) -> int:
    json_mode = False
    quiet = False
    policy_path: str | None = None
    message_text: str | None = None
    message_file: str | None = None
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
        elif arg in ("--policy", "--message", "--message-file", "--now"):
            index += 1
            if index >= len(argv):
                return _usage(f"{arg} needs a value")
            if arg == "--policy":
                policy_path = argv[index]
            elif arg == "--message":
                message_text = argv[index]
            elif arg == "--message-file":
                message_file = argv[index]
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
    if message_text is not None and message_file is not None:
        return _usage("pass only one of --message and --message-file")
    try:
        policy = read_policy_file(policy_path)
        if message_file is not None:
            message_text = _read_file(message_file)
        elif message_text is None:
            if sys.stdin.isatty():
                return _usage("missing message (pass --message, --message-file, or stdin)")
            message_text = sys.stdin.read(MAX_INPUT_CHARS + 1)
        result = evaluate(message_text, policy, now_flag)
    except PolicyError as exc:
        sys.stderr.write(f"check-solana-message: {exc}\n")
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
        sys.stderr.write("check-solana-message: internal error\n")
        if os.environ.get("AGENT_SECURITY_DEBUG") == "1":
            raise
        sys.exit(3)
