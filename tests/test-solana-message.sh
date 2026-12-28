#!/usr/bin/env bash
# Acceptance tests for off-chain Solana message-sign inspection.
# Synthetic fixtures only. Usage: bash tests/test-solana-message.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHK="$ROOT/scripts/check-solana-message.sh"
TXFIX="$ROOT/tests/solana_presign_fixtures.py"
FAILURES=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/solana-message.XXXXXX")"
export PYTHONDONTWRITEBYTECODE=1
trap 'rm -rf "$TMP"' EXIT

chmod +x "$CHK" 2>/dev/null || true

LAST_OUT=""

run_check() {
  local label="$1" expect="$2"
  shift 2
  local out code=0
  set +e
  out=$(bash "$CHK" "$@" 2>&1)
  code=$?
  set -e
  LAST_OUT="$out"
  if [[ "$code" -eq "$expect" ]]; then
    echo "  ok  $label (exit $code)"
  else
    echo "  XX  $label — expected exit $expect got $code"
    printf '%s\n' "$out" | tail -20
    FAILURES=$((FAILURES + 1))
  fi
}

expect_in() {
  if grep -qF -- "$2" <<<"$LAST_OUT"; then
    echo "  ok  $1"
  else
    echo "  XX  $1 — output lacks: $2"
    FAILURES=$((FAILURES + 1))
  fi
}

expect_not() {
  if grep -qF -- "$2" <<<"$LAST_OUT"; then
    echo "  XX  $1 — output unexpectedly contains: $2"
    FAILURES=$((FAILURES + 1))
  else
    echo "  ok  $1"
  fi
}

json_assert() {
  local label="$1" snippet="$2"
  if python3 -I -c 'import json,sys; d=json.load(sys.stdin); '"$snippet" <<<"$LAST_OUT"; then
    echo "  ok  $label"
  else
    echo "  XX  $label"
    printf '%s\n' "$LAST_OUT" | tail -20
    FAILURES=$((FAILURES + 1))
  fi
}

SIGNER="$(python3 -I "$TXFIX" signer)"
NOW=1700000000

write_policy() {
  local path="$1" extra="${2:-}"
  cat >"$path" <<EOF
signer = $SIGNER
expected_domain = example.com
expected_nonce = abc12345
max_siws_ttl_seconds = 600
max_message_bytes = 4096
on_unstructured = REVIEW
now_unix = $NOW
$extra
EOF
}

siws() {
  local domain="$1" nonce="$2" expiry="$3" address="${4:-$SIGNER}"
  cat <<EOF
$domain wants you to sign in with your Solana account:
$address

Sign in to the synthetic fixture.

URI: https://$domain/login
Version: 1
Chain ID: mainnet
Nonce: $nonce
Issued At: 2023-11-14T22:13:20Z
Expiration Time: $expiry
EOF
}

echo "agent-security test-solana-message — synthetic fixtures"
echo "---"

write_policy "$TMP/p.txt"
GOOD="$(siws example.com abc12345 "2023-11-14T22:18:20Z")"
printf '%s' "$GOOD" >"$TMP/good.txt"

# 1. Well-formed SIWS matching policy -> ALLOW.
run_check "1 siws ALLOW" 0 --policy "$TMP/p.txt" --message-file "$TMP/good.txt" --now "$NOW"
expect_in "1 verdict ALLOW" "ALLOW"
expect_in "1 not checked" "not checked:"
expect_not "1 no M3" "M3"
run_check "1 json ALLOW" 0 --json --policy "$TMP/p.txt" --message "$GOOD" --now "$NOW"
json_assert "1 json not_checked" 'assert isinstance(d["not_checked"], list) and len(d["not_checked"]) >= 1'
json_assert "1 json verdict" 'assert d["verdict"] == "ALLOW"'

# 2. Domain mismatch -> BLOCK M3. Matching neighbour stays ALLOW.
BAD_DOMAIN="$(siws evil.example abc12345 "2023-11-14T22:18:20Z")"
run_check "2 domain mismatch BLOCK" 2 --policy "$TMP/p.txt" --message "$BAD_DOMAIN" --now "$NOW"
expect_in "2 reason M3" "M3"
run_check "2 clean domain ALLOW" 0 --policy "$TMP/p.txt" --message "$GOOD" --now "$NOW"
expect_not "2 clean no M3" "M3"

# 3. Nonce mismatch -> BLOCK M4. Missing nonce -> REVIEW.
BAD_NONCE="$(siws example.com zzzz9999 "2023-11-14T22:18:20Z")"
run_check "3 nonce mismatch BLOCK" 2 --policy "$TMP/p.txt" --message "$BAD_NONCE" --now "$NOW"
expect_in "3 reason M4" "M4"
MISSING_NONCE="$(python3 -I -c 'import sys; t=sys.argv[1].replace("Nonce: abc12345\n",""); sys.stdout.write(t)' "$GOOD")"
run_check "3 missing nonce REVIEW" 1 --policy "$TMP/p.txt" --message "$MISSING_NONCE" --now "$NOW"
expect_in "3 missing M4" "M4"

# 4. Expired SIWS -> BLOCK M5.
EXPIRED="$(siws example.com abc12345 "2023-11-14T22:00:00Z")"
run_check "4 expired BLOCK" 2 --policy "$TMP/p.txt" --message "$EXPIRED" --now "$NOW"
expect_in "4 reason M5" "M5"

# 5. Address mismatch -> BLOCK M6.
OTHER="$(python3 -I "$TXFIX" other)"
BAD_ADDR="$(siws example.com abc12345 "2023-11-14T22:18:20Z" "$OTHER")"
run_check "5 address mismatch BLOCK" 2 --policy "$TMP/p.txt" --message "$BAD_ADDR" --now "$NOW"
expect_in "5 reason M6" "M6"

# 6. Opaque hex / binary payload -> BLOCK M1.
HEX_BLOB="0x$(python3 -I -c 'print("ff"*48)')"
run_check "6 opaque hex BLOCK" 2 --policy "$TMP/p.txt" --message "$HEX_BLOB" --now "$NOW"
expect_in "6 reason M1" "M1"

# 7. Serialized transaction disguised as a message -> BLOCK M7.
TX="$(python3 -I "$TXFIX" sol-at-cap)"
run_check "7 tx-as-message BLOCK" 2 --policy "$TMP/p.txt" --message "$TX" --now "$NOW"
expect_in "7 reason M7" "M7"
HEX_TX="$(python3 -I -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).hex())' "$TX")"
run_check "7 hex tx BLOCK" 2 --policy "$TMP/p.txt" --message "$HEX_TX" --now "$NOW"
expect_in "7 hex M7" "M7"

# 8. Unstructured readable text -> REVIEW M2. Not a false BLOCK.
run_check "8 unstructured REVIEW" 1 --policy "$TMP/p.txt" --message "please sign this note" --now "$NOW"
expect_in "8 reason M2" "M2"
expect_not "8 unstructured is not M7" "M7"

# 9. Example policy loads. Quiet, help, usage.
run_check "9 example policy ALLOW" 0 --policy "$ROOT/solana-presign/message-policy.example" --message-file "$TMP/good.txt" --now "$NOW"
# example policy has no expected_nonce, so nonce is not pinned; still ALLOW if domain matches
run_check "9 quiet" 0 --quiet --policy "$TMP/p.txt" --message "$GOOD" --now "$NOW"
expect_in "9 quiet ALLOW" "ALLOW"
run_check "9 help" 0 --help
run_check "9 missing policy" 3 --message "$GOOD"

echo "---"
if [[ "$FAILURES" -eq 0 ]]; then
  echo "ALL PASS"
  exit 0
fi
echo "FAILURES: $FAILURES"
exit 1
