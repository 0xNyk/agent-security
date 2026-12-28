#!/usr/bin/env bash
# Acceptance tests for the EVM pre-sign inspector.
# Synthetic fixtures only. Usage: bash tests/test-evm-sign.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHK="$ROOT/scripts/check-evm-sign.sh"
FIX="$ROOT/tests/evm_sign_fixtures.py"
FAILURES=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/evm-sign.XXXXXX")"
export PYTHONDONTWRITEBYTECODE=1
trap 'rm -rf "$TMP"' EXIT

chmod +x "$CHK" 2>/dev/null || true

LAST_OUT=""
fx() { python3 -I "$FIX" "$1"; }

run_check() { # label expected -- args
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

SIGNER="$(fx signer)"
KNOWN="$(fx known)"
NOW="$(fx now)"

write_policy() {
  local path="$1" extra="${2:-}"
  cat >"$path" <<EOF
signer = $SIGNER
max_approve = 1
max_permit_ttl_seconds = 86400
on_unknown_spender = REVIEW
on_unknown_selector = REVIEW
now_unix = $NOW
allowed_spenders = $KNOWN
allowed_delegates = $KNOWN
known_recipients = $KNOWN
$extra
EOF
}

echo "agent-security test-evm-sign — synthetic fixtures"
echo "---"

write_policy "$TMP/p.txt"

# 1. Finite short Permit to an allowed spender -> ALLOW.
IN="$(fx permit-ok)"
run_check "1 permit ok ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "1 verdict ALLOW" "ALLOW"
expect_in "1 not checked header" "not checked:"
expect_not "1 no E1" "E1"
run_check "1 json ALLOW" 0 --json --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
json_assert "1 json not_checked" 'assert isinstance(d["not_checked"], list) and len(d["not_checked"]) >= 1'
json_assert "1 json verdict" 'assert d["verdict"] == "ALLOW" and d["exit_code"] == 0'

# 2. Unlimited EIP-2612 Permit -> BLOCK E1. Finite neighbour stays ALLOW.
IN="$(fx permit-unlimited)"
run_check "2 permit unlimited BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "2 reason E1" "E1"
IN="$(fx permit-ok)"
run_check "2 clean permit ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "2 clean has no E1" "E1"

# 3. Far-future Permit deadline -> BLOCK E2.
IN="$(fx permit-far)"
run_check "3 permit far BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "3 reason E2" "E2"

# 4. Unknown spender -> REVIEW E3 when on_unknown_spender = REVIEW.
IN="$(fx permit-unknown)"
run_check "4 unknown spender REVIEW" 1 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "4 reason E3" "E3"

# 5. Permit2 PermitSingle / PermitBatch / PermitTransferFrom unlimited -> BLOCK.
IN="$(fx permit2-unlimited)"
run_check "5 permit2 single BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "5 permit2 E1" "E1"
IN="$(fx permit2-batch-unlimited)"
run_check "5 permit2 batch BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "5 batch E1" "E1"
IN="$(fx permit2-transfer-from)"
run_check "5 permit2 transfer-from BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "5 transfer-from E1" "E1"
IN="$(fx permit2-ok)"
run_check "5 permit2 finite ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "5 finite no E1" "E1"
IN="$(fx rpc-permit-unlimited)"
run_check "5 rpc typed data BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "5 rpc E1" "E1"

# 6. Unlimited approve / increaseAllowance -> BLOCK E4. Zero approve and finite under a raised cap.
IN="$(fx approve-unlimited)"
run_check "6 approve unlimited BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "6 reason E4" "E4"
IN="$(fx increase-unlimited)"
run_check "6 increaseAllowance BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "6 increase E4" "E4"
IN="$(fx approve-zero)"
run_check "6 zero approve ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "6 zero no E4" "E4"
write_policy "$TMP/pcap.txt" 
IN="$(fx approve-ok)"
run_check "6 finite at cap ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "6 at cap no E4" "E4"
cat >"$TMP/papprove0.txt" <<EOF
signer = $SIGNER
max_approve = 0
max_permit_ttl_seconds = 86400
on_unknown_spender = REVIEW
on_unknown_selector = REVIEW
now_unix = $NOW
allowed_spenders = $KNOWN
EOF
run_check "6 finite over zero cap REVIEW" 1 --policy "$TMP/papprove0.txt" --input "$IN" --now "$NOW"
expect_in "6 finite E4" "E4"

# 7. setApprovalForAll(true) -> BLOCK E5. Revoke false does not.
IN="$(fx set-approval-true)"
run_check "7 setApprovalForAll true BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "7 reason E5" "E5"
IN="$(fx set-approval-false)"
run_check "7 setApprovalForAll false ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "7 revoke no E5" "E5"

# 8. EIP-7702 untrusted delegate -> BLOCK E6. Allowlisted delegate does not.
IN="$(fx auth-untrusted)"
run_check "8 untrusted delegate BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "8 reason E6" "E6"
IN="$(fx auth-allowed)"
run_check "8 allowed delegate ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "8 allowed no E6" "E6"

# 9. eth_sign blind hash -> BLOCK E7.
IN="$(fx eth-sign)"
run_check "9 eth_sign BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "9 reason E7" "E7"
IN="$(fx eth-sign-hash)"
run_check "9 raw hash BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "9 hash E7" "E7"

# 10. Lookalike native destination -> BLOCK E8. Exact known and unrelated stay clean of E8.
IN="$(fx tx-transfer-lookalike)"
run_check "10 lookalike dest BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "10 reason E8" "E8"
IN="$(fx tx-transfer-known)"
run_check "10 known dest ALLOW" 0 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_not "10 known no E8" "E8"

# 11. Undecodable input -> BLOCK E0. Missing policy -> exit 3.
IN="$(fx undecodable)"
run_check "11 undecodable BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "11 reason E0" "E0"
run_check "11 missing policy" 3 --input "$IN"
run_check "11 help" 0 --help

# 12. Example policy loads. Quiet prints the verdict word.
IN="$(fx permit-ok)"
run_check "12 quiet ALLOW" 0 --quiet --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "12 quiet word" "ALLOW"

# 13. Transaction wrapper around unlimited approve.
IN="$(fx tx-approve-unlimited)"
run_check "13 tx approve BLOCK" 2 --policy "$TMP/p.txt" --input "$IN" --now "$NOW"
expect_in "13 tx E4" "E4"

echo "---"
if [[ "$FAILURES" -eq 0 ]]; then
  echo "ALL PASS"
  exit 0
fi
echo "FAILURES: $FAILURES"
exit 1
