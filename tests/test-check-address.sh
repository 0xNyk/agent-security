#!/usr/bin/env bash
# Acceptance tests for the lookalike / address-poisoning check.
# Synthetic fixtures only. Usage: bash tests/test-check-address.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHK="$ROOT/scripts/check-address.sh"
FAILURES=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/check-address.XXXXXX")"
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

EVM_KNOWN="0x3333333333333333333333333333333333333333"
EVM_LOOKALIKE="0x3333aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3333"
EVM_PREFIX_ONLY="0x3333bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
EVM_SUFFIX_ONLY="0xcccccccccccccccccccccccccccccccccccc3333"
EVM_CLEAN="0x2222222222222222222222222222222222222222"
EVM_CHECKSUM="0x3333333333333333333333333333333333333333"

# Synthetic Solana addresses. Known is 32 bytes of 0x22. The lookalike and
# partials were ground from SHA-256 so they share prefix and/or suffix only.
SOL_KNOWN="3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3"
SOL_CLEAN="29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2"
SOL_LOOKALIKE="3JF3Zt2knasv82pUm7TRFWdmykUFRm3jR37Fn3PdQKy3"
SOL_PREFIX_ONLY="3JF3ZavkspxKkNmdRGejNJZajmiu2Ros2TD6uX47GDQP"
SOL_SUFFIX_ONLY="Aons9zx2ZL5BZc8zeCPs9VPadNNBvgTpaNAXhZ42QKy3"

echo "agent-security test-check-address — synthetic fixtures"
echo "---"

# 1. Exact EVM match, including checksum case, is ALLOW.
run_check "1 evm exact ALLOW" 0 --destination "$EVM_KNOWN" --known "$EVM_KNOWN"
expect_in "1 verdict ALLOW" "ALLOW"
expect_in "1 not checked" "not checked:"
expect_not "1 no A1" "A1"
run_check "1 json ALLOW" 0 --json --destination "$EVM_KNOWN" --known "$EVM_CHECKSUM"
json_assert "1 json verdict" 'assert d["verdict"] == "ALLOW" and d["chain"] == "evm"'

# 2. Prefix+suffix lookalike with a different middle -> BLOCK A1.
run_check "2 evm lookalike BLOCK" 2 --destination "$EVM_LOOKALIKE" --known "$EVM_KNOWN"
expect_in "2 reason A1" "A1"
expect_in "2 different middle" "different middle"

# 3. Prefix-only and suffix-only -> REVIEW A2 / A3. Unrelated address is ALLOW.
run_check "3 prefix only REVIEW" 1 --destination "$EVM_PREFIX_ONLY" --known "$EVM_KNOWN"
expect_in "3 reason A2" "A2"
run_check "3 suffix only REVIEW" 1 --destination "$EVM_SUFFIX_ONLY" --known "$EVM_KNOWN"
expect_in "3 reason A3" "A3"
run_check "3 unrelated ALLOW" 0 --destination "$EVM_CLEAN" --known "$EVM_KNOWN"
expect_not "3 unrelated no A1" "A1"
expect_not "3 unrelated no A2" "A2"

# 4. Solana exact, lookalike, and clean neighbour.
run_check "4 sol exact ALLOW" 0 --destination "$SOL_KNOWN" --known "$SOL_KNOWN"
expect_not "4 exact no A1" "A1"
run_check "4 sol lookalike BLOCK" 2 --destination "$SOL_LOOKALIKE" --known "$SOL_KNOWN"
expect_in "4 sol A1" "A1"
run_check "4 sol prefix only REVIEW" 1 --destination "$SOL_PREFIX_ONLY" --known "$SOL_KNOWN"
expect_in "4 sol A2" "A2"
run_check "4 sol suffix only REVIEW" 1 --destination "$SOL_SUFFIX_ONLY" --known "$SOL_KNOWN"
expect_in "4 sol A3" "A3"
run_check "4 sol clean ALLOW" 0 --destination "$SOL_CLEAN" --known "$SOL_KNOWN"
expect_not "4 clean no A1" "A1"

# 5. Mixed-chain comparison does not flag. Known-file works.
printf '%s\n' "$EVM_KNOWN" >"$TMP/known.txt"
run_check "5 known-file lookalike BLOCK" 2 --destination "$EVM_LOOKALIKE" --known-file "$TMP/known.txt"
expect_in "5 file A1" "A1"
run_check "5 mixed chain ALLOW" 0 --destination "$EVM_CLEAN" --known "$SOL_KNOWN"
expect_not "5 mixed no A1" "A1"

# 6. Policy can downgrade a full lookalike to REVIEW. Quiet and help.
run_check "6 policy partial REVIEW" 1 --policy "$ROOT/address-check/policy.example" --destination "$EVM_PREFIX_ONLY" --known "$EVM_KNOWN"
# example policy keeps BLOCK for full lookalikes
run_check "6 example lookalike BLOCK" 2 --policy "$ROOT/address-check/policy.example" --destination "$EVM_LOOKALIKE" --known "$EVM_KNOWN"
cat >"$TMP/review.txt" <<'EOF'
prefix_len = 4
suffix_len = 4
on_lookalike = REVIEW
on_partial = REVIEW
EOF
run_check "6 downgraded lookalike REVIEW" 1 --policy "$TMP/review.txt" --destination "$EVM_LOOKALIKE" --known "$EVM_KNOWN"
run_check "6 quiet" 0 --quiet --destination "$EVM_KNOWN" --known "$EVM_KNOWN"
expect_in "6 quiet ALLOW" "ALLOW"
run_check "6 help" 0 --help

# 7. Usage errors: missing known set, bad address.
run_check "7 missing known" 3 --destination "$EVM_KNOWN"
run_check "7 bad address" 3 --destination "not-an-address" --known "$EVM_KNOWN"
run_check "7 missing destination" 3 --known "$EVM_KNOWN"

echo "---"
if [[ "$FAILURES" -eq 0 ]]; then
  echo "ALL PASS"
  exit 0
fi
echo "FAILURES: $FAILURES"
exit 1
