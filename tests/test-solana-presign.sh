#!/usr/bin/env bash
# Acceptance tests for the Solana pre-sign check.
# Synthetic fixtures only. The mock RPC binds to 127.0.0.1; nothing here dials
# a public cluster. Usage: bash tests/test-solana-presign.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHK="$ROOT/scripts/check-solana-tx.sh"
FIX="$ROOT/tests/solana_presign_fixtures.py"
MOCK="$ROOT/tests/solana_presign_mock.py"
FAILURES=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/solana-presign.XXXXXX")"
MOCK_PID=""
export PYTHONDONTWRITEBYTECODE=1

cleanup() {
  if [[ -n "${MOCK_PID:-}" ]]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
    MOCK_PID=""
  fi
  if [[ -d "$TMP/rohome" ]]; then
    chmod u+rwx "$TMP/rohome" 2>/dev/null || true
  fi
  chmod -R u+rwx "$TMP" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

chmod +x "$CHK" 2>/dev/null || true

LAST_OUT=""
fx() { python3 -I "$FIX" "$1"; }

stop_mock() {
  if [[ -n "${MOCK_PID:-}" ]]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
    MOCK_PID=""
  fi
}

start_mock() { # scenario [hitfile]
  stop_mock
  local scenario="$1" hit="${2:-}" portfile
  portfile="$TMP/mock.port"
  rm -f "$portfile"
  if [[ -n "$hit" ]]; then
    python3 -I "$MOCK" "$scenario" "$portfile" "$hit" &
  else
    python3 -I "$MOCK" "$scenario" "$portfile" &
  fi
  MOCK_PID=$!
  local _i
  for _i in 1 2 3 4 5 6 7 8 9 10 20 21 22 23 24 25 26 27 28 29 30; do
    if [[ -s "$portfile" ]]; then
      break
    fi
    sleep 0.05
  done
  if [[ ! -s "$portfile" ]]; then
    echo "  XX  mock did not start ($scenario)"
    FAILURES=$((FAILURES + 1))
    MOCK_URL=""
    return
  fi
  MOCK_URL="http://127.0.0.1:$(cat "$portfile")"
}

write_policy() { # path cap on_unknown simulation extra
  local path="$1" cap="$2" unknown="$3" sim="$4" extra="${5:-}"
  cat >"$path" <<EOF
signer = $SIGNER
max_outflow_lamports = $cap
on_unknown = $unknown
simulation = $sim
allowed_programs = 11111111111111111111111111111111
$extra
EOF
}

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

json_assert() { # label, python snippet using variable d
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
TOKEN_LINE="allowed_programs = TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

echo "agent-security test-solana-presign — synthetic fixtures"
echo "---"

# 1. SOL transfer at the cap, allowed program -> ALLOW, and a not-checked list.
write_policy "$TMP/p1.txt" 5000 REVIEW off
TX="$(fx sol-at-cap)"
run_check "1 at-cap ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "1 verdict ALLOW" "ALLOW"
expect_in "1 not checked header" "not checked:"
expect_not "1 no P7" "P7"
run_check "1 json ALLOW" 0 --json --policy "$TMP/p1.txt" --tx "$TX"
json_assert "1 json not_checked" 'assert isinstance(d["not_checked"], list) and len(d["not_checked"]) >= 1'
json_assert "1 json lamports at cap" 'assert d["outflow"]["lamports"] == 5000 and d["verdict"] == "ALLOW"'
run_check "1 example policy ALLOW" 0 --policy "$ROOT/solana-presign/policy.example" --tx "$TX"
expect_in "1 example ALLOW" "ALLOW"

# 2. Same shape over the cap -> BLOCK P7. CreateAccount lamports count too.
TX="$(fx sol-over)"
run_check "2 over-cap BLOCK" 2 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "2 reason P7" "P7"
expect_not "2 neighbour is not the at-cap case" "sol outflow 5000 "
TX="$(fx create-over)"
run_check "2b create-account BLOCK" 2 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "2b P7" "P7"

# 3. Program not on the allowlist. Default REVIEW, on_unknown BLOCK.
TX="$(fx unknown-program)"
run_check "3 unknown REVIEW" 1 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "3 reason P1" "P1"
write_policy "$TMP/p3.txt" 5000 BLOCK off
run_check "3 unknown BLOCK" 2 --policy "$TMP/p3.txt" --tx "$TX"
expect_in "3 block P1" "P1"
TX="$(fx sol-at-cap)"
run_check "3 clean neighbour ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "3 clean has no P1" "P1"

# 4. System assign of the signer -> BLOCK P2. Assign of someone else does not.
TX="$(fx assign-signer)"
run_check "4 assign signer BLOCK" 2 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "4 reason P2" "P2"
TX="$(fx assign-other)"
run_check "4 clean assign other ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "4 clean has no P2" "P2"

# 5. SetAuthority away from the signer -> BLOCK P3. Setting it to the signer does not.
write_policy "$TMP/ptoken.txt" 5000 REVIEW off "$TOKEN_LINE"
TX="$(fx set-authority-away)"
run_check "5 set-authority BLOCK" 2 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_in "5 reason P3" "P3"
TX="$(fx set-authority-self)"
run_check "5 clean set-authority self ALLOW" 0 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_not "5 clean has no P3" "P3"

# 6. Approve delegate -> REVIEW P4. A token transfer and a zero approve do not.
TX="$(fx approve)"
run_check "6 approve REVIEW" 1 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_in "6 reason P4" "P4"
TX="$(fx token-transfer)"
run_check "6 clean token transfer ALLOW" 0 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_not "6 clean has no P4" "P4"
TX="$(fx approve-zero)"
run_check "6 zero approve ALLOW" 0 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_not "6 zero has no P4" "P4"

# 7. CloseAccount to a third party -> REVIEW P5. Closing to the signer does not.
TX="$(fx close-other)"
run_check "7 close other REVIEW" 1 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_in "7 reason P5" "P5"
TX="$(fx close-signer)"
run_check "7 clean close signer ALLOW" 0 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_not "7 clean has no P5" "P5"

# 8. Durable nonce advance -> REVIEW P6. A plain transfer does not.
TX="$(fx nonce)"
run_check "8 nonce REVIEW" 1 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "8 reason P6" "P6"
TX="$(fx sol-at-cap)"
run_check "8 clean transfer ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "8 clean has no P6" "P6"

# 9. Garbage base64 and truncated bytes -> BLOCK P8.
run_check "9 garbage BLOCK" 2 --policy "$TMP/p1.txt" --tx '!!!!'
expect_in "9 garbage P8" "P8"
TX="$(fx truncated)"
run_check "9 truncated BLOCK" 2 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "9 truncated P8" "P8"
expect_in "9 undecodable" "undecodable"

# 10. v0 lookup with simulation off -> at least REVIEW, phrase in not-checked.
#     v0 with no lookup is the clean neighbour.
TX="$(fx v0-lookup)"
run_check "10 lookup REVIEW" 1 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "10 lookup phrase" "lookup tables not resolved"
TX="$(fx v0-plain)"
run_check "10 clean v0 ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "10 clean v0 resolved" "lookup tables not resolved"

# 11. Simulation sees an inner outflow the static total does not.
TX="$(fx sol-small)"
run_check "11 static under cap ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "11 static no P7" "P7"
write_policy "$TMP/psim.txt" 5000 REVIEW required
start_mock over-cap
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "11 sim over cap BLOCK" 2 --policy "$TMP/psim.txt" --rpc "$MOCK_URL" --json --tx "$TX"
  json_assert "11 delta not the explicit transfer" 'assert d["verdict"]=="BLOCK" and d["outflow"]["lamports"]==100000 and d["outflow"]["lamports_source"]=="simulation"'
  expect_in "11 reason P7" "P7"
fi
stop_mock

# 5b. SetAuthority that exists only as a parsed inner instruction.
write_policy "$TMP/psim-token.txt" 1000000 REVIEW required "$TOKEN_LINE"
start_mock set-authority
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "5b inner set-authority BLOCK" 2 --policy "$TMP/psim-token.txt" --rpc "$MOCK_URL" --tx "$TX"
  expect_in "5b reason P3" "P3"
fi
stop_mock
run_check "5b static neighbour ALLOW" 0 --policy "$TMP/ptoken.txt" --tx "$TX"
expect_not "5b static no P3" "P3"

# 10b. Resolved lookup (loaded addresses, and a raw table account) is not forced to REVIEW.
write_policy "$TMP/palt.txt" 1000000 REVIEW required
TX="$(fx v0-lookup)"
start_mock alt-resolved
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "10b loaded addresses ALLOW" 0 --policy "$TMP/palt.txt" --rpc "$MOCK_URL" --tx "$TX"
  expect_not "10b phrase gone" "lookup tables not resolved"
fi
stop_mock
start_mock alt-account
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "10c table account ALLOW" 0 --policy "$TMP/palt.txt" --rpc "$MOCK_URL" --tx "$TX"
  expect_not "10c phrase gone" "lookup tables not resolved"
fi
stop_mock
start_mock alt-missing
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "10d unresolved table REVIEW" 1 --policy "$TMP/palt.txt" --rpc "$MOCK_URL" --tx "$TX"
  expect_in "10d phrase" "lookup tables not resolved"
  expect_not "10d not a transport failure" "P9"
fi
stop_mock

# 12. simulation required and the RPC is unreachable -> REVIEW P9, never ALLOW.
#     optional failure keeps the static ALLOW. required with no URL is the same P9.
TX="$(fx sol-at-cap)"
write_policy "$TMP/preq.txt" 5000 REVIEW required
CLOSED="http://127.0.0.1:1"
run_check "12 required unreachable REVIEW" 1 --policy "$TMP/preq.txt" --rpc "$CLOSED" --tx "$TX"
expect_in "12 reason P9" "P9"
expect_in "12 phrase" "simulation unavailable"
run_check "12 required no url REVIEW" 1 --policy "$TMP/preq.txt" --tx "$TX"
expect_in "12 no url P9" "P9"
write_policy "$TMP/popt.txt" 5000 REVIEW optional
run_check "12 optional unreachable ALLOW" 0 --policy "$TMP/popt.txt" --rpc "$CLOSED" --tx "$TX"
expect_in "12 optional phrase" "simulation unavailable"
expect_not "12 optional is not P9" "P9"

# 13. Every verdict carries a not-checked list, including ALLOW.
#     1 already covered ALLOW. REVIEW and BLOCK here, plus the P8 result.
run_check "13 review json" 1 --json --policy "$TMP/p1.txt" --tx "$(fx nonce)"
json_assert "13 review list" 'assert d["verdict"]=="REVIEW" and isinstance(d["not_checked"], list) and len(d["not_checked"])>=1'
run_check "13 block json" 2 --json --policy "$TMP/p1.txt" --tx "$(fx sol-over)"
json_assert "13 block list" 'assert d["verdict"]=="BLOCK" and isinstance(d["not_checked"], list) and len(d["not_checked"])>=1'
run_check "13 undecodable json" 2 --json --policy "$TMP/p1.txt" --tx '!!!!'
json_assert "13 P8 list" 'assert d["verdict"]=="BLOCK" and any("decoded" in item or "safe" in item for item in d["not_checked"])'

# 14. Static mode does not dial, even if an RPC URL is sitting in the environment
#     and on the command line. The source also has no endpoint literal.
TX="$(fx sol-at-cap)"
HIT="$TMP/hits"
start_mock sink "$HIT"
if [[ -n "${MOCK_URL:-}" ]]; then
  run_check "14 env url ignored" 0 --policy "$TMP/p1.txt" --tx "$TX"
  SOLANA_RPC_URL="$MOCK_URL" run_check "14 env set still ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
  run_check "14 flag ignored when off" 0 --policy "$TMP/p1.txt" --rpc "$MOCK_URL" --tx "$TX"
  if [[ -s "$HIT" ]]; then
    echo "  XX  14 static mode contacted the RPC"
    FAILURES=$((FAILURES + 1))
  else
    echo "  ok  14 no connection"
  fi
fi
stop_mock
if grep -nE 'https?://|mainnet-beta|helius|quiknode|alchemy\.com' \
  "$ROOT/solana-presign/check_tx.py" \
  "$ROOT/scripts/check-solana-tx.sh" \
  "$ROOT/solana-presign/policy.example" \
  "$ROOT/solana-presign/README.md" >/dev/null 2>&1; then
  echo "  XX  14 endpoint literal in the checker"
  FAILURES=$((FAILURES + 1))
else
  echo "  ok  14 no endpoint literal"
fi

# 15. The check does not read a keypair. An unreadable home must still ALLOW.
RO="$TMP/rohome"
mkdir -p "$RO/.config/solana"
printf '[]\n' >"$RO/.config/solana/id.json"
# Mode 000 from the leaves inward. chmod -R 000 locks the directory before it
# can finish walking, and then even the owner cannot list it.
chmod 000 "$RO/.config/solana/id.json" "$RO/.config/solana" "$RO/.config" "$RO"
code=0
out=""
set +e
out=$(HOME="$RO" XDG_CONFIG_HOME="$RO" SOLANA_KEYPAIR="$RO/.config/solana/id.json" \
  bash "$CHK" --quiet --policy "$TMP/p1.txt" --tx "$TX" 2>&1)
code=$?
set -e
chmod u+rwx "$RO" || true
chmod -R u+rwx "$RO" || true
if [[ "$code" -eq 0 && "$out" == "ALLOW" ]]; then
  echo "  ok  15 locked home ALLOW"
else
  echo "  XX  15 locked home — exit $code out=$out"
  FAILURES=$((FAILURES + 1))
fi

# Usage and quiet mode.
run_check "usage missing policy" 3
run_check "quiet ALLOW" 0 --quiet --policy "$TMP/p1.txt" --tx "$(fx sol-at-cap)"
if [[ "$LAST_OUT" == "ALLOW" ]]; then
  echo "  ok  quiet word only"
else
  echo "  XX  quiet word only — got $LAST_OUT"
  FAILURES=$((FAILURES + 1))
fi

# 16. P10 AuthorizeNonceAccount away from signer -> BLOCK; to signer -> ALLOW.
TX="$(fx authorize-nonce-away)"
run_check "16 authorize-nonce away BLOCK" 2 --policy "$TMP/p1.txt" --tx "$TX"
expect_in "16 reason P10" "P10"
TX="$(fx authorize-nonce-self)"
run_check "16 authorize-nonce self ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX"
expect_not "16 self has no P10" "P10"

# 17. P11 Stake Authorize / AuthorizeChecked away -> BLOCK; self -> ALLOW; Withdraw to other -> REVIEW.
STAKE_LINE="allowed_programs = Stake11111111111111111111111111111111111111"
write_policy "$TMP/pstake.txt" 5000 REVIEW off "$STAKE_LINE"
TX="$(fx stake-authorize-away)"
run_check "17 stake authorize away BLOCK" 2 --policy "$TMP/pstake.txt" --tx "$TX"
expect_in "17 reason P11" "P11"
TX="$(fx stake-authorize-checked-away)"
run_check "17 stake authorize-checked away BLOCK" 2 --policy "$TMP/pstake.txt" --tx "$TX"
expect_in "17 checked reason P11" "P11"
TX="$(fx stake-authorize-self)"
run_check "17 stake authorize self ALLOW" 0 --policy "$TMP/pstake.txt" --tx "$TX"
expect_not "17 self no P11" "P11"
TX="$(fx stake-withdraw-other)"
run_check "17 stake withdraw other REVIEW" 1 --policy "$TMP/pstake.txt" --tx "$TX"
expect_in "17 withdraw other P11" "P11"
TX="$(fx stake-withdraw-self)"
run_check "17 stake withdraw self ALLOW" 0 --policy "$TMP/pstake.txt" --tx "$TX"

# 18. P12 BPF Upgradeable Loader Upgrade / SetAuthority / Close -> BLOCK even if allowlisted.
BPF_LINE="allowed_programs = BPFLoaderUpgradeab1e11111111111111111111111"
write_policy "$TMP/pbpf.txt" 5000 REVIEW off "$BPF_LINE"
TX="$(fx bpf-upgrade)"
run_check "18 bpf upgrade BLOCK" 2 --policy "$TMP/pbpf.txt" --tx "$TX"
expect_in "18 upgrade P12" "P12"
TX="$(fx bpf-set-authority)"
run_check "18 bpf set-authority BLOCK" 2 --policy "$TMP/pbpf.txt" --tx "$TX"
expect_in "18 set-authority P12" "P12"
TX="$(fx bpf-close)"
run_check "18 bpf close BLOCK" 2 --policy "$TMP/pbpf.txt" --tx "$TX"
expect_in "18 close P12" "P12"

# 19. P13 Token-2022 PermanentDelegate & TransferHook -> BLOCK; TransferFee -> REVIEW.
T22_LINE="allowed_programs = TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
write_policy "$TMP/pt22.txt" 5000 REVIEW off "$T22_LINE"
TX="$(fx token2022-permanent-delegate)"
run_check "19 token2022 permanent delegate BLOCK" 2 --policy "$TMP/pt22.txt" --tx "$TX"
expect_in "19 permanent delegate P13" "P13"
TX="$(fx token2022-transfer-hook)"
run_check "19 token2022 transfer hook BLOCK" 2 --policy "$TMP/pt22.txt" --tx "$TX"
expect_in "19 transfer hook P13" "P13"
TX="$(fx token2022-transfer-fee)"
run_check "19 token2022 transfer fee REVIEW" 1 --policy "$TMP/pt22.txt" --tx "$TX"
expect_in "19 transfer fee P13" "P13"

# 20. P14 ComputeBudget priority fee drain & Jito tip cap.
CB_LINE="allowed_programs = ComputeBudget111111111111111111111111111111"
write_policy "$TMP/pcb.txt" 5000 REVIEW off "$CB_LINE
max_priority_fee_lamports = 1000"
TX="$(fx compute-budget-drain)"
run_check "20 compute budget drain BLOCK" 2 --policy "$TMP/pcb.txt" --tx "$TX"
expect_in "20 drain P14" "P14"
TX="$(fx compute-budget-normal)"
run_check "20 compute budget normal ALLOW" 0 --policy "$TMP/pcb.txt" --tx "$TX"
expect_not "20 normal no P14" "P14"

write_policy "$TMP/pjito.txt" 10000 REVIEW off "max_jito_tip_lamports = 1000"
TX="$(fx jito-tip-5000)"
run_check "20b jito tip over cap BLOCK" 2 --policy "$TMP/pjito.txt" --tx "$TX"
expect_in "20b jito tip P14" "P14"
write_policy "$TMP/pjito-ok.txt" 10000 REVIEW off "max_jito_tip_lamports = 5000"
run_check "20b jito tip at cap ALLOW" 0 --policy "$TMP/pjito-ok.txt" --tx "$TX"

# 21. P6 on_durable_nonce = BLOCK.
write_policy "$TMP/pnonce.txt" 5000 REVIEW off "on_durable_nonce = BLOCK"
TX="$(fx nonce)"
run_check "21 durable nonce BLOCK policy" 2 --policy "$TMP/pnonce.txt" --tx "$TX"
expect_in "21 reason P6" "P6"

# 22. P15 allowed_recipients allowlist.
OTHER_ADDR="$(fx other)"
write_policy "$TMP/precip-block.txt" 5000 REVIEW off "allowed_recipients = $SIGNER"
TX="$(fx sol-at-cap)"
run_check "22 recipient not allowlisted BLOCK" 2 --policy "$TMP/precip-block.txt" --tx "$TX"
expect_in "22 reason P15" "P15"
write_policy "$TMP/precip-ok.txt" 5000 REVIEW off "allowed_recipients = $OTHER_ADDR"
run_check "22 recipient allowlisted ALLOW" 0 --policy "$TMP/precip-ok.txt" --tx "$TX"
expect_not "22 allowlisted no P15" "P15"

# 22b. P16 lookalike destination against known_recipients, even without P15.
LOOKALIKE="3JF3Zt2knasv82pUm7TRFWdmykUFRm3jR37Fn3PdQKy3"
TX_LOOK="$(python3 -I - "$ROOT" "$LOOKALIKE" <<'PY'
import runpy, sys
root, dest_b58 = sys.argv[1], sys.argv[2]
m = runpy.run_path(root + "/solana-presign/check_tx.py")
dest = m["b58decode"](dest_b58)
signer = m["SYNTHETIC_SIGNER"]
system = m["SYSTEM_PROGRAM"]
keys = [(signer, True, True), (dest, False, True), (system, False, False)]
data = (2).to_bytes(4, "little") + (5000).to_bytes(8, "little")
print(m["build_transaction_b64"](keys, [(2, [0, 1], data)]))
PY
)"
write_policy "$TMP/pknown.txt" 5000 REVIEW off "known_recipients = $OTHER_ADDR"
run_check "22b lookalike dest BLOCK" 2 --policy "$TMP/pknown.txt" --tx "$TX_LOOK"
expect_in "22b reason P16" "P16"
write_policy "$TMP/pknown-ok.txt" 5000 REVIEW off "known_recipients = $OTHER_ADDR"
TX="$(fx sol-at-cap)"
run_check "22b known dest ALLOW" 0 --policy "$TMP/pknown-ok.txt" --tx "$TX"
expect_not "22b known no P16" "P16"
run_check "22b no known set stays ALLOW" 0 --policy "$TMP/p1.txt" --tx "$TX_LOOK"
expect_not "22b unset known_recipients no P16" "P16"

# 23. Parsed-inner decoding, MoveStake, CreateAccount allowlist (unit level).
if ! python3 -I "$ROOT/tests/solana_presign_unit.py"; then
  FAILURES=$((FAILURES + 1))
fi

echo "---"
if [[ "$FAILURES" -eq 0 ]]; then
  echo "ALL PASS"
  exit 0
fi
echo "FAILURES: $FAILURES"
exit 1
