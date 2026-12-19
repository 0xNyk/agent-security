#!/usr/bin/env bash
# tx-guard: PATH shim for blockchain CLIs (solana, spl-token, anchor, cast, forge)
# that hard-blocks value-moving, signing, deploy, and authority-change operations
# unless a human explicitly authorizes the exact operation.
#
# CONTRACT
#   - stdout is a PURE passthrough of the real CLI. Guard messages go to stderr.
#   - Read-only / local commands (balance, address, build, test, call, dry-run)
#     exec the real binary transparently with identical args and exit codes.
#   - Value-moving / signing / authority ops are blocked (exit 1) and logged
#     UNLESS overridden.
#
# OVERRIDE (human-in-the-loop)
#   Tier 1 (transfers, deploys, approvals, broadcasts):
#     TX_SIGN_OK=solana:transfer solana transfer <RECIPIENT> <AMOUNT>
#   Tier 2 (irreversible authority takeover, close, keystore decrypt):
#     Requires BOTH TX_SIGN_OK=<op> AND a single-use line <op> in
#     ${TX_GUARD_STATE:-$HOME/.local/state/tx-guard}/CONFIRM-SIGN
#
# HONEST LIMIT: invoking the real CLI by absolute path or calling JSON-RPC
# directly bypasses this PATH shim. Install the companion PreToolUse hook
# (scripts/tx-guard/pretool-hook.sh) to close that gap in agent sessions.

set -uo pipefail

TOOL="$(basename "${BASH_SOURCE[0]}")"

# 1. Locate the REAL binary (never ourselves).
self="${BASH_SOURCE[0]}"
case "$self" in
  /*) : ;;
  *)  self="$(cd "$(dirname "$self")" >/dev/null 2>&1 && pwd)/$(basename "$self")" ;;
esac
self_dir="$(cd "$(dirname "$self")" >/dev/null 2>&1 && pwd -P)"
self_real="$self_dir/$(basename "$self")"

real_bin=""
IFS=':' read -r -a _paths <<< "${PATH:-}"
for d in "${_paths[@]}"; do
  [[ -z "$d" ]] && continue
  cand="$d/$TOOL"
  [[ -x "$cand" && ! -d "$cand" ]] || continue
  crdir="$(cd "$(dirname "$cand")" >/dev/null 2>&1 && pwd -P)" || continue
  creal="$crdir/$(basename "$cand")"
  if [[ "$cand" == "$self" || "$creal" == "$self_real" ]]; then
    continue
  fi
  # Also skip if cand is a symlink pointing to our shim script.
  if [[ -L "$cand" ]]; then
    target_real="$(readlink -f "$cand" 2>/dev/null || true)"
    self_target="$(readlink -f "$self" 2>/dev/null || true)"
    if [[ -n "$target_real" && "$target_real" == "$self_target" ]]; then
      continue
    fi
  fi
  real_bin="$cand"
  break
done

if [[ -z "$real_bin" ]]; then
  for cand in     "$HOME/.local/share/solana/install/active_release/bin/$TOOL"     "$HOME/.foundry/bin/$TOOL"     "$HOME/.cargo/bin/$TOOL"     "/opt/homebrew/bin/$TOOL"     "/usr/local/bin/$TOOL"     "/usr/bin/$TOOL"; do
    if [[ -x "$cand" && "$cand" != "$self" && "$cand" != "$self_real" ]]; then
      real_bin="$cand"
      break
    fi
  done
fi

if [[ -z "$real_bin" ]]; then
  echo "tx-guard: could not locate the real '$TOOL' binary; refusing to run blind." >&2
  exit 127
fi

# 2. Fast-path empty / help / version.
if [[ "$#" -eq 0 ]]; then
  exec "$real_bin"
fi
for a in "$@"; do
  case "$a" in
    -h|--help|--version|-V) exec "$real_bin" "$@" ;;
  esac
done

# 3. Extract first two positional subcommands (skipping leading global flags).
sub1=""
sub2=""
has_broadcast=0
skip_next=0
for a in "$@"; do
  if [[ "$skip_next" -eq 1 ]]; then
    skip_next=0
    continue
  fi
  case "$a" in
    --broadcast)
      has_broadcast=1
      continue
      ;;
    -u|--url|-k|--keypair|-C|--config|--rpc-url|--from|--signer|--commitment)
      skip_next=1
      continue
      ;;
    -*)
      continue
      ;;
    *)
      if [[ -z "$sub1" ]]; then
        sub1="$a"
      elif [[ -z "$sub2" ]]; then
        sub2="$a"
      fi
      ;;
  esac
done

op=""
tier=0

case "$TOOL" in
  solana)
    case "$sub1" in
      transfer|withdraw-from-nonce-account|new-nonce|delegate-stake|deactivate-stake|withdraw-stake|split-stake|merge-stake|create-stake-account|withdraw-from-vote-account)
        op="solana:$sub1"; tier=1 ;;
      stake-authorize|authorize-nonce-account|vote-authorize-voter|vote-authorize-withdrawer|close-vote-account)
        op="solana:$sub1"; tier=2 ;;
      program)
        case "$sub2" in
          deploy|write-buffer|extend)
            op="solana:program-$sub2"; tier=1 ;;
          set-upgrade-authority|set-buffer-authority|close)
            op="solana:program-$sub2"; tier=2 ;;
        esac
        ;;
    esac
    ;;
  spl-token)
    case "$sub1" in
      transfer|approve|revoke|burn|mint|create-token|create-account|wrap|unwrap|gc)
        op="spl-token:$sub1"; tier=1 ;;
      authorize|close|close-mint)
        op="spl-token:$sub1"; tier=2 ;;
    esac
    ;;
  anchor)
    case "$sub1" in
      deploy|upgrade|migrate)
        op="anchor:$sub1"; tier=1 ;;
      idl)
        case "$sub2" in
          init|upgrade)
            op="anchor:idl-$sub2"; tier=1 ;;
          set-authority|erase-authority|close)
            op="anchor:idl-$sub2"; tier=2 ;;
        esac
        ;;
    esac
    ;;
  cast)
    case "$sub1" in
      send|publish|mktx)
        op="cast:$sub1"; tier=1 ;;
      wallet)
        case "$sub2" in
          sign)
            op="cast:wallet-sign"; tier=1 ;;
          decrypt-keystore|private-key)
            op="cast:wallet-$sub2"; tier=2 ;;
        esac
        ;;
    esac
    ;;
  forge)
    case "$sub1" in
      script|create)
        if [[ "$has_broadcast" -eq 1 ]]; then
          op="forge:$sub1-broadcast"; tier=1
        fi
        ;;
    esac
    ;;
esac

# Safe / read-only command -> transparent passthrough.
if [[ -z "$op" ]]; then
  exec "$real_bin" "$@"
fi

# 4. Logging & override evaluation.
logdir="${TX_GUARD_STATE:-$HOME/.local/state/tx-guard}"
logfile="$logdir/tx-guard.log"
confirm_file="$logdir/CONFIRM-SIGN"
mkdir -p "$logdir" 2>/dev/null || true

log_event() {
  local action="$1"
  printf '%s	%s	%s	tier=%d
' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$action" "$op" "$tier" >> "$logfile" 2>/dev/null || true
}

env_ok="${TX_SIGN_OK:-}"
if [[ "$tier" -eq 1 ]]; then
  if [[ "$env_ok" == "$op" ]]; then
    log_event "OVERRIDE_T1"
    exec "$real_bin" "$@"
  fi
  log_event "BLOCK_T1"
  {
    echo "tx-guard: BLOCKED Tier-1 blockchain signing/value-moving command ($op)"
    echo "  Verify the transaction first (e.g. scripts/check-solana-tx.sh for Solana)."
    echo "  To authorize this exact operation once, re-run with:"
    echo "    TX_SIGN_OK=$op $TOOL ..."
  } >&2
  exit 1
fi

# Tier 2: requires BOTH exact TX_SIGN_OK AND single-use line in CONFIRM-SIGN.
has_confirm=0
if [[ "$env_ok" == "$op" && -f "$confirm_file" ]]; then
  if grep -qxF -- "$op" "$confirm_file" 2>/dev/null; then
    has_confirm=1
  fi
fi

if [[ "$has_confirm" -eq 1 ]]; then
  # Consume the FIRST matching line (single-use).
  tmp_cf="$confirm_file.tmp.$$"
  awk -v target="$op" '!removed && $0 == target { removed = 1; next } { print }' "$confirm_file" > "$tmp_cf" 2>/dev/null && mv "$tmp_cf" "$confirm_file" 2>/dev/null || rm -f "$tmp_cf" 2>/dev/null || true
  log_event "OVERRIDE_T2"
  exec "$real_bin" "$@"
fi

log_event "BLOCK_T2"
{
  echo "tx-guard: BLOCKED Tier-2 IRREVERSIBLE authority/keypair command ($op)"
  echo "  This operation can permanently transfer authority, close accounts, or expose keys."
  echo "  To authorize once, write the single-use confirmation token and set TX_SIGN_OK:"
  echo "    printf '%s\n' '$op' >> '$confirm_file'"
  echo "    TX_SIGN_OK=$op $TOOL ..."
} >&2
exit 1
