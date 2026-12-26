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

# 3. Classify. Read the first two positional subcommands, skipping known
#    value-taking global flags. An unknown flag before the subcommand may take
#    a value, so in that case scan every positional pair (fail closed).
has_broadcast=0
for a in "$@"; do
  [[ "$a" == "--broadcast" ]] && has_broadcast=1
done

op=""
tier=0
classify() {
  local sub1="$1" sub2="$2"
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
}

sub1=""
sub2=""
skip_next=0
ambiguous=0
positionals=()
for a in "$@"; do
  case "$a" in
    -u|--url|-k|--keypair|-C|--config|--rpc-url|--from|--signer|--commitment)
      [[ "$skip_next" -eq 0 ]] && skip_next=1
      continue
      ;;
    -?*)
      if [[ -z "$sub1" && "$a" != *=* ]]; then
        ambiguous=1
      fi
      continue
      ;;
  esac
  positionals+=("$a")
  if [[ "$skip_next" -eq 1 ]]; then
    skip_next=0
    continue
  fi
  if [[ -z "$sub1" ]]; then
    sub1="$a"
  elif [[ -z "$sub2" ]]; then
    sub2="$a"
  fi
done

classify "$sub1" "$sub2"
if [[ -z "$op" && "$ambiguous" -eq 1 ]]; then
  n="${#positionals[@]}"
  for ((i = 0; i < n; i++)); do
    classify "${positionals[$i]}" "${positionals[$((i + 1))]:-}"
    [[ -n "$op" ]] && break
  done
fi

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

# Tier 2: requires BOTH exact TX_SIGN_OK AND a single-use line in CONFIRM-SIGN
# (or the short-lived HANDOFF line the PreToolUse hook leaves after consuming
# that line for this same execution). Check-and-consume runs under a kernel
# flock(2) lock shared with pretool-hook.sh, and the command is blocked unless
# the rewrite succeeded.
_consume_token_unlocked() {
  local now tmp_cf rc
  [[ -f "$confirm_file" ]] || return 1
  now="$(date +%s)"
  tmp_cf="$confirm_file.tmp.$"
  awk -v target="$op" -v now="$now" -F '\t' '
    $1 == "HANDOFF" && NF == 3 && ($3 + 0) < now { next }
    !removed && $0 == target { removed = 1; next }
    !removed && $1 == "HANDOFF" && $2 == target && NF == 3 { removed = 1; next }
    { print }
    END { exit(removed ? 0 : 3) }
  ' "$confirm_file" > "$tmp_cf" 2>/dev/null
  rc=$?
  if [[ "$rc" -eq 0 ]] && mv -f "$tmp_cf" "$confirm_file" 2>/dev/null; then
    return 0
  fi
  rm -f "$tmp_cf" 2>/dev/null || true
  return 1
}

consume_token() {
  local lockfile="$confirm_file.lock"
  [[ -f "$confirm_file" ]] || return 1

  # Prefer util-linux flock(1): shares the exact kernel flock(2) lock with
  # pretool-hook.sh, is auto-released on crash/SIGKILL, and avoids mkdir-as-mutex
  # races (e.g. uutils/coreutils#13970 on Ubuntu 26.04).
  if command -v flock >/dev/null 2>&1; then
    (
      if ! flock -w 10 9; then
        echo "tx-guard: confirmation lock busy ($lockfile)." >&2
        exit 1
      fi
      _consume_token_unlocked
    ) 9>>"$lockfile"
    return $?
  fi

  # Portable fallback (e.g. macOS without flock(1)): Python fcntl.flock on the
  # same lockfile so shim and PreToolUse hook still share one kernel mutex.
  if command -v python3 >/dev/null 2>&1; then
    CONFIRM_FILE_ENV="$confirm_file" TARGET_OP_ENV="$op" python3 - <<'PY'
import fcntl
import os
import sys
import time

confirm_file = os.environ["CONFIRM_FILE_ENV"]
target = os.environ["TARGET_OP_ENV"]
lockfile = confirm_file + ".lock"

try:
    lf = open(lockfile, "a+", encoding="utf-8")
except OSError:
    sys.exit(1)

try:
    deadline = time.monotonic() + 10.0
    while True:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                sys.stderr.write(f"tx-guard: confirmation lock busy ({lockfile}).\n")
                sys.exit(1)
            time.sleep(0.02)
    if not os.path.isfile(confirm_file):
        sys.exit(1)
    now = int(time.time())
    with open(confirm_file, encoding="utf-8") as f:
        lines = f.read().splitlines()
    kept, removed = [], False
    for line in lines:
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] == "HANDOFF":
            try:
                if int(parts[2]) < now:
                    continue
            except ValueError:
                continue
        if not removed and line == target:
            removed = True
            continue
        if not removed and len(parts) == 3 and parts[0] == "HANDOFF" and parts[1] == target:
            removed = True
            continue
        kept.append(line)
    if not removed:
        sys.exit(1)
    tmp = f"{confirm_file}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(x + "\n" for x in kept))
        os.replace(tmp, confirm_file)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        sys.exit(1)
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    try:
        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        lf.close()
    except OSError:
        pass
PY
    return $?
  fi

  # Last-resort pure-bash fallback using kernel O_CREAT|O_EXCL via set -C
  # (never calls external mkdir).
  local excl_lock="$confirm_file.excl" tries=0 rc=1
  until ( set -C; printf '%s\n' "$" > "$excl_lock" ) 2>/dev/null; do
    tries=$((tries + 1))
    if [[ "$tries" -gt 200 ]]; then
      echo "tx-guard: confirmation lock busy ($excl_lock); remove it if no tx-guard run is active." >&2
      return 1
    fi
    sleep 0.05
  done
  if _consume_token_unlocked; then
    rc=0
  fi
  rm -f "$excl_lock" 2>/dev/null || true
  return "$rc"
}

if [[ "$env_ok" == "$op" ]] && consume_token; then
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
