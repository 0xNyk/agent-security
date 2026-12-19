#!/usr/bin/env bash
# tx-guard PreToolUse hook: hard-block blockchain signing, value-moving,
# authority-changing, raw JSON-RPC broadcast, and keypair-read shell commands
# inside Claude Code (or any harness speaking the PreToolUse JSON contract).
#
#   exit 2 BLOCKS the tool call. Fails closed: unparseable input blocks.
#   Catches absolute-path invocations, compound shell pipelines, raw curl
#   JSON-RPC sendTransaction/eth_sign calls, and direct keypair file reads.

set -uo pipefail
input="$(cat)"

logdir="${TX_GUARD_STATE:-$HOME/.local/state/tx-guard}"
confirm_file="$logdir/CONFIRM-SIGN"
logfile="$logdir/tx-guard.log"

verdict="$(HOOK_INPUT="$input" \
  TX_SIGN_OK_ENV="${TX_SIGN_OK:-}" \
  CONFIRM_FILE_ENV="$confirm_file" \
  python3 - <<'PY' 2>/dev/null
import json
import os
import re
import shlex
import sys

def out(s):
    print(s)
    sys.exit(0)

try:
    d = json.loads(os.environ.get("HOOK_INPUT", ""))
except Exception:
    out("BLOCK\t2\thook:parse\tunparseable hook input (failing closed)")

ti = d.get("tool_input") or {}
if not isinstance(ti, dict):
    ti = {}
cmd = str(ti.get("command") or "")
if not cmd.strip():
    out("OK")

env_override = os.environ.get("TX_SIGN_OK_ENV", "")
confirm_file = os.environ.get("CONFIRM_FILE_ENV", "")

def confirm_has(target):
    if not confirm_file or not os.path.isfile(confirm_file):
        return False
    try:
        with open(confirm_file, encoding="utf-8") as f:
            return any(line.rstrip("\n") == target for line in f)
    except Exception:
        return False

def confirm_consume(target):
    if not confirm_file or not os.path.isfile(confirm_file):
        return
    try:
        with open(confirm_file, encoding="utf-8") as f:
            lines = f.readlines()
        kept, removed = [], False
        for line in lines:
            if not removed and line.rstrip("\n") == target:
                removed = True
                continue
            kept.append(line)
        with open(confirm_file, "w", encoding="utf-8") as f:
            f.writelines(kept)
    except Exception:
        pass

def check_override(op, tier, inline_ok):
    tok = inline_ok or env_override
    if tok != op:
        return False
    if tier == 1:
        return True
    if confirm_has(op):
        confirm_consume(op)
        return True
    return False

RPC_NET_RE = re.compile(r"\b(?:curl|wget|http|xh|fetch|python3?|node)\b", re.IGNORECASE)
RPC_METHOD_RE = re.compile(
    r"""\\?["']?method\\?["']?\s*[:=]\s*\\?["']?(?:"""
    r"sendTransaction|sendRawTransaction|eth_sendTransaction|eth_sendRawTransaction|"
    r"eth_sign|personal_sign|eth_signTypedData(?:_v[34])?|wallet_sendCalls"
    r")\b"
)
inline_match = re.search(r"""(?:^|[;&|]\s*)TX_SIGN_OK=([^\s;"']+)""", cmd)
global_inline_ok = inline_match.group(1) if inline_match else ""

if RPC_NET_RE.search(cmd) and RPC_METHOD_RE.search(cmd):
    op = "rpc:broadcast"
    if not check_override(op, 2, global_inline_ok):
        out(f"BLOCK\t2\t{op}\traw JSON-RPC signing or transaction broadcast detected")

KEYPAIR_READ_RE = re.compile(
    r"\b(?:cat|head|tail|less|more|base64|xxd|od|hexdump|strings|cp|scp|rsync|curl|wget|nc|ncat)\b"
    r"[^;&|]*(?:"
    r"\.config/solana/id\.json|"
    r"solana[^\s;&|]*id\.json|"
    r"\$SOLANA_KEYPAIR(?:_PATH)?\b|"
    r"\$\{SOLANA_KEYPAIR(?:_PATH)?\}|"
    r"\$ANCHOR_WALLET\b|"
    r"\$\{ANCHOR_WALLET\}"
    r")"
)
if KEYPAIR_READ_RE.search(cmd):
    op = "keypair:access"
    if not check_override(op, 2, global_inline_ok):
        out(f"BLOCK\t2\t{op}\tdirect access or exfiltration of Solana keypair file")

def classify_cli(tool, args):
    if any(a in ("-h", "--help", "--version", "-V") for a in args):
        return None, 0
    sub1, sub2 = "", ""
    has_broadcast = False
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a == "--broadcast":
            has_broadcast = True
            continue
        if a in ("-u", "--url", "-k", "--keypair", "-C", "--config", "--rpc-url", "--from", "--signer", "--commitment"):
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        if not sub1:
            sub1 = a
        elif not sub2:
            sub2 = a

    if tool == "solana":
        if sub1 in ("transfer", "withdraw-from-nonce-account", "new-nonce",
                    "delegate-stake", "deactivate-stake", "withdraw-stake",
                    "split-stake", "merge-stake", "create-stake-account",
                    "withdraw-from-vote-account"):
            return f"solana:{sub1}", 1
        if sub1 in ("stake-authorize", "authorize-nonce-account",
                    "vote-authorize-voter", "vote-authorize-withdrawer",
                    "close-vote-account"):
            return f"solana:{sub1}", 2
        if sub1 == "program":
            if sub2 in ("deploy", "write-buffer", "extend"):
                return f"solana:program-{sub2}", 1
            if sub2 in ("set-upgrade-authority", "set-buffer-authority", "close"):
                return f"solana:program-{sub2}", 2
    elif tool == "spl-token":
        if sub1 in ("transfer", "approve", "revoke", "burn", "mint",
                    "create-token", "create-account", "wrap", "unwrap", "gc"):
            return f"spl-token:{sub1}", 1
        if sub1 in ("authorize", "close", "close-mint"):
            return f"spl-token:{sub1}", 2
    elif tool == "anchor":
        if sub1 in ("deploy", "upgrade", "migrate"):
            return f"anchor:{sub1}", 1
        if sub1 == "idl":
            if sub2 in ("init", "upgrade"):
                return f"anchor:idl-{sub2}", 1
            if sub2 in ("set-authority", "erase-authority", "close"):
                return f"anchor:idl-{sub2}", 2
    elif tool == "cast":
        if sub1 in ("send", "publish", "mktx"):
            return f"cast:{sub1}", 1
        if sub1 == "wallet":
            if sub2 == "sign":
                return "cast:wallet-sign", 1
            if sub2 in ("decrypt-keystore", "private-key"):
                return f"cast:wallet-{sub2}", 2
    elif tool == "forge":
        if sub1 in ("script", "create") and has_broadcast:
            return f"forge:{sub1}-broadcast", 1
    return None, 0

TOOLS = {"solana", "spl-token", "anchor", "cast", "forge"}

segments = re.split(r"(?:&&|\|\||[;|\n])", cmd)
queue = list(segments)
while queue:
    seg = queue.pop(0).strip()
    if not seg:
        continue
    try:
        toks = shlex.split(seg, comments=True)
    except ValueError:
        if re.search(r"\b(?:solana|spl-token|anchor|cast|forge)\b", seg):
            out("BLOCK\t2\thook:parse\tunparseable shell segment mentioning blockchain CLI")
        continue
    if not toks:
        continue
    seg_inline = ""
    i = 0
    while i < len(toks):
        t = toks[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            if t.startswith("TX_SIGN_OK="):
                seg_inline = t.split("=", 1)[1]
            i += 1
            continue
        if t in ("env", "command", "sudo", "nohup", "time"):
            i += 1
            continue
        break
    if i >= len(toks):
        continue
    bin_tok = toks[i]
    base = os.path.basename(bin_tok)
    rest = toks[i + 1 :]
    if base in ("bash", "sh", "zsh") and "-c" in rest:
        cidx = rest.index("-c")
        if cidx + 1 < len(rest):
            queue.extend(re.split(r"(?:&&|\|\||[;|\n])", rest[cidx + 1]))
        continue
    if base in TOOLS:
        op, tier = classify_cli(base, rest)
        if op:
            if not check_override(op, tier, seg_inline or global_inline_ok):
                out(f"BLOCK\t{tier}\t{op}\tguarded blockchain CLI operation ({op})")

out("OK")
PY
)"

if [[ -z "$verdict" ]]; then
  echo "tx-guard hook: empty verdict from parser (failing closed)." >&2
  exit 2
fi

if [[ "$verdict" == "OK" ]]; then
  exit 0
fi

IFS=$'\t' read -r _status tier op reason <<< "$verdict"
mkdir -p "$logdir" 2>/dev/null || true
printf '%s\tHOOK_BLOCK\t%s\ttier=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$op" "$tier" >> "$logfile" 2>/dev/null || true

{
  echo "tx-guard PreToolUse hook: BLOCKED Tier-$tier operation ($op)"
  echo "  Reason: $reason"
  if [[ "$tier" == "1" ]]; then
    echo "  Verify the transaction first (e.g. scripts/check-solana-tx.sh for Solana)."
    echo "  Human override: TX_SIGN_OK=$op <command>"
  else
    echo "  Human override (single-use two-factor):"
    echo "    printf '%s\n' '$op' >> '$confirm_file'"
    echo "    TX_SIGN_OK=$op <command>"
  fi
} >&2
exit 2
