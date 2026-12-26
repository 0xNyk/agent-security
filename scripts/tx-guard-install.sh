#!/usr/bin/env bash
# tx-guard-install.sh — install the blockchain/Solana signing guard (PATH shims
# + optional Claude Code PreToolUse hook).
#
# Usage:
#   scripts/tx-guard-install.sh [--bin-dir DIR] [--setup-path] [--with-claude-hook]
#                               [--tools solana,spl-token,anchor,cast,forge]
#                               [--hook-dir DIR] [--dry-run] [--uninstall]
#   --hook-dir moves the Claude Code hook for both install and --uninstall.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHIM_SRC="$HERE/tx-guard/tx-shim.sh"
HOOK_SRC="$HERE/tx-guard/pretool-hook.sh"

BIN_DIR="$HOME/.local/bin"
HOOK_DIR="$HOME/.claude/hooks"
HOOK_DST="$HOOK_DIR/tx-guard-pretool.sh"
TOOLS_CSV="solana,spl-token,anchor,cast,forge"
SETUP_PATH=0
WITH_HOOK=0
DRY=0
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: scripts/tx-guard-install.sh [options]
  --bin-dir DIR         Directory for PATH shims (default: ~/.local/bin)
  --tools LIST          Comma-separated tools to shim (default: solana,spl-token,anchor,cast,forge)
  --setup-path          Append PATH block to ~/.bashrc and ~/.zshrc if missing
  --with-claude-hook    Install PreToolUse hook into <hook-dir>/tx-guard-pretool.sh
  --hook-dir DIR        Directory for the Claude Code hook, used by --with-claude-hook
                        and --uninstall (default: ~/.claude/hooks)
  --dry-run             Show actions without modifying files
  --uninstall           Remove installed shims and hook
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --tools) TOOLS_CSV="$2"; shift 2 ;;
    --setup-path) SETUP_PATH=1; shift ;;
    --with-claude-hook) WITH_HOOK=1; shift ;;
    --hook-dir)
      [[ $# -ge 2 && -n "$2" ]] || { echo "tx-guard-install: --hook-dir needs a directory" >&2; exit 2; }
      HOOK_DIR="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "tx-guard-install: unknown option: $1" >&2; exit 2 ;;
  esac
done

IFS=',' read -r -a TOOLS <<< "$TOOLS_CSV"

# Resolve the hook path after option parsing so --hook-dir applies to install and uninstall.
while [[ "$HOOK_DIR" != "/" && "$HOOK_DIR" == */ ]]; do HOOK_DIR="${HOOK_DIR%/}"; done
HOOK_DST="$HOOK_DIR/tx-guard-pretool.sh"

if [[ "$UNINSTALL" -eq 1 ]]; then
  echo "Uninstalling tx-guard shims from $BIN_DIR"
  for t in "${TOOLS[@]}"; do
    dst="$BIN_DIR/$t"
    if [[ -L "$dst" && "$(readlink "$dst")" == "$BIN_DIR/.tx-guard-shim.sh" ]]; then
      echo "  - removing $dst"
      [[ "$DRY" -eq 1 ]] || rm -f "$dst"
    elif [[ -e "$dst" || -L "$dst" ]]; then
      echo "  = leaving $dst (not a tx-guard link)"
    fi
  done
  if [[ -f "$BIN_DIR/.tx-guard-shim.sh" ]]; then
    echo "  - removing $BIN_DIR/.tx-guard-shim.sh"
    [[ "$DRY" -eq 1 ]] || rm -f "$BIN_DIR/.tx-guard-shim.sh"
  fi
  if [[ -f "$HOOK_DST" ]]; then
    echo "  - removing $HOOK_DST"
    [[ "$DRY" -eq 1 ]] || rm -f "$HOOK_DST"
  fi
  exit 0
fi

[[ -f "$SHIM_SRC" ]] || { echo "missing shim source: $SHIM_SRC" >&2; exit 1; }
echo "Installing tx-guard shims -> $BIN_DIR"
[[ "$DRY" -eq 1 ]] || mkdir -p "$BIN_DIR"
[[ "$DRY" -eq 1 ]] || install -m 0755 "$SHIM_SRC" "$BIN_DIR/.tx-guard-shim.sh"

for t in "${TOOLS[@]}"; do
  [[ -z "$t" ]] && continue
  dst="$BIN_DIR/$t"
  if [[ -L "$dst" && "$(readlink "$dst")" == "$BIN_DIR/.tx-guard-shim.sh" ]]; then
    echo "  = $dst already links to .tx-guard-shim.sh"
    continue
  fi
  if [[ -e "$dst" || -L "$dst" ]]; then
    echo "tx-guard-install: refusing to replace existing $dst (not a tx-guard link)." >&2
    echo "  Pick a dedicated --bin-dir that precedes the real CLI on PATH." >&2
    exit 1
  fi
  echo "  + $dst -> .tx-guard-shim.sh"
  if [[ "$DRY" -eq 0 ]]; then
    ln -s "$BIN_DIR/.tx-guard-shim.sh" "$dst"
  fi
done

if [[ "$SETUP_PATH" -eq 1 ]]; then
  BLOCK="# agent-security tx-guard
export PATH=\"$BIN_DIR:\$PATH\""
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [[ -f "$rc" ]] && grep -qF "# agent-security tx-guard" "$rc"; then
      echo "  = PATH block already present in $rc"
      continue
    fi
    echo "  + appending PATH block to $rc"
    [[ "$DRY" -eq 1 ]] || printf '\n%s\n' "$BLOCK" >> "$rc"
  done
fi

if [[ "$WITH_HOOK" -eq 1 ]]; then
  [[ -f "$HOOK_SRC" ]] || { echo "missing hook source: $HOOK_SRC" >&2; exit 1; }
  echo "Installing Claude Code PreToolUse hook -> $HOOK_DST"
  if [[ "$DRY" -eq 0 ]]; then
    mkdir -p "$HOOK_DIR"
    install -m 0755 "$HOOK_SRC" "$HOOK_DST"
  fi
  echo '  Add to ~/.claude/settings.json under hooks.PreToolUse (matcher: "Bash"):'
  printf '    { "type": "command", "command": "%s" }\n' "$HOOK_DST"
fi
