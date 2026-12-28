#!/usr/bin/env bash
# check-address.sh — lookalike / address-poisoning check for one destination.
#
# Compares a Solana (base58) or EVM (0x hex) destination against known,
# allowlisted, or recent addresses. Flags a destination that is not identical
# to a known address but shares a suspicious prefix and/or suffix.
#
# Exit codes match check-url.sh:
#   0 ALLOW
#   1 REVIEW
#   2 BLOCK
#   3 usage or internal error
#
# ALLOW means the destination is not a lookalike of the supplied known set.
# It does not prove the destination is trusted.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "check-address: python3 is required" >&2
  exit 3
fi
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I "$HERE/address-check/check_address.py" "$@"
