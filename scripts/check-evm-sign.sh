#!/usr/bin/env bash
# check-evm-sign.sh — pre-sign inspection for one EVM signing request.
#
# Decides ALLOW / REVIEW / BLOCK from a policy file you own. Offline. Reads
# typed data, calldata, eth_sign hashes, and EIP-7702 authorization lists.
# Does not sign, does not read a key, and does not call a network.
#
# Exit codes match check-url.sh:
#   0 ALLOW
#   1 REVIEW
#   2 BLOCK
#   3 usage or internal error
#
# ALLOW means the configured rules did not fire. It does not prove the
# request is safe. The output lists what was not checked.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "check-evm-sign: python3 is required" >&2
  exit 3
fi
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I "$HERE/evm-presign/check_sign.py" "$@"
