#!/usr/bin/env bash
# check-solana-message.sh — pre-sign inspection for one off-chain Solana message.
#
# Decides ALLOW / REVIEW / BLOCK for signMessage / SIWS / blind message-sign
# requests against a policy file you own. Offline. Does not sign and does
# not read a keypair.
#
# Exit codes match check-url.sh:
#   0 ALLOW
#   1 REVIEW
#   2 BLOCK
#   3 usage or internal error
#
# ALLOW means the configured rules did not fire. It does not prove the
# message is safe. The output lists what was not checked.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "check-solana-message: python3 is required" >&2
  exit 3
fi
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I "$HERE/solana-presign/check_message.py" "$@"
