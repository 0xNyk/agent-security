#!/usr/bin/env bash
# check-solana-tx.sh — pre-sign policy check for one serialized Solana transaction.
#
# Decides ALLOW / REVIEW / BLOCK from a policy file you own. Static mode makes
# no network call. Simulation runs only when the policy asks for it and you
# pass an RPC URL via --rpc, SOLANA_RPC_URL, or the policy's rpc_url field.
# This tree does not contain an endpoint, a key, or a keypair path.
#
# Exit codes match check-url.sh:
#   0 ALLOW
#   1 REVIEW
#   2 BLOCK
#   3 usage or internal error
#
# ALLOW means the configured rules did not fire. It does not prove the
# transaction is safe. The output lists what was not checked.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "check-solana-tx: python3 is required" >&2
  exit 3
fi
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I "$HERE/solana-presign/check_tx.py" "$@"
