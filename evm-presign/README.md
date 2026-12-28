# EVM pre-sign check

A local check that reads one EVM signing request before it is signed and returns `ALLOW`, `REVIEW`, or `BLOCK` against a policy file you own.

It is a deterministic rule check. It does not call a language model, it does not sign, and it does not read a key. `ALLOW` means the rules below did not fire. It does not prove the request is safe. Every result lists what was not checked.

```sh
scripts/check-evm-sign.sh --policy evm-presign/policy.example --input-file request.json
scripts/check-evm-sign.sh --json --policy my-policy.txt --input '0x095ea7b3...'
```

Exit codes match `scripts/check-url.sh`: `0` ALLOW, `1` REVIEW, `2` BLOCK, `3` usage or internal error. `--quiet` prints the verdict word. `--json` prints one JSON object.

The example policy uses a synthetic signer (20 bytes of `0x11`). Copy it and set `signer` to the wallet that is about to sign before you use it on a real request.

## Accepted input

- EIP-712 typed data JSON (`primaryType`, `domain`, `message`, `types`)
- JSON-RPC `eth_sign`, `eth_signTypedData`, `eth_signTypedData_v3`, `eth_signTypedData_v4`, `eth_sendTransaction`
- Raw calldata hex
- A 32-byte `eth_sign` hash
- An EIP-7702 authorization list, or a transaction object with `authorizationList`

## Policy file

Plain text, `key = value`, `#` comments. Unknown keys are an error.

| Key | Meaning |
|---|---|
| `signer` | 0x address that is about to sign. Required. |
| `max_approve` | Finite allowance cap in raw units. Default `0`. Unlimited / max-integer amounts are always BLOCK. A zero `approve` is a revoke and is not flagged. |
| `max_permit_ttl_seconds` | Permit / Permit2 expiration farther than this from now is BLOCK. Default `86400`. |
| `allowed_spenders` | Optional, repeatable. When set, a spender not on the list is `on_unknown_spender`. When empty, every non-signer spender is unknown. |
| `allowed_delegates` | Optional, repeatable. An EIP-7702 delegate not on this list is BLOCK. |
| `known_recipients` | Optional, repeatable. Used for lookalike destination checks (E8). |
| `on_unknown_spender` | `REVIEW` (default) or `BLOCK`. |
| `on_unknown_selector` | `REVIEW` (default) or `BLOCK` for calldata this checker does not decode. |
| `now_unix` | Optional. Pins "now" for expiration checks. `--now` overrides it. |

## Rules

| ID | Rule | Verdict |
|---|---|---|
| E0 | Input is not a recognized signing request | BLOCK |
| E1 | EIP-2612 / Permit2 typed data with an unlimited or over-cap allowance | BLOCK / REVIEW |
| E2 | Permit expiration is zero, or farther than `max_permit_ttl_seconds` | REVIEW / BLOCK |
| E3 | Spender is unknown or not on `allowed_spenders` | `on_unknown_spender` |
| E4 | ERC-20 `approve` / `increaseAllowance` unlimited or over `max_approve` | BLOCK / REVIEW |
| E5 | `setApprovalForAll(operator, true)` | BLOCK |
| E6 | EIP-7702 authorization to a delegate not on `allowed_delegates` | BLOCK |
| E7 | `eth_sign` raw 32-byte hash signing | BLOCK |
| E8 | Destination is a lookalike of a `known_recipients` entry | BLOCK / REVIEW |
| E9 | Calldata selector or typed-data shape this checker does not decode | `on_unknown_selector` / REVIEW |

Decoded Permit2 shapes: `PermitSingle`, `PermitBatch`, `PermitTransferFrom`, `PermitBatchTransferFrom`, and the witness variants. DAI-style `Permit` with `allowed = true` is treated as an unlimited allowance.

## What is not checked

- Contract source or proxy implementation behind a spender or delegate.
- Multicall, `permit()` calldata, and selectors this checker does not decode.
- Whether a finite allowance is later increased.
- Chain-id replay across networks unless the typed-data domain is present.
- EIP-7702 initialization calldata installed by a delegate.
