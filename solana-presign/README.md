# Solana pre-sign check

A local check that reads one serialized Solana transaction before it is signed and returns `ALLOW`, `REVIEW`, or `BLOCK` against a policy file you own.

It is a deterministic rule check. It does not call a language model, it does not sign, and it does not read a keypair. `ALLOW` means the rules below did not fire. It does not prove the transaction is safe. Every result lists what was not checked.

```sh
scripts/check-solana-tx.sh --policy solana-presign/policy.example --tx-file unsigned.b64
scripts/check-solana-tx.sh --json --policy my-policy.txt --tx 'BASE64...'
```

Exit codes match `scripts/check-url.sh`: `0` ALLOW, `1` REVIEW, `2` BLOCK, `3` usage or internal error. `--quiet` prints the verdict word. `--json` prints one JSON object.

The example policy uses a synthetic signer (32 bytes of `0x11`) and `simulation = off`. Copy it and set `signer` to the wallet that is about to sign before you use it on a real transaction.

## Policy file

Plain text, `key = value`, `#` comments. Unknown keys are an error, so a typo does not silently disable a rule.

| Key | Meaning |
|---|---|
| `signer` | Base58 address whose outflows are measured. Required. It must be a required signer on the transaction, or the verdict is at least REVIEW. |
| `allowed_programs` | One program id per line. Repeat the key. A program not on the list is REVIEW or BLOCK per `on_unknown`. |
| `max_outflow_lamports` | Per-transaction cap on SOL leaving `signer`, in lamports. Required. Over the cap is BLOCK. |
| `max_outflow_tokens` | Optional. One mint, then a raw amount, repeatable. The example policy leaves this unset. |
| `on_unknown` | `REVIEW` (default) or `BLOCK`. |
| `simulation` | `off`, `optional` (default if the key is omitted), or `required`. |
| `rpc_url` | Optional. Used only when simulation is not `off`. Prefer `--rpc` or `SOLANA_RPC_URL` so the URL stays out of the policy file you might commit. |
| `max_approve_raw` | Optional. A token `Approve` above this raw amount is REVIEW. Default `0` means any positive amount. `u64::MAX` is always REVIEW. An amount of 0 clears a delegate and is not flagged. |
| `on_durable_nonce` | Optional. `REVIEW` (default) or `BLOCK` for `AdvanceNonceAccount` (`P6`). Set `BLOCK` if the wallet never uses durable nonces. |
| `max_priority_fee_lamports` | Optional. Caps estimated `ComputeBudget` priority fee (`SetComputeUnitLimit` × `SetComputeUnitPrice`). Over cap is `BLOCK` (`P14`). Even when unset, priority fees count toward `max_outflow_lamports`. |
| `max_jito_tip_lamports` | Optional. Caps SOL transfers from `signer` to the 8 canonical Jito MEV tip accounts. Over cap is `BLOCK` (`P14`). |
| `allowed_recipients` | Optional, repeatable. One base58 destination per line. When set, any System `Transfer` from `signer` to an unlisted destination is `BLOCK` (`P15`). |
| `known_recipients` | Optional, repeatable. One base58 destination per line. When set, a transfer destination that is not identical to a known address but shares a prefix and/or suffix is `P16`. This runs even when `allowed_recipients` is unset. |
| `lookalike_prefix_len` | Optional. Base58 prefix length for `P16`. Default `4`. |
| `lookalike_suffix_len` | Optional. Base58 suffix length for `P16`. Default `4`. |

RPC URL precedence, and only when simulation is `optional` or `required`: `--rpc`, then `SOLANA_RPC_URL`, then `rpc_url`. `simulation = off` does not read or dial any of them. There is no built-in endpoint. Requests go directly to the URL you pass; proxy environment variables are not used.

`simulation = required` never returns ALLOW when the URL is missing, the RPC cannot be reached, or the simulation returns an error (including a transaction error). `optional` falls back to the static result and records `simulation unavailable`.

## Rules

| ID | Rule | Verdict |
|---|---|---|
| P1 | Program not on `allowed_programs`, or a program index that could not be resolved | `on_unknown` |
| P2 | System `Assign` or `AssignWithSeed` of the signer to a program other than the System program | BLOCK |
| P3 | Token `SetAuthority` whose current authority is the signer and whose new authority is anyone else, including cleared | BLOCK |
| P4 | Token `Approve` / `ApproveChecked` by the signer above `max_approve_raw`, or for `u64::MAX` | REVIEW |
| P5 | Token `CloseAccount` whose rent destination is not the signer | REVIEW |
| P6 | System `AdvanceNonceAccount` (a signature can be held and submitted later) | REVIEW |
| P7 | Lamports or a capped mint leaving the signer over the per-transaction cap | BLOCK |
| P8 | Transaction bytes are not decodable | BLOCK |
| P9 | Simulation is `required` but unavailable | REVIEW |
| P10 | System `AuthorizeNonceAccount` moving nonce authority away from `signer` | BLOCK |
| P11 | Stake `Authorize`/`AuthorizeChecked`/`AuthorizeWithSeed` moving authority away from `signer` (BLOCK); `Withdraw` to non-signer or `SetLockup*` (REVIEW) | BLOCK / REVIEW |
| P12 | BPF Upgradeable Loader `Upgrade`, `SetAuthority`, `SetAuthorityChecked`, or `Close` | BLOCK |
| P13 | Token-2022 `InitializePermanentDelegate` or `TransferHookExtension` (BLOCK); `InitializeMintCloseAuthority`, `TransferFeeExtension`, `ConfidentialTransferExtension`, `CpiGuardExtension` (REVIEW) | BLOCK / REVIEW |
| P14 | `ComputeBudget` priority fee exceeds `max_priority_fee_lamports` (or `max_outflow_lamports`), or Jito tip exceeds `max_jito_tip_lamports` | BLOCK |
| P15 | System `Transfer` destination is not on `allowed_recipients` (when configured) | BLOCK |
| P16 | System `Transfer` destination is a lookalike of a `known_recipients` entry (prefix and suffix match, middle differs: BLOCK; prefix-only or suffix-only: REVIEW) | BLOCK / REVIEW |
| ALT | A v0 transaction names address lookup tables that were not resolved | REVIEW |
| IX | A System or Token instruction is not a layout this checker recognizes | REVIEW |
| T1 | A token cap could not be applied (mint missing on a plain `Transfer`, or a simulated token balance had no owner) | REVIEW |
| SIGNER | `signer` is not a required signer of this transaction | REVIEW |

P3 and P1 also apply to inner instructions when a simulation returns them. P7 uses balance deltas in that case, so an outflow that exists only inside a CPI is visible. Static mode sums explicit debits only and says so.

Static lamports counted toward the cap: System `Transfer`, `TransferWithSeed`, `WithdrawNonceAccount` when the nonce account is the signer address, `CreateAccount`, and `CreateAccountWithSeed`. The fee is not included. Token amounts counted: `Transfer` and `TransferChecked` whose authority is the signer. A plain `Transfer` has no mint, so a configured per-mint cap cannot be applied and the verdict is at least REVIEW.

## What is not checked

- Inner instructions, unless simulation ran and the RPC returned them.
- Lookup-table accounts, unless simulation ran and the RPC returned `loadedAddresses` or the table account itself.
- The transaction fee, in static mode. Simulated lamport outflow includes the fee, so a cap below the fee blocks every simulated transaction.
- Token-2022 extensions. Those instructions are REVIEW (`IX`), not decoded.
- How long a durable nonce remains valid.
- Program upgrade authority. An allowlisted program is trusted for any instruction this checker does not decode. System and Token base instructions are the ones it decodes.
- Accounts the signer controls other than this address and token accounts whose owner field is the signer. A nonce account or a PDA is outside the cap.
- Whether the simulation matches the state the transaction will land in. `replaceRecentBlockhash` and `sigVerify: false` are set so an unsigned transaction can be simulated. A failed simulation is not treated as a successful outflow.
- Multisig members beyond the authority account named on the instruction.
- Lookalike destinations, unless `known_recipients` is set. Off-chain `signMessage` / SIWS payloads are a separate check: [MESSAGE.md](MESSAGE.md).

## Simulation request

When it runs, the checker calls `simulateTransaction` on the URL you supplied with `encoding: base64`, `sigVerify: false`, `replaceRecentBlockhash: true`, and `innerInstructions: true`. It asks for compiled inner instructions (`innerInstructionsEncoding: json`) and retries once without that field if the node rejects it. If the result has no `loadedAddresses` and the transaction has lookup tables, it calls `getAccountInfo` on those table accounts. The URL is not printed.
