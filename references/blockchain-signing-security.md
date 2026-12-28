# Blockchain & Solana Agent Signing Security

AI agents with shell access, wallet MCP servers, or access to plain-text keypairs face a distinct class of **irreversible financial attacks**. A single poisoned prompt, malicious skill, or blind signature can drain a wallet in one slot or one block — with no chargeback and no undo.

## High-Impact 2025–2026 Attack Patterns

1. **Durable-nonce delayed drains (Solana):** Signing an `AdvanceNonceAccount` transaction creates a signature that never expires and can be submitted weeks later when funds arrive (e.g., Drift Protocol, Apr 2026). Use `on_durable_nonce = BLOCK` in `solana-presign` unless durable nonces are explicitly required.
2. **Hidden Stake authority takeovers (Solana):** `StakeInstruction::Authorize` / `AuthorizeChecked` buried inside a routine-looking unstake or batch transaction silently reassigns staker or withdrawer authority with **zero visible SOL balance change at signing time** (e.g., SwissBorg/Kiln Sep 2025; Step Finance Jan 2026). Blocked by `solana-presign` rule **P11**.
3. **Token-2022 extension traps (Solana):** `PermanentDelegate` grants permanent unilateral transfer/burn authority over holder accounts; `TransferHook` routes every transfer through attacker-controlled logic; `TransferFeeConfig` can impose punitive fees. Blocked/flagged by **P13**.
4. **Priority-fee & MEV tip drains (Solana):** Setting an extreme `ComputeBudget::SetComputeUnitPrice` drains SOL as fees while showing zero explicit System `Transfer` outflow; fake Jito tip prompts siphon SOL to tip accounts. Blocked by **P14**.
5. **Program upgrade authority takeovers (Solana):** `BPFLoaderUpgradeable` `Upgrade`, `SetAuthority`, and `Close` can hijack or brick deployed programs. Blocked by **P12** and `tx-guard` Tier 2.
6. **Blind signing & unlimited approvals (EVM & MCP wallets):** Prompt-injected tool calls coercing `eth_sign`, `eth_signTypedData_v4` (Permit / Permit2 `uint256.max`), `setApprovalForAll`, or EIP-7702 delegations drain wallets without touching private keys. Inspect those requests with `scripts/check-evm-sign.sh` before signing.
7. **Address poisoning & clipboard hijack:** A destination that matches a known address's leading and trailing characters, with a different middle, is a lookalike. Check with `scripts/check-address.sh` even when a strict allowlist is not enabled.
8. **Off-chain Solana message signing:** `signMessage` / SIWS can hide a serialized transaction, an opaque blob, or a SIWS payload whose domain, nonce, or expiration does not match the relying party. Inspect with `scripts/check-solana-message.sh`.
9. **Supply-chain keypair stealers:** Malicious agent skills, npm packages, and wallet MCP servers reading `~/.config/solana/id.json`, `SOLANA_KEYPAIR_PATH`, or `ANCHOR_WALLET`.

## Layered Defense in `agent-security`

| Layer | Tool | What it blocks / catches |
|---|---|---|
| **1. Pre-sign transaction policy** | `scripts/check-solana-tx.sh` | Deterministic offline + optional-simulation check (**P1–P16**): program allowlist, `Assign`, `SetAuthority`, `Approve`, `CloseAccount`, `AdvanceNonceAccount`, `AuthorizeNonceAccount`, `Stake::Authorize/Withdraw`, `BPFLoaderUpgradeable`, Token-2022 extensions, `ComputeBudget` priority fee & Jito tip caps, recipient allowlist, lookalike destinations, SOL/token outflow caps. |
| **1b. EVM pre-sign decoder** | `scripts/check-evm-sign.sh` | Offline inspection of EIP-2612 / Permit2 typed data, `approve` / `increaseAllowance`, `setApprovalForAll`, EIP-7702 authorizations, and `eth_sign` hashes (**E0–E9**). |
| **1c. Lookalike destination check** | `scripts/check-address.sh` | Prefix/suffix lookalike detection for Solana and EVM recipients against a known/recent set (**A1–A3**). |
| **1d. Off-chain Solana message check** | `scripts/check-solana-message.sh` | SIWS field checks plus opaque-payload and transaction-disguised-as-message detection (**M0–M7**). |
| **2. Mechanical CLI & hook brake** | `scripts/tx-guard-install.sh` | PATH shims + Claude/agent `PreToolUse` hook hard-blocking `solana`, `spl-token`, `anchor`, `cast`, `forge` signing/transfer/deploy/authority ops, raw `curl` JSON-RPC `sendTransaction`/`eth_sign`, and direct keypair file reads. Tier-1 ops require exact `TX_SIGN_OK=<op>`; Tier-2 irreversible ops require both `TX_SIGN_OK=<op>` and a single-use token in `CONFIRM-SIGN`. |
| **3. Ingress & supply-chain tripwires** | `scripts/scan-content.sh` & `scripts/vet-incoming.sh` | `WALLET_COERCE` (CRITICAL) catches prompt-injected blind-sign/drain/keypair-theft directives; `vet-incoming` section 6d flags incoming skills/MCP servers reading Solana keypair paths or exposing raw `export_private_key`/`eth_sign`/`signAllTransactions`. |

## Architectural Rule (True Prevention)

Local hooks and policy checkers are **defense-in-depth**, not a substitute for **capability separation**:
- Never keep mainnet production keypairs in plain text on an agent's host filesystem (`~/.config/solana/id.json`).
- Prefer **propose-only** agent workflows paired with hardware signers, **Squads** multisig, or enclave/MPC policy engines (Turnkey, Privy, Fireblocks) where the agent cannot extract raw key material.
- Always cap per-transaction outflows and allowlist programs/recipients for any hot operational wallet.
