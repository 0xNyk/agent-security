# Off-chain Solana message-sign check

A local check that reads one `signMessage` / Sign-In With Solana (SIWS) / blind message-sign request and returns `ALLOW`, `REVIEW`, or `BLOCK` against a policy file you own.

It is a deterministic rule check. It does not sign and it does not read a keypair. `ALLOW` means the rules below did not fire. It does not prove the message is safe.

```sh
scripts/check-solana-message.sh --policy solana-presign/message-policy.example --message-file siws.txt
scripts/check-solana-message.sh --json --policy my-policy.txt --message '...'
```

Exit codes match `scripts/check-url.sh`: `0` ALLOW, `1` REVIEW, `2` BLOCK, `3` usage or internal error.

The example policy uses the same synthetic signer as `policy.example` (32 bytes of `0x11`) and pins `expected_domain` to `example.com`.

## Policy file

| Key | Meaning |
|---|---|
| `signer` | Base58 address that is about to sign. Required. SIWS account must match. |
| `expected_domain` | Optional. SIWS domain and URI host must match. |
| `expected_nonce` | Optional. SIWS nonce must match this server challenge. |
| `max_siws_ttl_seconds` | SIWS expiration farther than this, or issued-at older than this, is REVIEW. Default `600`. An expiration in the past is BLOCK. |
| `max_message_bytes` | Messages larger than this are REVIEW. Default `4096`. |
| `on_unstructured` | `REVIEW` (default) or `BLOCK` for readable text that is not SIWS. |
| `now_unix` | Optional. Pins "now". `--now` overrides it. |

## Rules

| ID | Rule | Verdict |
|---|---|---|
| M0 | Message is too large to inspect | BLOCK |
| M1 | Blind / opaque binary, hex, or non-text payload | BLOCK / REVIEW |
| M2 | Readable text that is not a SIWS payload | `on_unstructured` |
| M3 | SIWS domain or URI host does not match `expected_domain` | BLOCK |
| M4 | SIWS nonce missing, or does not match `expected_nonce` | REVIEW / BLOCK |
| M5 | SIWS expiration in the past, unparseable, or outside the TTL window | BLOCK / REVIEW |
| M6 | SIWS account does not match `signer` | BLOCK |
| M7 | Payload decodes as a serialized Solana transaction disguised as a message | BLOCK |

Hex, base64, base58, and JSON byte-array wrappers are decoded before the rules run. A hardware-wallet `\xffsolana offchain` prefix is stripped when present.

## What is not checked

- Whether the SIWS statement text is socially engineered.
- Replay of a still-valid SIWS nonce after this check.
- Messages whose bytes are a transaction this decoder does not recognize.
