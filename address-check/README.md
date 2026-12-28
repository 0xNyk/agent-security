# Lookalike address check

A local check that compares one Solana (base58) or EVM (0x hex) destination against known, allowlisted, or recent addresses and returns `ALLOW`, `REVIEW`, or `BLOCK`.

It flags address-poisoning and clipboard-hijack shapes: a destination that is **not** identical to a known address, yet shares a suspicious prefix and/or suffix. Strict allowlist mode is not required. The known set can be the addresses the operator recently paid.

```sh
scripts/check-address.sh --destination DEST --known KNOWN
scripts/check-address.sh --json --destination DEST --known-file recent.txt
```

Exit codes match `scripts/check-url.sh`: `0` ALLOW, `1` REVIEW, `2` BLOCK, `3` usage or internal error.

`ALLOW` means the destination is not a lookalike of the supplied known set. It does not prove the destination is trusted.

## Rules

| ID | Rule | Verdict |
|---|---|---|
| A1 | Destination matches a known address's prefix **and** suffix with a different middle | `on_lookalike` (default BLOCK) |
| A2 | Destination shares only the configured prefix with a known address | `on_partial` (default REVIEW) |
| A3 | Destination shares only the configured suffix with a known address | `on_partial` (default REVIEW) |

An exact match, including EVM checksum-case differences, is ALLOW. Mixed-chain pairs (one Solana, one EVM) are not compared.

Default `prefix_len` and `suffix_len` are 4. EVM lengths count characters after `0x`. Solana lengths count base58 characters.

The same comparison runs inside `check-solana-tx` as **P16** when `known_recipients` is set, and inside `check-evm-sign` as **E8** when `known_recipients` is set.

## What is not checked

- Whether a destination that is not a lookalike is the intended recipient.
- Homoglyphs outside the address alphabet.
- Poisoned addresses that do not resemble any address in the known set.
