<p align="center">
  <img src="assets/brand/readme-banner-bg.png" alt="A diagnostic trace stopped at a repository boundary" width="100%">
</p>

# agent-security

Deterministic safety gates for repositories and machines touched by coding agents and automation.

`agent-security` checks code on both sides of the trust boundary: material entering your workspace and material leaving it for a public repository. It also trips on known prompt-injection shapes, classifies URLs before an agent fetches them, blocks common destructive `gh` commands until a human confirms the exact repository, and audits whether the active GitHub credential can still delete one.

Gates only see what passes through them. One control here looks at the machine instead: `runtime` audits what is already running, because an implant that arrives outside every gate is invisible to all of them.

Every result includes its limit. `CLEAN` means no known pattern matched. It does not mean safe.

[Quickstart](#sixty-second-start) · [Control map](#seven-controls-one-boundary) · [Limits](#read-the-boundary-before-the-verdict) · [Blueprints](docs/blueprints.md) · [Security](SECURITY.md)

## Sixty-second start

No package install, account, or network access is needed for the scanners. Clone the repository, then run the gate that matches the job:

```sh
git clone https://github.com/0xNyk/agent-security.git
cd agent-security

# Before publishing your own repository
scripts/scan-repo.sh --all

# Before installing or building someone else's template, plugin, or skill
scripts/vet-incoming.sh ../candidate

# Before an agent processes fetched or pasted content
scripts/scan-content.sh ../fetched-page.txt

# Before an agent fetches a URL — ALLOW (0), REVIEW (1), BLOCK (2)
scripts/check-url.sh 'https://cdn.example/dataset.zip'

# Anytime: what is already running, and has autostart changed?
scripts/runtime-audit.sh

# Daily: did a published supply-chain compromise land on this disk?
scripts/ioc-sweep.sh
```

The core scripts require Bash and Git. Python 3 handles invisible-Unicode checks, hook parsing, installer JSON edits, and the Solana pre-sign check.

## Twelve controls, one boundary

| Control | Run it when | Decision |
|---|---|---|
| [`check-url`](SKILL.md#check-url--safe-research--pre-fetch-egress-discipline) | An agent is about to fetch a URL, open a page, or download a file. | Returns `ALLOW`, `REVIEW`, or `BLOCK` from URL shape alone; the optional PreToolUse hook enforces it. |
| [`check-solana-tx`](SKILL.md#check-solana-tx--pre-sign-policy-check) | An agent is about to sign a serialized Solana transaction. | Returns `ALLOW`, `REVIEW`, or `BLOCK` from a policy file you own. Static mode is offline. Simulation dials only an RPC URL you pass. |
| [`check-evm-sign`](SKILL.md#check-evm-sign--evm-typed-data--calldata-pre-sign-check) | An agent is about to sign EVM typed data, calldata, an `eth_sign` hash, or an EIP-7702 authorization. | Returns `ALLOW`, `REVIEW`, or `BLOCK` from a policy file you own. Offline. |
| [`check-address`](SKILL.md#check-address--lookalike-recipient--address-poisoning-check) | A transfer destination was pasted, scanned, or copied from history. | Flags a Solana or EVM address that looks like a known/recent address but is not identical. |
| [`check-solana-message`](SKILL.md#check-solana-message--off-chain-message-sign-check) | An agent is about to `signMessage` or complete SIWS. | Flags opaque payloads, SIWS field mismatches, and transactions disguised as messages. |
| [`scan`](SKILL.md#scan--leak--dropper-gate) | You are about to publish or push a repository. | Blocks credential shapes, private context, invisible Unicode, and same-file decode-to-exec patterns. |
| [`vet`](SKILL.md#vet--vet-inbound-third-party-code-before-adoption) | You cloned code but have not installed or executed it. | Returns `ADOPT`, `REVIEW`, or `REJECT`; never runs the candidate. |
| [`scan-content`](SKILL.md#scan-content--untrusted-content-tripwire-known-patterns-only) | An agent is about to read fetched, pasted, tool, or MCP output. | Flags known instruction-override, exfiltration, credential-solicitation, and covert-action shapes. |
| [`guard`](SKILL.md#guard-install--repository-lifecycle-guard) | An agent or automation can call GitHub CLI. | Stops destructive repository operations until repo-specific confirmation is present. |
| [`harden`](SKILL.md#harden--audit-the-real-destructive-capability-surface) | You need to know what the active GitHub credential and policy can destroy. | Reports `OK`, `HIGH`, or `UNKNOWN` without changing GitHub. |
| [`runtime`](SKILL.md#runtime--audit-what-is-already-running) | You want to know what is already running on the machine, not just what passed a gate. | Flags command-line implant shapes and autostart drift; `BLIND` when a check could not run. |
| [`ioc`](SKILL.md#ioc--sweep-what-is-installed-on-disk) | A supply-chain compromise was published and you want to know whether its known artefacts are on this disk. | Matches a list of published indicators on disk: compromised npm / PyPI / crates.io releases, worm loaders, hijacked Actions used by tag, injected agent configs. |

```mermaid
flowchart LR
    inbound[Untrusted code] --> vet[vet]
    vet --> workspace[Working repository]
    workspace --> egress[check-url]
    egress --> web[(Web)]
    web --> content[Fetched content]
    content --> tripwire[scan-content]
    tripwire --> workspace
    workspace --> scan[scan]
    scan --> outbound[Public boundary]
    agent[Agent with gh] --> guard[guard]
    guard --> github[GitHub]
    harden[harden] -. audits capability .-> github
    host[(This machine)] --> runtime[runtime]
    runtime -. sees what no gate does .-> host
    disk[(This disk)] --> ioc[ioc]
    ioc -. matches published indicators .-> disk
    soltx[Solana transaction] --> presign[check-solana-tx]
    evm[EVM signing request] --> evmcheck[check-evm-sign]
    dest[Transfer destination] --> addr[check-address]
    msg[Solana off-chain message] --> msgcheck[check-solana-message]
```

## Protect destructive GitHub operations

Install the local CLI brake, add the optional Claude Code hook, then inspect the result:

```sh
scripts/repo-guard-install.sh --with-hook --setup-path
scripts/repo-guard-install.sh --status
scripts/harden-check.sh --offline
```

Run `scripts/harden-check.sh` without `--offline` for best-effort organization-policy and branch-protection checks. The command is read-only.

The guard is deliberately repo-specific. Rename, transfer, delete, archive, and visibility changes remain blocked until the operator supplies the confirmation described in [destructive-operations prevention](references/destructive-ops-prevention.md).

## Gate what an agent fetches

`check-url.sh` classifies a URL from its shape alone, with no network call. The optional installer wires it as a PreToolUse hook so the decision runs *before* a fetch tool or a `curl`/`wget` shell command executes:

```sh
scripts/research-egress-install.sh
scripts/research-egress-install.sh --status
```

`BLOCK` is always denied — executables, archives, `file:`/`javascript:`/`data:` schemes, credentials in the URL, loopback hosts. `REVIEW` is denied unless the operator sets `RESEARCH_URL_OK` to the exact URL, which covers PDFs, plain HTTP, IP literals, punycode hosts, shorteners, and file lockers. Restart agent sessions after installing.

The hook is the mechanical half. The behavioural half — prefer primary sources, cap fetches per question, do not spray-click search results — is a discipline described in [safe research](references/safe-research.md), and no hook enforces it.

## Check a Solana transaction before it is signed

`scripts/check-solana-tx.sh` reads one serialized transaction (legacy or v0, base64) and a policy file you own. It returns `ALLOW`, `REVIEW`, or `BLOCK` with the same exit codes as `check-url.sh`. Copy `solana-presign/policy.example`, set `signer` to the wallet that is about to sign, and keep `simulation = off` unless you also pass an RPC URL:

```sh
scripts/check-solana-tx.sh --policy my-policy.txt --tx-file unsigned.b64
scripts/check-solana-tx.sh --json --policy my-policy.txt --tx 'BASE64...'
```

Static mode makes no network call. It allowlists programs, blocks a system assign of the signer and a token authority change away from the signer, and raises delegate approvals, third-party rent closes, durable-nonce advances, unknown programs, and over-cap outflows. The lamport total is a lower bound: explicit debits only, no fee, no inner instructions. Simulation runs only when the policy sets `simulation` to `optional` or `required` and an RPC URL is supplied with `--rpc`, `SOLANA_RPC_URL`, or the policy's `rpc_url`. Nothing in this repository is an endpoint. `required` stays at least REVIEW when that call cannot be made. `ALLOW` means the configured rules did not fire.

The policy format, the rule list, and the limits are in [solana-presign/README.md](solana-presign/README.md). When `known_recipients` is set, rule **P16** also flags lookalike destinations even if `allowed_recipients` is unset.

## Check an EVM signing request before it is signed

`scripts/check-evm-sign.sh` reads typed data, calldata, an `eth_sign` hash, or an EIP-7702 authorization list and a policy file you own. It returns `ALLOW`, `REVIEW`, or `BLOCK` with the same exit codes as `check-url.sh`. Copy `evm-presign/policy.example` and set `signer` to the wallet that is about to sign:

```sh
scripts/check-evm-sign.sh --policy my-evm-policy.txt --input-file request.json
scripts/check-evm-sign.sh --json --policy my-evm-policy.txt --input '0x095ea7b3...'
```

The checker flags unlimited EIP-2612 / Permit2 allowances, far-future permit expirations, unknown spenders, unlimited `approve` / `increaseAllowance`, `setApprovalForAll(..., true)`, untrusted EIP-7702 delegates, and `eth_sign` blind hashes. It is offline and reads no key. The rule list is in [evm-presign/README.md](evm-presign/README.md).

## Check a destination for address poisoning

`scripts/check-address.sh` compares one Solana or EVM destination against known, allowlisted, or recent addresses. A destination that is not identical to a known address but shares a suspicious prefix and/or suffix is a lookalike. Strict allowlist mode is not required.

```sh
scripts/check-address.sh --destination DEST --known KNOWN
scripts/check-address.sh --json --destination DEST --known-file recent.txt
```

See [address-check/README.md](address-check/README.md).

## Check an off-chain Solana message before it is signed

`scripts/check-solana-message.sh` reads one `signMessage` / SIWS payload and a policy file. It flags opaque binary or hex payloads, SIWS domain / nonce / expiration / account mismatches, and serialized transactions disguised as messages.

```sh
scripts/check-solana-message.sh --policy my-message-policy.txt --message-file siws.txt
```

See [solana-presign/MESSAGE.md](solana-presign/MESSAGE.md).

## Watch the machine, not just the gates

Every control above sits on a path: content entering a repository, content entering an agent's context, a command about to run. A control on a path cannot see anything that does not take the path. `runtime-audit.sh` looks at the host itself — inline-eval processes, dropper markers in command lines, orphaned interpreters, and autostart drift against a recorded baseline.

```sh
scripts/runtime-audit.sh                  # audit now
scripts/runtime-audit-install.sh          # run it hourly, unattended
scripts/runtime-audit-install.sh --status # exits 1 when not armed
```

Schedule it. A manual audit only reports what was running at the moment someone decided to look, and deciding to look is exactly the step that fails. Findings append to `~/.local/state/agent-security/runtime-audit.log`.

`runtime` sees processes. `ioc-sweep.sh` sees what is installed and dormant: a compromised release in a lockfile or package cache, a worm loader in `.claude/` or `.vscode/`, a GitHub Action used by a tag that was repointed, a `SessionStart` hook committed into a repository's agent config, or drift in your own home agent configs. The indicators are a plain text file, one line each, so a newly published campaign is a one-line append.

```sh
scripts/ioc-sweep.sh                  # exit 0 clean, 1 findings, 2 BLIND
scripts/ioc-sweep.sh --accept-config  # after you deliberately change a home agent config
scripts/ioc-advisories.sh             # new GitHub malware advisories as lines to review, never auto-appended
```

## Read the boundary before the verdict

These tools are Tier 1 tripwires: early, deterministic, and explainable. They do not replace code review, least privilege, provenance checks, or server-side policy.

- `scan` and `vet` match patterns within one file. They cannot follow a payload decoded in one file and executed in another. Use CodeQL or another taint-analysis tool for that path.
- Secret matches are shapes, not provider-verified credentials.
- `scan-content` is easy to evade with new wording, encoding, translation, or instructions split across lines. Treat fetched content as data and restrict agent capabilities.
- The `gh` guard is a local brake. An unguarded binary or direct API client can bypass it. Token permissions and organization policy are the durable controls.
- `harden` returns `UNKNOWN` when capability cannot be inspected. Unknown is not clear.
- `check-url` reads URL strings, not reputation. A compromised well-known domain still returns `ALLOW`, and the hook only covers the tools its matcher names.
- `runtime` reads command lines, not memory. An implant that execs from a file, rewrites its `argv`, or sleeps between beacons does not appear. Scheduling changes how often it looks, never how deeply.
- `ioc` matches names, paths, versions, and shapes from public reporting. A renamed payload or a compromise published after the indicator list was last updated walks past it. It reports every Action you use by tag so you can pin them, because only a full-SHA pin protects you from the next tag repoint.
- `check-solana-tx` sees the instructions it knows how to decode, plus balance deltas when you opt into simulation. It does not see every account the signer controls, Token-2022 extensions, or the state the transaction will land in. `ALLOW` is not a proof the transaction is safe.
- `check-evm-sign` decodes a fixed set of drain-shaped selectors and permit types. An unknown selector is REVIEW, not a proof the call is harmless. It does not read contract source.
- `check-address` only compares against the known set you supply. A poisoned address that resembles none of those entries is not flagged.
- `check-solana-message` does not judge whether SIWS statement text is socially engineered. A well-formed SIWS payload can still be a lure.

The [coverage matrix and bypass table](references/coverage-and-limits.md) state what each detector sees, misses, and delegates to a stronger control.

## Configuration

Private names and paths belong in a local marker file that never enters the repository. Installation, marker setup, command options, and removal steps are documented in [references/install.md](references/install.md).

The project does not collect telemetry or send scanned content anywhere. URL-based inbound vetting performs a shallow clone into a temporary directory; local vetting and repository scans are network-free.

## Verify the project

The fixture suites create dangerous-looking examples only inside temporary repositories. They do not execute payloads or call external services.

```sh
bash tests/run-all.sh

shellcheck -S warning scripts/*.sh scripts/repo-guard/*.sh scripts/research-egress/*.sh scripts/tx-guard/*.sh tests/*.sh
gitleaks git --no-banner --redact .
```

`run-all.sh` discovers every `tests/test-*.sh` rather than reading a list, so a suite cannot be added and then silently left out of the run. CI runs the same command.

Detector changes need a positive fixture, a neighboring clean fixture, and a written limit. Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing one. Send exploitable bypasses through the private route in [SECURITY.md](SECURITY.md); use [SUPPORT.md](SUPPORT.md) for ordinary questions.

## Status and license

Experimental, maintained as capacity permits, and released under the [MIT License](LICENSE). The current release line is `0.3.x`. Release checks live in [RELEASE.md](RELEASE.md); engineering decisions and visual provenance live in the [field notes](docs/field-notes.md) and [brand guide](docs/brand.md).

## Built by Builderz

[Builderz](https://builderz.dev) is a Solana and AI engineering studio. Related public software lives under [builderz-labs](https://github.com/builderz-labs). This repository is published and maintained by [Nyk](https://github.com/0xNyk).

---

## From this repo to a working agent OS

Quiet commercial paths from [nyk.dev](https://www.nyk.dev) — same operator, fixed scope:

- Free checklist: https://www.nyk.dev/resources/agent-os-checklist?utm_source=github&utm_medium=readme&utm_campaign=oss_proof&utm_content=agent-security
- Self-serve Production Agent OS Kit (€149 founding): https://www.nyk.dev/go/agent-os-kit?utm_source=github&utm_medium=readme&utm_campaign=oss_proof&utm_content=agent-security
- Hands-on packages: https://www.nyk.dev/consulting?utm_source=github&utm_medium=readme&utm_campaign=oss_proof&utm_content=agent-security#agent-os
