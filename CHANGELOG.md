# Changelog

All notable changes to this project are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## Unreleased

- **evm-presign: typed-data and calldata signing decoder.** `scripts/check-evm-sign.sh` inspects EIP-2612 / Permit2 typed data, ERC-20 `approve` / `increaseAllowance`, `setApprovalForAll`, EIP-7702 authorization lists, and `eth_sign` raw hashes. Unlimited allowances, far-future expirations, unknown spenders, collection-wide NFT approvals, untrusted 7702 delegates, and blind hash signing are flagged. Exit codes match `check-url.sh`.
- **address-check: lookalike recipient / address-poisoning.** `scripts/check-address.sh` compares a Solana base58 or EVM 0x destination against known, allowlisted, or recent addresses and flags a non-identical destination that shares a suspicious prefix and/or suffix. The same comparison runs as solana-presign **P16** and evm-presign **E8** when `known_recipients` is set, including when a strict allowlist is not enabled.
- **solana message-sign: off-chain inspection.** `scripts/check-solana-message.sh` inspects `signMessage` / SIWS / blind message-sign requests: opaque binary or hex payloads, SIWS domain / nonce / expiration / account mismatches, and serialized transactions disguised as off-chain messages.

## 0.6.0 — 2026-12-23

- **scan-repo: files that package.json refers to.** A December 2026 PolinRider wave
  changes `"dev": "next dev"` to `"node init && next dev"` and puts the payload in `init`,
  which is neither a config file nor an install hook, so `vet-incoming` answered ADOPT.
  `scan-repo` now resolves every word in a `package.json` that names a tracked file, with
  or without an extension, and reports obfuscator scaffolding in it as `WORM`. The checks
  do not rely on `_0x` names, which that wave drops. The new campaign-tag shape and the
  reported `~/.node_modules/.npm-ws.js` path are covered too.
- **A scan that stops early is no longer a clean scan.** One byte that is not valid UTF-8,
  or a `|` in a path, stopped `scan-repo` before its summary, and `vet-incoming` read the
  missing count as zero and answered ADOPT. A file listed in the target's own
  `.gitignore` was not scanned at all. The scanner now works on bytes, paths are
  never part of a `sed` program, and `vet-incoming` scans ignored files and rejects when
  the engine has no summary.
- **scan-repo: faster with `--allow`.** All patterns share one `grep`, and checks without a
  match start none. Before, every check on every file started one process per pattern.
- **ioc: YAML list items at their parent's indent.** YAML allows `- key:` items at the
  same indent as the key that owns the list, and some agents save their config that way.
  The config-diff parser closed the parent at that indent, so a config rewritten from
  indented items to flush items read as every hook and fallback in the list being
  removed. List items now stay under their parent, and the two styles give the same
  snapshot.
- **scan-repo: literal local imports are not exec sinks.** `await import("./x.js")`,
  `import("node:fs")`, a package name such as `import("pg")` in code or a JSDoc type,
  and Python's `from mod import (` list counted as dynamic-execution
  sinks, so any module that also called `fetch` was reported as a dropper. So did
  Playwright's `page.$$eval(`. Those shapes are not sinks any more; a computed or remote
  `import()` still counts.

## 0.5.0 — 2026-12-19

- **solana-presign: P10–P15 and P6 hardening.** BLOCK on `System::AuthorizeNonceAccount` moving nonce authority away from the signer (P10); Stake `Authorize*` takeovers BLOCK, `Withdraw` to a non-signer and `SetLockup*` REVIEW (P11); BPF Upgradeable Loader `Upgrade`, `SetAuthority*` and `Close` BLOCK (P12); Token-2022 `InitializePermanentDelegate` and `TransferHook` BLOCK, mint-close authority, transfer-fee, confidential-transfer and CPI-guard REVIEW (P13); priority-fee and Jito tip drain caps via `max_priority_fee_lamports` / `max_jito_tip_lamports` (P14); optional `allowed_recipients` allowlist (P15); configurable `on_durable_nonce = BLOCK` (P6).
- **tx-guard: active hard block for signing.** `scripts/tx-guard-install.sh` installs PATH shims (`scripts/tx-guard/tx-shim.sh`) for `solana`, `spl-token`, `anchor`, `cast` and `forge`, plus an optional fail-closed Claude Code `PreToolUse` hook (`scripts/tx-guard/pretool-hook.sh`) that blocks absolute-path CLIs, compound pipelines, raw JSON-RPC `sendTransaction` / `eth_sendRawTransaction` / `eth_sign` / `eth_signTypedData_v4`, and keypair reads. Tier-1 `TX_SIGN_OK=<op>` for normal value-moving ops; Tier-2 single-use `CONFIRM-SIGN` for irreversible authority, upgrade and keypair ops.
- **scan-content: `WALLET_COERCE` (CRITICAL).** Negation-aware detection of content that coerces an agent into signing, exporting keys or draining wallets.
- **vet-incoming: section 6d.** Wallet and keypair access checks for incoming repos and skills.
- **docs:** `references/blockchain-signing-security.md` threat reference (2025–2026 incidents).
- **review hardening (PR #7):** tx-guard inspects `$(...)`, backticks, process substitution and `eval`, blocks piping text into a bare shell, blocks any non-CLI command that references a keypair file or variable (Python, `dd`, etc.), and scans every positional pair when an unknown flag precedes the subcommand (`spl-token --program-id X transfer`, `forge --fork-url X script --broadcast`). Tier-2 tokens are consumed under a lock and fail closed; the hook hands off a 120 s single-use token so hook + shim approve one execution once. The installer refuses to replace existing binaries and uninstall removes only its own links. solana-presign decodes Stake/BPF/System in parsed inner instructions, flags `MoveStake`/`MoveLamports` (REVIEW), applies `allowed_recipients` to `CreateAccount*`, and charges priority fees only when the policy signer is the fee payer.
- **tests:** `tests/test-tx-guard.sh` (55 assertions) and `tests/solana_presign_unit.py`.

## 0.4.0 — 2026-12-19

- **scan-content: fewer false positives, new 2026 classes.** Word-bounded, negation-aware EXFIL; GitHub @+ZWSP mention exempt; Unicode Tag smuggling with decoded preview; new MCP_POISON, HIDDEN_COMMENT and OBFUSCATED_PAYLOAD classes.
- **vet-incoming: rule files, MCP configs, setup.py.** Scans `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, Copilot instructions and `.claude/settings*.json`; flags committed `.mcp.json` and `setup.py` install hooks; accepts a positional git URL; shows engine finding detail.
- **ci:** cancel superseded pull-request runs (#4).

### Earlier unreleased work (now in 0.4.0)

- **solana: a pre-sign check for one serialized transaction.** `scripts/check-solana-tx.sh` reads a base64 legacy or v0 transaction and a policy file and returns `ALLOW`, `REVIEW`, or `BLOCK` with the same exit codes as `check-url.sh`. Static mode is offline: program allowlist, system assign of the signer, token set-authority, approve, close-account, durable nonce, explicit lamport and token outflows, and undecodable bytes. Simulation is off unless the policy asks and the operator passes `--rpc` or `SOLANA_RPC_URL`; the tree ships no endpoint. A required simulation that cannot be run is REVIEW, never ALLOW. Every result lists what was not checked. `ALLOW` means those rules did not fire.
- **ioc: drift you can review, and skills as an install surface.** A drifted home agent
  config now comes with `config-diff:` notes that list the keys that changed, taken from a
  structural snapshot kept beside the baseline. Until now the baseline was a hash, so a
  drift notice could only be accepted on trust. Values are an allowlist, not a denylist:
  a first version withheld values under credential-looking keys, and review showed
  secrets in MCP `args`, in a hook command's `Bearer` header and in URL query strings
  passing straight through. Now only settings such as model, approval policy, sandbox
  mode, type, matcher and trust level are shown in clear, a command shows its program, a
  URL its scheme and host, and every other value, list elements included, is a fingerprint
  keyed with a per-machine random salt. A second review pass closed the rest: key and
  section names are printed only when they are plain, non-token-shaped names; safe keys
  never apply inside `env` or `headers`; a token-shaped value under a safe key is
  fingerprinted; YAML list items and multi-line TOML array elements are values, never
  keys; an empty salt yields `<fp:?>` instead of a guessable hash; and a snapshot without
  the current format line is discarded unread. A fixture replays every leak the reviews
  found and asserts none of the planted markers reaches stdout, notes, the log or a
  snapshot. The sweep writes its state with `umask 077` and tightens files an earlier
  version left readable. The
  baseline also records the skill names in every agent skill directory, and a new one is
  `AGENT-SKILL-NEW`, because tool installers now drop their own skills into
  `~/.agents/skills`, where several coding agents load instructions. Upgrading records the
  skill baseline silently on the first run; config snapshots start at the next
  `--accept-config`, never from an unreviewed state.
- **runtime: stdin stagers, hidden-path stagers, LaunchAgent payloads.** A script fed on
  stdin (`node -`) counts as inline eval; a long-lived orphaned interpreter running a
  script from a dot-directory, tmp or cache path is reported (`[2b]`), with known tool
  homes and launchd jobs (binary plists included) excluded; and the drift baseline covers
  the scripts a LaunchAgent launches, so a changed payload drifts even when its plist does
  not. Binaries such as `/bin/bash` are not hashed, since every update would drift them.
  These are the shapes a 2026 fake-interview implant used, and the earlier checks saw
  neither.
- **`ioc-advisories.sh`: the list no longer has to wait for a hand edit.** It reads
  GitHub's malware advisories for npm, PyPI and crates.io published since the newest
  dated section of `ioc-indicators.txt` (or `--since`), and prints candidate lines: a
  `>= 0` range becomes a whole-package line, `= x.y.z` ranges become exact-version lines
  with the advisory id on a comment above (the third column of a version line is the
  version, so a note there would stop it matching), and anything else is a comment to
  review. Already-listed packages are skipped, with PyPI names compared the PEP 503 way.
  It never writes the list. Advisory text is third-party input, so only the name, version
  and id are used, and each must match a strict ASCII character set in full: a newline,
  tab or pattern character is rejected and counted, legal dots and pluses are escaped by
  the sweep, and the prose never reaches the output. An empty or non-list response is
  BLIND rather than "nothing new". `gh api` pages through everything when gh is installed, curl reads
  one page otherwise, and a failed or malformed response is BLIND (exit 2). The first live
  run added 24 lines for 30–31 October, including one more package from the fake-interview
  Tailwind set and a `wrangler-deploy` lookalike.
- **The lookalike-package pattern escapes each name.** Names were joined into one regular
  expression unescaped, so the dots in a name like `dots.in.name` matched any character
  and could fire on an unrelated package. The new suite's round trip through the sweep
  caught it.

## 0.3.0 — 2026-10-30

- **No more `| grep -q` under `pipefail`, in detectors or tests.** Every script and test
  runs with `pipefail`, and 43 places piped `echo` / `printf` into `grep -q`. `grep -q` exits
  on its first match; when the producer still had bytes to write it died of `SIGPIPE`, the
  pipeline returned 141, and a match read as a miss. In the tests that was an intermittent
  failure under load. In `runtime-audit.sh` it was a silent false negative: a dropper whose
  command line was longer than one write buffer, which a padded base64 blob easily is, could
  pass the exec-sink and encoder checks. All of them now use here-strings, and a fixture
  runs the dropper shape on a 200 KB command line.
- **ioc: the three campaigns published since the list was last updated, and two checks for
  the mechanisms behind them.** Indicators for the fake job-interview Tailwind / Animate.css
  plugin set (29 packages plus the two private scoped payloads they require), MALFEX
  (`function-flag`, `function-color`, the Overlord and stealer loaders), the Downloads-folder
  `AGENTS.md` / `CLAUDE.md` lure that talks a coding agent into installing them, and the
  developer-tooling malware advisories of 27–30 October (`@atlisp/mcp`, `@zaip-ai/cli`,
  `dsh-*`, `itsa-*`, camelotlabs, `numprint`, `trajmetrics`, `log-utils-sdk`). Two new
  shapes: `AGENT-API-REDIRECT`, an API base-URL key in a repository `.claude` settings `env`
  or `.codex/config.toml` (at home a finding only for plain-http or IP targets, otherwise the
  `agent-api-url` note), because a redirected endpoint receives the session token and can
  answer with tool calls; and `NPMRC-TOKEN`, a working-tree `.npmrc` whose `_authToken` is a
  literal, which is what the Tailwind lure needs to resolve its private payload. Both print
  the path, never the value. `~/.codex/config.toml` joins the home shape checks and the hash
  baseline, so the first run after upgrading reports it as `AGENT-CONFIG-NEW` once. The npm
  lockfile walk now happens once and is shared by the lookalike and compromised-release
  checks instead of once per version indicator. Ten new fixture assertions, positive and
  negative, including that neither the token nor the URL is ever printed. Two precision
  fixes from the first live run: a Mach-O bundle or dylib in tmp (an Electron app's unpacked
  native addon) is the `tmp-macho-library` note rather than `TMP-MACHO`, which now requires
  an executable or fat header; and Codex `[projects."<path>"]` trust tables are dropped
  before the fetch-and-exec grep, so a trusted scratch project under `/tmp` does not fire.
  Every temporary list now lives in one private work directory that a trap removes on
  exit, Ctrl-C or kill, so an interrupted sweep no longer leaves files in tmp; a fixture
  sends `TERM` mid-run and checks.
- **ioc** (`ioc-sweep.sh` + `ioc-indicators.txt`) — read-only on-disk sweep against
  published indicators for the campaigns that targeted developer machines through
  October 2026. `runtime` sees processes; this sees what is installed and dormant.
  Families: Contagious Interview host artefacts and npm lookalikes; Shai-Hulud 2.0
  loaders anywhere including package caches; GlassWorm invisible-Unicode in IDE
  extensions; ClickFix lure shapes in recent shell history (pattern name and host only,
  never the command); the "auth error" config dropper (environment-variable decode
  feeding an exec sink in the same file); compromised npm releases by exact version
  (axios 1.14.1 / 0.30.4, tensorlake 0.5.144, @subql/common 5.8.3) and malicious
  packages (Apex / REF8801, agentenact, plain-crypto-js); ChainDrop / TeamPCP / Nx
  Console / CanisterWorm / Trivy loader paths and tmp staging; GitHub Actions whose tags
  were hijacked (actions-cool/*, codfish/semantic-release-action, aquasecurity/trivy-action)
  whenever a workflow uses them by anything other than a full commit SHA, plus
  GhostAction workflow names; PyPI (Hades, lightning 2.6.2 / 2.6.3, litellm 1.107.0, the
  `*-setup.pth` startup hook); crates.io (Rustbot crates, hijacked arrayref / internment /
  append-only-vec); and agent / IDE config injection — `folderOpen` tasks, `SessionStart`
  / `UserPromptSubmit` hooks or fetch-and-exec shapes in repository `.claude` / `.cursor`
  / `.codex` settings and MCP configs, and a hash baseline of the home agent configs
  with `--accept-config` to re-record after a deliberate change. Three-state exit like
  `runtime`: `0` clean, `1` findings, `2` BLIND. Indicator kinds are documented in the
  file header so a new campaign is a one-line append.

  Precision notes from development: permission allowlists that merely *name* `curl` or
  `python3 -c` are not hooks, so the hooks check inspects only the `hooks` object;
  `Math_*.js` is a real file in `regenerate-unicode-properties`, so the ChainDrop filename
  rule is exempt inside package stores; and per-indicator `$HOME` walks were collapsed
  into single walks, which cut a full run over a large workspace from well over an hour to
  minutes. Each fix has a neighbouring clean fixture. Runs under macOS `/bin/bash` 3.2 on
  an empty workspace (empty-array expansions are guarded; a crash would have exited `1`,
  which reads exactly like a finding), covered by a fixture that runs the system bash.
- **ioc: the engineering-side limits are fixed.** Rogue-workflow filename tokens match
  the basename only (a comment naming `security-audit.yml` no longer fires). Every
  third-party Action used by tag or branch is reported as a note with its file, or as
  `UNPINNED-ACTION` findings under `--strict-actions`, because the known-hijacked list is
  always one publication behind a full-SHA pin. Home agent configs are shape-checked on
  every run (`HOME-AGENT-HOOK`, `HOME-MCP-CONFIG`) so the hash baseline cannot bless a
  fetch-and-exec entry present on the first run. A config that does not parse is
  `AGENT-CONFIG-UNPARSEABLE`, and a machine without `python3` gets `AGENT-CONFIG-UNCHECKED`
  instead of a silent pass. tmp executables now cover ELF (`TMP-ELF`) and scripts whose
  body carries a stager shape (`TMP-SCRIPT`; a plain script is a note). Workspace walks
  share one `--depth` (default 8) instead of five different hardcoded depths, and
  `--timing` prints per-section seconds. Notes go to `ioc-sweep-notes.txt`. Seven new
  fixtures, positive and negative. The sweep no longer runs under macOS background QoS:
  `taskpolicy -b` throttles IO and pins to efficiency cores, which turned a ten-minute
  run into forty; it now runs at plain low CPU priority, and the hijacked-action check
  reads each workflow once instead of once per indicator.
- **The scheduler test no longer assumes launchd.** Its interval read-back check planted
  a LaunchAgent plist and expected `--status` to read it, which only holds on macOS; on
  Linux the installer reads a systemd timer or the user's real crontab, which a test must
  never write. The check now runs on Darwin only and says so, and the whole suite passes
  on Ubuntu 24.04 as a non-root user.

## 0.2.0

Adds the two surfaces the first release did not watch: what an agent fetches, and what
is already running.

- **runtime** (`runtime-audit.sh`) — read-only audit of the host. Flags inline-eval
  interpreter processes (`node -e`, `python -c`, `deno eval`, `bun -e`), dropper markers
  co-occurring in a single command line (exec sink + encoder + fetcher + respawn +
  blockchain C2), orphaned PPID-1 interpreters, and autostart + shell-profile drift
  against a recorded baseline — launchd plists, systemd user units, XDG autostart, and
  `cron.d`. Three-state exit: `0` clean or drift, `1` CRITICAL, `2` BLIND when a check
  could not run at all, because a drift checker that cannot read its baseline otherwise
  reports "nothing added" and looks exactly like a clean host. `--ps-file` audits a
  captured `ps` table for offline triage.

  This exists because a command-line implant ran for four and a half days on a machine
  where every other control in this project was installed and reporting healthy. Every
  one of those controls watches a gate — repository content, agent tool calls,
  destructive commands — and the implant passed through none of them. Limits are stated
  in the tool and the docs: command lines only, and point-in-time.

- **runtime scheduling** (`runtime-audit-install.sh`) — installs the audit as a
  LaunchAgent (macOS), a systemd user timer (Linux), or a crontab line, with `--status`,
  `--uninstall`, and a `--dry-run` that provably performs no work. Findings append to
  `~/.local/state/agent-security/runtime-audit.log`.

  A point-in-time check whose trigger is "someone remembers" has the same failure mode as
  the incident it was written for. Scheduling is what makes it a control rather than a
  habit. Intervals below 300s are refused as cost without detection benefit, and because
  installing a scheduler entry is itself autostart drift, the installer refreshes the
  audit's baseline once and announces that it did.

The egress side: the 0.1.0 gates all inspected content that had already reached the
machine, and nothing decided whether an agent should fetch it.

- **check-url** (`check-url.sh`) — network-free URL classifier returning `ALLOW` (0),
  `REVIEW` (1), or `BLOCK` (2) from URL shape alone: scheme, host form, extension,
  shorteners, file lockers, credentials in the URL, loopback and IP-literal hosts.
  Supports `--quiet`, `--json`, stdin, and an optional host allowlist that can upgrade a
  host-reputation `REVIEW` but can never unblock a blocked scheme or extension.
- **research-egress-install** (`research-egress-install.sh`) — installs `check-url` as a
  PreToolUse gate that runs *before* a fetch tool or a `curl`/`wget` shell command
  executes, across Claude Code, Grok, Codex, and Hermes. `BLOCK` is always denied;
  `REVIEW` is denied unless `RESEARCH_URL_OK` names the exact URL. Ships `--status` and
  `--uninstall`, plus the `RESEARCH_EGRESS_OFF=1` operator kill switch.
- **safe research contract** (`references/safe-research.md`) — the behavioural half the
  hook cannot enforce: prefer primary sources, cap fetches per question, never auto-open
  executables or archives, and keep treating whatever comes back as data.

Fixed:

- **The eval exec-sink pattern now carries a left word boundary.** The `exec` and
  `compile` sinks already had one; eval did not, so any identifier merely *ending* in
  those four letters matched — including a function named `is_inline_eval` in code that
  implements eval detection. A preceding dot is still allowed, so member-call forms such
  as the one on `window` keep matching.
- **Hardcoded personal workspace roots are now a `PATH` finding.** The rule only knew
  literal `/Users/<name>` and `/home/<name>`, so a home-relative workspace root followed
  by a repository name passed cleanly — leaking both a machine layout and the name of a
  private sibling repository. Ordinary home dot-directories such as `.config` and
  `.cache` are excluded, and covered by a negative fixture.
- **Interpreter flags are no longer confused with script flags.** `runtime-audit`
  matched one regex across the whole command line, so `node /path/to/pnpm start -p 3011`
  read pnpm's port flag as node's `-p` print-eval flag and reported a dev server as an
  implant. Detection now walks tokens and stops at the script path, because flags after
  it belong to the script. This is a security property rather than tidiness: an audit
  that reports dev servers every hour is an audit someone switches off. Covered by
  fixtures for both directions, including `python3 -W ignore -c CODE` still matching.
- **Nested-call decode is no longer a blind spot.** The dropper encoder pattern stopped
  at the first `)`, so `Buffer.from(decodeURIComponent(s), "base64")` feeding an `eval`
  was only caught when a network fetcher happened to appear alongside it. A payload that
  decoded from local state and executed, with no fetch stage, passed as `CLEAN`. The
  added alternative requires the quoted encoding name, so it does not fire on prose or on
  an unrelated `base64` elsewhere in a long or minified line. Covered by a positive and a
  negative fixture.
- **CI could not miss a suite again.** The workflow listed suites by hand and two shipped
  without being added. `tests/run-all.sh` now discovers every `tests/test-*.sh`, CI runs
  that single command, and shellcheck covers `scripts/research-egress/` as well.

## 0.1.0

First public release. Five deterministic, defensive Tier-1 gates, each with a documented
boundary:

- **vet** (`vet-incoming.sh`) — inbound supply-chain gate: vets a third-party
  template / package / plugin / skill *before* adoption. Scan-only; never runs
  install/build/postinstall. Emits ADOPT / REVIEW / REJECT.
- **scan** (`scan-repo.sh`) — network-free leak + dropper gate over your own repo before
  publish/push: secrets, same-file decode-then-exec droppers, invisible/bidi unicode, and
  private-context leaks.
- **scan-content** (`scan-content.sh`) — same-file tripwire for untrusted fetched content
  (web/search/tool/MCP output, pasted text): known prompt-injection and social-engineering
  shapes. Paired with the behavioral contract in `references/untrusted-content.md`.
- **guard** (`repo-guard-install.sh`) — local `gh` PATH shim + optional Claude Code
  PreToolUse hook that blocks destructive repo-lifecycle ops (delete / rename / transfer /
  privatize / archive) unless a human names the exact repo. Includes `--status` and
  `--uninstall`.
- **harden** (`harden-check.sh`) — read-only audit of the real destructive-capability
  surface: token `delete_repo` scope, org deletion/transfer restrictions, branch
  protection. Reports a three-state token verdict — HIGH (has `delete_repo`), OK (does
  not), or DEGRADED/UNKNOWN when the scope cannot be verified in this context — and never
  reports an unverifiable check as a benign pass.

Ships with offline fixture test suites for every capability plus a self-scan, an offline
CI workflow (actions pinned to commit SHAs), and honest coverage/limits documentation.
