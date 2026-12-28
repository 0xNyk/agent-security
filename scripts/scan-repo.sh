#!/usr/bin/env bash
# scan-repo.sh — pre-publish leak + dropper gate for repositories going public.
#
# Blocks sensitive or malicious content from entering a public repository:
# secrets/credentials, obfuscated code-execution droppers, invisible/obfuscating
# unicode, personal filesystem paths, infrastructure internals, personal data,
# and (optionally) user-specific private markers you list in a LOCAL config file
# that never ships with your repository.
#
# This is a GENERIC, deterministic, network-free regex gate. It is a Tier-1 tool:
# cheap enough to run on every commit, and honest about what it cannot see. Read
# references/coverage-and-limits.md before you trust it — the boundaries are real.
#
# Usage (run from the target repo root):
#   scan-repo.sh                       # scan the staged changeset (default)
#   scan-repo.sh --all                 # scan every tracked file
#   scan-repo.sh --ref main..HEAD      # scan files changed in a commit range
#   scan-repo.sh --allow '<ere>'       # exception pattern (repeatable)
#   scan-repo.sh --warn-only           # MAJOR findings report without failing
#                                      # (CRITICAL always fails)
#   scan-repo.sh --markers <file>      # user marker-file override
#   scan-repo.sh --gitleaks            # optional accelerator when installed
#   scan-repo.sh --notes               # informational notes (never fail)
#   scan-repo.sh --quiet               # suppress the report body
#
# Marker layer (optional, user-owned): $AGENT_SECURITY_MARKERS, else
#   ~/.config/agent-security/private-markers.txt (XDG_CONFIG_HOME respected).
#   Sections: [names] [paths] scanned as fixed strings; [public] lists repos
#   known public. A missing marker file downgrades to the generic layer with one
#   warning — the gate never ships anyone's private names. See
#   private-markers.example.txt for the template.
#
# Finding classes: SECRET, DROPPER, WORM, INVISIBLE_UNICODE (CRITICAL) · PATH,
# INFRA, PERSONAL, MARKER (MAJOR). WORM catches the committed-config-file JS worm
# (payload appended to a build/CSS config such as postcss.config.mjs or
# tailwind.config.js): a global['x']='N-dddd' campaign-tag assignment, a 200+
# space/tab run hiding code on one source line, or a javascript-obfuscator
# scaffold (`function _0x...(){var _0x...=[` or 5+ distinct `_0x...` identifiers)
# in a config/build file, or obfuscator scaffolding in any file a package.json
# script runs ("dev": "node init && next dev"). DROPPER catches obfuscated code-execution shapes: a
# deobfuscation/decode stage (base64, hex, charCode, \x/\u escape runs, string
# reversal, XOR) feeding a dynamic-execution SINK (JS eval / new Function / vm.* /
# dynamic import / child_process; Python exec/compile/__import__; PowerShell
# IEX/-EncodedCommand), fetch-then-exec shapes, decode-of-env/argv reaching an
# exec sink, and base64 blobs under env-var keys in committed env files.
# INVISIBLE_UNICODE flags zero-width, bidi, PUA, tag, and supplementary
# variation-selector codepoints that hide executable text from human review and
# token scanners (the GlassWorm class).
#
# KNOWN SAME-FILE LIMITATION (deliberate, documented — not a bug):
# this is a SAME-FILE regex gate. A real 2026 starter-template dropper split its
# payload ACROSS files — a base64 URL parked in a committed .env under an env-var
# key, decoded and executed by a separate build/test config. A single-file pattern
# cannot bridge that split, and this gate does NOT fake cross-file detection with a
# brittle heuristic. The ENVB64 rule still flags the .env carrier in isolation;
# closing the config<->.env gap needs AST/dataflow taint (Semgrep/CodeQL), named as
# the future closure in references/coverage-and-limits.md. State the boundary; do
# not pretend a regex closed it.
#
# Prioritized always-read surfaces (skim-not-read is where droppers hide): build/
# test config (vite/vitest/webpack/rollup/next), test setup, .husky/* + .git/hooks/*,
# package.json scripts, .github/workflows/*, .vscode/*, .devcontainer, .cursor/rules,
# AGENTS*, .mcp.json. This gate scans content shapes; it does not replace CI
# action-pinning or pull_request_target review.
#
# Exit: 1 when CRITICAL > 0, or MAJOR > 0 without --warn-only; else 0.
set -euo pipefail
# Work on bytes. In a UTF-8 locale BSD awk, sed and cut stop at an invalid byte, so one
# stray byte in a scanned file would end the scan early.
export LC_ALL=C

MODE=staged
REF=""
WARN_ONLY=0
PUBLIC_ONLY=0
USE_GITLEAKS=0
NOTES=0
QUIET=0
MARKER_FILE="${AGENT_SECURITY_MARKERS:-${XDG_CONFIG_HOME:-$HOME/.config}/agent-security/private-markers.txt}"
ALLOW_PATTERNS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all) MODE=all ;;
    --ref)
      [[ $# -ge 2 ]] || { echo "--ref requires a range" >&2; exit 2; }
      MODE=ref; REF="$2"; shift ;;
    --allow)
      [[ $# -ge 2 ]] || { echo "--allow requires a pattern" >&2; exit 2; }
      ALLOW_PATTERNS+=("$2"); shift ;;
    --warn-only) WARN_ONLY=1 ;;
    --public-only) PUBLIC_ONLY=1 ;;
    --markers)
      [[ $# -ge 2 ]] || { echo "--markers requires a path" >&2; exit 2; }
      MARKER_FILE="$2"; shift ;;
    --gitleaks) USE_GITLEAKS=1 ;;
    --notes) NOTES=1 ;;
    --quiet) QUIET=1 ;;
    -h|--help) sed -n '2,60p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

git rev-parse --git-dir >/dev/null 2>&1 || { echo "not a git repository" >&2; exit 2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/scan-repo.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
: >"$TMP/SECRET"; : >"$TMP/DROPPER"; : >"$TMP/WORM"; : >"$TMP/INVISIBLE_UNICODE"; : >"$TMP/PATH"; : >"$TMP/INFRA"; : >"$TMP/PERSONAL"; : >"$TMP/MARKER"; : >"$TMP/NOTE"

HAVE_PY=0
if command -v python3 >/dev/null 2>&1; then
  HAVE_PY=1
else
  echo "WARN python3 not found — INVISIBLE_UNICODE class skipped (all other classes run)" >&2
fi

say() { [[ "$QUIET" -eq 0 ]] && echo "$@" || true; }

# Invisible/obfuscating-unicode scanner (GlassWorm class). Prints line:col:U+XXXX
# for each dangerous codepoint. Kept as a small python3 helper for correct UTF-8
# codepoint handling; grep byte-classes are not portable across BSD/GNU.
scan_invisible() { # $1 = content file
  python3 - "$1" <<'PY' 2>/dev/null || true
import sys
path = sys.argv[1]
def bad(cp):
    return (0x200b <= cp <= 0x200d or cp in (0x2060, 0xFEFF)
            or 0x202a <= cp <= 0x202e or 0x2066 <= cp <= 0x2069
            or 0xe0100 <= cp <= 0xe01ef or 0xe0000 <= cp <= 0xe007f
            or 0xe000 <= cp <= 0xf8ff)
try:
    text = open(path, encoding="utf-8", errors="strict").read()
except (OSError, UnicodeDecodeError):
    sys.exit(0)
for lineno, line in enumerate(text.splitlines(), 1):
    for col, ch in enumerate(line, 1):
        cp = ord(ch)
        if bad(cp):
            print(f"{lineno}:col{col}:U+{cp:04X} hidden/bidi/PUA codepoint in source")
PY
}

# ─── Marker layer (local, user-owned config; never committed to the repo) ────
MARKERS_ON=0
declare -a M_NAMES=() M_PATHS=() PUBLIC_REPOS=()
if [[ -f "$MARKER_FILE" ]]; then
  MARKERS_ON=1
  section=names
  while IFS= read -r raw; do
    line="${raw%%#*}"
    line="$(echo "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -z "$line" ]] && continue
    case "$line" in
      "[names]") section=names; continue ;;
      "[paths]") section=paths; continue ;;
      "[public]") section=public; continue ;;
      \[*\]) echo "WARN unknown marker section: $line" >&2; section=skip; continue ;;
    esac
    case "$section" in
      names) M_NAMES+=("$line") ;;
      paths) M_PATHS+=("$line") ;;
      public) PUBLIC_REPOS+=("$line") ;;
      skip) ;;
    esac
  done <"$MARKER_FILE"
else
  echo "WARN marker layer off: no marker file at $MARKER_FILE (generic layer still runs)" >&2
fi

# The marker file maps your private names; keep it private too.
if [[ "$MARKERS_ON" -eq 1 ]]; then
  MPERM="$(stat -f '%Lp' "$MARKER_FILE" 2>/dev/null || stat -c '%a' "$MARKER_FILE" 2>/dev/null || echo '')"
  if [[ -n "$MPERM" && "${MPERM: -2}" != "00" ]]; then
    echo "WARN marker file is group/world-readable (mode $MPERM) — run: chmod 600 $MARKER_FILE" >&2
  fi
fi

# ─── Public-repo detection (--public-only) ──────────────────────────────────
repo_name() {
  local url
  url="$(git remote get-url origin 2>/dev/null || true)"
  if [[ -n "$url" ]]; then
    url="${url%.git}"; echo "${url##*/}"
  else
    basename "$(git rev-parse --show-toplevel)"
  fi
}
if [[ "$PUBLIC_ONLY" -eq 1 ]]; then
  NAME="$(repo_name)"
  VIS="unknown"
  if command -v gh >/dev/null 2>&1; then
    VIS="$(gh repo view --json visibility --jq .visibility 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo unknown)"
  fi
  if [[ "$VIS" != "public" ]]; then
    for r in ${PUBLIC_REPOS[@]+"${PUBLIC_REPOS[@]}"}; do
      [[ "$r" == "$NAME" ]] && VIS=public
    done
  fi
  if [[ "$VIS" != "public" ]]; then
    say "SKIP --public-only: repository '$NAME' is not known public (gh: unavailable or non-public; not in [public] markers)"
    exit 0
  fi
fi

# ─── File list per scope ────────────────────────────────────────────────────
# git diff names files from the repository root, so read them from there.
if [[ "$MODE" != "all" ]]; then cd "$(git rev-parse --show-toplevel)"; fi
# -z: git C-quotes any path containing a newline, tab, double quote, or backslash
# (even with core.quotepath=off). A quoted name does not exist on disk, so the
# file was silently read as empty and skipped while still being counted as scanned.
case "$MODE" in
  staged) git diff --cached --name-only -z --diff-filter=ACMR >"$TMP/files" ;;
  all) git ls-files -z >"$TMP/files" ;;
  ref) git diff --name-only -z --diff-filter=ACMR "$REF" >"$TMP/files" ;;
esac

# The gate's own pattern definitions and fixtures would self-match — skip them.
SELF_SKIP='(^|/)(scripts/scan-repo|tests/test-scan)\.sh$'
SKIP_DIRS='(^|/)(node_modules|\.git|dist|build|coverage|\.venv|__pycache__|\.next)(/|$)'

content_of() { # $1=path → prints file content for the active scope
  if [[ "$MODE" == "staged" ]]; then git show ":$1" 2>/dev/null || true
  else cat -- "$1" 2>/dev/null || true; fi
}

# ─── Pattern layer (generic; shipping-safe — no user-specific data) ─────────
# Personal-path regexes are assembled from segments so this file never contains
# a literal personal home path (path-hygiene gates scan scripts/ verbatim).
HOMESEG_MAC="Users"
HOME_RE="/(${HOMESEG_MAC})/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\\\+${HOMESEG_MAC}\\\\+[A-Za-z0-9._ -]+"
NEUTRAL_HOME_RE="/(${HOMESEG_MAC}|home)/(example|user|users|username|yourname|you|jdoe|johndoe|janedoe|runner|__[a-z]+__|<[a-z-]+>)([^A-Za-z0-9._-]|$)"
DOTDIR_RE='(~|\$HOME|%USERPROFILE%)/\.(ssh|aws)([^A-Za-z0-9]|$)|\.ssh/(id_[a-z0-9]+|config|known_hosts)|\.aws/credentials'
# A hardcoded personal WORKSPACE root. HOME_RE only sees a literal /Users/<name> or
# /home/<name>; it cannot see `$HOME/dev/some-private-repo`, which leaks both a machine
# layout and — worse — the name of a sibling private repository into published code.
# That exact shape shipped past HOME_RE once, which is why this rule exists.
# Only workspace-shaped roots are listed: `$HOME/.config` and friends are legitimate and
# must never match, so dot-directories are deliberately absent.
WORKSPACE_RE='(~|\$HOME|\$\{HOME\}|%USERPROFILE%)/(dev|src|code|projects|Projects|work|repos|workspace|git)/'
KEYBLOCK_RE='BEGIN [A-Z ]*PRIVATE KEY'
TOKEN_RE='sk_live_[A-Za-z0-9]{8,}|sk_test_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{15,}|AIza[0-9A-Za-z_-]{30,}'
ASSIGN_RE='(api[_-]?key|apikey|api[_-]?secret|client[_-]?secret|secret|token|passwd|password|bearer|credential|access[_-]?key|private[_-]?key|session[_-]?(id|key)|cookie)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9_+/=.-]{20,}'
ENVLINE_RE='^[[:space:]]*(export[[:space:]]+)?[A-Z][A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?)[A-Z0-9_]*=[^[:space:]]{8,}'
CONN_RE='(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqps?|mssql|ftp)://[^:/@[:space:]]+:[^@[:space:]]+@'
JWT_RE='eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
COOKIE_RE='(Set-)?Cookie:[^=]{0,80}=[A-Za-z0-9+/=_-]{16,}'
# Obfuscated code-execution droppers (starter-template supply-chain class).
# A finding needs a dynamic-execution SINK (EVALANCHOR) AND a deobfuscation
# ENCODER or a NETEXEC fetcher in the SAME FILE — a lone exec sink, lone base64
# blob, lone build config, or lone git hook never matches (keeps false positives
# low so the gate is never disabled). Cross-file config<->.env splits are out of a
# same-file regex's reach by design; see the SAME-FILE LIMITATION note above.
# `eval(` carries a left word boundary for the same reason `exec(`/`compile(` below do:
# without one it matches any identifier ENDING in eval — is_inline_eval(, retrieval() —
# which is a false-positive generator, worst of all in code that implements eval
# detection. The boundary excludes alnum/underscore but deliberately still allows a
# preceding dot, so window.eval( and vm.eval( keep matching. `xeval(` is a different
# function, not an evasion.
# Before the sink test, blank the two `import(` shapes that load no foreign code: a
# literal relative, node: or package specifier (`await import("./x.js")`, `import('pg')`;
# a relative target is scanned on its own) and Python's parenthesised `from mod import (` list. A computed
# or remote specifier (`import(url)`, `import("https://…")`) still counts as a sink.
LOCALIMPORT_SED='s/import[[:space:]]*\([[:space:]]*["'"'"'`](\.\.?\/|node:|[@A-Za-z0-9_][^"'"'"'`$:]*)[^"'"'"'`$:]*["'"'"'`][[:space:]]*\)/local_import/g; s/(^|[[:space:]])from[[:space:]]+[.[:alnum:]_]+[[:space:]]+import[[:space:]]*\(/\1from_import_list/g'
EVALANCHOR_RE='(^|[^[:alnum:]_$])eval[[:space:]]*\(|new[[:space:]]+Function[[:space:]]*\(|vm\.(runInContext|Script|compileFunction)[[:space:]]*\(|(^|[^.[:alnum:]_])import[[:space:]]*\(|(^|[^.[:alnum:]_])exec[[:space:]]*\(|(^|[^.[:alnum:]_])compile[[:space:]]*\(|__import__[[:space:]]*\(|Invoke-Expression|(^|[^A-Za-z-])IEX([^A-Za-z]|$)|-EncodedCommand'
# ENCODERS: base64 (atob/Buffer.from/*decode), hex + charCode + parseInt(_,16) +
# fromhex, long \x / \u escape runs, string-reversal, and XOR-byte reconstruction.
# The second Buffer.from alternative exists because the decoded argument is often a
# nested call — Buffer.from(readFileSync(p), 'base64') — which a `[^)]*` pattern
# stops short of. It stays precise by requiring the QUOTED encoding name, so a
# stray "base64" elsewhere on a long/minified line does not match.
B64DECODE_RE='atob[[:space:]]*\(|Buffer\.from[[:space:]]*\([^)]*base64|Buffer\.from[[:space:]]*\([^;]{0,120}["'"'"'](base64|hex)|base64[_-]?decode|b64decode|FromBase64String|String\.fromCharCode|\.charCodeAt[[:space:]]*\(|parseInt[[:space:]]*\([^)]*,[[:space:]]*16[[:space:]]*\)|bytes\.fromhex|\.fromhex[[:space:]]*\(|(\\x[0-9A-Fa-f]{2}){4,}|(\\u[0-9A-Fa-f]{4}){3,}|\.reverse[[:space:]]*\([[:space:]]*\)[[:space:]]*\.join|\^[[:space:]]*0x[0-9A-Fa-f]{1,2}'
# NETEXEC: second-stage fetchers whose result is commonly piped into a sink.
NETEXEC_RE='fetch[[:space:]]*\(|node-fetch|child_process|execSync[[:space:]]*\(|spawnSync[[:space:]]*\(|requests\.get[[:space:]]*\(|urllib\.request|Invoke-WebRequest|Invoke-RestMethod'
# Same-file fetch/decode-then-exec dataflow tells (fire on their own).
FETCHEVAL_RE='eval[[:space:]]*\([[:space:]]*await|eval[[:space:]]*\([[:space:]]*response|\.text\(\).*eval|eval.*\.text\(\)|exec[[:space:]]*\([[:space:]]*requests\.get|exec[[:space:]]*\([[:space:]]*urllib'
# decode-of-env/argv reaching a same-file exec sink (the cross-file variant needs
# AST taint; see the SAME-FILE LIMITATION note above).
ENVDECODE_RE='(atob|Buffer\.from|b64decode|base64[_-]?decode|String\.fromCharCode|bytes\.fromhex)[^;]*(process\.env|process\.argv|os\.environ|sys\.argv|\$\{?[A-Z_]+\}?)'
ENVB64_RE='^[A-Za-z_][A-Za-z0-9_]*=["'"'"']?[A-Za-z0-9+/_-]{24,}={0,2}["'"'"']?[[:space:]]*$'
# Committed-config JS worm (a real 2026 incident: obfuscated payload appended to a
# build/CSS config, e.g. postcss.config.mjs / tailwind.config.js). Same-file,
# network-free shape checks, no cross-file dataflow needed:
#   (a) campaign tag: global['x']='N-dddd' style assignment used as a payload marker
#   (b) whitespace-padded code: a long blank run hides code past the visible margin
#   (c) javascript-obfuscator scaffold: the generated dispatcher function, or a
#       cluster of _0x-named identifiers, inside a config/build file
WORMTAG_RE='global\[["'"'"'](!|_V)["'"'"']\][[:space:]]*=[[:space:]]*["'"'"']A?9-7678|global\[["'"'"'][^"'"'"']{1,3}["'"'"']\][[:space:]]*=[[:space:]]*["'"'"'][A-Z]?[0-9]{1,3}-[0-9*]{1,6}(-[0-9]{1,3})?["'"'"']|global\.i[[:space:]]*=[[:space:]]*["'"'"'][A-Z]?[0-9]{1,3}-\*?[0-9]{1,6}(-[0-9]{1,3})?["'"'"']'
WORMPAD_RE='[[:blank:]]{200,}[^[:blank:]]'
WORMOBFFN_RE='function[[:space:]]+_0x[0-9a-f]+[[:space:]]*\([[:space:]]*\)[[:space:]]*\{[[:space:]]*var[[:space:]]+_0x[0-9a-f]+[[:space:]]*=[[:space:]]*\['
WORMOBFID_RE='_0x[0-9a-f]{4,}'
# A unicode-escaped module name inside require(...) in a config/build file — an
# obfuscation tell (e.g. require("http") for require("http")); no legitimate
# reason for a build config to escape a plain ASCII module specifier this way.
WORMUCREQ_RE='require[[:space:]]*\([^)]*\\u00[0-9a-fA-F]{2}[^)]*\)'
# Obfuscator shapes that do not depend on the _0x naming scheme (PolinRider's
# 2026-12 wave renames every identifier): arithmetic built from parseInt(0x…) /
# parseFloat(0x…) calls, the `while(!![])` loop, and the string-array rotation
# push(shift()). Applied to files a package.json script runs, whatever their name.
WORMHEXCALL_RE='parse(Int|Float)\([[:space:]]*-?(parseInt\([[:space:]]*-?)?0x[0-9a-fA-F]+'
WORMLOOP_RE='while[[:space:]]*\([[:space:]]*!!\[\][[:space:]]*\)'
WORMROTATE_RE='\[["'"'"']push["'"'"']\][[:space:]]*\([A-Za-z0-9_$]+\[["'"'"']shift["'"'"']\][[:space:]]*\([[:space:]]*\)'
# Same wave, new tag shape: var bx = '-12884-3'. The leading minus is required, so
# dates and ordinary id ranges do not match.
WORMTAG2_RE='(var|let|const)[[:space:]]+[A-Za-z_$][A-Za-z0-9_$]*[[:space:]]*=[[:space:]]*["'"'"']-[0-9]{4,6}-[0-9]{1,3}["'"'"']'
WORMPADEXT_RE='\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$'
WORMCFGFILE_RE='\.config\.[cm]?[jt]sx?$|(^|/)(vite|vitest|webpack|rollup|jest|babel|next|svelte|astro|tsup|esbuild|postcss|tailwind)\.[cm]?[jt]s$'
PLACEHOLDER_RE='(x{4,}|X{4,}|your[-_]|example|placeholder|dummy|changeme|change-me|redacted|<[a-z_ -]+>|\$\{|\{\{|=\$|"\$|'"'"'\$|\.\.\.)'
PRIVIP_RE='(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})([^0-9.]|$)'
INTHOST_RE='[A-Za-z0-9][A-Za-z0-9-]*\.(internal|intranet|lan|corp)([^A-Za-z0-9.-]|$)'
SSHDEST_RE='ssh[[:space:]]+(-[A-Za-z][[:space:]]+[^[:space:]]+[[:space:]]+)*[A-Za-z0-9._-]+@[A-Za-z0-9.-]+'
EMAIL_RE='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
PHONE_RE='\+[0-9]{2}[0-9 ()./-]{6,13}[0-9]([^0-9]|$)|\([0-9]{3}\) ?[0-9]{3}-[0-9]{4}'
LOCALHOST_RE='https?://(localhost|127\.0\.0\.1):[0-9]+'

# Emails already public in this repo's git identity are allowed.
{ git config user.email 2>/dev/null || true
  git log -500 --format='%ae%n%ce' 2>/dev/null || true
} | sort -u | grep -E "$EMAIL_RE" >"$TMP/known-emails" || true

ALLOW_ARGS=()
for p in ${ALLOW_PATTERNS[@]+"${ALLOW_PATTERNS[@]}"}; do ALLOW_ARGS+=(-e "$p"); done
apply_allow() { # stdin → stdout minus --allow patterns
  # Nearly every call has no input, so stop before starting any filter; the patterns
  # then share one grep instead of one process each.
  local out; out="$(cat)"
  [[ -n "$out" ]] || return 0
  if [[ ${#ALLOW_ARGS[@]} -gt 0 ]]; then
    grep -vE "${ALLOW_ARGS[@]}" <<<"$out" || true
  else
    printf '%s\n' "$out"
  fi
}

record() { # $1=class $2=file $3=hits(line-numbered) [$4=suffix after truncation]
  [[ -z "$3" ]] && return 0
  # Path and suffix travel as data: in a sed program a `|` in a path broke the scan.
  printf '%s\n' "$3" | cut -c1-200 |
    REC_FILE="$2" REC_NOTE="${4:+ $4}" awk '{ print ENVIRON["REC_FILE"] ":" $0 ENVIRON["REC_NOTE"] }' >>"$TMP/$1"
}

scan_file() {
  local f="$1" c="$TMP/content"
  content_of "$f" >"$c"
  [[ -s "$c" ]] || return 0
  # grep -I calls any file with a NUL byte "binary". Node and shells still run a
  # source file that contains one, so dropping the NULs (as the package.json
  # script-target scan already does) keeps an embedded secret visible. A file
  # that is binary for another reason is still skipped.
  if ! grep -Iq . "$c" 2>/dev/null; then
    tr -d '\000' <"$c" >"$c.nonul"
    # Valid UTF-8 after dropping NULs means the file was text with NULs in it.
    # A real binary (PNG, archive) stays invalid UTF-8 and is still skipped.
    if [[ -s "$c.nonul" ]] && grep -Iq . "$c.nonul" 2>/dev/null && iconv -f utf-8 -t utf-8 "$c.nonul" >/dev/null 2>&1; then
      mv -f "$c.nonul" "$c"
    else
      rm -f "$c.nonul"
      return 0   # binary
    fi
  fi

  # SECRET (CRITICAL)
  record SECRET "$f" "$(grep -nE "$KEYBLOCK_RE" "$c" | apply_allow || true)"
  record SECRET "$f" "$(grep -nE "$TOKEN_RE" "$c" | apply_allow || true)"
  record SECRET "$f" "$(grep -inE "$ASSIGN_RE" "$c" | grep -viE "$PLACEHOLDER_RE" | apply_allow || true)"
  record SECRET "$f" "$(grep -nE "$ENVLINE_RE" "$c" | grep -viE "$PLACEHOLDER_RE" | apply_allow || true)"
  record SECRET "$f" "$(grep -nE "$CONN_RE" "$c" | grep -viE "$PLACEHOLDER_RE|(user|username):(pass|password)@" | apply_allow || true)"
  record SECRET "$f" "$(grep -nE "$JWT_RE" "$c" | apply_allow || true)"
  record SECRET "$f" "$(grep -nE "$COOKIE_RE" "$c" | grep -viE "$PLACEHOLDER_RE" | apply_allow || true)"

  # DROPPER (CRITICAL): obfuscated code-execution shapes
  record DROPPER "$f" "$(grep -nE "$FETCHEVAL_RE" "$c" | apply_allow || true)"
  record DROPPER "$f" "$(grep -nE "$ENVDECODE_RE" "$c" | apply_allow || true)" "← decode of an env/argv value feeding an exec sink (same-file dataflow tell)"
  local sinks
  sinks="$(sed -E "$LOCALIMPORT_SED" "$c" | grep -nE "$EVALANCHOR_RE" || true)"
  if [[ -n "$sinks" ]] && grep -qE "$B64DECODE_RE|$NETEXEC_RE" "$c"; then
    record DROPPER "$f" "$(apply_allow <<<"$sinks" || true)" "← exec sink + encoder/fetch in the same file"
  fi
  local base; base="$(basename "$f")"
  if [[ "$base" == ".env" || ( "$base" == .env.* && "$base" != ".env.example" ) ]]; then
    record DROPPER "$f" "$(grep -nE "$ENVB64_RE" "$c" | apply_allow || true)" "← base64 blob under an env-var key in a committed env file"
  fi

  # WORM (CRITICAL): committed-config JS worm — see header for the shape.
  record WORM "$f" "$(grep -nE "$WORMTAG_RE" "$c" | apply_allow || true)" "← global[] campaign-tag assignment (obfuscator payload marker)"
  if [[ "$f" =~ $WORMPADEXT_RE ]]; then
    record WORM "$f" "$(grep -nE "$WORMPAD_RE" "$c" | apply_allow || true)" "← 200+ space/tab run before code on one line (payload padding)"
    record WORM "$f" "$(grep -nE "$WORMTAG2_RE" "$c" | apply_allow || true)" "← minus-prefixed campaign tag assignment"
  fi
  if [[ "$f" =~ $WORMCFGFILE_RE ]]; then
    # Later waves drop the padding and simply append the payload, leaving one huge
    # line. grep/git grep reject {1000,} (255-repetition limit) — use awk.
    record WORM "$f" "$(awk 'length($0) > 1000 { printf "%d:%s\n", NR, substr($0, 1, 120); exit }' "$c" | apply_allow || true)" "← line over 1000 chars in a config/build file (appended payload)"
  fi
  if [[ "$f" =~ $WORMCFGFILE_RE ]]; then
    record WORM "$f" "$(grep -nE "$WORMOBFFN_RE" "$c" | apply_allow || true)" "← javascript-obfuscator dispatcher function scaffold"
    local obf_n
    obf_n="$(grep -oE "$WORMOBFID_RE" "$c" 2>/dev/null | sort -u | wc -l | tr -d ' ' || true)"
    if [[ "${obf_n:-0}" -ge 5 ]]; then
      record WORM "$f" "$(grep -nE "$WORMOBFID_RE" "$c" | head -1 | apply_allow || true)" "← ${obf_n} distinct _0x-obfuscated identifiers in a config/build file"
    fi
    record WORM "$f" "$(grep -nE "$WORMUCREQ_RE" "$c" | apply_allow || true)" "← unicode-escaped module name inside require() in a config/build file"
  fi

  # INVISIBLE_UNICODE (CRITICAL): zero-width, bidi, PUA, tag, and supplementary
  # variation-selector codepoints that hide executable text (GlassWorm class).
  # BMP variation selectors U+FE00-FE0F are excluded — emoji use U+FE0F. When
  # python3 is absent the class degrades to a warning rather than a silent pass.
  if [[ "$HAVE_PY" -eq 1 ]]; then
    record INVISIBLE_UNICODE "$f" "$(scan_invisible "$c" | apply_allow || true)"
  fi

  # PATH (MAJOR)
  record PATH "$f" "$(grep -nE "$HOME_RE" "$c" | grep -vE "$NEUTRAL_HOME_RE" | apply_allow || true)"
  record PATH "$f" "$(grep -nE "$DOTDIR_RE" "$c" | apply_allow || true)"
  record PATH "$f" "$(grep -nE "$WORKSPACE_RE" "$c" | apply_allow || true)"

  # INFRA (MAJOR)
  record INFRA "$f" "$(grep -nE "$PRIVIP_RE" "$c" | grep -vE '0\.0\.0\.0|/([89]|1[0-9]|2[0-9]|3[0-2])([^0-9]|$)' | apply_allow || true)"
  record INFRA "$f" "$(grep -nE "$INTHOST_RE" "$c" | apply_allow || true)"
  record INFRA "$f" "$(grep -nE "$SSHDEST_RE" "$c" | grep -viE 'example\.|@(host|hostname|server|localhost)([^A-Za-z0-9.-]|$)' | apply_allow || true)"

  # PERSONAL (MAJOR)
  local emails
  emails="$(grep -noE "$EMAIL_RE" "$c" | grep -viE '@(example|test)\.[a-z]+|@[A-Za-z0-9.-]*example[A-Za-z0-9.-]*\.|\.(invalid|test|internal|local|lan|corp)$|noreply|no-reply|@localhost' || true)"
  if [[ -n "$emails" ]]; then
    while IFS= read -r hit; do
      local addr="${hit#*:}"
      grep -qiFx -- "$addr" "$TMP/known-emails" && continue
      record PERSONAL "$f" "$(apply_allow <<<"$hit" || true)"
    done <<<"$emails"
  fi
  record PERSONAL "$f" "$(grep -nE "$PHONE_RE" "$c" | grep -viE 'phone-?number|E\.164|\+[0-9]{1,3}[ -]?555' | apply_allow || true)"

  # MARKER (MAJOR) — user-specific, from the local marker file only
  local m
  for m in ${M_NAMES[@]+"${M_NAMES[@]}"}; do
    record MARKER "$f" "$(grep -nF -- "$m" "$c" | apply_allow || true)" "← marker [names]"
  done
  for m in ${M_PATHS[@]+"${M_PATHS[@]}"}; do
    record MARKER "$f" "$(grep -nF -- "$m" "$c" | apply_allow || true)" "← marker [paths]"
  done

  # NOTE (informational, --notes only): localhost endpoints presented in docs
  if [[ "$NOTES" -eq 1 && "$f" == *.md ]]; then
    record NOTE "$f" "$(grep -nE "$LOCALHOST_RE" "$c" || true)"
  fi
}

SCANNED=0
while IFS= read -r -d '' f; do
  [[ -z "$f" ]] && continue
  [[ "$f" =~ $SELF_SKIP ]] && continue
  [[ "$f" =~ $SKIP_DIRS ]] && continue
  scan_file "$f"
  SCANNED=$((SCANNED + 1))
done <"$TMP/files"

# ─── Files that package.json refers to (WORM) ───────────────────────────────
# `"dev": "node init && next dev"` runs a file that is neither a config file nor an
# install hook, and may have no extension. Every word in package.json that resolves
# to a tracked file is checked for obfuscator scaffolding. There is no list of
# runners (node, nodemon, tsx, NODE_OPTIONS=--require …) to keep current: a wrong
# guess costs one extra read, and only obfuscated content is reported. In staged/ref
# scope a target is checked when either it or the package.json naming it changed, so
# splitting the two across commits does not hide the pair. dist/ and build/ are
# included on purpose (only node_modules is not): the file runs either way.
script_targets() { # $1=package.json path; content on stdin → tracked files it names
  PJ="$1" awk -v list="$TMP/tracked" '
    function norm(p,   n, a, i, k, out, o) {
      n = split(p, a, "/"); k = 0
      for (i = 1; i <= n; i++) {
        if (a[i] == "" || a[i] == ".") continue
        if (a[i] == "..") { if (k > 0) k--; continue }
        out[++k] = a[i]
      }
      o = ""
      for (i = 1; i <= k; i++) o = o (i > 1 ? "/" : "") out[i]
      return o
    }
    function try(t) { lookup(t, cwd); if (cwd != "") lookup(t, "") }
    function lookup(t, sub_dir,   b, i, p) {
      while (sub(/^[-A-Za-z0-9_]+=/, "", t)) {}
      if (t ~ /^-r./) t = substr(t, 3)
      if (t == "" || t ~ /^-/) return
      b = norm(dir "/" sub_dir "/" t)
      for (i = 1; i <= ne; i++) {
        p = b ext[i]; sub(/^\//, "", p)
        if (p in have) print p
        else if (tolower(p) in lower) print lower[tolower(p)]
      }
    }
    function hex(c) { return index("0123456789abcdef", tolower(c)) - 1 }
    BEGIN {
      while ((getline f < list) > 0) { have[f] = 1; lower[tolower(f)] = f }
      dir = ENVIRON["PJ"]; if (!sub(/\/[^\/]*$/, "", dir)) dir = ""
      ne = split("|.js|.cjs|.mjs|.jsx|.ts|.cts|.mts|.tsx|/index.js|/index.cjs|/index.mjs|/index.ts", ext, "|")
    }
    {
      gsub(/\\"/, " "); gsub(/\\\//, "/")
      while (match($0, /\\u00[2-7][0-9a-fA-F]/)) {
        ch = sprintf("%c", hex(substr($0, RSTART + 4, 1)) * 16 + hex(substr($0, RSTART + 5, 1)))
        if (ch == "\"" || ch == "\\") ch = " "
        $0 = substr($0, 1, RSTART - 1) ch substr($0, RSTART + 6)
      }
      gsub(/\\[nrt]/, " "); gsub(/[\047`()]/, " ")
      ns = split($0, str, "\"")
      for (s = 1; s <= ns; s++) {
        cwd = ""
        nc = split(str[s], cmd, /[&|;<>]+/)
        for (c = 1; c <= nc; c++) {
          sub(/^[[:space:]]+/, "", cmd[c])
          nt = split(cmd[c], tok, /[[:space:]]+/)
          if (tok[1] == "cd" && nt > 1) { cwd = (tok[2] ~ /^\//) ? tok[2] : cwd "/" tok[2]; continue }
          for (t = 1; t <= nt; t++) try(tok[t])
        }
      }
    }'
}

scan_script_target() { # $1=file named by a package.json $2=that package.json
  local f="$1" c="$TMP/content" why="in a file that $2 refers to" n
  # NUL bytes are dropped, not treated as "binary": node runs such a file.
  content_of "$f" | tr -d '\000' >"$c"
  [[ -s "$c" ]] || return 0
  record WORM "$f" "$(grep -anE "$WORMOBFFN_RE" "$c" | head -1 | apply_allow || true)" "← javascript-obfuscator dispatcher function $why"
  n="$(grep -aoE "$WORMOBFID_RE" "$c" 2>/dev/null | sort -u | wc -l | tr -d ' ' || true)"
  if [[ "${n:-0}" -ge 5 ]]; then
    record WORM "$f" "$(grep -anE "$WORMOBFID_RE" "$c" | head -1 | apply_allow || true)" "← ${n} distinct _0x-obfuscated identifiers $why"
  fi
  n="$(grep -aoE "$WORMHEXCALL_RE" "$c" 2>/dev/null | wc -l | tr -d ' ' || true)"
  if [[ "${n:-0}" -ge 5 ]]; then
    record WORM "$f" "$(grep -anE "$WORMHEXCALL_RE" "$c" | head -1 | apply_allow || true)" "← ${n} parseInt/parseFloat(0x…) calls (obfuscator arithmetic) $why"
  fi
  record WORM "$f" "$(grep -anE "$WORMLOOP_RE" "$c" | head -1 | apply_allow || true)" "← while(!![]) obfuscator loop $why"
  record WORM "$f" "$(grep -anE "$WORMROTATE_RE" "$c" | head -1 | apply_allow || true)" "← obfuscator string-array rotation $why"
  record WORM "$f" "$(grep -anE "$WORMUCREQ_RE" "$c" | head -1 | apply_allow || true)" "← unicode-escaped module name inside require() $why"
  # scan_file ties these two to a JS extension; an extensionless target has none.
  if [[ ! "$f" =~ $WORMPADEXT_RE && ! "${f##*/}" =~ \. ]]; then
    record WORM "$f" "$(grep -anE "$WORMPAD_RE" "$c" | head -1 | apply_allow || true)" "← 200+ space/tab run before code on one line $why"
    record WORM "$f" "$(grep -anE "$WORMTAG2_RE" "$c" | head -1 | apply_allow || true)" "← minus-prefixed campaign tag assignment $why"
  fi
}

git -c core.quotepath=off ls-files >"$TMP/tracked"
grep -E '(^|/)package\.json$' "$TMP/tracked" | grep -vE '(^|/)node_modules/' >"$TMP/manifests" || true
: >"$TMP/targets-seen"
while IFS= read -r pj; do
  [[ -z "$pj" ]] && continue
  # Written to a file, not piped into the loop: a parser failure must stop the scan
  # with an error, never pass as "no targets".
  content_of "$pj" >"$TMP/manifest"
  script_targets "$pj" <"$TMP/manifest" >"$TMP/targets"
  sort -u "$TMP/targets" -o "$TMP/targets"
  while IFS= read -r target; do
    [[ -z "$target" || "$target" =~ (^|/)node_modules/ || "$target" =~ $SELF_SKIP ]] && continue
    [[ "${target##*/}" == package.json ]] && continue
    grep -qxF -- "$target" "$TMP/files" || grep -qxF -- "$pj" "$TMP/files" || continue
    grep -qxF -- "$target" "$TMP/targets-seen" && continue
    printf '%s\n' "$target" >>"$TMP/targets-seen"
    scan_script_target "$target" "$pj"
  done <"$TMP/targets"
done <"$TMP/manifests"

# Optional accelerator — never required, never replaces the deterministic layer.
if [[ "$USE_GITLEAKS" -eq 1 ]]; then
  if command -v gitleaks >/dev/null 2>&1; then
    GL_ARGS=(detect --no-banner --redact)
    [[ "$MODE" == "staged" ]] && GL_ARGS=(protect --staged --no-banner --redact)
    if ! gitleaks "${GL_ARGS[@]}" >/dev/null 2>&1; then
      echo "gitleaks:0:gitleaks reported leaks (run: gitleaks ${GL_ARGS[*]})" >>"$TMP/SECRET"
    fi
  else
    echo "WARN --gitleaks requested but gitleaks is not installed (deterministic layer ran)" >&2
  fi
fi

# ─── Grouped report + severity model ────────────────────────────────────────
CRITICAL=0
MAJOR=0
scope_label="$MODE"
[[ "$MODE" == "ref" ]] && scope_label="ref $REF"
say "scan-repo — scope: $scope_label · $SCANNED file(s) · marker layer: $([[ $MARKERS_ON -eq 1 ]] && echo on || echo off)"

report_class() { # $1=class $2=severity
  local n
  n="$(grep -c . "$TMP/$1" 2>/dev/null || true)"
  [[ "$n" -eq 0 ]] && return 0
  if [[ "$2" == "CRITICAL" ]]; then CRITICAL=$((CRITICAL + n)); else MAJOR=$((MAJOR + n)); fi
  say ""
  say "[$1 · $2 · $n finding(s)]"
  [[ "$QUIET" -eq 0 ]] && sed 's/^/  /' "$TMP/$1"
  return 0
}
report_class SECRET CRITICAL
report_class DROPPER CRITICAL
report_class WORM CRITICAL
report_class INVISIBLE_UNICODE CRITICAL
report_class PATH MAJOR
report_class INFRA MAJOR
report_class PERSONAL MAJOR
report_class MARKER MAJOR
if [[ "$NOTES" -eq 1 && -s "$TMP/NOTE" ]]; then
  say ""
  say "[NOTE · informational · $(grep -c . "$TMP/NOTE") line(s): localhost endpoints in docs — verify they are examples, not real topology]"
  [[ "$QUIET" -eq 0 ]] && sed 's/^/  /' "$TMP/NOTE"
fi

say ""
say "---"
say "CRITICAL $CRITICAL · MAJOR $MAJOR"
if [[ "$CRITICAL" -gt 0 ]]; then
  say "FAIL: secrets and code-execution droppers must never enter the repository (no --warn-only downgrade)"
  exit 1
fi
if [[ "$MAJOR" -gt 0 ]]; then
  if [[ "$WARN_ONLY" -eq 1 ]]; then
    say "WARN-ONLY: $MAJOR MAJOR finding(s) reported without failing"
    exit 0
  fi
  say "FAIL: private-context findings — move personal config to local files outside the repo, use neutral placeholders, or pass --allow for public-identity exceptions"
  exit 1
fi
say "CLEAN — no leak or dropper findings"
exit 0
