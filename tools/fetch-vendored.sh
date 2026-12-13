#!/usr/bin/env bash
set -euo pipefail

# Populate vendored tool directories that are excluded from git.
# For each selected tool: reuse the checkout if present, otherwise clone
# it, then check out the expected commit.
#
# Selection (default: tools-4 only):
#   FETCH_GROUPS   Comma-separated groups (default "tools4"):
#                    tools4    tools/nuclei-templates, tools/juice-shop,
#                              tools/testssl.sh, tools/nikto
#                    root4     http-observatory, retire.js, WhatWeb
#                              (root-relative via PATHS; SECURITY: OFF by
#                              default — requires FETCH_ROOT4=1 or --root4)
#                    webcheck  web-check (SECURITY: requires the explicit
#                              --web-check flag; there is no env equivalent)
#   --root4        Opt in to the root-4 group (same as FETCH_ROOT4=1).
#   --web-check    Explicitly opt in to fetching web-check.
#   --shallow      Shallow fresh fetch (FETCH_SHALLOW=1): init + depth-1
#                  fetch of the full pin SHA + checkout. Default OFF
#                  (full clone, historical behaviour).
#   --dry-run      Same as DRY_RUN=1.  -h/--help prints usage.
#
# Modes (env vars, default 0):
#   DRY_RUN=1        Print commands without executing them (no network).
#   VERIFY_ONLY=1    No network, no writes. Per dir: with .git, check
#                    HEAD matches the pin, the tree is clean (web-check:
#                    clean or whitelist-only), and — when a tree hash is
#                    recorded — the tree hash also matches; without .git,
#                    recompute the content tree hash and compare it with
#                    the recorded TREE_HASHES pin. Mismatch, missing dir,
#                    or missing recorded hash always fails loudly
#                    (SKIP-WARN, never a silent pass). An empty recorded
#                    hash on a .git tree prints a RECORD-CANDIDATE digest.
#   RECORD_HASHES=1  Print current tree hashes (and file counts) for
#                    pasting into TREE_HASHES below. Reads only.
#   FETCH_ROOT4=1    Root-4 opt-in (see above).   FETCH_SHALLOW=1: shallow.
#
# Securi-owned bootstrap files (tools/retire/package.json,
# tools/retire/package-lock.json, tools/httpobs/Dockerfile.local) are
# materialized from embedded copies when missing and are never
# overwritten; a differing on-disk file only warns that the embedded
# copy may be stale. Keep the embedded copies in sync until the files
# are tracked in git (approval-gated; see AK299 report). npm install /
# Docker builds are not automated here.
#
# AK52/AK79 fix: the four dirs below currently exist without .git, so
# the git pins (HEADS) alone cannot verify them. TREE_HASHES records a
# sha256 over the sorted per-file sha256 manifest (relative path +
# content hash; symlinks hashed by target), excluding build/runtime
# junk aligned with .gitignore: dirs node_modules, dist, build,
# .git, coverage, .nyc_output, cache, .cache, .angular, .sass-cache,
# __pycache__, .pytest_cache and files *.log, *.pyc, *.pyo, *.sqlite,
# *.sqlite-journal, *.orig, .last_update_check, plus per-tool
# top-level prune dirs in EXTRA_PRUNE (juice-shop logs/, which its
# own .gitignore also excludes; nuclei-templates keeps its tracked
# nested logs/ template dirs because the prune is top-level only).
# Refresh a hash only after eyeballing drift (RECORD_HASHES=1);
# a fresh clone at the HEADS pin should reproduce the recorded hash.
#
# Root-4/web-check basis (R13-01): those four trees are tracked in
# this parent repository (no nested .git), so their recorded hashes
# cover parent-tracked files ONLY — the sorted `git ls-files` set
# for the dir, in the same manifest format as tree_digest (see
# tracked_tree_digest below). Untracked files under those dirs
# (venvs, node_modules, logs) never enter the digest, and a hash
# must never be recorded from a contaminated working tree. Record
# and verify from a clean parent checkout: there, working-tree
# content of tracked files equals HEAD-blob content, and local
# edits to tracked files change the digest and fail verification
# (recorded values are the bare HEAD trees; in particular, never
# record web-check from a hardened tree). Tools-4 keep the
# working-tree tree_digest above: their checkouts are gitignored
# in the parent, so `git ls-files` is empty for them.

DRY_RUN="${DRY_RUN:-0}"
VERIFY_ONLY="${VERIFY_ONLY:-0}"
RECORD_HASHES="${RECORD_HASHES:-0}"
FETCH_GROUPS="${FETCH_GROUPS:-tools4}"
FETCH_SHALLOW="${FETCH_SHALLOW:-0}"
ROOT4_OPTIN="${FETCH_ROOT4:-0}"
WEB_CHECK=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

usage() {
  cat <<'USAGE'
Usage: tools/fetch-vendored.sh [--root4] [--web-check] [--shallow] [--dry-run]

Default fetches/verifies tools-4 only (tools/nuclei-templates,
tools/juice-shop, tools/testssl.sh, tools/nikto).

  --root4      Also select root-4 (http-observatory, retire.js, WhatWeb).
               SECURITY: off by default; needs FETCH_ROOT4=1 or this flag.
  --web-check  Also select web-check. SECURITY: explicit flag only;
               no environment-variable equivalent.
  --shallow    Depth-1 fetch-by-SHA fresh clones (FETCH_SHALLOW=1).
  --dry-run    Print planned commands/hooks without executing (DRY_RUN=1).
  -h, --help   Show this text.

Env: FETCH_GROUPS=tools4|root4|webcheck,...  DRY_RUN=1  VERIFY_ONLY=1
     RECORD_HASHES=1  FETCH_ROOT4=1  FETCH_SHALLOW=1
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --root4) ROOT4_OPTIN=1 ;;
    --web-check) WEB_CHECK=1 ;;
    --shallow) FETCH_SHALLOW=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

FETCH_GROUPS="${FETCH_GROUPS// /,}"
group_in() { case ",$FETCH_GROUPS," in *",$1,"*) return 0 ;; esac; return 1; }

for g in ${FETCH_GROUPS//,/ }; do
  case "$g" in
    tools4|root4|webcheck) ;;
    *) echo "error: unknown FETCH_GROUPS entry: $g (want tools4,root4,webcheck)" >&2; exit 2 ;;
  esac
done
if [[ "$ROOT4_OPTIN" == "1" ]] && ! group_in root4; then
  FETCH_GROUPS="$FETCH_GROUPS,root4"
fi
if [[ "$WEB_CHECK" == "1" ]] && ! group_in webcheck; then
  FETCH_GROUPS="$FETCH_GROUPS,webcheck"
fi
if group_in root4 && [[ "$ROOT4_OPTIN" != "1" ]]; then
  echo "error: FETCH_GROUPS selects root4 but root-4 fetch is OFF by default; opt in with FETCH_ROOT4=1 or --root4" >&2
  exit 2
fi
if group_in webcheck && [[ "$WEB_CHECK" != "1" ]]; then
  echo "error: FETCH_GROUPS selects webcheck but Web-Check requires the explicit --web-check flag" >&2
  exit 2
fi

NAMES=(nuclei-templates juice-shop testssl.sh nikto http-observatory retire.js WhatWeb web-check)
# Root-relative checkout paths (FETCH-PLAN proposed PATHS array).
PATHS=(tools/nuclei-templates tools/juice-shop tools/testssl.sh tools/nikto http-observatory retire.js WhatWeb web-check)
URLS=(
  "https://github.com/projectdiscovery/nuclei-templates.git"
  "https://github.com/juice-shop/juice-shop.git"
  "https://github.com/drwetter/testssl.sh.git"
  "https://github.com/sullo/nikto.git"
  "https://github.com/mozilla/http-observatory.git"
  "https://github.com/RetireJS/retire.js.git"
  "https://github.com/urbanadventurer/WhatWeb.git"
  "https://github.com/Lissy93/web-check.git"
)
# Short fetch/checkout pins. Tools-4 pins unchanged. Root-4 pins from
# FETCH-PLAN/GIT-NESTED-INVENTORY; fetched only behind the explicit
# opt-ins above (root4: FETCH_ROOT4=1/--root4, default OFF;
# web-check: --web-check only).
HEADS=(b26700f 9fdb1f8 f14f661 312645d 8b59e6e 4325385 d279d930 d7b2ea8)
# Full pins for the same commits (authoritative; used for shallow
# fetch-by-SHA). Tools-4 entries are the full SHAs of the HEADS pins.
FULL_HEADS=(
  b26700ffefd642a4934a70c309169b2db02bcd49
  9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f
  f14f6610b86fa76735ec935a9b9d165e1eec51ee
  312645d873478a77986627ab1fc8cffe595e85d4
  8b59e6e1cef14221b6ba75a59a5005dd4bd930b4
  432538543ac16b1ab3c1d22f89a103d50624a130
  d279d93042d034f3fd29d5a893d44ccc0595d3f8
  d7b2ea8b04de30d533373bcc213e5a21f9562c2b
)
# Content tree hashes (see header). Recorded 2026-12-14 from the
# current trees via RECORD_HASHES=1 (15107 / 1544 / 99 / 80 files);
# cross-checked with an independent recomputation. The git pins
# above remain the fetch/checkout pins when .git is present.
# Root-4/web-check recorded 2026-12-14 (R13-01) over parent-tracked
# files only (see header basis note; counts are the `git ls-files`
# counts 82 / 198 / 1942 / 354), computed in a clean checkout and
# cross-checked three ways (tree_digest, tracked-files-only and
# HEAD-blob recomputations — identical digests).
# Never record web-check from a hardened tree as the bare-pin hash:
# the recorded value is the bare HEAD tree.
TREE_HASHES=(
  "20acd9b0f9bfbd6cac290ca82d8bbfd9341e22259da0d1b54bdb1a85c976c1be"
  "d482382f39240e5b9b763b78eaacf46325d907f4b29ad7882855277e336548e6"
  "8ca50fee07e1842a7497c3ad592cb7ae1a3acbf49322506606d3f18eb8fd0252"
  "d681ca121bbfbda72f41f310b4d092b8476073025b28dae8a2b7b110ecb6a5cd"
  "6a20948b5afd15c23de0e542133603a646b9f81d0f3bbacc63d460e729ec13ef"
  "223529f6d982c4e504a1c71d44371ad38af950cb95bc849a530c8125925dbfbc"
  "475c2b5100b982e0a08aabc098f59ce8fb7eb240a39c345a1d199b704728bc1c"
  "13a66e8caef47f193a0e9b5da5e8e8803db542948d26f9835c3fb686371b25cc"
)
# Extra top-level dirs pruned per tool (space-separated, may be empty).
EXTRA_PRUNE=("" "logs" "" "" "" "" "" "")
# NOTE: not named GROUPS — bash reserves GROUPS for the user's group IDs.
ENTRY_GROUPS=(tools4 tools4 tools4 tools4 root4 root4 root4 webcheck)
# Securi hardening files allowed to differ on web-check re-runs
# (dirty-guard whitelist; FETCH-PLAN §7). Patchset applied on fresh
# web-check fetch when present.
WEBCHECK_PATCHED=".dockerignore Dockerfile docker-compose.yml fly.toml server.js"
WEBCHECK_PATCHSET="tools/web-check/securi-hardening-2.4.7.patch"

run() {
  if [[ "$DRY_RUN" == "1" && "$VERIFY_ONLY" != "1" && "$RECORD_HASHES" != "1" ]]; then
    printf '+'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

sha256_file() {
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum "$1")"
  else
    out="$(shasum -a 256 "$1")"
  fi
  printf '%s' "${out%% *}"
}

sha256_stdin() {
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum)"
  else
    out="$(shasum -a 256)"
  fi
  printf '%s' "${out%% *}"
}

# Print "<tree-sha256> <file-count>" for $1 (dir), pruning $2
# (space-separated top-level dir names, e.g. "logs"). Regular files
# are hashed in one batched sha256sum run (fast on 15k-file trees);
# symlinks (rare outside node_modules) are hashed by target text and
# appended in sorted order. Filenames with spaces are safe; names
# with newlines are not supported by the line-based manifest.
tree_digest() {
  local dir="$1" extra="${2:-}"
  local manifest filtered ex rel target count digest
  manifest="$(mktemp)"
  filtered="$(mktemp)"
  # Whole pipeline inside the cd subshell: sha256sum must resolve
  # the ./relative paths find prints against $dir, not the caller cwd.
  (
    cd "$dir" || exit 1
    find . \( -type d \( -name .git -o -name node_modules -o -name dist \
      -o -name build -o -name coverage -o -name .nyc_output \
      -o -name cache -o -name .cache -o -name .angular \
      -o -name .sass-cache -o -name __pycache__ \
      -o -name .pytest_cache \) -prune \) \
      -o -type f \
      ! -name '*.log' ! -name '*.pyc' ! -name '*.pyo' \
      ! -name '*.sqlite' ! -name '*.sqlite-journal' \
      ! -name '*.orig' ! -name '.last_update_check' -print0 \
      | LC_ALL=C sort -z | xargs -0 sha256sum -- 2>/dev/null \
      | sed -e 's/^\(.*\)  \.\//f \1 /'
  ) > "$manifest" || true
  while IFS= read -r rel; do
    target="$(readlink "$dir/$rel")"
    printf 'l %s %s\n' "$(printf '%s' "$target" | sha256_stdin)" "${rel#./}" >> "$manifest"
  done < <(
    cd "$dir"
    find . \( -type d \( -name .git -o -name node_modules -o -name dist \
      -o -name build -o -name coverage -o -name .nyc_output \
      -o -name cache -o -name .cache -o -name .angular \
      -o -name .sass-cache -o -name __pycache__ \
      -o -name .pytest_cache \) -prune \) \
      -o -type l -print
  )
  for ex in $extra; do
    awk -v p="$ex" '
      {
        i = index($0, " ")
        rest = substr($0, i + 1)
        j = index(rest, " ")
        path = substr(rest, j + 1)
        if (path == p || substr(path, 1, length(p) + 1) == p "/") next
        print
      }' "$manifest" > "$filtered"
    cat "$filtered" > "$manifest"
  done
  count="$(wc -l < "$manifest" | tr -d ' ')"
  digest="$(sha256_file "$manifest")"
  rm -f "$manifest" "$filtered"
  printf '%s %s\n' "$digest" "$count"
}

# Tracked-only digest for parent-tracked trees (root4/webcheck; see
# header basis note). $1 is the root-relative dir (e.g. WhatWeb).
# Manifest lines match tree_digest: "f <sha256> <rel>" for regular
# files in LC_ALL=C sorted order, then "l <sha256 of target text>
# <rel>" for symlinks in sorted order; digest is the sha256 of the
# manifest. Only `git ls-files` paths are hashed (working-tree
# content), so untracked files never enter the digest and local
# edits to tracked files fail verification. A tracked file missing
# from the working tree yields an "x" line (digest mismatch) plus a
# FAIL note. A dir with no tracked files prints the sentinel
# "MISSING-TRACKED 0", which never matches a recorded hash.
tracked_tree_digest() {
  local rel_dir="$1"
  local manifest reg lnk list path rel target count digest
  manifest="$(mktemp)"
  reg="$(mktemp)"
  lnk="$(mktemp)"
  list="$(mktemp)"
  ( cd "$ROOT" && git ls-files -z -- "$rel_dir" ) | LC_ALL=C sort -z > "$list" || true
  if [[ ! -s "$list" ]]; then
    echo "FAIL $rel_dir: no parent-tracked files (run from a parent checkout)" >&2
    rm -f "$manifest" "$reg" "$lnk" "$list"
    printf 'MISSING-TRACKED 0\n'
    return 0
  fi
  while IFS= read -r -d '' path; do
    rel="${path#$rel_dir/}"
    if [[ -L "$ROOT/$path" ]]; then
      target="$(readlink "$ROOT/$path")"
      printf 'l %s %s\n' "$(printf '%s' "$target" | sha256_stdin)" "$rel" >> "$lnk"
    elif [[ -f "$ROOT/$path" ]]; then
      printf 'f %s %s\n' "$(sha256_file "$ROOT/$path")" "$rel" >> "$reg"
    else
      echo "FAIL tracked file missing from working tree: $path" >&2
      printf 'x %s %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "$rel" >> "$reg"
    fi
  done < "$list"
  cat "$reg" "$lnk" > "$manifest"
  count="$(wc -l < "$manifest" | tr -d ' ')"
  digest="$(sha256_file "$manifest")"
  rm -f "$manifest" "$reg" "$lnk" "$list"
  printf '%s %s\n' "$digest" "$count"
}

# $1 group, $2 absolute dir, $3 root-relative path, $4 EXTRA_PRUNE
# value. Parent-tracked groups without a nested .git use the
# tracked-only digest; all other entries keep tree_digest.
digest_for_entry() {
  local group="$1" dir="$2" rel="$3" extra="${4:-}"
  if [[ ( "$group" == "root4" || "$group" == "webcheck" ) && ! -e "$dir/.git" ]]; then
    tracked_tree_digest "$rel"
  else
    tree_digest "$dir" "$extra"
  fi
}

# rc 0 = tree dirty beyond the allowed set. Web-check re-runs allow
# modifications limited to WEBCHECK_PATCHED (the hardening files);
# every other tool (and any other web-check change) is dirty.
dirty_beyond_whitelist() { # $1 dir, $2 group
  local out path line
  out="$(git -C "$1" status --porcelain)"
  [[ -z "$out" ]] && return 1
  if [[ "$2" != "webcheck" ]]; then return 0; fi
  while IFS= read -r line; do
    path="${line:3}"
    path="${path##* -> }"
    case " $WEBCHECK_PATCHED " in
      *" $path "*) ;;
      *) return 0 ;;
    esac
  done <<< "$out"
  return 1
}

# Verify $2 by tree hash against $3 (rc 1 on mismatch). Empty recorded
# hash prints a RECORD-CANDIDATE digest and succeeds (never silent).
# Used on the .git-present path too, so a checkout is hash-checked,
# not only HEAD-checked. $4 = EXTRA_PRUNE value for the entry.
verify_or_record_hash() { # $1 name, $2 dir, $3 recorded hash, $4 extra prune
  local name="$1" dir="$2" expected_hash="$3" extra="${4:-}"
  local digest count idx entry_group entry_rel
  idx=-1
  for idx in "${!NAMES[@]}"; do
    [[ "${NAMES[$idx]}" == "$name" ]] && break
  done
  if [[ "$idx" -ge 0 && "${NAMES[$idx]:-}" == "$name" ]]; then
    entry_group="${ENTRY_GROUPS[$idx]}"
    entry_rel="${PATHS[$idx]}"
    read -r digest count < <(digest_for_entry "$entry_group" "$dir" "$entry_rel" "$extra")
  else
    read -r digest count < <(tree_digest "$dir" "$extra")
  fi
  if [[ -z "$expected_hash" ]]; then
    echo "RECORD-CANDIDATE $name tree=$digest files=$count (no recorded TREE_HASHES pin; record after eyeballing)"
    return 0
  fi
  if [[ "$digest" != "$expected_hash" ]]; then
    echo "FAIL $name: tree hash mismatch (recorded $expected_hash, actual $digest, $count files)" >&2
    return 1
  fi
  echo "OK $name: tree hash verified $digest ($count files)"
  return 0
}

# Post-checkout hooks for a fresh fetch (printed, not run, in dry-run).
post_checkout_hooks() { # $1 name, $2 dir
  local name="$1" dir="$2"
  case "$name" in
    http-observatory)
      if [[ "$DRY_RUN" == "1" && "$VERIFY_ONLY" != "1" ]]; then
        printf '+ [http-observatory] cp %q %q (if securi copy present)\n' \
          "$ROOT/tools/httpobs/http-observatory.dockerignore" "$dir/.dockerignore"
      elif [[ -e "$ROOT/tools/httpobs/http-observatory.dockerignore" ]]; then
        cp "$ROOT/tools/httpobs/http-observatory.dockerignore" "$dir/.dockerignore"
        echo "HOOK http-observatory: restored .dockerignore from tools/httpobs/http-observatory.dockerignore"
      else
        echo "NOTE http-observatory: no tools/httpobs/http-observatory.dockerignore securi copy; pin .dockerignore used as-is" >&2
      fi
      ;;
    retire.js)
      echo "NOTE retire.js: bundle policy undecided (discard vs regenerate); no bundle regeneration automated" >&2
      ;;
    web-check)
      if [[ "$DRY_RUN" == "1" && "$VERIFY_ONLY" != "1" ]]; then
        printf '+ [web-check] git -C %q apply %q (if patchset present)\n' \
          "$dir" "$ROOT/$WEBCHECK_PATCHSET"
        echo "  SECURITY-WARN web-check: bare pin checkout lacks securi hardening (loopback bind); patchset apply required after fetch" >&2
      elif [[ -e "$ROOT/$WEBCHECK_PATCHSET" ]]; then
        if git -C "$dir" apply "$ROOT/$WEBCHECK_PATCHSET"; then
          echo "HOOK web-check: applied securi hardening patchset $WEBCHECK_PATCHSET"
        else
          echo "error: web-check hardening patchset failed to apply; aborting" >&2
          exit 1
        fi
      else
        echo "SECURITY-WARN web-check: hardening patchset $WEBCHECK_PATCHSET absent; bare pin checkout re-exposes all interfaces (no loopback bind). Create and apply the patchset before use." >&2
      fi
      ;;
  esac
}

# --- Securi-owned bootstrap files (embedded copies; keep in sync) ---
# Durable fix is tracking these files in git (approval-gated untrack of
# tools/retire/ and tools/httpobs/ in .gitignore). Until then this
# script recreates them on a fresh clone when missing; an existing
# file is never overwritten (a differing file only warns).
securi_retire_package_json() {
  cat <<'EOF'
{
  "dependencies": {
    "retire": "^6.1.2"
  }
}
EOF
}

securi_retire_package_lock_json() {
  cat <<'EOF'
{
  "name": "retire",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "dependencies": {
        "retire": "^6.1.2"
      }
    },
    "node_modules/astronomical": {
      "version": "3.2.0",
      "resolved": "https://registry.npmjs.org/astronomical/-/astronomical-3.2.0.tgz",
      "integrity": "sha512-nRKPza8f1nYpAyymI5edTgWwo4+BRgeqFtyVrKgN0tBwi9eIlVL4UpSyAOYhUSoSTln7IEHtShGSYUPgnHzveg==",
      "license": "Apache-2.0",
      "dependencies": {
        "meriyah": "^7.1.0"
      }
    },
    "node_modules/commander": {
      "version": "14.0.3",
      "resolved": "https://registry.npmjs.org/commander/-/commander-14.0.3.tgz",
      "integrity": "sha512-H+y0Jo/T1RZ9qPP4Eh1pkcQcLRglraJaSLoyOtHxu6AapkjWVCy2Sit1QQ4x3Dng8qDlSsZEet7g5Pq06MvTgw==",
      "license": "MIT",
      "engines": {
        "node": ">=20"
      }
    },
    "node_modules/meriyah": {
      "version": "7.4.5",
      "resolved": "https://registry.npmjs.org/meriyah/-/meriyah-7.4.5.tgz",
      "integrity": "sha512-hFdlGw2whP9+ZYqmZ7uxwyNdKaPYG2x08bQdi9kicvaMkC+5+4cwTti0fnhYoCWPBpkGAOw2iIYGTEweV6xe/A==",
      "license": "ISC",
      "engines": {
        "node": ">=20.0.0"
      }
    },
    "node_modules/retire": {
      "version": "6.1.2",
      "resolved": "https://registry.npmjs.org/retire/-/retire-6.1.2.tgz",
      "integrity": "sha512-OECDP0VPaZRXjLQ7+YcrC0LVVh8qrWPh/MV6FzPQLMrtXUOTzbwITnoyIo8DhuScsQU8IxyOED0Fx5r6cghA2g==",
      "license": "Apache-2.0",
      "dependencies": {
        "astronomical": "^3.2.0",
        "commander": "^14.0.3",
        "walkdir": "0.4.1",
        "zod": "^4.6.5"
      },
      "bin": {
        "retire": "lib/cli.js"
      },
      "engines": {
        "node": "^20.19.0 || >=22.12.0"
      }
    },
    "node_modules/walkdir": {
      "version": "0.4.1",
      "resolved": "https://registry.npmjs.org/walkdir/-/walkdir-0.4.1.tgz",
      "integrity": "sha512-3eBwRyEln6E1MSzcxcVpQIhRG8Q1jLvEqRmCZqS3dsfXEDR/AhOF4d+jHg1qvDCpYaVRZjENPQyrVxAkQqxPgQ==",
      "license": "MIT",
      "engines": {
        "node": ">=6.0.0"
      }
    },
    "node_modules/zod": {
      "version": "4.6.7",
      "resolved": "https://registry.npmjs.org/zod/-/zod-4.6.7.tgz",
      "integrity": "sha512-g8W2D2kU6a8untc053fX1uVBKzM7yqAxW/3zwk83+6RyF2+SKOuV+c0wBDhUwzV1PaGapmZH+rmcUzPf+3CGwg==",
      "license": "MIT",
      "funding": {
        "url": "https://github.com/sponsors/colinhacks"
      }
    }
  }
}
EOF
}

securi_httpobs_dockerfile_local() {
  cat <<'EOF'
# 検証用の単発スキャン専用イメージ（AIGENT ACE 側で作成。OSS 本体の Dockerfile は変更しない）
#
# 理由: 本体の Dockerfile は `poetry install` をシステム Python に対して実行し、
#       uWSGI/psycopg2 などWebサーバー用の依存まで入れるため、ビルドが失敗する（virtualenv の差し替えで停止）。
#       単発スキャン（httpobs-local-scan 相当）に必要なのは bs4 / publicsuffixlist / requests の3件だけ。
#
# ビルド（build context は OSS の作業ツリー）:
#   docker build -f securi/tools/httpobs/Dockerfile.local -t aigent-httpobs-local securi/http-observatory
# 実行（公開ポートなし。DB なし）:
#   docker run --rm aigent-httpobs-local --format report aigent-ace.com

FROM python:3.11-slim

# 版は OSS の poetry.lock（httpobs 0.9.3）に合わせる
RUN pip install --no-cache-dir \
    beautifulsoup4==4.12.2 \
    publicsuffixlist==0.10.0.20231214 \
    requests==2.31.0 \
    urllib3==2.1.0 \
    certifi==2023.11.17 \
    charset-normalizer==3.3.2 \
    idna==3.6 \
    soupsieve==2.5

RUN useradd --uid 1001 --create-home app

WORKDIR /opt/httpobs
COPY httpobs /opt/httpobs/httpobs

ENV PYTHONPATH=/opt/httpobs
USER app

ENTRYPOINT ["python", "-m", "httpobs.scripts.scan"]
EOF
}

ensure_securi_file() { # $1 root-relative path, $2 content function
  local rel="$1" fn="$2" target="$ROOT/$1" tmp
  if [[ -e "$target" ]]; then
    tmp="$(mktemp)"
    "$fn" > "$tmp"
    if ! cmp -s "$tmp" "$target"; then
      echo "WARN $rel: on-disk file differs from embedded securi-owned bootstrap copy; leaving it untouched (embedded copy may be stale)" >&2
      warnings=$((warnings + 1))
    fi
    rm -f "$tmp"
    return 0
  fi
  if [[ "$VERIFY_ONLY" == "1" ]]; then
    echo "FAIL $rel: missing securi-owned bootstrap file; run tools/fetch-vendored.sh without VERIFY_ONLY to bootstrap it" >&2
    failures=$((failures + 1))
  elif [[ "$RECORD_HASHES" == "1" ]]; then
    echo "SKIP-WARN $rel: securi-owned bootstrap file absent; cannot check" >&2
    warnings=$((warnings + 1))
  elif [[ "$DRY_RUN" == "1" ]]; then
    printf '+ write-securi-file %q (embedded securi-owned bootstrap; not executed in dry-run)\n' "$target"
  else
    mkdir -p "$(dirname "$target")"
    "$fn" > "$target"
    echo "BOOTSTRAP $rel: wrote embedded securi-owned file"
  fi
}

bootstrap_securi_tools() {
  ensure_securi_file "tools/retire/package.json" securi_retire_package_json
  ensure_securi_file "tools/retire/package-lock.json" securi_retire_package_lock_json
  ensure_securi_file "tools/httpobs/Dockerfile.local" securi_httpobs_dockerfile_local
}

failures=0
warnings=0
oks=0

# Selected entry indexes for FETCH_GROUPS (defaults tools-4 only).
selected=()
for i in "${!NAMES[@]}"; do
  g="${ENTRY_GROUPS[$i]}"
  if [[ "$g" == "webcheck" && "$WEB_CHECK" != "1" ]]; then continue; fi
  if [[ "$g" == "root4" && "$ROOT4_OPTIN" != "1" ]]; then continue; fi
  if group_in "$g"; then selected+=("$i"); fi
done
if [[ ${#selected[@]} -eq 0 ]]; then
  echo "error: no entries selected by FETCH_GROUPS=$FETCH_GROUPS" >&2
  exit 2
fi
echo "fetch-vendored: groups=$FETCH_GROUPS root4-opt-in=$ROOT4_OPTIN web-check=$WEB_CHECK shallow=$FETCH_SHALLOW dry-run=$DRY_RUN verify-only=$VERIFY_ONLY record-hashes=$RECORD_HASHES"

for i in "${selected[@]}"; do
  name="${NAMES[$i]}"
  url="${URLS[$i]}"
  expected="${HEADS[$i]}"
  full="${FULL_HEADS[$i]}"
  group="${ENTRY_GROUPS[$i]}"
  expected_hash="${TREE_HASHES[$i]}"
  extra="${EXTRA_PRUNE[$i]}"
  dir="$ROOT/${PATHS[$i]}"

  echo "== $name ($expected) =="

  if [[ "$RECORD_HASHES" == "1" ]]; then
    if [[ -d "$dir" ]]; then
      read -r digest count < <(digest_for_entry "$group" "$dir" "${PATHS[$i]}" "$extra")
      echo "RECORD $name tree=$digest files=$count pin=$expected"
      oks=$((oks + 1))
    else
      echo "SKIP-WARN $name: dir absent ($dir); cannot record tree hash" >&2
      warnings=$((warnings + 1))
      failures=$((failures + 1))
    fi
    continue
  fi

  if [[ -e "$dir/.git" ]]; then
    head=""
    if ! head="$(git -C "$dir" rev-parse HEAD 2>/dev/null)"; then
      head="unreadable"
    fi
    if [[ "$VERIFY_ONLY" == "1" ]]; then
      if [[ "$head" != "$expected"* ]]; then
        echo "FAIL $name: HEAD $head does not match pin $expected" >&2
        failures=$((failures + 1))
      elif dirty_beyond_whitelist "$dir" "$group"; then
        echo "FAIL $name: dirty tree at pin $expected" >&2
        failures=$((failures + 1))
      else
        echo "OK $name: HEAD $head matches pin, tree clean-or-whitelisted (.git present)"
        oks=$((oks + 1))
        if ! verify_or_record_hash "$name" "$dir" "$expected_hash" "$extra"; then
          failures=$((failures + 1))
        fi
      fi
    elif [[ "$DRY_RUN" == "1" ]]; then
      printf '+ git -C %q status --porcelain\n' "$dir"
      if [[ "$FETCH_SHALLOW" == "1" ]]; then
        run git -C "$dir" fetch --depth 1 origin "$full"
        run git -C "$dir" checkout "$full"
      else
        run git -C "$dir" fetch origin
        run git -C "$dir" checkout "$expected"
      fi
      printf '+ verify-tree-hash %q (recorded %s)\n' "$dir" "${expected_hash:-NONE-recorded}"
    else
      if dirty_beyond_whitelist "$dir" "$group"; then
        echo "error: $dir has uncommitted changes; aborting" >&2
        exit 1
      fi
      if [[ "$FETCH_SHALLOW" == "1" ]]; then
        run git -C "$dir" fetch --depth 1 origin "$full"
        run git -C "$dir" checkout "$full"
      else
        run git -C "$dir" fetch origin
        run git -C "$dir" checkout "$expected"
      fi
      head="$(git -C "$dir" rev-parse HEAD)"
      if [[ "$head" != "$expected"* ]]; then
        echo "error: $name HEAD $head does not match pin $expected after checkout" >&2
        exit 1
      fi
      echo "OK $name: checked out pin $expected (.git present)"
      if ! verify_or_record_hash "$name" "$dir" "$expected_hash" "$extra"; then
        echo "error: $name tree hash mismatch after checkout; aborting" >&2
        exit 1
      fi
    fi
  elif [[ -d "$dir" ]]; then
    if [[ "$DRY_RUN" == "1" && "$VERIFY_ONLY" != "1" ]]; then
      printf '+ verify-tree-hash %q (recorded %s, files excl. node_modules/dist/build)\n' \
        "$dir" "${expected_hash:-NONE-recorded}"
      echo "  no .git in $dir; fetch/checkout pin $expected cannot run in place (see VERIFY_ONLY=1)"
    else
      read -r digest count < <(digest_for_entry "$group" "$dir" "${PATHS[$i]}" "$extra")
      if [[ -z "$expected_hash" ]]; then
        echo "SKIP-WARN $name: present without .git and no recorded tree hash; pin $expected unverifiable. Eyeball contents, then record with RECORD_HASHES=1 VERIFY_ONLY=1 (or remove dir and re-fetch)." >&2
        warnings=$((warnings + 1))
        failures=$((failures + 1))
        if [[ "$VERIFY_ONLY" != "1" ]]; then
          echo "error: $dir exists without .git and cannot be verified; aborting (nothing modified)" >&2
          exit 1
        fi
      elif [[ "$digest" != "$expected_hash" ]]; then
        echo "FAIL $name: tree hash mismatch (recorded $expected_hash, actual $digest, $count files); pin $expected unverifiable without .git" >&2
        failures=$((failures + 1))
        if [[ "$VERIFY_ONLY" != "1" ]]; then
          echo "error: $dir content drifted from recorded hash; aborting (nothing modified)" >&2
          exit 1
        fi
      else
        echo "OK $name: verified by tree hash $digest ($count files, .git absent; fetch skipped)"
        oks=$((oks + 1))
      fi
    fi
  elif [[ -e "$dir" ]]; then
    echo "FAIL $name: $dir exists but is not a directory" >&2
    failures=$((failures + 1))
    if [[ "$VERIFY_ONLY" != "1" ]]; then
      exit 1
    fi
  else
    if [[ "$VERIFY_ONLY" == "1" ]]; then
      echo "FAIL $name: missing ($dir absent); run tools/fetch-vendored.sh without VERIFY_ONLY to fetch pin $expected" >&2
      failures=$((failures + 1))
    else
      if [[ "$FETCH_SHALLOW" == "1" ]]; then
        run git init "$dir"
        run git -C "$dir" remote add origin "$url"
        run git -C "$dir" fetch --depth 1 origin "$full"
        run git -C "$dir" checkout "$full"
      else
        run git clone "$url" "$dir"
        run git -C "$dir" checkout "$expected"
      fi
      post_checkout_hooks "$name" "$dir"
      if [[ "$DRY_RUN" != "1" ]]; then
        if ! verify_or_record_hash "$name" "$dir" "$expected_hash" "$extra"; then
          echo "error: $name tree hash mismatch after fetch; aborting" >&2
          exit 1
        fi
      fi
    fi
  fi
done

bootstrap_securi_tools

if [[ "$RECORD_HASHES" == "1" ]]; then
  echo "record: $oks recorded-paths, $warnings skipped-warned, $failures failed" >&2
elif [[ "$VERIFY_ONLY" == "1" ]]; then
  echo "verify: $oks ok, $warnings skipped-warned, $failures failed" >&2
fi

if [[ "$failures" -gt 0 ]]; then
  exit 1
fi
exit 0
