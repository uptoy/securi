#!/usr/bin/env bash
# Scan added lines for values that must not be committed:
# private key blocks, cloud/API tokens, personal local paths and hostnames,
# public IPv4 addresses, SSH fingerprints (SHA256:/MD5 forms), concrete
# *.run.app hosts and bare *.local mDNS hosts (R11-01 inflow gate).
# Usage:
#   check-secrets.sh            scan staged additions (pre-commit hook)
#   check-secrets.sh <base>     scan additions in <base>...HEAD (CI)
# Vendored upstream checkouts and test fixtures are excluded by path.
# A line containing `secretscan:allow` is skipped (use for test fixtures).
set -uo pipefail

EXCLUDE_PATHSPEC=(
  ':!retire.js' ':!WhatWeb' ':!web-check' ':!http-observatory'
  ':!poc/data' ':!poc/test' ':!poc/tools/bench-synth' ':!*.lock' ':!*package-lock.json'
)

IP_PATTERN='\b(([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.)(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){2}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\b'
# Bare *.local hostname token. Leading context excludes path components
# (tools/httpobs/Dockerfile.local, $HOME/.local/share/...); trailing context
# excludes filename/path continuations. `Dockerfile.local` as a bare filename
# mention is allowlisted in the checker below.
LOCAL_BARE_PATTERN='(^|[[:space:]"`'"'"'(])([A-Za-z0-9-]+\.)*[A-Za-z0-9-]+\.local([[:space:]"`'"'"'):]|$)'

PATTERNS=(
  'BEGIN ([A-Z]+ )?PRIVATE KEY'
  'AKIA[0-9A-Z]{16}'
  'gh[pousr]_[A-Za-z0-9]{30,}'
  'xox[baprs]-[A-Za-z0-9-]{10,}'
  'AIza[0-9A-Za-z_-]{35}'
  '/Users/[A-Za-z0-9_]+/'
  '[A-Za-z0-9._-]+@[A-Za-z0-9-]+\.local'
  'ssh-(ed25519|rsa) AAAA[0-9A-Za-z+/]{20,}'
  '(password|passwd|secret|api[_-]?key|token)[\"'\'' ]*[:=][\"'\'' ]*[A-Za-z0-9/+_=-]{12,}'
  "$IP_PATTERN"
  'PORTFOLIO_BASIC_CREDENTIALS.*"[0-9a-fA-F]{32,}"'
  'SHA256:[A-Za-z0-9+/]{20,}={0,2}'
  '([0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}'
  '[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.run\.app\b'
  '://[A-Za-z0-9.-]+\.local\b'
  "$LOCAL_BARE_PATTERN"
)
# IPv4 hits that are documentation or loopback/private ranges are ignored below.
IGNORE_IP='^(127\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.|1\.1\.1\.1$|8\.8\.8\.8$|255\.)'

BASE="${1:-}"
if [ -n "$BASE" ]; then
  case "$BASE" in
    *[!0]*|'') : ;;
    *) echo "check-secrets: invalid base ref: $BASE" >&2; exit 2 ;;
  esac
  git rev-parse -q --verify "${BASE}^{commit}" >/dev/null 2>&1 \
    || { echo "check-secrets: base ref not found: $BASE" >&2; exit 2; }
fi

added_lines() { # $1=file -> added lines (secretscan:allow filtered) on stdout
  # v3.0: git failures must propagate (exit 2), never masquerade as "no lines".
  # Content lines starting with '+' are scanned too (strip exactly one '+');
  # only the '+++ b/path' diff header is excluded.
  local tmp rc
  tmp=$(mktemp) || return 2
  if [ -n "$BASE" ]; then
    git diff -U0 "${BASE}...HEAD" -- "$1" > "$tmp"
  else
    git diff --cached -U0 -- "$1" > "$tmp"
  fi
  rc=$?
  if [ "$rc" -ne 0 ]; then rm -f "$tmp"; return 2; fi
  grep -E '^\+' "$tmp" | grep -vE '^\+\+\+ ' | sed 's/^+//' | grep -v 'secretscan:allow'
  rc=$?
  rm -f "$tmp"
  # grep exits 1 when no lines survive the filter; that is not an error here.
  [ "$rc" -eq 1 ] && return 0
  return "$rc"
}

fail=0
# Batch per file: one combined-pattern grep over added lines, then per-pattern
# checks only on hit lines. The previous per-line x per-pattern fork loop took
# 10+ minutes on a 78-file staged set (fork overhead), making commits impractical.
COMBINED=$(printf '%s\n' "${PATTERNS[@]}" | paste -sd '|' -)
FILELIST=$(mktemp) || { echo "check-secrets: mktemp failed" >&2; exit 2; }
trap 'rm -f "$FILELIST"' EXIT
if [ -n "$BASE" ]; then
  git diff --name-only --diff-filter=AM "${BASE}...HEAD" -- . "${EXCLUDE_PATHSPEC[@]}" > "$FILELIST" \
    || { echo "check-secrets: failed to list changed files" >&2; exit 2; }
else
  git diff --cached --name-only --diff-filter=AM -- . "${EXCLUDE_PATHSPEC[@]}" > "$FILELIST" \
    || { echo "check-secrets: failed to list staged files" >&2; exit 2; }
fi
while IFS= read -r file; do
  [ -z "$file" ] && continue
  added=$(added_lines "$file") || { echo "check-secrets: failed to read additions for $file" >&2; exit 2; }
  [ -z "$added" ] && continue
  hit_lines=$(printf '%s\n' "$added" | grep -E "$COMBINED" || true)
  [ -z "$hit_lines" ] && continue
  while IFS= read -r line; do
    for p in "${PATTERNS[@]}"; do
      if printf '%s' "$line" | grep -qE "$p"; then
        hit=$(printf '%s' "$line" | grep -oE "$p" | head -1)
        if [ "$p" = "$IP_PATTERN" ]; then
          # v3.0: check every IP on the line, not only the first match.
          _bad_ip=0
          while IFS= read -r _ip; do
            [ -z "$_ip" ] && continue
            printf '%s' "$_ip" | grep -qE "$IGNORE_IP" || _bad_ip=1
          done <<EOF2
$(printf '%s' "$line" | grep -oE "$p")
EOF2
          [ "$_bad_ip" -eq 0 ] && continue
        fi
        if [ "$p" = "$LOCAL_BARE_PATTERN" ]; then
          host=$(printf '%s' "$hit" | grep -oE '[A-Za-z0-9-]+\.local' | head -1 || true)
          [ "$host" = "Dockerfile.local" ] && continue
        fi
        # Do not echo the matched fragment: it may itself be the secret (R11-04).
        echo "BLOCKED: $file: matches /$p/ (matched text withheld)"
        fail=1
        break
      fi
    done
    [ "$fail" -ne 0 ] && break
  done <<< "$hit_lines"
  [ "$fail" -ne 0 ] && break
done < "$FILELIST"
# (file list was materialized above with explicit git status checking)

if [ "$fail" -ne 0 ]; then
  echo "Commit blocked by scripts/check-secrets.sh. Remove the value, or mark the line with 'secretscan:allow' if it is a test fixture."
  exit 1
fi
exit 0
