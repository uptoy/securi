#!/usr/bin/env bash
# Scan staged additions for values that must not be committed:
# private key blocks, cloud/API tokens, personal local paths and hostnames,
# and public IPv4 addresses. Only added lines of staged files are checked.
# Vendored upstream checkouts and test fixtures are excluded by path.
# A line containing `secretscan:allow` is skipped (use for test fixtures).
set -uo pipefail

EXCLUDE_PATHSPEC=(
  ':!retire.js' ':!WhatWeb' ':!web-check' ':!http-observatory'
  ':!poc/data' ':!poc/test' ':!poc/tools/bench-synth' ':!*.lock' ':!*package-lock.json'
)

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
  '\b(([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.)(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){2}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\b'
  'PORTFOLIO_BASIC_CREDENTIALS.*"[0-9a-fA-F]{32,}"'
)
# IPv4 hits that are documentation or loopback/private ranges are ignored below.
IGNORE_IP='^(127\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.|1\.1\.1\.1$|8\.8\.8\.8$|255\.)'

fail=0
# Batch per file: one combined-pattern grep over added lines, then per-pattern
# checks only on hit lines. The previous per-line x per-pattern fork loop took
# 10+ minutes on a 78-file staged set (fork overhead), making commits impractical.
COMBINED=$(printf '%s\n' "${PATTERNS[@]}" | paste -sd '|' -)
while IFS= read -r file; do
  [ -z "$file" ] && continue
  added=$(git diff --cached -U0 -- "$file" | grep -E '^\+[^+]' | sed 's/^+//' | grep -v 'secretscan:allow' || true)
  [ -z "$added" ] && continue
  hit_lines=$(printf '%s\n' "$added" | grep -E "$COMBINED" || true)
  [ -z "$hit_lines" ] && continue
  while IFS= read -r line; do
    for p in "${PATTERNS[@]}"; do
      if printf '%s' "$line" | grep -qE "$p"; then
        hit=$(printf '%s' "$line" | grep -oE "$p" | head -1)
        if [ "$p" = "${PATTERNS[9]}" ] && printf '%s' "$hit" | grep -qE "$IGNORE_IP"; then continue; fi
        # Do not echo the matched fragment: it may itself be the secret (R11-04).
        echo "BLOCKED: $file: matches /$p/ (matched text withheld)"
        fail=1
        break
      fi
    done
    [ "$fail" -ne 0 ] && break
  done <<< "$hit_lines"
  [ "$fail" -ne 0 ] && break
done < <(git diff --cached --name-only --diff-filter=AM -- . "${EXCLUDE_PATHSPEC[@]}")

if [ "$fail" -ne 0 ]; then
  echo "Commit blocked by scripts/check-secrets.sh. Remove the value, or mark the line with 'secretscan:allow' if it is a test fixture."
  exit 1
fi
exit 0
