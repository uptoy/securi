#!/bin/sh
# shared-version: 2026-12-22.1
# shared-source: securi:scripts/security/history-scan.sh
# Chunked, resumable full-history gitleaks scan (ALL FIX v3.0, Phase 5.1).
#
# A single `gitleaks detect --log-opts=--all` pass over multi-GB histories
# (theme: 3.3GB+) times out before finishing, and a partial pass must never
# be reported as a complete history scan. This runner partitions commits by
# committer-date month windows in UTC, scans window by window, and records
# progress in a state file so an interrupted run resumes where it stopped.
#
# Window semantics: git --since/--until is (since, until], so each month
# boundary instant belongs to exactly one window. The first window's start
# is widened one day before the earliest commit so a commit sitting exactly
# on its first instant is not excluded from every window.
#
# State trust: the state file's first line is a META fingerprint (window
# range, reachable-commit count, .gitleaks.toml hash). If it does not match
# the current repository/config, the recorded progress is discarded and all
# windows are rescanned. A state file that cannot be written is an error
# (exit 2), never a silent pass.
#
# Scope limits (disclosed, not hidden): commits reachable from refs only
# (reflog-only / deleted-branch objects are excluded), and merge commits
# are excluded (--no-merges; evil-merge-only content is a blind spot).
#
# Usage: history-scan.sh [state-file]
#   state-file default: .gitleaks-history-state.txt (repo root; gitignored)
# Env: GITLEAKS_BIN (default: gitleaks from PATH)
# Exit: 0 = all windows scanned, no leaks
#       1 = leaks found (in any scanned window)
#       2 = incomplete (a window failed unscanned) or usage error
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

STATE="${1:-.gitleaks-history-state.txt}"
BIN="${GITLEAKS_BIN:-gitleaks}"
command -v "$BIN" >/dev/null 2>&1 || { echo "history-scan: gitleaks binary not found (set GITLEAKS_BIN)" >&2; exit 2; }
[ -f .gitleaks.toml ] || { echo "history-scan: .gitleaks.toml not found in repo root" >&2; exit 2; }

total=$(git rev-list --all --count 2>/dev/null || echo 0)
if [ "$total" -eq 0 ]; then
  echo "history-scan: no commits reachable from any ref" >&2
  exit 2
fi
min_ts=$(git log --all --format=%ct | sort -n | head -1)
max_ts=$(git log --all --format=%ct | sort -n | tail -1)

# Month windows are derived in UTC (TZ=UTC), never the operator's local zone.
fmt_utc() { TZ=UTC date -r "$1" "+$2" 2>/dev/null || TZ=UTC date -d "@$1" "+$2"; }
# Strip a leading zero so shell arithmetic never sees octal-like 08/09.
unpad() { printf '%s' "$1" | sed 's/^0//;s/^$/0/'; }

start_y=$(fmt_utc "$min_ts" %Y)
start_m=$(unpad "$(fmt_utc "$min_ts" %m)")
end_y=$(fmt_utc "$max_ts" %Y)
end_m=$(unpad "$(fmt_utc "$max_ts" %m)")
echo "history-scan: $total commits, $(fmt_utc "$min_ts" %Y-%m) .. $(fmt_utc "$max_ts" %Y-%m) (scope: reachable refs, --no-merges)"

first_since=$(fmt_utc $((min_ts - 86400)) %F)

config_hash=$(sha256sum .gitleaks.toml 2>/dev/null | awk '{print $1}')
[ -n "$config_hash" ] || config_hash=$(shasum -a 256 .gitleaks.toml 2>/dev/null | awk '{print $1}')
[ -n "$config_hash" ] || config_hash=unknown
meta="# META min=$(printf '%04d-%02d' "$start_y" "$start_m") max=$(printf '%04d-%02d' "$end_y" "$end_m") commits=$total config=$config_hash"
if [ ! -f "$STATE" ] || [ "$(head -1 "$STATE" 2>/dev/null)" != "$meta" ]; then
  printf '%s\n' "$meta" > "$STATE" || { echo "history-scan: cannot write state file $STATE" >&2; exit 2; }
fi

y=$start_y; m=$start_m
leaks=0; done_count=0; first=1
while :; do
  win=$(printf '%04d-%02d' "$y" "$m")
  ny=$y; nm=$((m + 1)); [ "$nm" -gt 12 ] && { ny=$((y + 1)); nm=1; }
  if grep -q "^$win " "$STATE" 2>/dev/null; then
    done_count=$((done_count + 1))
  else
    if [ "$first" -eq 1 ]; then
      since=$first_since
    else
      since=$(printf '%04d-%02d-01' "$y" "$m")
    fi
    until=$(printf '%04d-%02d-01' "$ny" "$nm")
    echo "history-scan: scanning $win ($since .. $until)"
    if "$BIN" detect --source . --redact --config .gitleaks.toml --exit-code 99 \
        --log-opts="--all --no-merges --since=$since --until=$until" >/dev/null 2>&1; then
      printf '%s clean\n' "$win" >> "$STATE" || { echo "history-scan: cannot write state file $STATE" >&2; exit 2; }
    else
      rc=$?
      if [ "$rc" -eq 99 ]; then
        printf '%s LEAK\n' "$win" >> "$STATE" || { echo "history-scan: cannot write state file $STATE" >&2; exit 2; }
        leaks=$((leaks + 1))
        echo "history-scan: LEAKS in $win (re-run detect for that window without redirection to inspect)" >&2
      else
        echo "history-scan: window $win failed with exit $rc; stopping (resume by re-running)" >&2
        exit 2
      fi
    fi
    done_count=$((done_count + 1))
  fi
  first=0
  [ "$y" -eq "$end_y" ] && [ "$m" -eq "$end_m" ] && break
  y=$ny; m=$nm
done

echo "history-scan: windows=$done_count leaks=$leaks commits=$total scope=reachable-refs-no-merges state=$STATE"
[ "$leaks" -gt 0 ] && exit 1
# also fail if any prior window recorded LEAK
grep -q ' LEAK$' "$STATE" 2>/dev/null && exit 1
exit 0
