#!/bin/sh
set -eu
# Install Securi journald limits on the Sakura VPS (approval-gated, G3).
#
# Source: journald-securi-limits.conf next to this script (currently
# DRAFT in git; see its header). Destination:
# /etc/systemd/journald.conf.d/securi-limits.conf
# Bounds journal growth (500M/SystemKeepFree 1G/rate-limit) so a noisy
# or crash-looping unit cannot fill the small VPS disk (N12 risk 4).
#
# Default is --dry-run: no files are written and no service is touched.
# A real install needs an explicit --apply, run as root, on the VPS
# only, after approval (confirm `df -h /` first: 1G keep-free + 500M cap).
# Idempotent: an identical existing drop-in is left untouched (no
# backup, no rewrite, no restart). A differing existing drop-in is
# backed up to <dest>.bak-<epoch> before replacement, and the backup
# is restored if the guarded journald restart fails. The rollback
# retry (rotate + restart) is unconditional (AK275 F1): it runs even
# when journald is inactive after a failed restart, so journald is
# not left down. Source SHA-256 is printed and verified against the
# pinned hash below before any write (AK275 F2); a mismatch --
# including a substituted staged-copy fallback -- refuses to proceed.
#
# Usage:
#   sh install-journald-limits.sh [--dry-run]         print plan, change nothing
#   sh install-journald-limits.sh --apply|--install   install now (root only)

usage() {
  printf '%s\n' 'usage: install-journald-limits.sh [--dry-run|--apply|--install]' >&2
}

dry_run=1
apply_seen=0
dry_seen=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      dry_seen=1
      ;;
    --apply|--install)
      apply_seen=1
      ;;
    -h|--help)
      printf '%s\n' 'usage: install-journald-limits.sh [--dry-run|--apply|--install]'
      printf '%s\n' 'default is --dry-run (no changes); --apply (alias --install) installs as root'
      exit 0
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
  shift
done
if [ "$apply_seen" -eq 1 ] && [ "$dry_seen" -eq 1 ]; then
  printf '%s\n' '--dry-run and --apply are mutually exclusive' >&2
  usage
  exit 2
fi
if [ "$apply_seen" -eq 1 ]; then
  dry_run=0
fi

# Neighbors stage files under the public-candidate dir on the VPS; prefer
# the sibling source next to this script, fall back to that staged copy.
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src="$script_dir/journald-securi-limits.conf"
staged=/home/ubuntu/.local/share/securi/public-candidate/journald-securi-limits.conf
if [ ! -f "$src" ] && [ -f "$staged" ]; then
  src=$staged
fi
dest_dir=/etc/systemd/journald.conf.d
dest="$dest_dir/securi-limits.conf"
backup=

if [ ! -f "$src" ]; then
  printf 'source not found: %s\n' "$src" >&2
  exit 1
fi

# AK275 F2: pin and verify the source SHA-256 (journald-securi-limits.conf
# as audited in AK275 section 1). Refusing on mismatch also guards the
# staged-copy fallback above against silent substitution.
expected_src_sha256=6b19cf5680f618398afb2ed0e88e93237a3a26ce2b262a89a94e472e5fc5d73a
src_sha256=
if command -v sha256sum >/dev/null 2>&1; then
  src_sha256=$(sha256sum "$src" | cut -d ' ' -f 1)
elif command -v shasum >/dev/null 2>&1; then
  src_sha256=$(shasum -a 256 "$src" | cut -d ' ' -f 1)
elif command -v openssl >/dev/null 2>&1; then
  src_sha256=$(openssl dgst -sha256 "$src" | sed 's/.*= //')
fi
if [ -z "$src_sha256" ]; then
  printf '%s\n' 'error: cannot compute source SHA-256 (no sha256sum/shasum/openssl); refusing' >&2
  exit 1
fi
if [ "$src_sha256" != "$expected_src_sha256" ]; then
  printf 'error: source SHA-256 mismatch: got %s expected %s; refusing\n' "$src_sha256" "$expected_src_sha256" >&2
  exit 1
fi

# Read-only state check (safe in both modes; never writes).
have_dest=0
identical=0
if [ -f "$dest" ]; then
  have_dest=1
  if cmp -s "$src" "$dest"; then
    identical=1
  fi
fi

if [ "$dry_run" -eq 1 ]; then
  printf '%s\n' 'DRY-RUN (default safe mode, no changes will be made)'
  printf 'source: %s\n' "$src"
  printf 'source sha256: %s (expected %s, verified)\n' "$src_sha256" "$expected_src_sha256"
  printf 'destination: %s\n' "$dest"
  if [ "$(id -u)" -ne 0 ]; then
    printf 'note: not running as root (uid %s); --apply would require root\n' "$(id -u)"
  fi
  if [ "$identical" -eq 1 ]; then
    printf '%s\n' 'existing drop-in is identical; --apply would make no change (idempotent: no backup, no rewrite, no restart)'
  else
    if [ "$have_dest" -eq 1 ]; then
      backup="$dest.bak-$(date +%s)"
      printf 'existing drop-in differs; --apply would back it up to: %s\n' "$backup"
    else
      printf 'no existing drop-in at %s; no backup needed\n' "$dest"
    fi
    printf '[dry-run] would run: install -d -m 0755 %s\n' "$dest_dir"
    if [ "$have_dest" -eq 1 ]; then
      printf '[dry-run] would run: cp -p %s %s\n' "$dest" "$backup"
    fi
    printf '[dry-run] would run: install -m 0644 %s %s\n' "$src" "$dest"
    printf '%s\n' '[dry-run] would run: journalctl --rotate (only if systemd-journald is active)'
    printf '%s\n' '[dry-run] would run: systemctl restart systemd-journald (only if active; rollback on failure)'
    printf '%s\n' '[dry-run] on rollback would run UNCONDITIONALLY (AK275 F1, even if journald inactive): journalctl --rotate || true; systemctl restart systemd-journald || true'
    printf '%s\n' '[dry-run] manual rollback: rm -f /etc/systemd/journald.conf.d/securi-limits.conf (restore .bak-<epoch> if present); journalctl --rotate; systemctl restart systemd-journald'
    printf '%s\n' '[dry-run] would run: journalctl --disk-usage (verify, read-only)'
  fi
  printf '%s\n' SECURI_JOURNALD_LIMITS_DRY_RUN_READY
  exit 0
fi

# --apply only below this line. Root check before any mutation.
if [ "$(id -u)" -ne 0 ]; then
  printf '%s\n' 'error: --apply requires root (run as root on the VPS only)' >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  printf '%s\n' 'error: systemctl not found; refusing to install journald drop-in' >&2
  exit 1
fi
if [ "$identical" -eq 1 ]; then
  printf 'already installed (identical, no change): %s\n' "$dest"
  printf 'source sha256: %s (expected %s, verified)\n' "$src_sha256" "$expected_src_sha256"
  # AK275 F6: distinct marker -- identical on disk does not by itself
  # prove running journald has loaded this drop-in since a manual install.
  printf '%s\n' 'SECURI_JOURNALD_LIMITS_ALREADY_INSTALLED (not a load proof; verify with cat-config)'
  printf '%s\n' SECURI_JOURNALD_LIMITS_READY
  exit 0
fi

install -d -m 0755 "$dest_dir"
if [ "$have_dest" -eq 1 ]; then
  backup="$dest.bak-$(date +%s)"
  cp -p "$dest" "$backup"
  printf 'backed up existing drop-in to: %s\n' "$backup"
fi
install -m 0644 "$src" "$dest"

# Guarded restart: rotate + restart only when journald is active.
# On failure, restore the backup (or remove the new drop-in) and retry
# the restart unconditionally (AK275 F1), even if the failed restart
# left journald inactive, so journald is not left down.
restart_failed=0
not_loaded=0
if systemctl is-active --quiet systemd-journald; then
  if ! journalctl --rotate; then
    restart_failed=1
  fi
  if [ "$restart_failed" -eq 0 ] && ! systemctl restart systemd-journald; then
    restart_failed=1
  fi
else
  not_loaded=1
  printf '%s\n' 'warning: systemd-journald is not active; drop-in applies on next start' >&2
  printf '%s\n' 'SECURI_JOURNALD_LIMITS_INSTALLED_NOT_LOADED (applies on next journald start)' >&2
fi
if [ "$restart_failed" -ne 0 ]; then
  printf '%s\n' 'error: journald rotate/restart failed; rolling back' >&2
  if [ -n "$backup" ] && [ -f "$backup" ]; then
    install -m 0644 "$backup" "$dest"
  else
    rm -f "$dest"
  fi
  # AK275 F1: unconditional retry -- no is-active guard. A failed
  # restart may have left journald inactive; systemctl restart
  # (start if needed) is exactly what brings it back on the
  # rolled-back config. Best-effort: never mask the exit 1 below.
  journalctl --rotate || true
  systemctl restart systemd-journald || true
  exit 1
fi

if command -v journalctl >/dev/null 2>&1; then
  journalctl --disk-usage || true
fi
printf 'source sha256: %s (expected %s, verified)\n' "$src_sha256" "$expected_src_sha256"
if [ "$not_loaded" -eq 1 ]; then
  printf '%s\n' 'SECURI_JOURNALD_LIMITS_INSTALLED_NOT_LOADED (applies on next journald start; not loaded now)'
fi
printf '%s\n' SECURI_JOURNALD_LIMITS_READY
