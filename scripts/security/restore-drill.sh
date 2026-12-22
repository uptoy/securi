#!/bin/sh
# Synthetic backup/restore drill for the securi Tier B audit DB (F-13).
#
# Creates an isolated synthetic SQLite database, backs it up with the poc
# backup tool (poc/bin/backup-audit-db.mjs), deletes the original, restores
# the copy, and verifies sha256 identity + PRAGMA integrity_check + row
# count. Production data is never touched; everything happens in mktemp.
#
# Usage: sh scripts/security/restore-drill.sh [repo-root]
# Exit: 0 = drill passed, 1 = drill failed, 2 = usage/environment error.
set -u
ROOT="${1:-$(git rev-parse --show-toplevel 2>/dev/null)}"
[ -n "$ROOT" ] && [ -f "$ROOT/poc/bin/backup-audit-db.mjs" ] || {
  echo "restore-drill: poc backup tool not found under: ${ROOT:-<unknown>}" >&2
  exit 2
}
command -v node >/dev/null 2>&1 || { echo "restore-drill: node not found" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "restore-drill: python3 not found" >&2; exit 2; }

TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT
DB="$TMP/audit-synthetic.db"

python3 - "$DB" <<'PY' || { echo "restore-drill: synthetic DB creation failed" >&2; exit 1; }
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE audit_records(id INTEGER PRIMARY KEY, v TEXT)")
con.executemany("INSERT INTO audit_records(v) VALUES (?)", [("r1",), ("r2",), ("r3",)])
con.commit()
con.close()
PY

node "$ROOT/poc/bin/backup-audit-db.mjs" "$DB" "$TMP/backups" --keep 1 >/dev/null 2>&1 || {
  echo "restore-drill: poc backup tool failed" >&2
  exit 1
}

BACKUP=$(find "$TMP/backups" -type f ! -name '*-wal' ! -name '*-shm' -print | head -1)
[ -n "$BACKUP" ] || { echo "restore-drill: no backup file produced" >&2; exit 1; }

hash_of() {
  sha256sum "$1" 2>/dev/null | awk '{print $1}'
}
BACKUP_HASH=$(hash_of "$BACKUP")
[ -n "$BACKUP_HASH" ] || BACKUP_HASH=$(shasum -a 256 "$BACKUP" | awk '{print $1}')

# Delete the original and restore the backup copy in its place.
rm -f "$DB" "$DB-wal" "$DB-shm"
cp "$BACKUP" "$DB" || { echo "restore-drill: restore copy failed" >&2; exit 1; }

RESTORED_HASH=$(hash_of "$DB")
[ -n "$RESTORED_HASH" ] || RESTORED_HASH=$(shasum -a 256 "$DB" | awk '{print $1}')
[ "$RESTORED_HASH" = "$BACKUP_HASH" ] || {
  echo "restore-drill: FAIL restored file hash differs from backup" >&2
  exit 1
}

python3 - "$DB" <<'PY' || { echo "restore-drill: FAIL integrity/row verification" >&2; exit 1; }
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
result = con.execute("PRAGMA integrity_check").fetchone()[0]
count = con.execute("SELECT COUNT(*) FROM audit_records").fetchone()[0]
con.close()
assert result == "ok", f"integrity_check={result}"
assert count == 3, f"rows={count}"
print("restore-drill: integrity ok, rows=3")
PY

echo "restore-drill: PASS (backup -> delete -> restore -> sha256 identical, integrity ok, 3 rows)"
exit 0
