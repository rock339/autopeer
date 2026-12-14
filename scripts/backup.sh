#!/usr/bin/env bash
# Take a consistent online snapshot of the control-plane SQLite database.
#
#   ./scripts/backup.sh                       # control.db -> ./backups
#   ./scripts/backup.sh /var/lib/dn42/control.db /var/backups/dn42
#   ARCHIVE=1 ./scripts/backup.sh ...         # also write a .tar.gz
#
# VACUUM INTO copies a transactionally consistent database while the control
# plane keeps running: readers and writers are unaffected, and the snapshot
# never contains a half-written WAL. Every backup is verified with
# PRAGMA integrity_check and pinned by a .sha256 file next to it.
set -euo pipefail

DB="${1:-control.db}"
OUT="${2:-backups}"
ARCHIVE="${ARCHIVE:-0}"

log() { printf '[backup] %s\n' "$*"; }
fail() {
  printf '[backup] FAILED: %s\n' "$*" >&2
  exit 1
}

command -v sqlite3 >/dev/null 2>&1 || fail "sqlite3 is required"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"

[ -f "$DB" ] || fail "database $DB does not exist"
case "$DB$OUT" in
  *"'"*) fail "paths containing a single quote are not supported" ;;
esac

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="$OUT/control-$stamp.db"
if [ -e "$target" ]; then
  fail "$target already exists"
fi

log "snapshotting $DB -> $target"
sqlite3 -cmd ".timeout 5000" "$DB" "VACUUM INTO '$target';" || fail "VACUUM INTO failed"

integrity="$(sqlite3 "$target" "PRAGMA integrity_check;")"
[ "$integrity" = "ok" ] || fail "integrity_check on $target returned: $integrity"

tables="$(sqlite3 "$target" "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('nodes','peers','node_runtime','jobs','sessions','auth_challenges','node_requests');")"
[ "$tables" = "7" ] || fail "snapshot has $tables of the 7 expected tables"

counts="$(sqlite3 "$target" "
  SELECT 'nodes=' || (SELECT COUNT(*) FROM nodes) ||
    ' peers=' || (SELECT COUNT(*) FROM peers) ||
    ' jobs_pending=' || (SELECT COUNT(*) FROM jobs WHERE state='pending') ||
    ' jobs_running=' || (SELECT COUNT(*) FROM jobs WHERE state='running') ||
    ' jobs_dead=' || (SELECT COUNT(*) FROM jobs WHERE state='dead') ||
    ' revisions=' || COALESCE((SELECT SUM(revision) FROM node_runtime), 0);")"

( cd "$OUT" && sha256sum "$(basename "$target")" >"$(basename "$target").sha256" )
digest="$(cut -d' ' -f1 "$target.sha256")"
chmod 600 "$target" "$target.sha256"

size="$(stat -c %s "$target")"
log "backup: $target ($size bytes)"
log "sha256: $digest"
log "integrity_check: ok"
log "$counts"

if [ "$ARCHIVE" = "1" ]; then
  archive="$OUT/control-$stamp.tar.gz"
  tar -C "$OUT" -czf "$archive" "$(basename "$target")" "$(basename "$target").sha256"
  printf '%s  %s\n' "$(sha256sum "$archive" | cut -d' ' -f1)" "$(basename "$archive")" >"$archive.sha256"
  log "archive: $archive ($(stat -c %s "$archive") bytes)"
fi

log "restore with: ./scripts/restore.sh $target control.db"
