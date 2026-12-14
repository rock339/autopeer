#!/usr/bin/env bash
# Restore a control-plane database from a backup.sh snapshot.
#
#   ./scripts/restore.sh backups/control-20261215T010203Z.db /var/lib/dn42/control.db
#   FORCE=1 ./scripts/restore.sh <snapshot> <target>   # target looks live
#
# The script refuses to run while the target still has a -wal/-shm file (the
# control plane is running or crashed), because replaying a stale WAL into a
# freshly copied database corrupts it. Existing target files are moved aside,
# never deleted, so the rollback is a single mv.
set -euo pipefail

SOURCE="${1:-}"
TARGET="${2:-control.db}"
FORCE="${FORCE:-0}"

log() { printf '[restore] %s\n' "$*"; }
fail() {
  printf '[restore] FAILED: %s\n' "$*" >&2
  exit 1
}

command -v sqlite3 >/dev/null 2>&1 || fail "sqlite3 is required"
[ -n "$SOURCE" ] || fail "usage: scripts/restore.sh <backup.db> [target.db]"
[ -f "$SOURCE" ] || fail "backup $SOURCE does not exist"

if [ "$(cd "$(dirname "$SOURCE")" && pwd)/$(basename "$SOURCE")" = \
     "$(cd "$(dirname "$TARGET")" 2>/dev/null && pwd)/$(basename "$TARGET")" ]; then
  fail "source and target are the same file"
fi

if [ -f "$SOURCE.sha256" ]; then
  ( cd "$(dirname "$SOURCE")" && sha256sum -c "$(basename "$SOURCE").sha256" ) \
    || fail "checksum verification failed for $SOURCE"
  log "checksum: ok"
else
  log "checksum: no $SOURCE.sha256 found, skipping"
fi

integrity="$(sqlite3 "$SOURCE" "PRAGMA integrity_check;")"
[ "$integrity" = "ok" ] || fail "source integrity_check returned: $integrity"
log "source integrity_check: ok"

# A lingering -wal/-shm file is normal after a crashed or SIGKILLed process, so
# it is not evidence that the database is in use. Ask the kernel instead: any
# process with an open descriptor on the database (or its WAL) must be stopped
# first, because the files are about to be moved aside.
db_in_use() {
  for fd in /proc/[0-9]*/fd/*; do
    [ -L "$fd" ] || continue
    link="$(readlink "$fd" 2>/dev/null || true)"
    case "$link" in
      "$TARGET" | "$TARGET-wal" | "$TARGET-shm") return 0 ;;
    esac
  done
  return 1
}

if [ -e "$TARGET" ] && db_in_use; then
  if [ "$FORCE" != "1" ]; then
    fail "$TARGET is open by a running process; stop the control plane first (or FORCE=1)"
  fi
  log "warning: $TARGET is still open by another process, continuing because FORCE=1"
fi

mkdir -p "$(dirname "$TARGET")"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
if [ -e "$TARGET" ]; then
  previous="$TARGET.pre-restore.$stamp"
  mv "$TARGET" "$previous"
  log "existing database moved to $previous"
fi
for suffix in -wal -shm; do
  if [ -e "$TARGET$suffix" ]; then
    mv "$TARGET$suffix" "$TARGET.pre-restore.$stamp$suffix"
    log "stale $suffix moved aside"
  fi
done

cp "$SOURCE" "$TARGET"
chmod 600 "$TARGET"

restored="$(sqlite3 "$TARGET" "PRAGMA integrity_check;")"
[ "$restored" = "ok" ] || fail "restored database failed integrity_check: $restored"

counts="$(sqlite3 "$TARGET" "
  SELECT 'nodes=' || (SELECT COUNT(*) FROM nodes) ||
    ' peers=' || (SELECT COUNT(*) FROM peers) ||
    ' jobs_pending=' || (SELECT COUNT(*) FROM jobs WHERE state='pending') ||
    ' jobs_running=' || (SELECT COUNT(*) FROM jobs WHERE state='running') ||
    ' revisions=' || COALESCE((SELECT SUM(revision) FROM node_runtime), 0);")"

log "restored $TARGET from $SOURCE"
log "integrity_check: ok"
log "$counts"
if [ -e "$TARGET.pre-restore.$stamp" ]; then
  log "roll back with: mv $TARGET.pre-restore.$stamp $TARGET"
fi
log "next: start the control plane, then reconcile affected nodes"
