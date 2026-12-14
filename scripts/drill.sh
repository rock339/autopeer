#!/usr/bin/env bash
# Backup/restore drill: prove that a snapshot is a working control plane, not
# just a file on disk.
#
#   ./scripts/drill.sh          run the full drill, clean up, print PASS lines
#   KEEP=1 ./scripts/drill.sh   leave the work directory and processes behind
#   PORT=18120 ./scripts/drill.sh
#
# Phases:
#   1. throwaway registry + control A, register a node and one peer
#   2. start agent A, wait until the desired revision is applied and BIRD-parsed
#   3. stop both processes, back up A's database with scripts/backup.sh
#   4. restore into a new database with scripts/restore.sh
#   5. start control B and agent B on the restored database, reconcile and
#      confirm the revision advances, files parse, and the node token survived
#
# BIRD is optional: when a `bird` binary (or BIRD=/path/to/bird) is available,
# the generated node config is parse-checked after the restore.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-18100}"
PORT_B="$((PORT + 1))"
KEEP="${KEEP:-0}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dn42-drill.XXXXXX")"
CONTROL_A_PID=""
AGENT_A_PID=""
CONTROL_B_PID=""
AGENT_B_PID=""
BIRD="${BIRD:-$(command -v bird || true)}"
NODE_ID="drill-1"
ADMIN_TOKEN="drill-admin"
AGENT_TOKEN="drill-agent-token"

cleanup() {
  for pid in "$AGENT_B_PID" "$AGENT_A_PID" "$CONTROL_B_PID" "$CONTROL_A_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  if [ "$KEEP" = "1" ]; then
    echo "[drill] kept: work=$WORK control_a=$CONTROL_A_PID control_b=$CONTROL_B_PID"
    return
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { printf '[drill] %s\n' "$*"; }
fail() {
  printf '[drill] FAILED: %s\n' "$*" >&2
  for f in "$WORK"/control-a.log "$WORK"/control-b.log "$WORK"/agent-a.log "$WORK"/agent-b.log; do
    if [ -f "$f" ]; then
      echo "--- $f"
      tail -n 20 "$f"
    fi
  done
  exit 1
}

wait_health() {
  port="$1"
  for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

wait_applied() {
  port="$1"
  for _ in $(seq 1 150); do
    metrics="$(curl -fsS "http://127.0.0.1:${port}/metrics" 2>/dev/null || true)"
    if printf '%s' "$metrics" | grep -q "dn42_apply_success_total{node=\"$NODE_ID\"} [1-9]"; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

revision() {
  sqlite3 "$1" "SELECT COALESCE((SELECT revision FROM node_runtime WHERE node_id='$NODE_ID'), 0);"
}

file_count() {
  sqlite3 "$1" "SELECT COALESCE((SELECT json_array_length(json_extract(desired_json,'\$.files')) FROM node_runtime WHERE node_id='$NODE_ID'), 0);"
}

for tool in go git curl sqlite3 gzip sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

# --- 1. throwaway registry -------------------------------------------------
REGISTRY="$WORK/registry"
mkdir -p "$REGISTRY/data/aut-num" "$REGISTRY/data/route"
cat >"$REGISTRY/data/aut-num/AS4242420090" <<'EOF'
aut-num: AS4242420090
as-name: DRILL-AS
mnt-by: DRILL-MNT
source: DN42
EOF
cat >"$REGISTRY/data/aut-num/AS4242420091" <<'EOF'
aut-num: AS4242420091
as-name: DRILL-PEER
mnt-by: DRILL-MNT
source: DN42
EOF
cat >"$REGISTRY/data/route/172.20.90.0_24" <<'EOF'
route: 172.20.90.0/24
origin: AS4242420000
source: DN42
EOF
git -C "$REGISTRY" init -q -b master
git -C "$REGISTRY" add .
GIT_AUTHOR_NAME=drill GIT_AUTHOR_EMAIL=drill@example.invalid \
GIT_COMMITTER_NAME=drill GIT_COMMITTER_EMAIL=drill@example.invalid \
  git -C "$REGISTRY" commit -qm "drill registry"
cat >"$WORK/roa.json" <<'EOF'
[
  {"prefix": "172.20.90.0/24", "maxLength": 24, "asn": 4242420000}
]
EOF

# Stub router commands: the drill exercises the control plane, never the host.
STUB="$WORK/bin"
mkdir -p "$STUB"
for name in wg-quick wg birdc; do
  printf '#!/usr/bin/env sh\nexit 0\n' >"$STUB/$name"
  chmod +x "$STUB/$name"
done

log "building control and agent"
(cd "$ROOT" && go build -trimpath -o "$WORK/control" ./cmd/control)
(cd "$ROOT" && go build -trimpath -o "$WORK/agent" ./cmd/agent)

mkdir -p "$WORK/wireguard" "$WORK/bird/peers" "$WORK/data"
printf '%s\n' 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=' >"$WORK/data/wireguard.key"
chmod 600 "$WORK/data/wireguard.key"
write_agent_config() {
  cat >"$WORK/agent-$1.json" <<EOF
{
  "agent_id": "$NODE_ID",
  "control_url": "http://127.0.0.1:$2",
  "token": "$AGENT_TOKEN",
  "data_dir": "$WORK/data",
  "poll_wait_seconds": 1,
  "command_timeout_seconds": 5,
  "allow_plaintext_control": true,
  "apply": {
    "wireguard_dir": "$WORK/wireguard",
    "bird_dir": "$WORK/bird",
    "bird_config_dir": "$WORK/bird",
    "bird_peers_dir": "$WORK/bird/peers",
    "state_path": "$WORK/data/state.json",
    "backup_dir": "$WORK/data/backup",
    "wg_quick_path": "$STUB/wg-quick",
    "wg_path": "$STUB/wg",
    "birdc_path": "$STUB/birdc",
    "reload_command": ["$STUB/birdc", "configure"]
  }
}
EOF
}
write_agent_config a "$PORT"
write_agent_config b "$PORT_B"

start_control() {
  db="$1"
  port="$2"
  logfile="$3"
  "$WORK/control" \
    -listen "127.0.0.1:${port}" \
    -db "$db" \
    -api-token "$ADMIN_TOKEN" \
    -registry-repo "$WORK/mirror.git" \
    -registry-remote "$REGISTRY" \
    -roa-file "$WORK/roa.json" \
    -registry-poll 1h \
    >"$logfile" 2>&1 &
  echo $!
}

# --- 2. control A: node + peer --------------------------------------------
log "starting control A on 127.0.0.1:${PORT}"
CONTROL_A_PID="$(start_control "$WORK/a.db" "$PORT" "$WORK/control-a.log")"
wait_health "$PORT" || fail "control A did not become healthy"

curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d "{
    \"id\": \"$NODE_ID\",
    \"name\": \"drill1\",
    \"asn\": 4242420000,
    \"router_id\": \"172.20.0.1\",
    \"local_address\": \"fe80::1\",
    \"wireguard_dir\": \"$WORK/wireguard\",
    \"bird_config_dir\": \"$WORK/bird\",
    \"bird_peers_dir\": \"$WORK/bird/peers\",
    \"endpoint_host\": \"127.0.0.1\",
    \"own_prefixes4\": [\"172.20.90.0/24\"],
    \"own_prefixes6\": [\"fd42:90::/48\"],
    \"token\": \"$AGENT_TOKEN\",
    \"enabled\": true
  }" "http://127.0.0.1:${PORT}/api/v1/nodes" >/dev/null || fail "node registration failed"

curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d "{
    \"node_id\": \"$NODE_ID\",
    \"asn\": 4242420091,
    \"public_key\": \"0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=\",
    \"endpoint\": \"127.0.0.1:21001\",
    \"mtu\": 1420,
    \"peer_address\": \"fe80::91\",
    \"enable_ipv4\": true,
    \"enable_ipv6\": true,
    \"extended_next_hop\": true,
    \"description\": \"drill-peer\"
  }" "http://127.0.0.1:${PORT}/api/v1/peers" >/dev/null || fail "peer creation failed"

log "starting agent A"
"$WORK/agent" -config "$WORK/agent-a.json" >"$WORK/agent-a.log" 2>&1 &
AGENT_A_PID=$!
wait_applied "$PORT" || fail "agent A did not apply the desired state"

REV_A="$(revision "$WORK/a.db")"
FILES_A="$(file_count "$WORK/a.db")"
[ "$REV_A" -ge 1 ] || fail "control A stored revision $REV_A"
[ "$FILES_A" = "4" ] || fail "control A rendered $FILES_A files, want 4"
[ -f "$WORK/bird/node.conf" ] || fail "agent A did not write node.conf"
grep -q '# Managed by dn42-control;' "$WORK/bird/node.conf" || fail "node.conf lost the managed header"
if grep -rq '{{WG_PRIVATE_KEY}}' "$WORK/wireguard" "$WORK/bird"; then
  fail "generated files still contain the private key placeholder"
fi
log "control A: revision=$REV_A files=$FILES_A private-key=materialised"

log "stopping control A and agent A before the backup"
kill "$AGENT_A_PID" 2>/dev/null || true
wait "$AGENT_A_PID" 2>/dev/null || true
AGENT_A_PID=""
kill "$CONTROL_A_PID" 2>/dev/null || true
wait "$CONTROL_A_PID" 2>/dev/null || true
CONTROL_A_PID=""
if [ -e "$WORK/a.db-wal" ]; then
  log "note: a.db-wal still present after shutdown; restore will move it aside"
fi

# --- 3. backup -------------------------------------------------------------
log "backing up control A"
"$ROOT/scripts/backup.sh" "$WORK/a.db" "$WORK/backups" || fail "backup failed"
SNAPSHOT="$(ls -1t "$WORK"/backups/control-*.db | head -n 1)"
[ -n "$SNAPSHOT" ] || fail "no snapshot produced"
REV_BACKUP="$(revision "$SNAPSHOT")"
[ "$REV_BACKUP" = "$REV_A" ] || fail "backup revision $REV_BACKUP != live $REV_A"

# --- 4. restore ------------------------------------------------------------
log "restoring into a fresh database"
"$ROOT/scripts/restore.sh" "$SNAPSHOT" "$WORK/b.db" || fail "restore failed"
REV_B="$(revision "$WORK/b.db")"
FILES_B="$(file_count "$WORK/b.db")"
[ "$REV_B" = "$REV_A" ] || fail "restored revision $REV_B != backup $REV_A"
[ "$FILES_B" = "$FILES_A" ] || fail "restored file count $FILES_B != $FILES_A"
TOKEN_A="$(sqlite3 "$WORK/a.db" "SELECT token FROM nodes WHERE id='$NODE_ID';" | sha256sum | cut -d' ' -f1)"
TOKEN_B="$(sqlite3 "$WORK/b.db" "SELECT token FROM nodes WHERE id='$NODE_ID';" | sha256sum | cut -d' ' -f1)"
[ "$TOKEN_A" = "$TOKEN_B" ] || fail "node token changed across the restore"
log "restored: revision=$REV_B files=$FILES_B token-preserved=yes"

# --- 5. control B on the restored database ---------------------------------
log "starting control B on 127.0.0.1:${PORT_B}"
CONTROL_B_PID="$(start_control "$WORK/b.db" "$PORT_B" "$WORK/control-b.log")"
wait_health "$PORT_B" || fail "control B did not become healthy"
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:${PORT_B}/api/v1/nodes" >/dev/null \
  || fail "control B cannot list nodes"
curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "http://127.0.0.1:${PORT_B}/api/v1/nodes/$NODE_ID/peers" >/dev/null \
  || fail "control B cannot list peers"
curl -fsS "http://127.0.0.1:${PORT_B}/metrics" | grep -q 'dn42_registry_ready 1' \
  || fail "control B did not load registry facts"

log "starting agent B against the restored control"
"$WORK/agent" -config "$WORK/agent-b.json" >"$WORK/agent-b.log" 2>&1 &
AGENT_B_PID=$!

curl -fsS -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  "http://127.0.0.1:${PORT_B}/api/v1/nodes/$NODE_ID/reconcile" >/dev/null || fail "reconcile failed"
wait_applied "$PORT_B" || fail "agent B did not apply after the restore"

REV_AFTER="$(revision "$WORK/b.db")"
FILES_AFTER="$(file_count "$WORK/b.db")"
[ "$REV_AFTER" -gt "$REV_B" ] || fail "revision did not advance after restore ($REV_B -> $REV_AFTER)"
[ "$FILES_AFTER" = "$FILES_B" ] || fail "file count changed after reconcile"
curl -fsS "http://127.0.0.1:${PORT_B}/metrics" | grep -q "dn42_queue_depth{node=\"$NODE_ID\"} 0" \
  || fail "queue did not drain on control B"

if [ -n "$BIRD" ]; then
  log "parse-checking the regenerated config with $("$BIRD" --version 2>&1 | head -n 1)"
  "$BIRD" -p -c "$WORK/bird/node.conf" || fail "BIRD rejected the regenerated config"
  BIRD_RESULT="ok"
else
  log "BIRD not found; skipping the parse check (set BIRD=/path/to/bird)"
  BIRD_RESULT="skipped"
fi

log "PASS backup/restore drill"
log "  snapshot:   $(basename "$SNAPSHOT") ($(stat -c %s "$SNAPSHOT") bytes)"
log "  sha256:     $(cut -d' ' -f1 "$SNAPSHOT.sha256")"
log "  revision:   $REV_A -> restored $REV_B -> reconciled $REV_AFTER"
log "  files:      $FILES_A managed files before, $FILES_AFTER after"
log "  roles:      token preserved, registry facts loaded, queue drained"
log "  bird parse: $BIRD_RESULT"

if [ "$KEEP" = "1" ]; then
  log "KEEP=1: control B on http://127.0.0.1:${PORT_B}, work dir $WORK"
  wait
fi
