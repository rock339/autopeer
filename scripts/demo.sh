#!/usr/bin/env bash
# One-command local demo: temporary registry + control + agent with stub
# router commands. Nothing outside the temp directory is touched.
#
#   ./scripts/demo.sh            start, exercise the portal, then clean up
#   KEEP=1 ./scripts/demo.sh     leave the processes running for inspection
#   PORT=18081 ./scripts/demo.sh use another port
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-18080}"
KEEP="${KEEP:-0}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dn42-demo.XXXXXX")"
CONTROL_PID=""
AGENT_PID=""

cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "demo kept: work=$WORK control_pid=${CONTROL_PID:-none} agent_pid=${AGENT_PID:-none}"
    return
  fi
  [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$CONTROL_PID" ] && kill "$CONTROL_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { printf '[demo] %s\n' "$*"; }
fail() {
  printf '[demo] FAILED: %s\n' "$*" >&2
  [ -f "$WORK/control.log" ] && tail -n 20 "$WORK/control.log" >&2
  [ -f "$WORK/agent.log" ] && tail -n 20 "$WORK/agent.log" >&2
  exit 1
}

command -v git >/dev/null || fail "git is required"
command -v curl >/dev/null || fail "curl is required"
command -v go >/dev/null || fail "go is required"

# --- temporary registry -----------------------------------------------------
REGISTRY="$WORK/registry"
mkdir -p "$REGISTRY/data/aut-num" "$REGISTRY/data/as-set" "$REGISTRY/data/route"
cat > "$REGISTRY/data/aut-num/AS4242420090" <<'EOF'
aut-num: AS4242420090
as-name: DEMO-AS
mnt-by: DEMO-MNT
source: DN42
EOF
cat > "$REGISTRY/data/as-set/AS-DEMO" <<'EOF'
as-set: AS-DEMO
members: AS4242420091, AS4242420092
mnt-by: DEMO-MNT
source: DN42
EOF
cat > "$REGISTRY/data/route/172.20.90.0_24" <<'EOF'
route: 172.20.90.0/24
origin: AS4242420000
source: DN42
EOF
git -C "$REGISTRY" init -q -b master
git -C "$REGISTRY" add .
GIT_AUTHOR_NAME=demo GIT_AUTHOR_EMAIL=demo@example.invalid \
GIT_COMMITTER_NAME=demo GIT_COMMITTER_EMAIL=demo@example.invalid \
  git -C "$REGISTRY" commit -qm "demo registry"

cat > "$WORK/roa.json" <<'EOF'
[
  {"prefix": "172.20.90.0/24", "maxLength": 24, "asn": 4242420000}
]
EOF

# --- stub router commands ---------------------------------------------------
STUB="$WORK/bin"
mkdir -p "$STUB"
for name in wg-quick wg birdc; do
  cat > "$STUB/$name" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
  chmod +x "$STUB/$name"
done

# --- build ------------------------------------------------------------------
log "building control and agent"
(cd "$ROOT" && go build -o "$WORK/control" ./cmd/control)
(cd "$ROOT" && go build -o "$WORK/agent" ./cmd/agent)

mkdir -p "$WORK/wireguard" "$WORK/bird/peers" "$WORK/data"
# The agent refuses to start without a syntactically valid private key.
printf '%s\n' 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=' >"$WORK/data/wireguard.key"
chmod 600 "$WORK/data/wireguard.key"
cat > "$WORK/agent.json" <<EOF
{
  "agent_id": "demo-1",
  "control_url": "http://127.0.0.1:${PORT}",
  "token": "demo-agent-token",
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

# --- control ----------------------------------------------------------------
log "starting control on 127.0.0.1:${PORT}"
"$WORK/control" \
  -listen "127.0.0.1:${PORT}" \
  -db "$WORK/control.db" \
  -api-token demo-admin \
  -bootstrap-admin demo:demo-password \
  -registry-repo "$WORK/mirror.git" \
  -registry-remote "$REGISTRY" \
  -roa-file "$WORK/roa.json" \
  -registry-poll 1h \
  -demo-asn 4242420090 \
  -cookie-insecure \
  >"$WORK/control.log" 2>&1 &
CONTROL_PID=$!

for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 || fail "control did not become healthy"

# --- seed a node ------------------------------------------------------------
NODE_JSON=$(cat <<EOF
{
  "id": "demo-1",
  "name": "sin1",
  "asn": 4242420000,
  "router_id": "172.20.0.1",
  "local_address": "fe80::1",
  "wireguard_dir": "$WORK/wireguard",
  "bird_config_dir": "$WORK/bird",
  "bird_peers_dir": "$WORK/bird/peers",
  "endpoint_host": "127.0.0.1",
  "own_prefixes4": ["172.20.90.0/24"],
  "own_prefixes6": ["fd42:90::/48"],
  "token": "demo-agent-token",
  "enabled": true
}
EOF
)
curl -fsS -X POST \
  -H "Authorization: Bearer demo-admin" \
  -H "Content-Type: application/json" \
  -d "$NODE_JSON" \
  "http://127.0.0.1:${PORT}/api/v1/nodes" >/dev/null || fail "node registration failed"

log "starting agent demo-1"
"$WORK/agent" -config "$WORK/agent.json" >"$WORK/agent.log" 2>&1 &
AGENT_PID=$!
sleep 1

# --- walk the user portal ---------------------------------------------------
COOKIES="$WORK/cookies"
curl -fsS -c "$COOKIES" -X POST "http://127.0.0.1:${PORT}/demo/login" -o /dev/null \
  || fail "demo login failed"

PEER_FORM="node_id=demo-1&public_key=0123456789abcdefghijklmnopqrstuvwxyzABCDEFG%3D&peer_address=fe80%3A%3A90&mtu=1420&enable_ipv4=1&enable_ipv6=1&extended_next_hop=1&as_set=AS-DEMO&description=demo-peer"
PREVIEW="$WORK/preview.html"
curl -fsS -b "$COOKIES" -X POST -d "$PEER_FORM" \
  "http://127.0.0.1:${PORT}/portal/preview" -o "$PREVIEW" || fail "preview failed"
grep -q "确认对端" "$PREVIEW" || fail "preview page missing confirmation"

STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIES" -X POST -d "$PEER_FORM" \
  "http://127.0.0.1:${PORT}/portal/peers")
[ "$STATUS" = "303" ] || fail "peer creation returned HTTP $STATUS"

# --- wait for the agent to apply -------------------------------------------
log "waiting for the agent to apply revision 1"
APPLIED=0
for _ in $(seq 1 100); do
  METRICS=$(curl -fsS "http://127.0.0.1:${PORT}/metrics" || true)
  if printf '%s' "$METRICS" | grep -q 'dn42_apply_success_total{node="demo-1"} 1'; then
    APPLIED=1
    break
  fi
  sleep 0.2
done
[ "$APPLIED" = "1" ] || fail "agent did not report a successful apply"

log "applied files:"
find "$WORK/wireguard" "$WORK/bird" -type f -name '*.conf' -print | sort | sed 's/^/  /'

log "metrics of interest:"
curl -fsS "http://127.0.0.1:${PORT}/metrics" \
  | grep -E 'dn42_(queue_depth|apply_success_total|apply_failures_total|registry_ready|dead_letters)' \
  | sed 's/^/  /'

log "portal:  http://127.0.0.1:${PORT}/portal"
log "login:   http://127.0.0.1:${PORT}/login"
log "metrics: http://127.0.0.1:${PORT}/metrics"
log "work dir: $WORK"

if [ "$KEEP" = "1" ]; then
  log "KEEP=1: leaving control and agent running (Ctrl+C to stop)"
  trap - EXIT
  wait
fi
