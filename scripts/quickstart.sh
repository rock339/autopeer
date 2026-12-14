#!/usr/bin/env bash
# One-command local start: build (if needed) and run the control plane with an
# embedded SQLite database. No external services, no config file.
#
#   ./scripts/quickstart.sh
#   PORT=9000 DATA_DIR=/var/lib/dn42 ./scripts/quickstart.sh
#   ./scripts/quickstart.sh -bootstrap-admin admin:change-me-now   # 非交互初始化
#
# 首次启动打开 http://127.0.0.1:8080/ 并按向导创建管理员。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-8080}"
DATA_DIR="${DATA_DIR:-$ROOT/data}"
BIN="${BIN:-$ROOT/bin/autopeer}"

log() { printf '[quickstart] %s\n' "$*"; }

mkdir -p "$DATA_DIR"

if [ ! -x "$BIN" ]; then
  command -v go >/dev/null 2>&1 || {
    printf '[quickstart] 未找到 %s，也没有 Go 工具链。\n' "$BIN" >&2
    printf '[quickstart] 可用 Docker：docker compose -f deploy/compose/docker-compose.quick.yml up --build\n' >&2
    exit 1
  }
  log "building $BIN"
  mkdir -p "$(dirname "$BIN")"
  (cd "$ROOT" && go build -trimpath -o "$BIN" ./cmd/autopeer)
fi

log "data dir: $DATA_DIR"
log "打开 http://127.0.0.1:${PORT}/ 完成首次初始化"
log "停止: Ctrl+C"

exec "$BIN" serve -listen "127.0.0.1:${PORT}" -db "$DATA_DIR/control.db" "$@"
