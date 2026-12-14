#!/usr/bin/env bash
# Cross-compile release artifacts with build metadata and checksums.
#
#   ./scripts/release.sh
#   VERSION=1.2.0 DIST_DIR=/tmp/out ./scripts/release.sh
#   PLATFORMS="linux/amd64 linux/arm64" ./scripts/release.sh
#
# Outputs, per binary and platform, a gzip-compressed static binary plus a
# SHA256SUMS file covering every artifact. The metadata lands in
# dn42-autopeer/internal/version via -ldflags, so `dn42-control -version`
# reports the same commit and timestamp that the checksum file pins.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-go}"
VERSION="${VERSION:-dev}"
COMMIT="${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
BUILD_DATE="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
DIST_DIR="${DIST_DIR:-$ROOT/dist}"
PLATFORMS="${PLATFORMS:-linux/amd64 linux/arm64}"
BINARIES="${BINARIES:-autopeer control agent dn42ctl}"

log() { printf '[release] %s\n' "$*"; }
fail() {
  printf '[release] FAILED: %s\n' "$*" >&2
  exit 1
}

command -v "$GO" >/dev/null 2>&1 || fail "go toolchain not found (set GO=...)"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required"
command -v gzip >/dev/null 2>&1 || fail "gzip is required"

mkdir -p "$DIST_DIR"
DIST_DIR="$(cd "$DIST_DIR" && pwd)"

LDFLAGS="-s -w"
LDFLAGS="$LDFLAGS -X dn42-autopeer/internal/version.Version=$VERSION"
LDFLAGS="$LDFLAGS -X dn42-autopeer/internal/version.Commit=$COMMIT"
LDFLAGS="$LDFLAGS -X dn42-autopeer/internal/version.Date=$BUILD_DATE"

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  x86_64) host_arch=amd64 ;;
  aarch64 | arm64) host_arch=arm64 ;;
  *) host_arch="$(uname -m)" ;;
esac

artifact_name() {
  case "$1" in
    autopeer) printf 'dn42-autopeer' ;;
    control) printf 'dn42-control' ;;
    agent) printf 'dn42-agent' ;;
    *) printf '%s' "$1" ;;
  esac
}

log "version=$VERSION commit=$COMMIT built=$BUILD_DATE"
log "platforms: $PLATFORMS"

artifacts=()
for platform in $PLATFORMS; do
  os="${platform%%/*}"
  arch="${platform##*/}"
  [ "$os" != "$platform" ] || fail "platform must be os/arch, got '$platform'"

  for binary in $BINARIES; do
    name="$(artifact_name "$binary")_${os}_${arch}"
    out="$DIST_DIR/$name"

    log "building $name"
    (cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
      "$GO" build -trimpath -ldflags "$LDFLAGS" -o "$out" "./cmd/$binary") \
      || fail "build failed for $name"

    # Smoke-test the artifact when it can run on this host: a wrong ldflags
    # path or a stale variable name fails here instead of on a router.
    if [ "$os" = "$host_os" ] && [ "$arch" = "$host_arch" ]; then
      reported="$("$out" -version 2>&1)" || fail "$name -version exited non-zero"
      case "$reported" in
        *"commit $COMMIT"*) ;;
        *) fail "$name reports '$reported', want commit $COMMIT" ;;
      esac
      case "$reported" in
        *"built $BUILD_DATE"*) ;;
        *) fail "$name reports '$reported', want built $BUILD_DATE" ;;
      esac
      log "  -version: $reported"
    fi

    gzip -9 -n -f "$out"
    artifacts+=("$name.gz")
  done
done

(
  cd "$DIST_DIR"
  rm -f SHA256SUMS
  sha256sum "${artifacts[@]}" >SHA256SUMS
)

log "artifacts in $DIST_DIR"
for artifact in "${artifacts[@]}"; do
  size="$(stat -c %s "$DIST_DIR/$artifact" 2>/dev/null || wc -c <"$DIST_DIR/$artifact")"
  printf '  %-34s %9s bytes\n' "$artifact" "$size"
done
printf '  %-34s %9s bytes\n' "SHA256SUMS" "$(stat -c %s "$DIST_DIR/SHA256SUMS")"
log "verify with: (cd $DIST_DIR && sha256sum -c SHA256SUMS)"
