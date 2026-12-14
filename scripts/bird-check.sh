#!/usr/bin/env sh
# Parse-check BIRD configuration files without starting the daemon.
# Usage: scripts/bird-check.sh [file ...]
# Defaults to every testdata/bird/*.conf fixture.
set -eu

BIRD="${BIRD:-bird}"

if [ "$#" -eq 0 ]; then
  set -- testdata/bird/*.conf
fi

for file in "$@"; do
  if [ ! -f "$file" ]; then
    echo "bird-check: missing $file" >&2
    exit 1
  fi
  echo "bird-check: $file"
  "$BIRD" -p -c "$file"
done
