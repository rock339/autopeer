#!/bin/sh
# Start BIRD (once a config exists) and then the agent. BIRD runs in the same
# container so birdc reloads issued by the agent reach a live daemon.
set -eu
mkdir -p /run/bird /var/lib/dn42-agent /var/log

if [ -f /etc/bird/dn42/node.conf ]; then
  bird -c /etc/bird/dn42/node.conf >/var/log/bird.log 2>&1 || true
fi

(
  while true; do
    if [ -f /etc/bird/dn42/node.conf ] && ! pgrep -x bird >/dev/null 2>&1; then
      bird -c /etc/bird/dn42/node.conf >>/var/log/bird.log 2>&1 || true
    fi
    sleep 5
  done
) &

exec /usr/local/bin/agent -config /etc/dn42/agent.json
