#!/bin/sh
# Fix ownership of the data volume, then drop privileges to the dn42 user.
set -eu
mkdir -p /var/lib/dn42
chown -R dn42:dn42 /var/lib/dn42
exec gosu dn42 /usr/local/bin/autopeer "$@"
