#!/usr/bin/env bash
# Generate a demo CA, a control server certificate (SAN: control, localhost,
# 127.0.0.1) and an agent client certificate for mutual TLS.
#
#   ./deploy/tls/gen-certs.sh [output-dir]
set -euo pipefail

OUT="${1:-$(cd "$(dirname "$0")" && pwd)/../compose/certs}"
mkdir -p "$OUT"
cd "$OUT"

if [ -f ca.pem ]; then
  echo "using existing CA in $OUT" >&2
else
  openssl genrsa -out ca-key.pem 2048
  openssl req -x509 -new -key ca-key.pem -sha256 -days 3650 \
    -subj "/CN=dn42-autopeer-ca" -out ca.pem
fi

openssl genrsa -out server-key.pem 2048
openssl req -new -key server-key.pem -subj "/CN=control" -out server.csr
cat > server.ext <<'EOF'
subjectAltName=DNS:control,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -days 825 -sha256 -extfile server.ext -out server.pem

openssl genrsa -out agent-key.pem 2048
openssl req -new -key agent-key.pem -subj "/CN=dn42-agent" -out agent.csr
cat > agent.ext <<'EOF'
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in agent.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -days 825 -sha256 -extfile agent.ext -out agent.pem

rm -f server.csr server.ext agent.csr agent.ext ca.srl
chmod 600 ca-key.pem server-key.pem agent-key.pem

echo "certificates written to $OUT"
echo "  ca.pem server.pem server-key.pem agent.pem agent-key.pem"
