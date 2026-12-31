#!/usr/bin/env bash
# ACME DNS-01 end-to-end against a disposable Pebble CA.
# Uses a local Cloudflare-compatible API mock and authoritative UDP DNS server.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
command -v docker >/dev/null || { echo "docker is required for ACME E2E" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required for ACME E2E" >&2; exit 2; }

work="$(mktemp -d)"
container="kgv-pebble-$$"
mock_pid=""
cleanup() {
  [[ -n "$mock_pid" ]] && kill "$mock_pid" 2>/dev/null || true
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# Local CA + server certificate for Pebble's HTTPS directory endpoint.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.pem" \
  -days 2 -subj "/CN=Kagivault Pebble Test CA" >/dev/null 2>&1
cat > "$work/server.ext" <<'EXT'
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EXT
openssl req -newkey rsa:2048 -nodes -keyout "$work/server.key" -out "$work/server.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -out "$work/server.crt" -days 2 -extfile "$work/server.ext" >/dev/null 2>&1

cat > "$work/pebble-config.json" <<JSON
{
  "pebble": {
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "/certs/server.crt",
    "privateKey": "/certs/server.key",
    "httpPort": 5002,
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false
  }
}
JSON

cargo build -p kagivault-e2e --bin acme_mock >/dev/null
cargo build -p kagivault-agent >/dev/null
target/debug/acme_mock >"$work/mock.log" 2>&1 &
mock_pid=$!

docker run --rm --name "$container" --network host \
  -e PEBBLE_VA_NOSLEEP=1 \
  -e PEBBLE_WFE_NONCEREJECT=0 \
  -v "$work/pebble-config.json:/pebble-config.json:ro" \
  -v "$work/server.crt:/certs/server.crt:ro" \
  -v "$work/server.key:/certs/server.key:ro" \
  ghcr.io/letsencrypt/pebble:latest \
  -config /pebble-config.json -dnsserver 127.0.0.1:15353 >"$work/pebble.log" 2>&1 &
pebble_pid=$!

ready=0
for _ in $(seq 1 100); do
  if curl -sf --cacert "$work/ca.pem" https://localhost:14000/dir >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$pebble_pid" 2>/dev/null && ! docker ps --format '{{.Names}}' | grep -qx "$container"; then
    break
  fi
  sleep 0.2
done
if [[ "$ready" -ne 1 ]]; then
  echo "Pebble did not become ready" >&2
  cat "$work/pebble.log" >&2 || true
  cat "$work/mock.log" >&2 || true
  exit 1
fi

if ! KAGIVAULT_ACME_CLOUDFLARE_TOKEN="test-token" \
KAGIVAULT_ACME_CLOUDFLARE_ZONE_ID="zone-e2e" \
target/debug/kagivault-agent acme \
  --domains "app.example.com" \
  --email "e2e@example.test" \
  --directory "https://localhost:14000/dir" \
  --cloudflare-api-base "http://127.0.0.1:19090/client/v4" \
  --acme-ca-cert "$work/ca.pem" \
  --cert-out "$work/cert.pem" \
  --key-out "$work/key.pem"; then
  echo "--- pebble log ---" >&2
  cat "$work/pebble.log" >&2 || true
  echo "--- mock log ---" >&2
  cat "$work/mock.log" >&2 || true
  exit 1
fi

grep -q "BEGIN CERTIFICATE" "$work/cert.pem"
grep -q "BEGIN PRIVATE KEY" "$work/key.pem"
mode="$(stat -c '%a' "$work/key.pem")"
[[ "$mode" == "600" ]] || { echo "agent private key mode is $mode, expected 600" >&2; exit 1; }
echo "ACME Pebble E2E OK"
