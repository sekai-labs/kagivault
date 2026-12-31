#!/usr/bin/env bash
# Kagivault full verification flow (local + CI).
# Fails on the first error; never skips or weakens a check.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

pg_container=""
mysql_container=""
cleanup() {
  [[ -n "$pg_container" ]] && docker rm -f "$pg_container" >/dev/null 2>&1 || true
  [[ -n "$mysql_container" ]] && docker rm -f "$mysql_container" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> fmt"
cargo fmt --all -- --check

echo "==> clippy (-D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> cargo deny"
cargo deny check

echo "==> dependency boundaries"
./scripts/check-dependency-boundaries.sh

echo "==> canary scanner self-test"
./scripts/canary-scan.sh --self-test

echo "==> unit and contract tests (workspace, SQLite)"
cargo test --workspace

command -v docker >/dev/null || { echo "docker is required for database contract E2E" >&2; exit 2; }

echo "==> PostgreSQL contract tests (disposable container)"
pg_container="kgv-test-pg-$$"
docker run -d --rm --name "$pg_container" \
  -e POSTGRES_USER=kagivault -e POSTGRES_PASSWORD=test -e POSTGRES_DB=kagivault \
  -p 127.0.0.1::5432 postgres:16-alpine >/dev/null
pg_port="$(docker port "$pg_container" 5432/tcp | sed -n "1p" | sed 's/.*://')"
for _ in $(seq 1 60); do
  docker exec "$pg_container" pg_isready -h 127.0.0.1 -U kagivault -d kagivault >/dev/null 2>&1 && break
  sleep 0.5
done
docker exec "$pg_container" pg_isready -h 127.0.0.1 -U kagivault -d kagivault >/dev/null
KAGIVAULT_REQUIRE_DB_TESTS=1 \
KAGIVAULT_TEST_POSTGRES_URL="postgres://kagivault:test@127.0.0.1:${pg_port}/kagivault" \
cargo test -p kagivault-adapter-postgres --test contract

echo "==> MySQL contract tests (disposable container)"
mysql_container="kgv-test-mysql-$$"
docker run -d --rm --name "$mysql_container" \
  -e MYSQL_ROOT_PASSWORD=root-test -e MYSQL_DATABASE=kagivault \
  -e MYSQL_USER=kagivault -e MYSQL_PASSWORD=test \
  -p 127.0.0.1::3306 mysql:8 >/dev/null
mysql_port="$(docker port "$mysql_container" 3306/tcp | sed -n "1p" | sed 's/.*://')"
for _ in $(seq 1 90); do
  docker exec "$mysql_container" mysql -h 127.0.0.1 -ukagivault -ptest -e 'SELECT 1' kagivault >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$mysql_container" mysql -h 127.0.0.1 -ukagivault -ptest -e 'SELECT 1' kagivault >/dev/null
KAGIVAULT_REQUIRE_DB_TESTS=1 \
KAGIVAULT_TEST_MYSQL_URL="mysql://kagivault:test@127.0.0.1:${mysql_port}/kagivault?ssl-mode=disabled" \
cargo test -p kagivault-adapter-mysql --test contract

echo "==> build binaries"
cargo build -p kagivault-server -p kagivault-cli -p kagivault-e2e -p kagivault-agent

echo "==> certificate agent E2E (reload failure and partial write)"
./scripts/e2e-agent.sh

echo "==> server/CLI/organization/secret E2E + canary scan"
e2e_work="$(mktemp -d)"
canary="kgv-e2e-canary-$(openssl rand -hex 16)"
KAGIVAULT_E2E_SECRET="$canary" \
target/debug/kagivault-e2e \
  --server-bin target/debug/kagivault-server \
  --cli-bin target/debug/kagivault-cli \
  --work-dir "$e2e_work"
KAGIVAULT_CANARY_VALUES="$canary" ./scripts/canary-scan.sh "$e2e_work"
rm -rf "$e2e_work"

echo "==> ACME DNS-01 E2E against Pebble"
./scripts/e2e-acme.sh

echo "==> build web-wasm assets"
cargo build --release --locked -p kagivault-web-wasm --target wasm32-unknown-unknown
mkdir -p "$root/web-assets"
wasm-bindgen --target web --out-dir "$root/web-assets" \
  "$root/target/wasm32-unknown-unknown/release/kagivault_web_wasm.wasm"

echo "==> Playwright browser, extension, and screenshots"
if [[ ! -d tests/e2e/node_modules/playwright-core ]]; then
  (cd tests/e2e && npm install --no-audit --no-fund)
fi
if [[ -z "${CHROMIUM_PATH:-}" ]] && ! ls "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux64/chrome >/dev/null 2>&1; then
  (cd tests/e2e && node_modules/.bin/playwright-core install chromium)
fi
node tests/e2e/run.mjs

echo "All checks passed."
