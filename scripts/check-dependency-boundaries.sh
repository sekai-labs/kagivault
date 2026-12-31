#!/usr/bin/env bash
# Dependency-boundary check (architecture test category C8).
#
# Rules come from docs/architecture.md "Dependency matrix":
#   - domain, crypto, and protocol have no internal dependencies;
#   - application depends on domain only;
#   - repository-tests depends on application and domain only;
#   - client may depend on crypto and protocol only;
#   - server and the HTTP adapter must never reach client;
#   - cli, web-wasm, and extension may depend on client, crypto, and protocol.
#
# Crates that do not exist yet are skipped, so the check runs from Phase 2 on.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

metadata="$(cargo metadata --no-deps --format-version 1)"

package_exists() {
    jq -e --arg n "$1" 'any(.packages[]; .name == $n)' <<<"$metadata" >/dev/null
}

deps_of() {
    jq -r --arg n "$1" '.packages[] | select(.name == $n) | .dependencies[] | select(.kind == null) | .name' <<<"$metadata"
}

status=0

allow_only() {
    local pkg="$1"
    shift
    package_exists "$pkg" || return 0
    local dep allowed a
    while IFS= read -r dep; do
        [[ -z "$dep" || "$dep" != kagivault-* ]] && continue
        allowed=0
        for a in "$@"; do
            [[ "$dep" == "$a" ]] && allowed=1
        done
        # The composition root may depend on any database adapter or HTTP adapter crate.
        if [[ "$pkg" == "kagivault-server" && ( "$dep" == kagivault-adapter-* || "$dep" == "kagivault-adapters-http" ) ]]; then
            allowed=1
        fi
        if [[ "$allowed" -eq 0 ]]; then
            printf 'FAIL: %s must not depend on %s\n' "$pkg" "$dep" >&2
            status=1
        fi
    done < <(deps_of "$pkg")
}

require_edge() {
    local pkg="$1" dep="$2"
    package_exists "$pkg" || return 0
    if ! deps_of "$pkg" | grep -qx "$dep"; then
        printf 'FAIL: %s must depend on %s\n' "$pkg" "$dep" >&2
        status=1
    fi
}

# Existing and planned crates, checked when present.
allow_only kagivault-domain
allow_only kagivault-crypto
allow_only kagivault-protocol
allow_only kagivault-application kagivault-domain
allow_only kagivault-repository-tests kagivault-application kagivault-domain
allow_only kagivault-adapter-postgres kagivault-application kagivault-domain
allow_only kagivault-adapter-mysql kagivault-application kagivault-domain
allow_only kagivault-adapter-sqlite kagivault-application kagivault-domain
allow_only kagivault-client kagivault-crypto kagivault-protocol
allow_only kagivault-server \
    kagivault-domain kagivault-application kagivault-protocol kagivault-crypto
allow_only kagivault-adapters-http \
    kagivault-domain kagivault-application kagivault-protocol
allow_only kagivault-cli kagivault-client kagivault-crypto kagivault-protocol
allow_only kagivault-agent
allow_only kagivault-ca
allow_only kagivault-e2e kagivault-client kagivault-crypto kagivault-protocol
allow_only kagivault-web-wasm kagivault-client kagivault-crypto kagivault-protocol
allow_only kagivault-extension kagivault-client kagivault-crypto kagivault-protocol

require_edge kagivault-application kagivault-domain
require_edge kagivault-repository-tests kagivault-application
require_edge kagivault-adapter-postgres kagivault-application
require_edge kagivault-adapter-mysql kagivault-application
require_edge kagivault-adapter-sqlite kagivault-application

# Only clients may reach the client crate; server and HTTP must not.
while IFS= read -r pkg; do
    case "$pkg" in
        kagivault-client|kagivault-cli|kagivault-e2e|kagivault-web-wasm|kagivault-extension) continue ;;
    esac
    if deps_of "$pkg" | grep -qx kagivault-client; then
        printf 'FAIL: %s must not depend on kagivault-client\n' "$pkg" >&2
        status=1
    fi
done < <(jq -r '.packages[].name' <<<"$metadata")

if [[ "$status" -ne 0 ]]; then
    exit 1
fi
echo "dependency boundaries OK"
