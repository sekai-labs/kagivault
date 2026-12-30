#!/usr/bin/env bash
# Builds the web vault stylesheet with the Tailwind standalone CLI.
#
# Set TAILWIND_BIN to use an existing binary; otherwise a pinned release is
# downloaded into the user cache directory.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

version="3.4.17"
bin="${TAILWIND_BIN:-}"

if [[ -z "$bin" ]]; then
    cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/kagivault"
    bin="$cache_dir/tailwindcss-v$version"
    if [[ ! -x "$bin" ]]; then
        case "$(uname -s)-$(uname -m)" in
            Linux-x86_64) asset="tailwindcss-linux-x64" ;;
            Linux-aarch64) asset="tailwindcss-linux-arm64" ;;
            Darwin-x86_64) asset="tailwindcss-macos-x64" ;;
            Darwin-arm64) asset="tailwindcss-macos-arm64" ;;
            *)
                echo "unsupported platform for Tailwind standalone CLI" >&2
                exit 1
                ;;
        esac
        mkdir -p "$cache_dir"
        tmp="$(mktemp)"
        trap 'rm -f "$tmp"' EXIT
        curl -fsSL --retry 3 \
            "https://github.com/tailwindlabs/tailwindcss/releases/download/v${version}/${asset}" \
            -o "$tmp"
        chmod +x "$tmp"
        mv "$tmp" "$bin"
        trap - EXIT
    fi
fi

"$bin" \
    -c tailwind.config.js \
    -i crates/adapters/http/assets/tailwind.css \
    -o crates/adapters/http/assets/app.css \
    --minify
