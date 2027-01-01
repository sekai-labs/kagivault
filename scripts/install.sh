#!/usr/bin/env sh
# Kagivault CLI & Agent universal installer (Linux x86_64/arm64, macOS arm64).
# Usage:
#   curl -fsSL https://codeberg.org/sekai-labs/kagivault/raw/branch/main/scripts/install.sh | sh
set -eu

REPO_SLUG="${KAGIVAULT_REPO:-sekai-labs/kagivault}"
VERSION="${KAGIVAULT_VERSION:-latest}"
BASE_URL="${KAGIVAULT_BASE_URL:-https://github.com/${REPO_SLUG}/releases}"

if [ -n "${KAGIVAULT_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$KAGIVAULT_INSTALL_DIR"
elif [ "$(id -u)" -eq 0 ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

ARCHIVE="kagivault-cli-${TARGET}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  DOWNLOAD_URL="${BASE_URL}/latest/download/${ARCHIVE}"
  CHECKSUM_URL="${BASE_URL}/latest/download/sha256sums.txt"
else
  DOWNLOAD_URL="${BASE_URL}/download/${VERSION}/${ARCHIVE}"
  CHECKSUM_URL="${BASE_URL}/download/${VERSION}/sha256sums.txt"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} from ${DOWNLOAD_URL}..."
curl -fsSL "$DOWNLOAD_URL" -o "${TMP_DIR}/${ARCHIVE}"

curl -fsSL "$CHECKSUM_URL" -o "${TMP_DIR}/sha256sums.txt"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${ARCHIVE}\$" sha256sums.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep " ${ARCHIVE}\$" sha256sums.txt | shasum -a 256 -c -)
else
  echo "A SHA-256 checksum tool (sha256sum or shasum) is required to verify ${ARCHIVE}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 0755 "${TMP_DIR}/kagivault-cli" "${INSTALL_DIR}/kagivault-cli"
install -m 0755 "${TMP_DIR}/kagivault-agent" "${INSTALL_DIR}/kagivault-agent"

echo "Installed kagivault-cli and kagivault-agent to ${INSTALL_DIR}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
