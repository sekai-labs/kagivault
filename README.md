# Kagivault

[![CI](https://img.shields.io/badge/CI-ci.yml-2ea44f?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Containers](https://img.shields.io/badge/Containers-containers.yml-2496ED?logo=docker&logoColor=white)](.github/workflows/containers.yml)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B%20(2024)-000000?logo=rust&logoColor=white)](Cargo.toml)
[![Axum](https://img.shields.io/badge/Axum-0.8-blue)](crates/adapters/http/Cargo.toml)
[![SQLx](https://img.shields.io/badge/SQLx-PostgreSQL%20%7C%20MySQL%20%7C%20SQLite-336791?logo=postgresql&logoColor=white)](crates/adapters)
[![WebAssembly](https://img.shields.io/badge/WebAssembly-Client%20Crypto-654FF0?logo=webassembly&logoColor=white)](crates/web-wasm)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](infra/compose.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-orange.svg)](LICENSE)

**Kagivault** is a self-hosted, zero-knowledge password manager, infrastructure secrets vault, and internal PKI/CA suite built in Rust.

> **Security notice:** Kagivault has **not** been independently security audited.
> Do not use it for real production secrets until an independent audit is completed.

Source code: https://codeberg.org/sekai-labs/kagivault

---

## Key Capabilities

- **Zero-Knowledge Personal & Team Vault:** Client-side encryption in WebAssembly (`XChaCha20-Poly1305` `KGV1` envelopes), Master Password + **Secret Key** authentication via **RFC 9807 OPAQUE**, 2FA (TOTP & recovery codes), and **Travel Mode**.
- **Organizations & Governance:** Role-based membership, groups, invitations, policies, offboarding, and append-only audit logs.
- **Infrastructure Secrets (`kagivault-cli`):** Scoped Machine Identities that fetch encrypted environment secrets and inject them directly into child process environments in memory.
- **Standalone Internal CA (`kagivault-ca` & `kagivault-agent`):** Isolated PKI container with offline Root CA and online Intermediate CA supporting `tls_server`, `mtls_workload`, `db_client`, `client_auth`, and `code_signing` profiles, CRL revocation, and automatic renewal.
- **Browser Extension:** Manifest V3 extension for Chromium, Firefox, and Safari with exact-origin matching.

---

## Quick Start (Docker Compose)

For full deployment instructions, see [Getting Started](docs/getting-started.md).

### 1. Generate Server Secrets

```bash
mkdir -p infra/secrets/ca
openssl rand -hex 32 > infra/secrets/master.key
chmod 0400 infra/secrets/master.key

cargo run -p kagivault-server -- init-opaque-setup infra/secrets/opaque_setup.bin
chmod 0400 infra/secrets/opaque_setup.bin
```

### 2. Initialize Offline Root CA & Online Intermediate CA

```bash
# Generate offline Root CA (keep ./offline-root/root_ca.key offline!)
cargo run -p kagivault-ca -- init-root --out-dir ./offline-root --cn "Kagivault Root CA" --days 3650

# Sign Intermediate CA for the runtime container
cargo run -p kagivault-ca -- init-intermediate \
  --root-cert ./offline-root/root_ca.crt \
  --root-key ./offline-root/root_ca.key \
  --out-dir ./infra/secrets/ca \
  --cn "Kagivault Intermediate CA" \
  --days 730

cp ./offline-root/root_ca.crt ./infra/secrets/ca/root_ca.crt
chmod 0444 ./infra/secrets/ca/root_ca.crt ./infra/secrets/ca/intermediate_ca.crt
chmod 0400 ./infra/secrets/ca/intermediate_ca.key
```

Create `infra/secrets/ca/provisioners.json` (see [Getting Started](docs/getting-started.md#2-initialize-the-offline-root-ca--intermediate-ca)).

### 3. Launch Services

```bash
export POSTGRES_PASSWORD="choose-a-strong-db-password"
export KAGIVAULT_DOMAIN="vault.example.com"
export KAGIVAULT_SERVER_KEY_ID="$(openssl rand -hex 16)"

docker compose -f infra/compose.yml up -d --build
```

### 4. Bootstrap First User

```bash
docker compose -f infra/compose.yml exec kagivault \
  kagivault-server bootstrap-invite you@example.com 86400
```

Open `https://<KAGIVAULT_DOMAIN>/app/vault`, switch to **Create account**, and register with the printed `invitation_token`.

---

## Install CLI & Agent

### Linux (Debian / Ubuntu / Arch / Generic) & macOS

```sh
curl -fsSL https://codeberg.org/sekai-labs/kagivault/raw/branch/main/scripts/install.sh | sh
```

- **Debian / Ubuntu (`.deb`):** Download `kagivault-cli_<version>_amd64.deb` (or `arm64`) from Releases and run `sudo dpkg -i kagivault-cli_*.deb`.
- **Arch Linux:** Build and install with [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD) (`makepkg -si`).

### Windows (PowerShell)

```powershell
irm https://codeberg.org/sekai-labs/kagivault/raw/branch/main/scripts/install.ps1 | iex
```

---

## Common CLI & Agent Commands

```bash
# Inject environment secrets into a service process
kagivault-cli run --server https://vault.example.com --environment <env-uuid> -- ./my-app

# Enroll and auto-renew an internal mTLS certificate via kagivault-ca
KAGIVAULT_CA_TOKEN="..." kagivault-agent daemon \
  --ca-url http://kagivault-ca:8443 \
  --profile mtls_workload \
  --sans billing.internal.local \
  --cert-out /etc/ssl/billing/tls.crt \
  --key-out /etc/ssl/billing/tls.key \
  --reload-cmd "systemctl reload billing"

# Build MV3 browser extension packages (Chromium, Firefox, Safari)
./scripts/build-extension.sh
```

---

## Documentation

- [Documentation Index](docs/README.md)
- [Getting Started](docs/getting-started.md)
- [User Guide](docs/user-guide.md)
- [CA & Certificates](docs/ca-and-certificates.md)
- [Configuration & Operations](docs/configuration.md)

---

## Verification & CI Pipeline

The CI pipeline ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs formatting, Clippy (`-D warnings`), `cargo deny`, dependency-boundary enforcement, database contract tests (SQLite, PostgreSQL, MySQL), agent/ACME E2E, canary secret scanning, and Playwright browser tests:

```bash
./scripts/test-all.sh
```

Requires Rust, Docker, Node/npm (Playwright), and OpenSSL.

---

## License

- [LICENSE](LICENSE) (GNU AGPL v3.0 — `AGPL-3.0-only`)
- [NOTICE](NOTICE.md)
