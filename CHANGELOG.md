# Changelog

## [v0.2.0] - 2026-12-31

### Added
- **Standalone Internal CA Service (`kagivault-ca`):**
  - Isolated crate ([crates/ca](crates/ca)) and dedicated container ([Dockerfile.ca](Dockerfile.ca)) wired into [infra/compose.yml](infra/compose.yml) with strict dependency boundaries.
  - Offline CA initialization commands (`init-root`, `init-intermediate`) so `root_ca.key` never enters the runtime container.
  - Multi-platform X.509 certificate profiles (`tls_server`, `mtls_workload`, `db_client`, `client_auth`, `code_signing`) with CSR signature verification, SAN allowlists, and TTL clamping.
  - HTTP API (`/v1/health`, `/v1/roots`, `/v1/sign`, `/v1/revoke`, `/v1/crl.pem`) backed by an isolated SQLite store for issued and revoked serials.
- **Agent Auto-Enrollment & Renewal (`kagivault-agent`):**
  - Added `enroll` and `daemon` subcommands for local key/CSR generation, atomic certificate/key installation with reload rollback, and automatic renewal when `< 1/3` TTL remains.
- **Container Export Pipeline:**
  - Added [`.github/workflows/containers.yml`](.github/workflows/containers.yml) to build, push, and export `.tar` archives for both `kagivault` and `kagivault-ca`.
- **Documentation:**
  - Rewrote user and operator documentation in English under [`docs/`](docs/README.md) and updated [`README.md`](README.md) with tech/pipeline badges and quick-start instructions.

## [v0.1.0] - 2026-12-31
- Initial release of Kagivault (`kagivault-server`, `kagivault-cli`, `kagivault-agent`, `kagivault-web-wasm`, and `kagivault-extension`).
