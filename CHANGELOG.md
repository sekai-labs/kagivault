# Changelog

## [v0.2.3] - 2027-01-02

### Changed
- **Compact Web UI & Split Organization Tabs:** Tightened vertical rhythm and card/list heights across Account, Organizations, and Organization Detail pages; separated `Secrets` and `Machines & Tokens` into distinct tabs and `Policies & Offboard` and `Audit Events` into distinct tabs.
- **Expanded Playwright E2E:** Added coverage for registration tab toggling, vault item editing and lock/unlock flows, TOTP 2FA enrollment, organization creation, and all 7 organization tabs.

### Fixed
- **Client IP Rate-Limit & Proxy Handling:** Honored trusted proxies for client IP rate-limit keys and kept LAN/VPN client IPs in forwarded-for fallback.
- **CI & Packaging:** Pinned `PKGBUILD` to the `v0.2.2` source archive checksum and prevented macOS runner queue stalls in the containers workflow.

## [v0.2.2] - 2027-01-02

### Added
- **Cursor Pagination:** Paginated endpoints for organizations, vault, collections, access grants, key grants, sessions, and machine identities, with SQLite, PostgreSQL, and MySQL adapters and `0008` paging indexes.
- **Web UI Rework:** Organization workspace tabs for members, collections, machines and secrets, certificates, policies, and audit; paginated member/collection pickers; refreshed login, account, and mobile layouts.
- **Installer Verification:** `scripts/install.sh` and `scripts/install.ps1` now require and verify `sha256sums.txt`; Arch `PKGBUILD` ships a real checksum and the release workflow derives `pkgver` and checksum from the tag.
- **Release Automation:** Release job downloads only deliverable artifacts (excluding buildx cache), with `actions: read` permission and retry handling; operator secrets under `infra/secrets/` are gitignored.

### Fixed
- **Certificate SAN Matching:** Wildcard patterns now match exactly one DNS label (`*.example.com` no longer matches `a.b.example.com`).
- **Auth Hardening:** Per-client login/registration rate limits, non-enumerable registration responses, email one-time-code expiry, effective session policy resolution, attachment chunk size bounds, and personal vault visibility in sync when organization `disable_personal_export` is set.
- **Workspace Versions:** Crate manifests, lockfile, extension manifest, and web/package metadata aligned to `0.2.2`.

## [v0.2.1] - 2027-01-01

### Added
- **Multi-Platform CLI & Packages:** Release pipeline now builds `kagivault-cli` and `kagivault-agent` for Linux (`x86_64`, `aarch64`), Debian/Ubuntu (`.deb` `amd64`/`arm64`), Arch Linux (`PKGBUILD`), Windows (`x86_64` `.zip`), and macOS (`aarch64`).
- **URL Installers:** Added `scripts/install.sh` (Linux/macOS) and `scripts/install.ps1` (Windows) with SHA-256 verification.
- **Automated GitHub Releases:** Tagged `v*` builds automatically publish a GitHub Release with containers (`.tar`), CLI packages, browser extensions (`.zip`), installers, and `sha256sums.txt`.

### Fixed
- Built `kagivault-web-wasm` assets in `scripts/test-all.sh` before Playwright E2E tests and added Playwright/npm caching in `.github/workflows/ci.yml`.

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
