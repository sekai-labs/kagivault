# Configuration & Operations

## `kagivault-server` Environment Variables

`kagivault-server` validates all configuration at startup and fails closed on missing or invalid values.

| Variable | Required | Description |
|---|---|---|
| `KAGIVAULT_PUBLIC_ORIGIN` | Yes | Canonical public URL (`https://...` outside dev mode; loopback `http://...` allowed when `KAGIVAULT_DEV_MODE=true`). |
| `KAGIVAULT_DATABASE_URL` | Yes | `postgres://...`, `mysql://...`, or `sqlite://...` connection string. |
| `KAGIVAULT_BIND_ADDR` | Yes | Listen socket address, e.g. `0.0.0.0:8080`. |
| `KAGIVAULT_SESSION_IDLE_TTL` | Yes | Idle session TTL in seconds (max `86400`). |
| `KAGIVAULT_SESSION_ABSOLUTE_TTL` | Yes | Absolute session TTL in seconds (`300` to `7776000`). |
| `KAGIVAULT_SERVER_KEY_ID` | Yes | 16-byte hex deployment key identifier (32 hex chars). |
| `KAGIVAULT_SERVER_MASTER_KEY` / `_FILE` | Yes | 32-byte hex master key (64 hex chars), inline or file path (mutually exclusive). |
| `KAGIVAULT_OPAQUE_SETUP_FILE` | Yes | Path to persisted OPAQUE setup (`0600` or `0400` permissions). |
| `KAGIVAULT_ATTACHMENT_DIR` | Yes | Existing directory for encrypted attachment blobs. |
| `KAGIVAULT_ATTACHMENT_QUOTA_BYTES` | Yes | Positive integer quota in bytes. |
| `KAGIVAULT_TRUSTED_PROXIES` | No | Comma-separated CIDR list of reverse proxies whose `X-Forwarded-For` header is trusted for client IP resolution (rate limits and login handshake binding). |
| `KAGIVAULT_INVITE_ONLY` | No | Defaults to `true`. Can only be `false` in dev mode. |
| `KAGIVAULT_DEV_MODE` | No | Defaults to `false`. |
| `KAGIVAULT_MAIL_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM`, `_TLS_MODE` | Prod | Required outside dev mode (`_TLS_MODE`: `starttls` or `implicit`). |
| `KAGIVAULT_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | No | Optional OIDC configuration. |

## `kagivault-ca` Environment Variables

| Variable | Required | Description |
|---|---|---|
| `KAGIVAULT_CA_BIND_ADDR` | No | Listen address (defaults to `0.0.0.0:8443`). |
| `KAGIVAULT_CA_ROOT_CERT_FILE` | Yes | Path to public `root_ca.crt` (never `root_ca.key`). |
| `KAGIVAULT_CA_INTERMEDIATE_CERT_FILE` | Yes | Path to `intermediate_ca.crt`. |
| `KAGIVAULT_CA_INTERMEDIATE_KEY_FILE` | Yes | Path to `intermediate_ca.key` (`0400` or `0600`). |
| `KAGIVAULT_CA_DB_URL` | Yes | `sqlite://...` database URL for issued/revoked serials. |
| `KAGIVAULT_CA_PROVISIONER_CONFIG` | Yes | Path to JSON file defining provisioner rules. |

## Local Operator Commands (`kagivault-server`)

Operator commands require direct database/filesystem access and are not exposed over HTTP:

```bash
# Initialize OPAQUE server setup (run once)
kagivault-server init-opaque-setup /path/to/opaque_setup.bin

# Issue a registration invitation
kagivault-server bootstrap-invite user@example.com [ttl_secs]

# Manually mark an account email verified (dev/recovery)
kagivault-server verify-email <account_uuid>

# Enable or disable an account (break-glass)
kagivault-server set-account-enabled <account_uuid> <true|false>
```

## OPAQUE Setup Backup & Restore

- Back up `opaque_setup.bin` together with your database backup. Both are required to authenticate registered accounts.
- Encrypt backups at rest and store copies in separate failure domains.
- On restore, stop the server, restore the database, restore `opaque_setup.bin` with `0600` (or `0400`) permissions, and start `kagivault-server`.

## Running the Full Verification Suite

```bash
./scripts/test-all.sh
```

Requires Rust, Docker (for disposable PostgreSQL/MySQL and Pebble ACME containers), Node/npm (Playwright), and OpenSSL.
