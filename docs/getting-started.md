# Getting Started

This guide walks you through deploying Kagivault with Docker Compose (`postgres`, `kagivault`, `kagivault-ca`, and `caddy`), initializing secrets, and creating your first account.

## Prerequisites

- Docker and Docker Compose
- OpenSSL (`openssl`)
- Rust toolchain (only if building binaries locally instead of using Docker images)

## 1. Initialize Server Secrets

Kagivault requires two persistent server secrets outside the database:

1. **Server Master Key** (32-byte hex string, used to encrypt stored 2FA factor secrets):

   ```bash
   mkdir -p infra/secrets/ca
   openssl rand -hex 32 > infra/secrets/master.key
   chmod 0400 infra/secrets/master.key
   ```

2. **OPAQUE Server Setup** (authenticates every registration and login transcript):

   ```bash
   cargo run -p kagivault-server -- init-opaque-setup infra/secrets/opaque_setup.bin
   chmod 0400 infra/secrets/opaque_setup.bin
   ```

   > **Important:** Back up `infra/secrets/opaque_setup.bin` alongside your database. Existing accounts cannot log in if this file is lost or replaced.

## 2. Initialize the Offline Root CA & Intermediate CA

`kagivault-ca` runs in its own isolated container holding **only** the Intermediate CA key and public Root CA certificate. Keep `root_ca.key` offline.

```bash
# 1. Generate the offline Root CA (keep ./offline-root/root_ca.key offline!)
cargo run -p kagivault-ca -- init-root --out-dir ./offline-root --cn "Kagivault Root CA" --days 3650

# 2. Sign the Intermediate CA using the offline Root CA
cargo run -p kagivault-ca -- init-intermediate \
  --root-cert ./offline-root/root_ca.crt \
  --root-key ./offline-root/root_ca.key \
  --out-dir ./infra/secrets/ca \
  --cn "Kagivault Intermediate CA" \
  --days 730

# 3. Copy ONLY the public root_ca.crt into the CA secrets directory
cp ./offline-root/root_ca.crt ./infra/secrets/ca/root_ca.crt
chmod 0444 ./infra/secrets/ca/root_ca.crt ./infra/secrets/ca/intermediate_ca.crt
chmod 0400 ./infra/secrets/ca/intermediate_ca.key
```

Create `infra/secrets/ca/provisioners.json` with a SHA-256 hash of your agent bearer token:

```bash
TOKEN="replace-with-random-token"
TOKEN_HASH="$(printf '%s' "$TOKEN" | sha256sum | awk '{print $1}')"
cat > infra/secrets/ca/provisioners.json <<EOF
[
  {
    "id": "internal-services",
    "tokenSha256Hex": "$TOKEN_HASH",
    "allowedProfiles": ["tls_server", "mtls_workload", "db_client", "client_auth", "code_signing"],
    "allowedSans": ["*.internal.local"],
    "maxTtlSecs": 86400,
    "canRevoke": true
  }
]
EOF
chmod 0400 infra/secrets/ca/provisioners.json
```

## 3. Start the Stack

Set the required environment variables (or place them in an `.env` file):

```bash
export POSTGRES_PASSWORD="choose-a-strong-db-password"
export KAGIVAULT_DOMAIN="vault.example.com"
export KAGIVAULT_SERVER_KEY_ID="$(openssl rand -hex 16)"
```

Start all services:

```bash
docker compose -f infra/compose.yml up -d --build
```

Verify the services are healthy:

```bash
docker compose -f infra/compose.yml ps
```

## 4. Bootstrap Your First User

Open self-registration is disabled by default (`KAGIVAULT_INVITE_ONLY=true`). Issue an invitation from the server container:

```bash
docker compose -f infra/compose.yml exec kagivault \
  kagivault-server bootstrap-invite you@example.com 86400
```

This prints an `invitation_id` and `invitation_token`.

1. Open `https://<KAGIVAULT_DOMAIN>/app/vault` in your browser.
2. Select **Create account**, enter your email, display name, master password, and the `invitation_token`.
3. Generate and save your **Secret Key** (you will need both your master password and Secret Key to log in or unlock).
4. Verify your email address using the verification link sent via SMTP (or inspect container logs in dev mode), then sign in.
