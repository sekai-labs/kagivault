# User Guide

This guide covers everyday usage of the Kagivault Web Vault, Organizations, Browser Extension, and `kagivault-cli`.

## Web Vault (`/app/vault`)

Kagivault performs all encryption and decryption in your browser via WebAssembly (`kagivault-web-wasm`). Your master password, Secret Key, and plaintext items never leave your browser.

- **Log in & Unlock:** Sign in with your email, master password, and **Secret Key** (plus a 2FA code if enabled). Reloading the page locks the local WASM key while keeping your session cookie; re-enter your credentials to unlock.
- **Items:** Create, search, reveal, copy, edit, and delete vault items (login credentials, URLs, TOTP secrets, and notes). Use the built-in password generator when creating or updating items.
- **Lock vs. Sign Out:** **Lock** clears decrypted secrets from memory while keeping your browser session; **Sign out** revokes the session on the server.

## Account & Security (`/app/account`)

- **Active Sessions:** View all active sessions and revoke individual sessions.
- **Two-Factor Authentication (2FA):** Enroll a **TOTP authenticator** app and generate single-use **recovery codes**.

## Organizations (`/app/orgs`)

- **Create or Open an Organization:** Create a shared organization workspace or open an existing one by ID.
- **Members & Groups:** Invite members by email, organize them into groups, and offboard members when they leave.
- **Policies & Audit:** Configure organization policies and inspect the append-only audit log.
- **Certificate Inventory:** View registered certificates and expiry alerts via `/api/v1/orgs/{org_id}/certificates`.

## Browser Extension

Package the Manifest V3 browser extension for Chromium (Chrome, Edge, Brave), Firefox, and Safari:

```bash
./scripts/build-extension.sh
```

Packages are written to `dist/extension/chromium`, `dist/extension/firefox`, and `dist/extension/safari`. Load the directory for your browser as an unpacked/temporary extension. Autofill enforces exact-origin matching and requires explicit user action.

## Machine Identities & `kagivault-cli`

Use `kagivault-cli` to fetch encrypted environment secrets using a Machine Identity token, decrypt them locally, and inject them directly into a child process environment without writing plaintext secrets to disk.

### Usage

Provide the machine token (`KAGIVAULT_MACHINE_TOKEN` or `--token-file`) and the 32-byte hex agreement key (`KAGIVAULT_MACHINE_KEY` or `--key-file`):

```bash
export KAGIVAULT_MACHINE_TOKEN="..."
export KAGIVAULT_MACHINE_KEY="<64-hex-chars>"

kagivault-cli run \
  --server https://vault.example.com \
  --environment <environment-uuid> \
  --signer-key <64-hex-signer-public-key> \
  -- ./your-service --flag
```

- `--signer-key` (optional) pins the expected 32-byte hex Ed25519 signing key of the grant issuer.
- Decrypted secrets are passed only to the child process environment and zeroized on exit.
