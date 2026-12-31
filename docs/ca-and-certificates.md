# CA & Certificates

Kagivault separates **certificate issuance** (`kagivault-ca`) from **vault/inventory management** (`kagivault-server`):

- **`kagivault-ca`** is a standalone container holding only the online **Intermediate CA** key and the public **Root CA** certificate. `root_ca.key` remains offline.
- **`kagivault-agent`** runs on target hosts/services to generate local private keys and CSRs, request signed certificates from `kagivault-ca` (or public TLS via ACME), write files atomically, reload services with automatic rollback, and auto-renew before expiry.
- **`kagivault-server`** stores public certificate metadata (`/api/v1/orgs/{org_id}/certificates`) for inventory tracking and expiry alerts.

## Supported Certificate Profiles

`kagivault-ca` enforces per-provisioner profiles, SAN allowlists, and maximum TTLs:

| Profile | Intended Use | Extended Key Usage |
|---|---|---|
| `tls_server` | Internal web, reverse proxy, API gateway | `ServerAuth` |
| `mtls_workload` | Microservices, Kubernetes workloads, service mesh | `ServerAuth` + `ClientAuth` |
| `db_client` | Database and message broker client auth (PostgreSQL, Kafka, NATS) | `ClientAuth` |
| `client_auth` | End-user devices, VPN, 802.1X | `ClientAuth` |
| `code_signing` | CI/CD binary and artifact signing | `CodeSigning` |

## Enrolling & Auto-Renewing with `kagivault-agent`

Private keys are always generated locally on the target machine and never leave it.

### One-shot Enrollment

```bash
export KAGIVAULT_CA_TOKEN="<provisioner-bearer-token>"

kagivault-agent enroll \
  --ca-url http://kagivault-ca:8443 \
  --profile mtls_workload \
  --sans billing.internal.local \
  --ttl-secs 86400 \
  --cert-out /etc/ssl/billing/tls.crt \
  --key-out /etc/ssl/billing/tls.key \
  --reload-cmd "systemctl reload billing"
```

### Daemon Mode (Auto-Renewal)

Run `kagivault-agent daemon` to check the certificate periodically and automatically renew it when less than **1/3 of its TTL** remains:

```bash
export KAGIVAULT_CA_TOKEN="<provisioner-bearer-token>"

kagivault-agent daemon \
  --ca-url http://kagivault-ca:8443 \
  --profile mtls_workload \
  --sans billing.internal.local \
  --ttl-secs 86400 \
  --interval-secs 3600 \
  --cert-out /etc/ssl/billing/tls.crt \
  --key-out /etc/ssl/billing/tls.key \
  --reload-cmd "systemctl reload billing"
```

If `--reload-cmd` exits non-zero, `kagivault-agent` automatically restores the previous certificate and key.

## Public TLS (Caddy or ACME DNS-01)

- **Docker Compose (`infra/compose.yml`):** Caddy terminates public HTTPS on ports `80`/`443` and stores Let's Encrypt certificates in the `caddy_data` volume.
- **Custom Proxy + Cloudflare DNS-01:** Use `kagivault-agent acme`:

  ```bash
  export KAGIVAULT_ACME_CLOUDFLARE_TOKEN="..."
  export KAGIVAULT_ACME_CLOUDFLARE_ZONE_ID="..."

  kagivault-agent acme \
    --domains vault.example.com \
    --email admin@example.com \
    --cert-out /etc/ssl/vault/fullchain.pem \
    --key-out /etc/ssl/vault/privkey.pem \
    --reload-cmd "nginx -s reload" \
    --allow-production
  ```

## Revocation & CRL

Revoke a compromised certificate serial and fetch the signed CRL:

```bash
# Revoke a serial (requires a provisioner with canRevoke: true)
curl -X POST http://kagivault-ca:8443/v1/revoke \
  -H "Authorization: Bearer $KAGIVAULT_CA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"serial":"<serial-hex>"}'

# Download the signed PEM CRL
curl -fsS http://kagivault-ca:8443/v1/crl.pem -o crl.pem
```

## Health & CA Expiry Monitoring

Query `GET /v1/health` on `kagivault-ca` to monitor both CA certificates. It emits `intermediate_ca_expiring_soon` when `< 30` days remain and `root_ca_expiring_soon` when `< 180` days remain.

## Root CA & Intermediate CA Rotation

- **Intermediate CA Rotation:** Run `kagivault-ca init-intermediate` offline using your `root_ca.key`, replace `intermediate_ca.crt` and `intermediate_ca.key` in the CA container, and restart `kagivault-ca`. Existing trust stores remain valid.
- **Root CA Rotation (Dual-Trust):** Before `root_ca.crt` expires, generate `Root_v2` and `Intermediate_v2` offline, distribute `Root_v2.crt` alongside `Root_v1.crt` to all trust stores, switch `kagivault-ca` to `Intermediate_v2`, wait for all agents to renew, and then remove `Root_v1.crt`.
