-- Account public keys, collection/environment permissions, certificate
-- inventory, and machine-identity public keys.

CREATE TABLE account_keys (
    account_id UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    agreement_public_key BYTEA NOT NULL CHECK (octet_length(agreement_public_key) = 32),
    signing_public_key BYTEA NOT NULL CHECK (octet_length(signing_public_key) = 32),
    bundle_signature BYTEA NOT NULL CHECK (octet_length(bundle_signature) = 64),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE collection_access (
    organization_id UUID NOT NULL,
    collection_id UUID NOT NULL REFERENCES collections (id) ON DELETE CASCADE,
    account_id UUID NOT NULL,
    can_write BOOLEAN NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (collection_id, account_id)
);

CREATE TABLE environment_access (
    environment_id UUID NOT NULL REFERENCES secret_environments (id) ON DELETE CASCADE,
    account_id UUID NOT NULL,
    can_read BOOLEAN NOT NULL,
    can_write BOOLEAN NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (environment_id, account_id)
);

CREATE TABLE certificates (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    name TEXT NOT NULL,
    domains TEXT NOT NULL,
    serial TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    issuer TEXT NOT NULL,
    pem TEXT NOT NULL,
    source TEXT NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX certificates_org_idx ON certificates (organization_id, not_after);

ALTER TABLE machine_identities ADD COLUMN agreement_public_key BYTEA;
ALTER TABLE machine_identities ADD COLUMN signing_public_key BYTEA;

ALTER TABLE identity_grants ADD COLUMN signer_account_id UUID;
