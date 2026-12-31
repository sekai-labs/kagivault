-- Account public keys, collection/environment permissions, certificate
-- inventory, and machine-identity public keys.

CREATE TABLE account_keys (
    account_id BLOB NOT NULL PRIMARY KEY CHECK (length(account_id) = 16),
    agreement_public_key BLOB NOT NULL CHECK (length(agreement_public_key) = 32),
    signing_public_key BLOB NOT NULL CHECK (length(signing_public_key) = 32),
    bundle_signature BLOB NOT NULL CHECK (length(bundle_signature) = 64),
    created_at TEXT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
);

CREATE TABLE collection_access (
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    collection_id BLOB NOT NULL CHECK (length(collection_id) = 16),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    can_write INTEGER NOT NULL,
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    PRIMARY KEY (collection_id, account_id),
    FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
);

CREATE TABLE environment_access (
    environment_id BLOB NOT NULL CHECK (length(environment_id) = 16),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    can_read INTEGER NOT NULL,
    can_write INTEGER NOT NULL,
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    PRIMARY KEY (environment_id, account_id),
    FOREIGN KEY (environment_id) REFERENCES secret_environments (id) ON DELETE CASCADE
);

CREATE TABLE certificates (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    name TEXT NOT NULL,
    domains TEXT NOT NULL,
    serial TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    issuer TEXT NOT NULL,
    pem TEXT NOT NULL,
    source TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX certificates_org_idx ON certificates (organization_id, not_after);

ALTER TABLE machine_identities ADD COLUMN agreement_public_key BLOB;
ALTER TABLE machine_identities ADD COLUMN signing_public_key BLOB;

ALTER TABLE identity_grants ADD COLUMN signer_account_id BLOB;
