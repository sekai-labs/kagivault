-- Account public keys, collection/environment permissions, certificate
-- inventory, and machine-identity public keys.

CREATE TABLE account_keys (
    account_id BINARY(16) NOT NULL PRIMARY KEY,
    agreement_public_key BINARY(32) NOT NULL,
    signing_public_key BINARY(32) NOT NULL,
    bundle_signature BINARY(64) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT fk_account_keys_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE collection_access (
    organization_id BINARY(16) NOT NULL,
    collection_id BINARY(16) NOT NULL,
    account_id BINARY(16) NOT NULL,
    can_write TINYINT(1) NOT NULL,
    granted_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    PRIMARY KEY (collection_id, account_id),
    CONSTRAINT fk_collection_access_collection FOREIGN KEY (collection_id)
        REFERENCES collections (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE environment_access (
    environment_id BINARY(16) NOT NULL,
    account_id BINARY(16) NOT NULL,
    can_read TINYINT(1) NOT NULL,
    can_write TINYINT(1) NOT NULL,
    granted_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    PRIMARY KEY (environment_id, account_id),
    CONSTRAINT fk_environment_access_environment FOREIGN KEY (environment_id)
        REFERENCES secret_environments (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE certificates (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    name VARCHAR(255) NOT NULL,
    domains TEXT NOT NULL,
    serial VARCHAR(255) NOT NULL,
    fingerprint_sha256 CHAR(64) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    pem LONGTEXT NOT NULL,
    source VARCHAR(32) NOT NULL,
    not_before DATETIME(6) NOT NULL,
    not_after DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    KEY certificates_org_idx (organization_id, not_after)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

ALTER TABLE machine_identities
    ADD COLUMN agreement_public_key BINARY(32) NULL,
    ADD COLUMN signing_public_key BINARY(32) NULL;

ALTER TABLE identity_grants ADD COLUMN signer_account_id BINARY(16) NULL;
