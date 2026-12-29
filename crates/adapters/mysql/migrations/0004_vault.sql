-- Phase 5 Vault schema for MySQL.

CREATE TABLE personal_vaults (
    id BINARY(16) NOT NULL PRIMARY KEY,
    account_id BINARY(16) NOT NULL,
    wrapped_vault_key LONGBLOB NOT NULL,
    key_version INT NOT NULL,
    travel_safe TINYINT(1) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE KEY personal_vaults_acct_unique (account_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE collections (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    encrypted_metadata LONGBLOB NOT NULL,
    current_key_version INT NOT NULL,
    travel_safe TINYINT(1) NOT NULL,
    created_at DATETIME(6) NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE key_grants (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    collection_id BINARY(16) NOT NULL,
    recipient_account_id BINARY(16) NOT NULL,
    grantor_account_id BINARY(16) NOT NULL,
    key_version INT NOT NULL,
    payload LONGBLOB NOT NULL,
    signature BINARY(64) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    CONSTRAINT fk_grants_collection FOREIGN KEY (collection_id)
        REFERENCES collections (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE rekey_requests (
    collection_id BINARY(16) NOT NULL PRIMARY KEY,
    id BINARY(16) NOT NULL,
    old_version INT NOT NULL,
    new_version INT NOT NULL,
    state VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    completed_at DATETIME(6) NULL,
    UNIQUE KEY rekey_id_unique (id),
    CONSTRAINT fk_rekey_collection FOREIGN KEY (collection_id)
        REFERENCES collections (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE vault_items (
    id BINARY(16) NOT NULL PRIMARY KEY,
    scope_kind VARCHAR(32) NOT NULL,
    scope_id BINARY(16) NOT NULL,
    envelope LONGBLOB NOT NULL,
    wrapped_item_key LONGBLOB NOT NULL,
    key_version INT NOT NULL,
    revision BIGINT NOT NULL,
    state VARCHAR(32) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    KEY vault_items_scope_idx (scope_kind, scope_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE attachments (
    id BINARY(16) NOT NULL PRIMARY KEY,
    item_id BINARY(16) NOT NULL,
    blob_key VARCHAR(255) NOT NULL,
    total_bytes BIGINT NOT NULL,
    chunk_count BIGINT NOT NULL,
    received_chunks BIGINT NOT NULL,
    finalized TINYINT(1) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT fk_attachments_item FOREIGN KEY (item_id)
        REFERENCES vault_items (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE travel_mode_states (
    account_id BINARY(16) NOT NULL PRIMARY KEY,
    enabled TINYINT(1) NOT NULL,
    client_purge_acknowledged_at DATETIME(6) NULL,
    updated_at DATETIME(6) NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
