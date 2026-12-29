-- Phase 5 Vault schema for SQLite.

CREATE TABLE personal_vaults (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL UNIQUE CHECK (length(account_id) = 16),
    wrapped_vault_key BLOB NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    travel_safe INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE collections (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    encrypted_metadata BLOB NOT NULL,
    current_key_version INTEGER NOT NULL CHECK (current_key_version > 0),
    travel_safe INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE key_grants (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    collection_id BLOB NOT NULL CHECK (length(collection_id) = 16),
    recipient_account_id BLOB NOT NULL CHECK (length(recipient_account_id) = 16),
    grantor_account_id BLOB NOT NULL CHECK (length(grantor_account_id) = 16),
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    payload BLOB NOT NULL,
    signature BLOB NOT NULL CHECK (length(signature) = 64),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
);

CREATE TABLE rekey_requests (
    collection_id BLOB NOT NULL PRIMARY KEY CHECK (length(collection_id) = 16),
    id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
    old_version INTEGER NOT NULL,
    new_version INTEGER NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (collection_id) REFERENCES collections (id) ON DELETE CASCADE
);

CREATE TABLE vault_items (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    scope_kind TEXT NOT NULL,
    scope_id BLOB NOT NULL CHECK (length(scope_id) = 16),
    envelope BLOB NOT NULL,
    wrapped_item_key BLOB NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    revision INTEGER NOT NULL CHECK (revision > 0),
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX vault_items_scope_idx ON vault_items (scope_kind, scope_id);

CREATE TABLE attachments (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    blob_key TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL CHECK (chunk_count > 0),
    received_chunks INTEGER NOT NULL,
    finalized INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (item_id) REFERENCES vault_items (id) ON DELETE CASCADE
);

CREATE TABLE travel_mode_states (
    account_id BLOB NOT NULL PRIMARY KEY CHECK (length(account_id) = 16),
    enabled INTEGER NOT NULL,
    client_purge_acknowledged_at TEXT,
    updated_at TEXT NOT NULL
);
