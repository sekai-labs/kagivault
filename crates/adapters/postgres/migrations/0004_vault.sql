-- Phase 5 Vault schema for PostgreSQL.

CREATE TABLE personal_vaults (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL UNIQUE,
    wrapped_vault_key BYTEA NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    travel_safe BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE collections (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    encrypted_metadata BYTEA NOT NULL,
    current_key_version INTEGER NOT NULL CHECK (current_key_version > 0),
    travel_safe BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE key_grants (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    collection_id UUID NOT NULL REFERENCES collections (id) ON DELETE CASCADE,
    recipient_account_id UUID NOT NULL,
    grantor_account_id UUID NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    payload BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE rekey_requests (
    collection_id UUID PRIMARY KEY REFERENCES collections (id) ON DELETE CASCADE,
    id UUID NOT NULL UNIQUE,
    old_version INTEGER NOT NULL,
    new_version INTEGER NOT NULL,
    state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ
);

CREATE TABLE vault_items (
    id UUID PRIMARY KEY,
    scope_kind TEXT NOT NULL,
    scope_id UUID NOT NULL,
    envelope BYTEA NOT NULL,
    wrapped_item_key BYTEA NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    revision BIGINT NOT NULL CHECK (revision > 0),
    state TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX vault_items_scope_idx ON vault_items (scope_kind, scope_id);

CREATE TABLE attachments (
    id UUID PRIMARY KEY,
    item_id UUID NOT NULL REFERENCES vault_items (id) ON DELETE CASCADE,
    blob_key TEXT NOT NULL,
    total_bytes BIGINT NOT NULL,
    chunk_count BIGINT NOT NULL CHECK (chunk_count > 0),
    received_chunks BIGINT NOT NULL,
    finalized BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE travel_mode_states (
    account_id UUID PRIMARY KEY,
    enabled BOOLEAN NOT NULL,
    client_purge_acknowledged_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);
