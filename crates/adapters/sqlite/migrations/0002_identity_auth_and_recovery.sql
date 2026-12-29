-- Phase 3 Identity schema additions for SQLite.

ALTER TABLE accounts ADD COLUMN deletion_requested_at TEXT;
ALTER TABLE accounts ADD COLUMN deleted_at TEXT;

ALTER TABLE devices ADD COLUMN client_version TEXT;

ALTER TABLE sessions ADD COLUMN token_digest BLOB;
ALTER TABLE sessions ADD COLUMN step_up_at TEXT;
ALTER TABLE sessions ADD COLUMN rotated_from BLOB;
CREATE UNIQUE INDEX sessions_token_digest_idx ON sessions (token_digest) WHERE token_digest IS NOT NULL;

CREATE TABLE credentials (
    account_id BLOB NOT NULL PRIMARY KEY CHECK (length(account_id) = 16),
    id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
    password_file BLOB NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    updated_at TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
);

CREATE TABLE recovery_enrollments (
    account_id BLOB NOT NULL PRIMARY KEY CHECK (length(account_id) = 16),
    id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
    recovery_file BLOB NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    enrolled_at TEXT NOT NULL,
    invalidated_at TEXT,
    used_at TEXT,
    FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
);

CREATE TABLE two_factor_enrollments (
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    method TEXT NOT NULL,
    id BLOB CHECK (id IS NULL OR length(id) = 16),
    confirmed_at TEXT,
    encrypted_material BLOB,
    material_digest BLOB CHECK (material_digest IS NULL OR length(material_digest) = 32),
    key_version INTEGER NOT NULL DEFAULT 1,
    removed_at TEXT,
    PRIMARY KEY (account_id, method),
    FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
);

CREATE TABLE invitations (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    email TEXT NOT NULL,
    token_digest BLOB NOT NULL UNIQUE CHECK (length(token_digest) = 32),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    accepted_by BLOB CHECK (accepted_by IS NULL OR length(accepted_by) = 16),
    revoked_at TEXT
);

CREATE TABLE emergency_access_grants (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    grantor_id BLOB NOT NULL CHECK (length(grantor_id) = 16),
    grantee_id BLOB NOT NULL CHECK (length(grantee_id) = 16),
    wait_period_secs INTEGER NOT NULL CHECK (wait_period_secs > 0),
    state TEXT NOT NULL,
    initiated_at TEXT,
    release_at TEXT,
    approved_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (grantor_id) REFERENCES accounts (id) ON DELETE CASCADE,
    FOREIGN KEY (grantee_id) REFERENCES accounts (id) ON DELETE CASCADE
);

CREATE TABLE machine_identities (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    name TEXT NOT NULL,
    token_digest BLOB UNIQUE CHECK (token_digest IS NULL OR length(token_digest) = 32),
    token_expires_at TEXT,
    scopes TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE identity_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_kind TEXT NOT NULL,
    account_id BLOB CHECK (account_id IS NULL OR length(account_id) = 16),
    payload_summary TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);
