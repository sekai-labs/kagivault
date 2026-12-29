-- Phase 3 Identity schema additions for PostgreSQL.

ALTER TABLE accounts ADD COLUMN deletion_requested_at TIMESTAMPTZ;
ALTER TABLE accounts ADD COLUMN deleted_at TIMESTAMPTZ;

ALTER TABLE devices ADD COLUMN client_version TEXT;

ALTER TABLE sessions ADD COLUMN token_digest BYTEA;
ALTER TABLE sessions ADD COLUMN step_up_at TIMESTAMPTZ;
ALTER TABLE sessions ADD COLUMN rotated_from UUID;
CREATE UNIQUE INDEX sessions_token_digest_idx ON sessions (token_digest) WHERE token_digest IS NOT NULL;

CREATE TABLE credentials (
    account_id UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    id UUID NOT NULL UNIQUE,
    password_file BYTEA NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    updated_at TIMESTAMPTZ NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ
);

CREATE TABLE recovery_enrollments (
    account_id UUID PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    id UUID NOT NULL UNIQUE,
    recovery_file BYTEA NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    enrolled_at TIMESTAMPTZ NOT NULL,
    invalidated_at TIMESTAMPTZ,
    used_at TIMESTAMPTZ
);

CREATE TABLE two_factor_enrollments (
    account_id UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    id UUID,
    confirmed_at TIMESTAMPTZ,
    encrypted_material BYTEA,
    material_digest BYTEA,
    key_version INTEGER NOT NULL DEFAULT 1,
    removed_at TIMESTAMPTZ,
    PRIMARY KEY (account_id, method)
);

CREATE TABLE invitations (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    token_digest BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    accepted_by UUID,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE emergency_access_grants (
    id UUID PRIMARY KEY,
    grantor_id UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    grantee_id UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    wait_period_secs BIGINT NOT NULL CHECK (wait_period_secs > 0),
    state TEXT NOT NULL,
    initiated_at TIMESTAMPTZ,
    release_at TIMESTAMPTZ,
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE machine_identities (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    name TEXT NOT NULL,
    token_digest BYTEA UNIQUE,
    token_expires_at TIMESTAMPTZ,
    scopes TEXT NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE identity_events (
    seq BIGSERIAL PRIMARY KEY,
    event_kind TEXT NOT NULL,
    account_id UUID,
    payload_summary TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);
