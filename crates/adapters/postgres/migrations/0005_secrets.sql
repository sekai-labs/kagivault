-- Phase 6 Infrastructure Secrets schema for PostgreSQL.

CREATE TABLE secret_projects (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE secret_environments (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES secret_projects (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE infra_secrets (
    id UUID PRIMARY KEY,
    environment_id UUID NOT NULL REFERENCES secret_environments (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    current_version INTEGER NOT NULL CHECK (current_version > 0),
    latest_version INTEGER NOT NULL CHECK (latest_version > 0),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (environment_id, name)
);

CREATE TABLE secret_versions (
    id UUID PRIMARY KEY,
    secret_id UUID NOT NULL REFERENCES infra_secrets (id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version > 0),
    envelope BYTEA NOT NULL,
    wrapped_version_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (secret_id, version)
);

CREATE TABLE identity_grants (
    id UUID PRIMARY KEY,
    machine_identity_id UUID NOT NULL,
    environment_id UUID NOT NULL REFERENCES secret_environments (id) ON DELETE CASCADE,
    payload BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (machine_identity_id, environment_id)
);

CREATE TABLE rotation_schedules (
    id UUID PRIMARY KEY,
    secret_id UUID NOT NULL UNIQUE REFERENCES infra_secrets (id) ON DELETE CASCADE,
    interval_secs BIGINT NOT NULL CHECK (interval_secs > 0),
    next_rotation_at TIMESTAMPTZ NOT NULL,
    last_rotated_at TIMESTAMPTZ
);
