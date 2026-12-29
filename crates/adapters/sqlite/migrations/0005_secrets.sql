-- Phase 6 Infrastructure Secrets schema for SQLite.

CREATE TABLE secret_projects (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    organization_id BLOB NOT NULL CHECK (length(organization_id) = 16),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE secret_environments (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    project_id BLOB NOT NULL CHECK (length(project_id) = 16),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES secret_projects (id) ON DELETE CASCADE
);

CREATE TABLE infra_secrets (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    environment_id BLOB NOT NULL CHECK (length(environment_id) = 16),
    name TEXT NOT NULL,
    current_version INTEGER NOT NULL CHECK (current_version > 0),
    latest_version INTEGER NOT NULL CHECK (latest_version > 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (environment_id, name),
    FOREIGN KEY (environment_id) REFERENCES secret_environments (id) ON DELETE CASCADE
);

CREATE TABLE secret_versions (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    secret_id BLOB NOT NULL CHECK (length(secret_id) = 16),
    version INTEGER NOT NULL CHECK (version > 0),
    envelope BLOB NOT NULL,
    wrapped_version_key BLOB NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (secret_id, version),
    FOREIGN KEY (secret_id) REFERENCES infra_secrets (id) ON DELETE CASCADE
);

CREATE TABLE identity_grants (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    machine_identity_id BLOB NOT NULL CHECK (length(machine_identity_id) = 16),
    environment_id BLOB NOT NULL CHECK (length(environment_id) = 16),
    payload BLOB NOT NULL,
    signature BLOB NOT NULL CHECK (length(signature) = 64),
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (machine_identity_id, environment_id),
    FOREIGN KEY (environment_id) REFERENCES secret_environments (id) ON DELETE CASCADE
);

CREATE TABLE rotation_schedules (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    secret_id BLOB NOT NULL UNIQUE CHECK (length(secret_id) = 16),
    interval_secs INTEGER NOT NULL CHECK (interval_secs > 0),
    next_rotation_at TEXT NOT NULL,
    last_rotated_at TEXT,
    FOREIGN KEY (secret_id) REFERENCES infra_secrets (id) ON DELETE CASCADE
);
