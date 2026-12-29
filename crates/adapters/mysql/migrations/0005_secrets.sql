-- Phase 6 Infrastructure Secrets schema for MySQL.

CREATE TABLE secret_projects (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    created_at DATETIME(6) NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE secret_environments (
    id BINARY(16) NOT NULL PRIMARY KEY,
    project_id BINARY(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT fk_env_project FOREIGN KEY (project_id)
        REFERENCES secret_projects (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE infra_secrets (
    id BINARY(16) NOT NULL PRIMARY KEY,
    environment_id BINARY(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    current_version INT NOT NULL,
    latest_version INT NOT NULL,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    UNIQUE KEY infra_secrets_env_name_unique (environment_id, name),
    CONSTRAINT fk_secret_env FOREIGN KEY (environment_id)
        REFERENCES secret_environments (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE secret_versions (
    id BINARY(16) NOT NULL PRIMARY KEY,
    secret_id BINARY(16) NOT NULL,
    version INT NOT NULL,
    envelope LONGBLOB NOT NULL,
    wrapped_version_key LONGBLOB NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE KEY secret_versions_unique (secret_id, version),
    CONSTRAINT fk_version_secret FOREIGN KEY (secret_id)
        REFERENCES infra_secrets (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE identity_grants (
    id BINARY(16) NOT NULL PRIMARY KEY,
    machine_identity_id BINARY(16) NOT NULL,
    environment_id BINARY(16) NOT NULL,
    payload LONGBLOB NOT NULL,
    signature BINARY(64) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE KEY identity_grants_unique (machine_identity_id, environment_id),
    CONSTRAINT fk_id_grant_env FOREIGN KEY (environment_id)
        REFERENCES secret_environments (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE rotation_schedules (
    id BINARY(16) NOT NULL PRIMARY KEY,
    secret_id BINARY(16) NOT NULL,
    interval_secs BIGINT NOT NULL,
    next_rotation_at DATETIME(6) NOT NULL,
    last_rotated_at DATETIME(6) NULL,
    UNIQUE KEY rotation_secret_unique (secret_id),
    CONSTRAINT fk_rot_secret FOREIGN KEY (secret_id)
        REFERENCES infra_secrets (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
