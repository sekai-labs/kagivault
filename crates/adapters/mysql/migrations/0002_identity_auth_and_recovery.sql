-- Phase 3 Identity schema additions for MySQL.

ALTER TABLE accounts
    ADD COLUMN deletion_requested_at DATETIME(6) NULL,
    ADD COLUMN deleted_at DATETIME(6) NULL;

ALTER TABLE devices
    ADD COLUMN client_version VARCHAR(32) NULL;

ALTER TABLE sessions
    ADD COLUMN token_digest BINARY(32) NULL,
    ADD COLUMN step_up_at DATETIME(6) NULL,
    ADD COLUMN rotated_from BINARY(16) NULL,
    ADD UNIQUE KEY sessions_token_digest_unique (token_digest);

CREATE TABLE credentials (
    account_id BINARY(16) NOT NULL PRIMARY KEY,
    id BINARY(16) NOT NULL,
    password_file LONGBLOB NOT NULL,
    version INT NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME(6) NULL,
    UNIQUE KEY credentials_id_unique (id),
    CONSTRAINT fk_credentials_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE recovery_enrollments (
    account_id BINARY(16) NOT NULL PRIMARY KEY,
    id BINARY(16) NOT NULL,
    recovery_file LONGBLOB NOT NULL,
    generation INT NOT NULL,
    enrolled_at DATETIME(6) NOT NULL,
    invalidated_at DATETIME(6) NULL,
    used_at DATETIME(6) NULL,
    UNIQUE KEY recovery_id_unique (id),
    CONSTRAINT fk_recovery_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE two_factor_enrollments (
    account_id BINARY(16) NOT NULL,
    method VARCHAR(32) NOT NULL,
    id BINARY(16) NULL,
    confirmed_at DATETIME(6) NULL,
    encrypted_material LONGBLOB NULL,
    material_digest BINARY(32) NULL,
    key_version INT NOT NULL DEFAULT 1,
    removed_at DATETIME(6) NULL,
    PRIMARY KEY (account_id, method),
    CONSTRAINT fk_two_factor_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE invitations (
    id BINARY(16) NOT NULL PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    accepted_at DATETIME(6) NULL,
    accepted_by BINARY(16) NULL,
    revoked_at DATETIME(6) NULL,
    UNIQUE KEY invitations_token_digest_unique (token_digest)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE emergency_access_grants (
    id BINARY(16) NOT NULL PRIMARY KEY,
    grantor_id BINARY(16) NOT NULL,
    grantee_id BINARY(16) NOT NULL,
    wait_period_secs BIGINT NOT NULL,
    state VARCHAR(32) NOT NULL,
    initiated_at DATETIME(6) NULL,
    release_at DATETIME(6) NULL,
    approved_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT fk_ea_grantor FOREIGN KEY (grantor_id)
        REFERENCES accounts (id) ON DELETE CASCADE,
    CONSTRAINT fk_ea_grantee FOREIGN KEY (grantee_id)
        REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE machine_identities (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    token_digest BINARY(32) NULL,
    token_expires_at DATETIME(6) NULL,
    scopes TEXT NOT NULL,
    last_used_at DATETIME(6) NULL,
    revoked_at DATETIME(6) NULL,
    UNIQUE KEY machine_token_digest_unique (token_digest)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE identity_events (
    seq BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_kind VARCHAR(64) NOT NULL,
    account_id BINARY(16) NULL,
    payload_summary TEXT NOT NULL,
    occurred_at DATETIME(6) NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
