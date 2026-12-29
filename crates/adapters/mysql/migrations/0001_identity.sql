-- Identity schema for MySQL.
-- Identifiers are 16-byte BINARY UUID values; timestamps are UTC DATETIME(6).

CREATE TABLE accounts (
    id BINARY(16) NOT NULL PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    pending_email VARCHAR(254) NULL,
    email_verified_at DATETIME(6) NULL,
    display_name VARCHAR(100) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE KEY accounts_email_unique (email)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE devices (
    id BINARY(16) NOT NULL PRIMARY KEY,
    account_id BINARY(16) NOT NULL,
    name VARCHAR(64) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    first_seen_at DATETIME(6) NOT NULL,
    last_seen_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    CONSTRAINT fk_devices_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE,
    KEY devices_account_idx (account_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE sessions (
    id BINARY(16) NOT NULL PRIMARY KEY,
    account_id BINARY(16) NOT NULL,
    device_id BINARY(16) NOT NULL,
    state VARCHAR(32) NOT NULL,
    issued_at DATETIME(6) NOT NULL,
    last_seen_at DATETIME(6) NOT NULL,
    idle_expires_at DATETIME(6) NOT NULL,
    absolute_expires_at DATETIME(6) NOT NULL,
    idle_ttl BIGINT NOT NULL,
    CONSTRAINT fk_sessions_account FOREIGN KEY (account_id)
        REFERENCES accounts (id) ON DELETE CASCADE,
    CONSTRAINT fk_sessions_device FOREIGN KEY (device_id)
        REFERENCES devices (id) ON DELETE CASCADE,
    CONSTRAINT sessions_idle_ttl_positive CHECK (idle_ttl > 0),
    KEY sessions_account_idx (account_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
