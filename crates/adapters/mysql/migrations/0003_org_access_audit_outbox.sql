-- Phase 4 Organization, Access, Audit, and Outbox schema for MySQL.

CREATE TABLE organizations (
    id BINARY(16) NOT NULL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE memberships (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    account_id BINARY(16) NOT NULL,
    role VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    UNIQUE KEY memberships_org_acct_unique (organization_id, account_id),
    CONSTRAINT fk_memberships_org FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE `groups` (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    name VARCHAR(100) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    CONSTRAINT fk_groups_org FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE group_members (
    group_id BINARY(16) NOT NULL,
    account_id BINARY(16) NOT NULL,
    added_at DATETIME(6) NOT NULL,
    PRIMARY KEY (group_id, account_id),
    CONSTRAINT fk_group_members_group FOREIGN KEY (group_id)
        REFERENCES `groups` (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE org_invitations (
    id BINARY(16) NOT NULL PRIMARY KEY,
    organization_id BINARY(16) NOT NULL,
    email VARCHAR(254) NOT NULL,
    role VARCHAR(32) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    accepted_at DATETIME(6) NULL,
    accepted_by BINARY(16) NULL,
    revoked_at DATETIME(6) NULL,
    UNIQUE KEY org_inv_digest_unique (token_digest),
    CONSTRAINT fk_org_inv_org FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE org_policies (
    organization_id BINARY(16) NOT NULL,
    kind VARCHAR(64) NOT NULL,
    id BINARY(16) NOT NULL,
    enabled TINYINT(1) NOT NULL,
    config_json TEXT NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    PRIMARY KEY (organization_id, kind),
    UNIQUE KEY org_policies_id_unique (id),
    CONSTRAINT fk_org_policies_org FOREIGN KEY (organization_id)
        REFERENCES organizations (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE audit_events (
    seq BIGINT AUTO_INCREMENT PRIMARY KEY,
    id BINARY(16) NOT NULL,
    organization_id BINARY(16) NULL,
    actor_account_id BINARY(16) NULL,
    subject_id VARCHAR(128) NULL,
    action VARCHAR(64) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    metadata TEXT NOT NULL,
    occurred_at DATETIME(6) NOT NULL,
    UNIQUE KEY audit_events_id_unique (id),
    KEY audit_events_org_idx (organization_id, seq)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE outbox_jobs (
    id BINARY(16) NOT NULL PRIMARY KEY,
    topic VARCHAR(64) NOT NULL,
    idempotency_key VARCHAR(255) NOT NULL,
    payload TEXT NOT NULL,
    state VARCHAR(32) NOT NULL,
    attempts INT NOT NULL,
    max_attempts INT NOT NULL,
    lease_owner VARCHAR(128) NULL,
    lease_until DATETIME(6) NULL,
    available_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    UNIQUE KEY outbox_idempotency_unique (idempotency_key),
    KEY outbox_state_avail_idx (state, available_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
