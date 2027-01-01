-- Indexes supporting tenant-scoped list pagination.

CREATE INDEX IF NOT EXISTS memberships_account_status_idx
    ON memberships (account_id, status, organization_id);
CREATE INDEX IF NOT EXISTS secret_projects_org_idx ON secret_projects (organization_id);
CREATE INDEX IF NOT EXISTS secret_environments_project_idx ON secret_environments (project_id);
CREATE INDEX IF NOT EXISTS collections_org_idx ON collections (organization_id);
CREATE INDEX IF NOT EXISTS machine_identities_org_idx ON machine_identities (organization_id);
CREATE INDEX IF NOT EXISTS groups_org_idx ON groups (organization_id);
CREATE INDEX IF NOT EXISTS org_invitations_org_idx ON org_invitations (organization_id);
CREATE INDEX IF NOT EXISTS key_grants_collection_idx ON key_grants (collection_id);
CREATE INDEX IF NOT EXISTS identity_grants_environment_idx ON identity_grants (environment_id);
CREATE INDEX IF NOT EXISTS sessions_account_issued_idx ON sessions (account_id, issued_at);
CREATE INDEX IF NOT EXISTS audit_events_org_occurred_idx
    ON audit_events (organization_id, occurred_at);

CREATE INDEX IF NOT EXISTS key_grants_recipient_idx ON key_grants (recipient_account_id);
