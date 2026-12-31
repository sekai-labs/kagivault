//! In-memory Infrastructure Secrets store for deterministic unit tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kagivault_domain::{
    AccountId, AuditEvent, Environment, EnvironmentAccessGrant, EnvironmentId, IdentityGrant,
    InfraSecret, InfraSecretId, MachineIdentityId, OrganizationId, Project, ProjectId,
    RotationSchedule, RotationScheduleId, SecretVersion,
};

use crate::StoreError;
use crate::ports::{SecretsUnitOfWork, SecretsUnitOfWorkFactory};

#[derive(Clone, Debug, Default)]
struct SecretsState {
    projects: BTreeMap<ProjectId, Project>,
    environments: BTreeMap<EnvironmentId, Environment>,
    secrets: BTreeMap<InfraSecretId, InfraSecret>,
    versions: BTreeMap<(InfraSecretId, u32), SecretVersion>,
    grants: BTreeMap<(MachineIdentityId, EnvironmentId), IdentityGrant>,
    environment_access: BTreeMap<(EnvironmentId, AccountId), EnvironmentAccessGrant>,
    schedules: BTreeMap<RotationScheduleId, RotationSchedule>,
}

/// In-memory factory implementing `SecretsUnitOfWorkFactory`.
#[derive(Clone, Debug, Default)]
pub struct MemorySecretsStore {
    state: Arc<Mutex<SecretsState>>,
}

impl MemorySecretsStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all secrets state. Used by repository contract tests.
    pub fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = SecretsState::default();
    }
}

#[async_trait]
impl SecretsUnitOfWorkFactory for MemorySecretsStore {
    async fn begin(&self) -> Result<Box<dyn SecretsUnitOfWork>, StoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Ok(Box::new(MemorySecretsUow {
            store: Arc::clone(&self.state),
            state,
        }))
    }
}

struct MemorySecretsUow {
    store: Arc<Mutex<SecretsState>>,
    state: SecretsState,
}

#[async_trait]
impl SecretsUnitOfWork for MemorySecretsUow {
    async fn get_project(&mut self, id: ProjectId) -> Result<Option<Project>, StoreError> {
        Ok(self.state.projects.get(&id).cloned())
    }
    async fn put_project(&mut self, project: &Project) -> Result<(), StoreError> {
        self.state.projects.insert(project.id(), project.clone());
        Ok(())
    }
    async fn get_environment(
        &mut self,
        id: EnvironmentId,
    ) -> Result<Option<Environment>, StoreError> {
        Ok(self.state.environments.get(&id).cloned())
    }
    async fn put_environment(&mut self, env: &Environment) -> Result<(), StoreError> {
        self.state.environments.insert(env.id(), env.clone());
        Ok(())
    }
    async fn get_secret(&mut self, id: InfraSecretId) -> Result<Option<InfraSecret>, StoreError> {
        Ok(self.state.secrets.get(&id).cloned())
    }
    async fn find_secret_by_name(
        &mut self,
        environment_id: EnvironmentId,
        name: &str,
    ) -> Result<Option<InfraSecret>, StoreError> {
        Ok(self
            .state
            .secrets
            .values()
            .find(|s| s.environment_id() == environment_id && s.name().as_str() == name)
            .cloned())
    }
    async fn list_secrets(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<InfraSecret>, StoreError> {
        Ok(self
            .state
            .secrets
            .values()
            .filter(|s| s.environment_id() == environment_id)
            .cloned()
            .collect())
    }
    async fn put_secret(&mut self, secret: &InfraSecret) -> Result<(), StoreError> {
        self.state.secrets.insert(secret.id(), secret.clone());
        Ok(())
    }
    async fn get_secret_version(
        &mut self,
        secret_id: InfraSecretId,
        version: u32,
    ) -> Result<Option<SecretVersion>, StoreError> {
        Ok(self.state.versions.get(&(secret_id, version)).cloned())
    }
    async fn put_secret_version(&mut self, version: &SecretVersion) -> Result<(), StoreError> {
        let key = (version.secret_id(), version.version());
        if self.state.versions.contains_key(&key) {
            return Err(StoreError::Conflict);
        }
        self.state.versions.insert(key, version.clone());
        Ok(())
    }
    async fn get_identity_grant(
        &mut self,
        machine_identity_id: MachineIdentityId,
        environment_id: EnvironmentId,
    ) -> Result<Option<IdentityGrant>, StoreError> {
        Ok(self
            .state
            .grants
            .get(&(machine_identity_id, environment_id))
            .cloned())
    }
    async fn put_identity_grant(&mut self, grant: &IdentityGrant) -> Result<(), StoreError> {
        self.state.grants.insert(
            (grant.machine_identity_id(), grant.environment_id()),
            grant.clone(),
        );
        Ok(())
    }
    async fn list_identity_grants_for_environment(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        Ok(self
            .state
            .grants
            .values()
            .filter(|g| g.environment_id() == environment_id)
            .cloned()
            .collect())
    }
    async fn list_identity_grants_for_machine(
        &mut self,
        machine_identity_id: MachineIdentityId,
    ) -> Result<Vec<IdentityGrant>, StoreError> {
        Ok(self
            .state
            .grants
            .values()
            .filter(|g| g.machine_identity_id() == machine_identity_id)
            .cloned()
            .collect())
    }
    async fn list_projects_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Project>, StoreError> {
        Ok(self
            .state
            .projects
            .values()
            .filter(|p| p.organization_id() == org_id)
            .cloned()
            .collect())
    }
    async fn list_environments_by_project(
        &mut self,
        project_id: ProjectId,
    ) -> Result<Vec<Environment>, StoreError> {
        Ok(self
            .state
            .environments
            .values()
            .filter(|e| e.project_id() == project_id)
            .cloned()
            .collect())
    }
    async fn list_secret_versions(
        &mut self,
        secret_id: InfraSecretId,
    ) -> Result<Vec<SecretVersion>, StoreError> {
        let mut versions: Vec<SecretVersion> = self
            .state
            .versions
            .values()
            .filter(|v| v.secret_id() == secret_id)
            .cloned()
            .collect();
        versions.sort_by_key(SecretVersion::version);
        Ok(versions)
    }
    async fn get_environment_access(
        &mut self,
        environment_id: EnvironmentId,
        account_id: AccountId,
    ) -> Result<Option<EnvironmentAccessGrant>, StoreError> {
        Ok(self
            .state
            .environment_access
            .get(&(environment_id, account_id))
            .copied())
    }
    async fn put_environment_access(
        &mut self,
        grant: &EnvironmentAccessGrant,
    ) -> Result<(), StoreError> {
        self.state
            .environment_access
            .insert((grant.environment_id, grant.account_id), *grant);
        Ok(())
    }
    async fn list_environment_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        Ok(self
            .state
            .environment_access
            .values()
            .filter(|g| g.account_id == account_id)
            .copied()
            .collect())
    }
    async fn list_environment_access_for_environment(
        &mut self,
        environment_id: EnvironmentId,
    ) -> Result<Vec<EnvironmentAccessGrant>, StoreError> {
        Ok(self
            .state
            .environment_access
            .values()
            .filter(|g| g.environment_id == environment_id)
            .copied()
            .collect())
    }
    async fn put_rotation_schedule(
        &mut self,
        schedule: &RotationSchedule,
    ) -> Result<(), StoreError> {
        self.state.schedules.insert(schedule.id, *schedule);
        Ok(())
    }
    async fn append_audit(&mut self, _event: &AuditEvent) -> Result<(), StoreError> {
        Ok(())
    }
    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let Self { store, state } = *self;
        *store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
        Ok(())
    }
}
