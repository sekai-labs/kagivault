//! In-memory certificate inventory store for application and HTTP tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kagivault_domain::{AuditEvent, Certificate, CertificateId, OrganizationId};

use crate::StoreError;
use crate::ports::{CertificateUnitOfWork, CertificateUnitOfWorkFactory};

#[derive(Clone, Debug, Default)]
struct CertState {
    certs: BTreeMap<CertificateId, Certificate>,
    audit: Vec<AuditEvent>,
}

/// In-memory certificate store.
#[derive(Clone, Debug, Default)]
pub struct MemoryCertificateStore {
    state: Arc<Mutex<CertState>>,
}

impl MemoryCertificateStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = CertState::default();
    }
}

#[async_trait]
impl CertificateUnitOfWorkFactory for MemoryCertificateStore {
    async fn begin(&self) -> Result<Box<dyn CertificateUnitOfWork>, StoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Ok(Box::new(MemoryCertUow {
            store: Arc::clone(&self.state),
            state,
        }))
    }
}

struct MemoryCertUow {
    store: Arc<Mutex<CertState>>,
    state: CertState,
}

#[async_trait]
impl CertificateUnitOfWork for MemoryCertUow {
    async fn get_certificate(
        &mut self,
        id: CertificateId,
    ) -> Result<Option<Certificate>, StoreError> {
        Ok(self.state.certs.get(&id).cloned())
    }

    async fn put_certificate(&mut self, cert: &Certificate) -> Result<(), StoreError> {
        self.state.certs.insert(cert.id(), cert.clone());
        Ok(())
    }

    async fn delete_certificate(&mut self, id: CertificateId) -> Result<bool, StoreError> {
        Ok(self.state.certs.remove(&id).is_some())
    }

    async fn list_certificates(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Certificate>, StoreError> {
        Ok(self
            .state
            .certs
            .values()
            .filter(|c| c.organization_id() == org_id)
            .cloned()
            .collect())
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        self.state.audit.push(event.clone());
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
