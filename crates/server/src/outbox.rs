//! Outbox job dispatch for background side effects.
//!
//! Known topics are handled explicitly and idempotently. Unknown topics and
//! malformed payloads fail so the domain retry policy bounds attempts and moves
//! the job to dead-letter instead of silently completing it.

use kagivault_application::ports::IdentityUnitOfWorkFactory;
use kagivault_domain::{AccountId, OutboxJob, SessionState};
use serde_json::Value;
use uuid::Uuid;

/// Topic emitted when an organization member is offboarded.
pub const TOPIC_MEMBER_OFFBOARDED: &str = "organization.member_offboarded";

/// Why an outbox job failed. Failed jobs are retried by the outbox lease loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxHandlerError {
    /// No handler is registered for the job's topic.
    UnknownTopic,
    /// The job payload did not match the topic's required shape.
    InvalidPayload,
    /// Persistence failed while performing the job's side effect.
    Store,
}

/// Executes one outbox job's side effect.
///
/// `organization.member_offboarded` revokes every non-revoked session for the
/// offboarded account. The operation is idempotent so retries are safe.
pub async fn handle_outbox_job(
    job: &OutboxJob,
    identity: &dyn IdentityUnitOfWorkFactory,
) -> Result<(), OutboxHandlerError> {
    match job.topic() {
        TOPIC_MEMBER_OFFBOARDED => handle_member_offboarded(job, identity).await,
        other => {
            eprintln!(
                "outbox: unknown topic {other:?} for job {}",
                job.id().as_uuid()
            );
            Err(OutboxHandlerError::UnknownTopic)
        }
    }
}

async fn handle_member_offboarded(
    job: &OutboxJob,
    identity: &dyn IdentityUnitOfWorkFactory,
) -> Result<(), OutboxHandlerError> {
    let payload: Value = serde_json::from_str(job.payload()).map_err(|_| {
        eprintln!(
            "outbox: invalid payload for job {} topic {TOPIC_MEMBER_OFFBOARDED}",
            job.id().as_uuid()
        );
        OutboxHandlerError::InvalidPayload
    })?;
    let org_id = payload
        .get("orgId")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .ok_or_else(|| {
            eprintln!(
                "outbox: missing orgId for job {} topic {TOPIC_MEMBER_OFFBOARDED}",
                job.id().as_uuid()
            );
            OutboxHandlerError::InvalidPayload
        })?;
    let account_id = payload
        .get("accountId")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .map(AccountId::from_uuid)
        .ok_or_else(|| {
            eprintln!(
                "outbox: missing accountId for job {} topic {TOPIC_MEMBER_OFFBOARDED}",
                job.id().as_uuid()
            );
            OutboxHandlerError::InvalidPayload
        })?;
    let _ = org_id;

    let mut uow = identity.begin().await.map_err(|_| {
        eprintln!(
            "outbox: persistence unavailable for job {} topic {TOPIC_MEMBER_OFFBOARDED}",
            job.id().as_uuid()
        );
        OutboxHandlerError::Store
    })?;
    let sessions = uow
        .list_sessions_by_account(account_id)
        .await
        .map_err(|_| OutboxHandlerError::Store)?;
    for mut session in sessions {
        if session.state() != SessionState::Revoked {
            session.revoke();
            uow.put_session(&session)
                .await
                .map_err(|_| OutboxHandlerError::Store)?;
        }
    }
    uow.commit().await.map_err(|_| OutboxHandlerError::Store)?;
    Ok(())
}
