//! Transactional outbox job aggregate with leasing and bounded retries.

use crate::error::DomainError;
use crate::ids::OutboxJobId;
use crate::time::{Seconds, Timestamp};

/// State of a leased outbox job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxJobState {
    /// Ready to be leased.
    Pending,
    /// Currently leased by a worker until `lease_until`.
    Leased,
    /// Completed successfully; terminal.
    Completed,
    /// Exhausted retry budget; terminal dead-letter.
    DeadLetter,
}

impl OutboxJobState {
    /// Stable storage code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Completed => "completed",
            Self::DeadLetter => "dead_letter",
        }
    }
}

/// An outbox job committed atomically with a domain mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxJob {
    id: OutboxJobId,
    topic: String,
    idempotency_key: String,
    payload: String,
    state: OutboxJobState,
    attempts: u32,
    max_attempts: u32,
    lease_owner: Option<String>,
    lease_until: Option<Timestamp>,
    available_at: Timestamp,
    created_at: Timestamp,
}

impl OutboxJob {
    /// Enqueues a new pending job.
    pub fn enqueue(
        id: OutboxJobId,
        topic: impl Into<String>,
        idempotency_key: impl Into<String>,
        payload: impl Into<String>,
        max_attempts: u32,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if max_attempts == 0 {
            return Err(DomainError::InvalidPersistedState {
                entity: "outbox job",
            });
        }
        Ok(Self {
            id,
            topic: topic.into(),
            idempotency_key: idempotency_key.into(),
            payload: payload.into(),
            state: OutboxJobState::Pending,
            attempts: 0,
            max_attempts,
            lease_owner: None,
            lease_until: None,
            available_at: now,
            created_at: now,
        })
    }

    /// Rebuilds an outbox job from persistence.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn restore(
        id: OutboxJobId,
        topic: String,
        idempotency_key: String,
        payload: String,
        state: OutboxJobState,
        attempts: u32,
        max_attempts: u32,
        lease_owner: Option<String>,
        lease_until: Option<Timestamp>,
        available_at: Timestamp,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            topic,
            idempotency_key,
            payload,
            state,
            attempts,
            max_attempts,
            lease_owner,
            lease_until,
            available_at,
            created_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> OutboxJobId {
        self.id
    }

    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    #[must_use]
    pub fn payload(&self) -> &str {
        &self.payload
    }

    #[must_use]
    pub const fn state(&self) -> OutboxJobState {
        self.state
    }

    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    #[must_use]
    pub fn lease_owner(&self) -> Option<&str> {
        self.lease_owner.as_deref()
    }

    #[must_use]
    pub const fn lease_until(&self) -> Option<Timestamp> {
        self.lease_until
    }

    #[must_use]
    pub const fn available_at(&self) -> Timestamp {
        self.available_at
    }

    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// Acquires a lease if the job is `Pending` (and `available_at <= now`) or
    /// its previous lease has expired.
    pub fn acquire_lease(
        &mut self,
        owner: impl Into<String>,
        lease_duration: Seconds,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let can_lease = match self.state {
            OutboxJobState::Pending => now >= self.available_at,
            OutboxJobState::Leased => self.lease_until.is_some_and(|until| now >= until),
            OutboxJobState::Completed | OutboxJobState::DeadLetter => false,
        };
        if !can_lease {
            return Err(DomainError::InvalidTransition {
                entity: "outbox job",
                from: self.state.as_str(),
                action: "acquire lease",
            });
        }
        let until = now
            .checked_add(lease_duration)
            .ok_or(DomainError::TimestampOverflow)?;
        self.state = OutboxJobState::Leased;
        self.lease_owner = Some(owner.into());
        self.lease_until = Some(until);
        Ok(())
    }

    /// Marks the leased job completed.
    pub fn complete(&mut self) -> Result<(), DomainError> {
        if self.state != OutboxJobState::Leased {
            return Err(DomainError::InvalidTransition {
                entity: "outbox job",
                from: self.state.as_str(),
                action: "complete",
            });
        }
        self.state = OutboxJobState::Completed;
        self.lease_owner = None;
        self.lease_until = None;
        Ok(())
    }

    /// Records a failed execution attempt; moves to `DeadLetter` once
    /// `attempts >= max_attempts`, otherwise back to `Pending` after `backoff`.
    pub fn fail(&mut self, backoff: Seconds, now: Timestamp) -> Result<(), DomainError> {
        if self.state != OutboxJobState::Leased {
            return Err(DomainError::InvalidTransition {
                entity: "outbox job",
                from: self.state.as_str(),
                action: "fail",
            });
        }
        self.attempts = self.attempts.saturating_add(1);
        self.lease_owner = None;
        self.lease_until = None;
        if self.attempts >= self.max_attempts {
            self.state = OutboxJobState::DeadLetter;
        } else {
            self.state = OutboxJobState::Pending;
            self.available_at = now
                .checked_add(backoff)
                .ok_or(DomainError::TimestampOverflow)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn outbox_lease_retry_and_dead_letter() {
        let mut job = OutboxJob::enqueue(
            OutboxJobId::from_uuid(Uuid::nil()),
            "org.offboard",
            "key-1",
            "{}",
            2,
            Timestamp::from_secs(100),
        )
        .unwrap();

        job.acquire_lease("w1", Seconds::from_secs(30), Timestamp::from_secs(100))
            .unwrap();
        // Cannot acquire while lease is active
        assert!(
            job.acquire_lease("w2", Seconds::from_secs(30), Timestamp::from_secs(110))
                .is_err()
        );

        job.fail(Seconds::from_secs(10), Timestamp::from_secs(115))
            .unwrap();
        assert_eq!(job.state(), OutboxJobState::Pending);

        job.acquire_lease("w2", Seconds::from_secs(30), Timestamp::from_secs(125))
            .unwrap();
        job.fail(Seconds::from_secs(10), Timestamp::from_secs(130))
            .unwrap();
        assert_eq!(job.state(), OutboxJobState::DeadLetter);
    }
}
