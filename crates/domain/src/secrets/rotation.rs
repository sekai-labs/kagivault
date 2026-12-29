//! Secret rotation schedule metadata (automatic external rotation is post-v1).

use crate::error::DomainError;
use crate::ids::{InfraSecretId, RotationScheduleId};
use crate::time::{Seconds, Timestamp};

/// Rotation cadence metadata for an infrastructure secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationSchedule {
    pub id: RotationScheduleId,
    pub secret_id: InfraSecretId,
    pub interval: Seconds,
    pub next_rotation_at: Timestamp,
    pub last_rotated_at: Option<Timestamp>,
}

impl RotationSchedule {
    pub fn new(
        id: RotationScheduleId,
        secret_id: InfraSecretId,
        interval: Seconds,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if interval.is_zero() {
            return Err(DomainError::InvalidPersistedState {
                entity: "rotation schedule",
            });
        }
        let next_rotation_at = now
            .checked_add(interval)
            .ok_or(DomainError::TimestampOverflow)?;
        Ok(Self {
            id,
            secret_id,
            interval,
            next_rotation_at,
            last_rotated_at: None,
        })
    }

    pub fn mark_rotated(&mut self, now: Timestamp) -> Result<(), DomainError> {
        self.last_rotated_at = Some(now);
        self.next_rotation_at = now
            .checked_add(self.interval)
            .ok_or(DomainError::TimestampOverflow)?;
        Ok(())
    }
}
