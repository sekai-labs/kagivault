//! Organization offboarding invariants.

use crate::error::DomainError;

/// Result of checking whether collection rekey can complete after offboarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyEligibility {
    /// At least one remaining active member holds a key grant.
    Eligible,
    /// No remaining active member holds a key grant; rekey completion must block.
    BlockedNoRemainingHolder,
}

/// Validates that a collection rekey does not complete when zero active
/// members hold a key grant.
pub const fn check_rekey_eligibility(
    remaining_active_grant_holders: usize,
) -> Result<(), DomainError> {
    if remaining_active_grant_holders == 0 {
        return Err(DomainError::InvalidTransition {
            entity: "offboarding",
            from: "no remaining grant holder",
            action: "complete rekey",
        });
    }
    Ok(())
}
