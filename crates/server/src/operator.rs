//! Local-only operator bootstrap and break-glass commands.
//!
//! Operator actions are separate from organization roles and produce redacted
//! summaries with no secret material.

use kagivault_application::ApplicationError;
use kagivault_application::identity::{
    CreatedInvitation, create_invitation, operator_set_account_enabled,
};
use kagivault_application::ports::{
    Clock, Entropy, IdGenerator, IdentityUnitOfWorkFactory, MailerPort, TokenHasher,
};
use kagivault_domain::{AccountId, Email, Seconds};

/// Redacted operator invitation result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapInvitation {
    /// Invitation identifier.
    pub invitation: CreatedInvitation,
}

/// Issues an initial registration invitation via the operator bootstrap path.
#[allow(
    clippy::too_many_arguments,
    reason = "operator command wires explicit application ports"
)]
pub async fn bootstrap_invitation(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    ids: &dyn IdGenerator,
    entropy: &dyn Entropy,
    hasher: &dyn TokenHasher,
    mailer: &dyn MailerPort,
    email: Email,
    ttl: Seconds,
) -> Result<BootstrapInvitation, ApplicationError> {
    let invitation =
        create_invitation(factory, clock, ids, entropy, hasher, mailer, email, ttl).await?;
    Ok(BootstrapInvitation { invitation })
}

/// Break-glass operator enable/disable command.
pub async fn set_account_enabled(
    factory: &dyn IdentityUnitOfWorkFactory,
    clock: &dyn Clock,
    target_account_id: AccountId,
    enabled: bool,
) -> Result<(), ApplicationError> {
    operator_set_account_enabled(factory, clock, target_account_id, enabled).await
}
