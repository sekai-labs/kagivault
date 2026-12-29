//! Exact-origin matching and user-triggered autofill rules (TH-13, TH-14).

use kagivault_client::{CanonicalOrigin, OriginError, OriginPolicy};
use kagivault_protocol::PROTOCOL_VERSION;

/// Result of checking whether an item may autofill into the active frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutofillDecision {
    /// Canonical origin displayed to the user before filling.
    pub display_origin: String,
    /// True if the host is punycode (`xn--...`); UI must show an IDN warning.
    pub show_idn_warning: bool,
    /// Extension never auto-submits forms.
    pub auto_submit: bool,
}

/// Evaluates whether an item bound to `item_origin` can autofill into
/// `active_frame_origin` on explicit user action.
pub fn authorize_autofill(
    item_origin: &str,
    active_frame_origin: &str,
    user_triggered: bool,
    policy: OriginPolicy,
) -> Result<Option<AutofillDecision>, OriginError> {
    let _ = PROTOCOL_VERSION;
    let _ = kagivault_crypto::HEADER_LEN;
    if !user_triggered {
        return Ok(None);
    }
    let item = CanonicalOrigin::parse(item_origin, policy)?;
    let frame = CanonicalOrigin::parse(active_frame_origin, policy)?;
    if !item.matches(&frame) {
        return Ok(None);
    }
    Ok(Some(AutofillDecision {
        display_origin: frame.to_string(),
        show_idn_warning: frame.is_punycode(),
        auto_submit: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autofill_requires_user_action_and_exact_origin_match() {
        assert_eq!(
            authorize_autofill(
                "https://app.example.com",
                "https://app.example.com",
                false,
                OriginPolicy::StrictHttps
            )
            .unwrap(),
            None
        );

        assert_eq!(
            authorize_autofill(
                "https://app.example.com",
                "https://evil.example.com",
                true,
                OriginPolicy::StrictHttps
            )
            .unwrap(),
            None
        );

        let ok = authorize_autofill(
            "https://bücher.example:443/login",
            "https://xn--bcher-kva.example",
            true,
            OriginPolicy::StrictHttps,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.display_origin, "https://xn--bcher-kva.example");
        assert!(ok.show_idn_warning);
        assert!(!ok.auto_submit);
    }
}
