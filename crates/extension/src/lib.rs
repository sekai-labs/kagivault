//! MV3 browser extension core: exact-origin matching and user-triggered
//! autofill without auto-submit or cross-origin frame leakage (TH-13, TH-14).

pub mod autofill;

pub use autofill::{AutofillDecision, authorize_autofill};
