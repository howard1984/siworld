//! Browser adapter reusing native formats and frozen proof code.

// The portable adapter shares state validation without requiring a native pool.
pub(crate) fn transaction_proof_results<T: Sync>(
    values: &[T],
    verify: &(impl Fn(&T) -> Result<(), String> + Sync),
) -> Vec<Result<(), String>> {
    values.iter().map(verify).collect()
}

#[path = "../../native-node/src/chain_actions.rs"]
pub(crate) mod chain_transition;

#[path = "../../native-node/src/audit.rs"]
pub mod audit;
#[path = "../../native-node/src/eng2_economics.rs"]
pub mod eng2_economics;
#[path = "../../native-node/src/fund_spend.rs"]
pub mod fund_spend;
#[path = "../../native-node/src/issuance.rs"]
pub mod issuance;
#[path = "../../native-node/src/proof_codec.rs"]
pub mod proof_codec;
#[path = "../../native-node/src/proofs.rs"]
pub mod proofs;
#[path = "../../native-node/src/state.rs"]
pub mod state;
#[path = "../../native-node/src/wallet.rs"]
pub mod wallet;
#[path = "../../native-node/src/wallet_crypto.rs"]
pub mod wallet_crypto;
#[path = "../../native-node/src/wallet_policy.rs"]
pub mod wallet_policy;
#[path = "../../native-node/src/wire.rs"]
pub mod wire;
pub mod local {
    pub fn hex(b: &[u8]) -> String {
        b.iter().map(|v| format!("{v:02x}")).collect()
    }
}
pub mod address_probe;
pub mod commitment;
pub mod compact;
pub mod consolidation_auth;
pub mod consolidation_budget;
pub mod consolidation_lease;
pub mod consolidation_reservations;
pub mod consolidation_settlement;
pub mod eng2_history;
pub mod eng2_light;
pub mod history;
pub mod light;
pub mod ranges;
mod sip_batch;
mod sip_spend;
pub use sip_batch::{
    CoordinatedSipBatchReplan, MAX_SIP_BATCH_INDEX_BYTES, SipBatchAttempt, SipBatchConfirmation,
    SipBatchDetachedAttempt, SipBatchFinalization, SipBatchIndex, SipBatchOriginal, SipBatchPacket,
    SipBatchReplacement, SipBatchReservation, SipCombinePlan, SipCombineQuote, SipCombineRelease,
    SipPaymentRequest, SipRequestState, is_sip_combine,
};
pub use sip_spend::{SipBatchQuote, SipPaymentPart, SipPaymentPlanError, SipSpendQuote};
#[path = "../../native-node/src/eng2/header.rs"]
mod wallet_eng2_header;
use wallet_eng2_header as header;
mod wallet_history {
    pub(crate) use crate::eng2_history as codec;
}
#[path = "wallet_generation_adapter.rs"]
pub mod wallet_generation;

pub mod paths;

/// Complete immutable engineering receipt scans with explicit trust boundaries.
pub mod receipt_scan;

#[path = "../../native-node/src/eng2/certificate_wire.rs"]
pub mod eng2_certificate;
#[path = "../../native-node/src/eng2_governance.rs"]
pub mod eng2_governance;

// Expose the pinned maturity constant to the desktop adapter.
pub use siworld_core::v1_economics::COINBASE_MATURITY;
