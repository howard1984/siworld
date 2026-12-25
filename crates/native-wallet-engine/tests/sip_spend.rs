use siworld_native_wallet_engine::wire;

// The engine disables lib tests because it imports native-node modules.
#[path = "../src/sip_spend.rs"]
mod sip_spend;

#[path = "../src/consolidation_budget.rs"]
mod consolidation_budget;
