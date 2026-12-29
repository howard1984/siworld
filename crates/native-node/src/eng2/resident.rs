//! Explicit engineering resident lifecycle with no implicit network migration.
//! Startup loads an existing identity and authenticated committed state only.

use super::{
    driver::Driver, genesis::Genesis, snapshot::ImportLimits, state_components::Limits,
    store::Store,
};
use crate::proofs::NativeProver;
use crate::{identity::NativeIdentity, p2p, proofs::NativeVerifier, service, wire::Hash};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(any(unix, test))]
use std::fs;

mod block_events;
#[cfg(unix)]
mod block_files;
mod body_admission;
mod bootstrap;
#[cfg(all(unix, feature = "linux-miner"))]
mod catch_up;
mod config;
#[cfg(unix)]
mod directory;
#[cfg(unix)]
mod directory_lookup;
pub use config::MAX_PINNED_MESH_PEERS;
mod fixed_relay;
mod hashrate;
pub(crate) mod header_lane;
#[cfg_attr(not(feature = "linux-miner"), allow(dead_code))]
pub mod history_files;
mod mesh_address_book;
mod mesh_checkpoints;
mod mesh_discovery;
mod mesh_optional;
mod mesh_peer_guard;
pub(in crate::eng2) mod mesh_policy_exchange;
mod mesh_port_mapping;
mod mining_accounting;
mod mining_policy;
#[cfg(all(target_os = "linux", feature = "linux-miner"))]
pub use mining_policy::{MiningHold, MiningPolicy};
mod relay;
mod transfers;
#[cfg(all(unix, feature = "linux-miner"))]
pub use bootstrap::bootstrap_linux_first_start;
pub use bootstrap::bootstrap_signed;
#[cfg(all(unix, feature = "linux-miner"))]
pub mod checkpoint_start;
#[cfg(unix)]
pub(crate) mod historical;
#[cfg(unix)]
mod mailbox;
#[cfg(unix)]
mod operations;
#[cfg(all(unix, feature = "linux-miner"))]
pub mod recovery;
#[cfg(unix)]
pub use historical::{
    exchange_file as exchange_historical_file, result as historical_result,
    submit as submit_historical, submit_file as submit_historical_file,
};
#[cfg(unix)]
pub use operations::{
    result as operations_result, set_template_refresh as set_operations_template_refresh,
    submit as submit_operations,
};
pub(crate) mod peers;
mod pow_watchdog;
mod production;
pub(super) use production::Staging as MiningStaging;
mod progress_checkpoint;
mod progress_clock;
mod progress_runs;
#[cfg(unix)]
pub(crate) mod submission;
#[cfg(unix)]
pub use mailbox::CheckpointMailbox;
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod public_fixture;
#[cfg(test)]
mod tests;

const MAX_GENESIS_BYTES: usize = 1024 * 1024;
const MEMORY_BYTES: usize = 1024 * 1024 * 1024;
/// Mining, the proof queue and peers already take about half of the shared
/// budget. Restoring a checkpoint needs more than the rest, and the need grows
/// with the chain, so a miner accounts for that work separately.
#[cfg(unix)]
const MINER_CHECKPOINT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
#[cfg(unix)]
fn checkpoint_worker_bytes(configured: Option<usize>, mining: bool) -> Option<usize> {
    configured
        .or_else(|| mining.then(|| usize::try_from(MINER_CHECKPOINT_BYTES).unwrap_or(usize::MAX)))
}
/// A completed peer round remains useful for one target block interval.
const READY_FRESHNESS: Duration = Duration::from_secs(300);
const _: () = assert!(
    peers::diagnostic_storage_bytes() + super::accept_observation::diagnostic_storage_bytes()
        <= 32 * 1024
);

pub fn limits() -> ImportLimits {
    ImportLimits {
        chain: Limits {
            max_leaves: 100_000_000,
            max_nullifiers: 100_000_000,
            // The public chain adds about 5 KB of leaves per block, so this
            // local bound is reached after about 210,000 blocks.
            max_component_bytes: 1024 * 1024 * 1024,
        },
        max_snapshot_bytes: 2 * 1024 * 1024 * 1024,
    }
}
pub fn load_genesis(directory: &Path, expected: &str) -> Result<Genesis, String> {
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("independently checked lowercase genesis identifier required".into());
    }
    let mut bytes = Vec::new();
    crate::local::regular_read(&directory.join("genesis.bin"), true, MAX_GENESIS_BYTES)?
        .read_to_end(&mut bytes)
        .map_err(|_| "explicit genesis read failed")?;
    let genesis = Genesis::decode(&bytes)?;
    if crate::local::hex(&genesis.id()) != expected {
        return Err("explicit genesis differs from independently checked identifier".into());
    }
    Ok(genesis)
}
pub fn genesis_identifier(directory: &Path) -> Result<String, String> {
    let mut bytes = Vec::new();
    crate::local::regular_read(&directory.join("genesis.bin"), true, MAX_GENESIS_BYTES)?
        .read_to_end(&mut bytes)
        .map_err(|_| "explicit public genesis read failed")?;
    Ok(crate::local::hex(&Genesis::decode(&bytes)?.id()))
}
/// Explicit, write-once peer identity creation under an independently pinned
/// genesis. Normal store initialization and resident startup remain load-only.
pub fn initialize_identity(directory: &Path, expected: &str) -> Result<Value, String> {
    // Reject a mismatched public context before acquiring a writable lease.
    let genesis = load_genesis(directory, expected)?;
    let _lease = service::Lease::acquire(directory)?;
    let identity = NativeIdentity::initialize(directory, genesis.peer_binding())
        .map_err(|_| "explicit peer identity creation rejected; existing records preserved")?;
    identity_receipt(&identity)
}
pub fn initialize_store(directory: &Path, expected: &str) -> Result<Value, String> {
    let _lease = service::Lease::acquire(directory)?;
    let genesis = load_genesis(directory, expected)?;
    let identity = NativeIdentity::load(directory, &genesis.peer_binding())
        .map_err(|_| "existing versioned identity required; initialization is separate")?;
    #[cfg(unix)]
    Store::initialize_selected(directory, genesis, limits().chain, identity)?;
    #[cfg(not(unix))]
    {
        if genesis.checkpoint_fork_choice() {
            return Err("checkpoint fork choice requires durable generation selection".into());
        }
        let mut store = Store::create(&directory.join("chain.redb"), genesis, limits().chain)?;
        store.enable_authenticated_restart(identity)?;
    }
    Ok(
        json!({"version":2,"genesis":expected,"height":0,"authenticated_restart":"enabled","identity_created":false}),
    )
}
pub fn qualify_restart(directory: &Path, expected: &str) -> Result<Value, String> {
    let _lease = service::Lease::acquire(directory)?;
    let genesis = load_genesis(directory, expected)?;
    if genesis.checkpoint_fork_choice() {
        return Err("checkpoint fork choice requires authenticated generation recovery".into());
    }
    let identity = NativeIdentity::load(directory, &genesis.peer_binding())
        .map_err(|_| "existing versioned identity required")?;
    let verifier = NativeVerifier::for_genesis(&genesis)?;
    let mut store = Store::audit_existing(
        &directory.join("chain.redb"),
        genesis,
        limits().chain,
        &verifier,
    )?;
    store.enable_authenticated_restart(identity)?;
    Ok(
        json!({"version":2,"genesis":expected,"height":store.engine().state().height(),"explicit_native_audit":"passed","authenticated_restart":"enabled","identity_created":false}),
    )
}
#[cfg(unix)]
pub fn initialize_checkpoint_vote_history(
    directory: &Path,
    key: &Path,
    expected: &str,
) -> Result<(), String> {
    let _lease = service::Lease::acquire(directory)?;
    let genesis = load_genesis(directory, expected)?;
    let store = resume_store(directory, genesis)?;
    super::runtime_export::host::ExistingSigner::initialize_vote_history(
        key,
        &directory.join("eng2-public"),
        &store,
    )
}

fn resume_store(directory: &Path, genesis: Genesis) -> Result<Store, String> {
    #[cfg(unix)]
    {
        Store::resume_selected(directory, genesis, limits().chain)
    }
    #[cfg(not(unix))]
    {
        if genesis.checkpoint_fork_choice() {
            return Err("checkpoint fork choice requires durable generation selection".into());
        }
        Store::resume_existing(&directory.join("chain.redb"), genesis, limits().chain)
    }
}

pub fn restart_check(directory: &Path, expected: &str) -> Result<Value, String> {
    let _lease = service::Lease::acquire(directory)?;
    // An interrupted checkpoint install may have left the old store archived.
    #[cfg(all(unix, feature = "linux-miner"))]
    bootstrap::recover_pending_migration(directory)?;
    let started = Instant::now();
    let store = resume_store(directory, load_genesis(directory, expected)?)?;
    let state_sha256 = restart_state_sha256(&store)?;
    let pruned_through = store.proof_retention_floor()?;
    Ok(
        json!({"version":2,"genesis":expected,"height":store.engine().state().height(),"tip":crate::local::hex(&store.engine().state().tip()),"state_sha256":crate::local::hex(&state_sha256),"pruned_through":pruned_through,"elapsed_ms":started.elapsed().as_millis().to_string(),"historical_proof_replay":false,"authenticated_restart":"passed"}),
    )
}

fn restart_state_sha256(store: &Store) -> Result<Hash, String> {
    let engine = store.engine();
    let state = engine.state();
    let height = state.height();
    let genesis = engine.genesis().id();
    let parent = if height == 0 {
        [0; 32]
    } else {
        store.header(height)?.parent
    };
    let components = state.canonical_components(
        super::state_components::Binding {
            genesis,
            rules_commitment: engine.genesis().rules_commitment(),
            parent,
        },
        limits().chain,
    )?;
    Ok(hash_restart_components(
        genesis,
        height,
        state.tip(),
        &components,
    ))
}

fn hash_restart_components(
    genesis: Hash,
    height: u64,
    tip: Hash,
    components: &[Vec<u8>; 11],
) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"SIWORLD-ENG2-RESTART-STATE-V1\0");
    hasher.update(genesis);
    hasher.update(height.to_le_bytes());
    hasher.update(tip);
    for (index, component) in components.iter().enumerate() {
        hasher.update((index as u64).to_le_bytes());
        hasher.update((component.len() as u64).to_le_bytes());
        hasher.update(component);
    }
    hasher.finalize().into()
}
pub fn public_identity(directory: &Path, expected: &str) -> Result<Value, String> {
    let genesis = load_genesis(directory, expected)?;
    let identity = NativeIdentity::load(directory, &genesis.peer_binding())
        .map_err(|_| "existing versioned identity unavailable")?;
    identity_receipt(&identity)
}
fn identity_receipt(identity: &NativeIdentity) -> Result<Value, String> {
    let descriptor = identity
        .descriptor()
        .map_err(|_| "public identity descriptor unavailable")?;
    Ok(
        json!({"version":crate::identity::VERSION,"fingerprint":crate::local::hex(&descriptor.fingerprint()),"descriptor":crate::local::hex(&descriptor.encode())}),
    )
}
pub fn pin_peer(
    directory: &Path,
    file: &Path,
    fingerprint: &str,
    expected: &str,
) -> Result<(), String> {
    let _lease = service::Lease::acquire(directory)?;
    let genesis = load_genesis(directory, expected)?;
    let mut bytes = Vec::new();
    crate::local::regular_read(file, false, 32768)?
        .read_to_end(&mut bytes)
        .map_err(|_| "public descriptor read failed")?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid public descriptor file")?;
    if value.as_object().is_none_or(|v| v.len() != 3)
        || value["version"] != crate::identity::VERSION
        || value["fingerprint"] != fingerprint
    {
        return Err("public descriptor differs from independently checked fingerprint".into());
    }
    let descriptor = crate::identity::Descriptor::decode(
        &crate::eng2_operations::public_bytes(
            &value["descriptor"],
            crate::identity::DESCRIPTOR_BYTES,
        )?,
        &genesis.peer_binding(),
    )
    .map_err(|_| "public descriptor rejected")?;
    if crate::local::hex(&descriptor.fingerprint()) != fingerprint {
        return Err("public fingerprint differs".into());
    }
    crate::identity::PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding())
        .map_err(|_| "public pin rejected")?
        .persist(directory)
        .map_err(|_| "public pin persistence failed".into())
}
fn unix_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes epoch")?
        .as_millis()
        .try_into()
        .map_err(|_| "system clock exceeds range".into())
}
fn binary_hash() -> Result<String, String> {
    let path = std::env::current_exe().map_err(|_| "running binary unavailable")?;
    let mut file = crate::local::regular_read(&path, false, 256 * 1024 * 1024)?;
    let mut hasher = Sha256::new();
    let mut bytes = [0; 65536];
    loop {
        let n = file
            .read(&mut bytes)
            .map_err(|_| "running binary hash read failed")?;
        if n == 0 {
            break;
        }
        hasher.update(&bytes[..n]);
    }
    Ok(crate::local::hex(&hasher.finalize()))
}
#[derive(Default)]
struct ProductionStatus {
    phase: &'static str,
    pow_attempts: u64,
    blocks: u64,
    mining_accounting: mining_accounting::Accounting,
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    last_mined: Option<(u64, Option<u64>)>,
    last_pow: Option<Instant>,
    hashrate: hashrate::Hashrate,
    pow_hashes_per_second: Option<u64>,
    error: Option<&'static str>,
    failure: Option<production::Failure>,
    deferred_preparation: Option<super::driver::PrepareBlockError>,
    deferred_preparation_count: u64,
    pow_search_threads: Option<usize>,
    #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
    randomx_mode: Option<super::producer::mac_mining::Mode>,
    pow_watchdog: pow_watchdog::Watchdog,
    pow_expected: bool,
    last_preparation_failure: Option<super::driver::PrepareBlockError>,
    template_timing: Option<([u8; 32], u64, block_events::TemplateTiming)>,
}
impl ProductionStatus {
    fn publish_hashrate(&self, status: &mut Value, now: Instant) {
        status["pow_hashes_per_second"] = json!(self.pow_hashes_per_second.filter(|_| {
            self.last_pow
                .is_some_and(|last| now.saturating_duration_since(last) <= READY_FRESHNESS)
        }));
        status["pow_hashes_per_second_1m"] = json!(self.hashrate.average(now, 60));
        status["pow_hashes_per_second_10m"] = json!(self.hashrate.average(now, 600));
    }

    fn record_pow(&mut self, now: Instant, elapsed: Duration, attempts: u64) -> Result<(), String> {
        if attempts == 0 {
            return Ok(());
        }
        self.pow_attempts = self
            .pow_attempts
            .checked_add(attempts)
            .ok_or("native work counter exhausted")?;
        self.last_pow = Some(now);
        self.hashrate.record(now, elapsed, attempts);
        self.pow_hashes_per_second = (u128::from(attempts) * 1_000_000_000)
            .checked_div(elapsed.as_nanos())
            .and_then(|rate| u64::try_from(rate).ok());
        Ok(())
    }

    fn prepared_deferred(&mut self, cause: super::driver::PrepareBlockError) {
        self.deferred_preparation = Some(cause);
        self.deferred_preparation_count = self.deferred_preparation_count.saturating_add(1);
    }

    fn fail(&mut self, failure: production::Failure) {
        // Preserve the first returned failure until this resident is stopped.
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
        self.error = Some("native_production_failed");
        self.phase = "networking";
    }
}
struct Shared {
    bodies: body_admission::Queue,
    transfers: transfers::Transfers,
    relay: relay::Relay,
    headers: Arc<header_lane::Hub>,
    owner: Arc<Mutex<Driver>>,
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    isolated_production: Mutex<Option<super::isolated_production::Controller>>,
    block_events: Arc<block_events::Recorder>,
    cancel: p2p::Cancellation,
    network: Arc<peers::NetworkStatus>,
    production: Mutex<ProductionStatus>,
    staged_mining: Arc<MiningStaging>,
    mining_policy: Option<mining_policy::MiningPolicy>,
    checkpoint_observer: Mutex<super::checkpoint_observer::Observer>,
    legacy_checkpoint_peers: std::collections::BTreeSet<Hash>,
    budget: p2p::Budget,
    _pool_charge: p2p::Reservation,
    #[cfg(unix)]
    directory: Option<directory::Directory>,
    #[cfg(unix)]
    operations: Option<operations::Mailbox>,
    #[cfg(unix)]
    mailbox: Arc<CheckpointMailbox>,
}
struct CancelOnDrop(p2p::Cancellation);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
impl Shared {
    // The owner lock is held by the caller. Download callbacks can only read
    // this context; they cannot infer eligibility from status export timing.
    fn publish_progress(
        &self,
        owner: &Driver,
        checkpoint_error: Option<&str>,
        checkpoint_progress: &progress_checkpoint::State,
    ) -> Result<(), String> {
        let observer = self
            .checkpoint_observer
            .lock()
            .map_err(|_| "checkpoint observer lock poisoned")?;
        let eligible = owner.activities_allowed()
            && owner.last_archive_error().is_none()
            && owner.reorganization_alarm().is_none()
            && !observer.conflicted()
            && observer.error().is_none()
            && owner.head().is_ok();
        self.headers
            .update_finalized(owner.store().finality_fence())?;
        checkpoint_progress.publish(&self.headers, eligible, checkpoint_error);
        Ok(())
    }

    fn checkpoint_blocks_chain(&self, owner: &Driver) -> Result<bool, String> {
        if owner.engine().genesis().checkpoint_fork_choice() {
            return Ok(false);
        }
        Ok(self
            .checkpoint_observer
            .lock()
            .map_err(|_| "checkpoint observer lock poisoned")?
            .conflicted())
    }
    fn mining_hold(&self) -> Option<mining_policy::MiningHold> {
        self.mining_policy
            .as_ref()
            .and_then(mining_policy::MiningPolicy::hold)
    }

    fn check_mining_policy(&self, height: u64) -> Option<mining_policy::MiningHold> {
        self.mining_policy
            .as_ref()
            .and_then(|policy| policy.observe(height))
    }

    fn observe_mining_head(&self, owner: &Driver) {
        if self.mining_policy.is_some()
            && owner.activities_allowed()
            && let Ok(head) = owner.head()
        {
            self.check_mining_policy(head.height);
        }
    }

    fn mining_ready(&self) -> Result<bool, String> {
        let owner = self
            .owner
            .lock()
            .map_err(|_| "resident owner lock poisoned")?;
        let head = owner.head()?;
        Ok(!self.headers.waiting()
            && owner.activities_allowed()
            && self.check_mining_policy(head.height).is_none()
            && self.network.mining_ready_at((head.height, head.id))?
            && !self.checkpoint_blocks_chain(&owner)?)
    }
    fn phase(&self, phase: &'static str) -> Result<(), String> {
        self.production
            .lock()
            .map_err(|_| "resident status lock poisoned")?
            .phase = phase;
        Ok(())
    }
}
struct ExportState<'a> {
    checkpoint_error: Option<&'a str>,
    wallet_export: Option<bool>,
    checkpoint_tick_reason: Option<&'a str>,
    wallet_diagnostic: Option<(&'a str, Option<&'a str>)>,
    retained_diagnostic: Option<(Option<Value>, u64, Option<Value>)>,
    proof_retention: Option<Value>,
}
fn export_status(
    directory: &Path,
    run_id: &str,
    shared: &Shared,
    started: Instant,
    sequence: u64,
    mode: (bool, bool),
    export_state: ExportState<'_>,
) -> Result<(), String> {
    let ExportState {
        checkpoint_error,
        wallet_export,
        checkpoint_tick_reason,
        wallet_diagnostic,
        retained_diagnostic,
        proof_retention,
    } = export_state;
    let (mining, listening) = mode;
    let owner = shared
        .owner
        .lock()
        .map_err(|_| "resident owner lock poisoned")?;
    let head = match owner.head() {
        Ok(head) => head,
        Err(_) => {
            shared.headers.invalidate_progress_context();
            let (attempts, accounting) =
                shared
                    .production
                    .lock()
                    .map_or((None, Value::Null), |mut production| {
                        production.pow_expected = false;
                        (
                            Some(production.pow_attempts),
                            production.mining_accounting.json(production.blocks, None),
                        )
                    });
            drop(owner);
            return export_unavailable_status(
                directory, run_id, started, sequence, attempts, accounting,
            );
        }
    };
    let connections = shared.network.snapshot()?;
    let observer = shared
        .checkpoint_observer
        .lock()
        .map_err(|_| "checkpoint observer lock poisoned")?;
    let checkpoint_fork_choice = owner.engine().genesis().checkpoint_fork_choice();
    let conflict = observer.conflicted();
    let activities_allowed = owner.activities_allowed();
    let (peer_readiness, peer_observation) = shared
        .network
        .observed_readiness_at((head.height, head.id))?;
    let (ready, ready_reason_code) = resident_readiness(
        activities_allowed,
        owner.reorganization_status(),
        &observer,
        checkpoint_fork_choice,
        peer_readiness,
    );
    let (ready, ready_reason_code) = if let Some(error) = shared.headers.error() {
        (false, error)
    } else if ready && shared.headers.waiting() {
        (false, "higher_work_header_awaiting_validated_body")
    } else {
        (ready, ready_reason_code)
    };
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    let isolated_status = shared
        .isolated_production
        .lock()
        .map_err(|_| "isolated production control lock poisoned")?
        .as_ref()
        .map(|control| control.status(head.height))
        .unwrap_or(Value::Null);
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    let operator_paused = isolated_status.get("paused").and_then(Value::as_bool) == Some(true)
        || isolated_status
            .get("stop_height")
            .and_then(Value::as_u64)
            .is_some_and(|height| head.height >= height);
    #[cfg(not(all(unix, feature = "eng2-rehearsal")))]
    let operator_paused = false;
    let event = owner.last_reorganization();
    let (sync_progress, sync_progress_clock) =
        progress_clock::snapshot(|| shared.headers.sync_progress());
    let (header_waiting, header_deferred, header_error, body_leases, piece_jobs, progress_runs) = (
        shared.headers.waiting(),
        shared.headers.local_deferred(),
        shared.headers.error(),
        shared.headers.active_downloads(),
        shared.transfers.diagnostic(),
        shared.headers.sync_progress_runs(),
    );
    let mut production = shared
        .production
        .lock()
        .map_err(|_| "resident status lock poisoned")?;
    // Ordinary catch-up can interrupt READY on every peer block. It must
    // not hide a miner whose counter never advances across those intervals.
    let hold = shared.mining_hold();
    production.pow_expected = mining && !operator_paused && hold.is_none();
    let stall = production.pow_watchdog.stalled();
    let mut status = json!({
        "schema_version":2,"run_id":run_id,"process_id":std::process::id(),"sequence":sequence,
        "phase":if hold.is_some() && production.phase != "stopped" {"update_paused"} else {production.phase},"network_id":crate::local::hex(&head.network),"genesis_id":crate::local::hex(&head.genesis),
        "height":head.height,"tip":crate::local::hex(&head.id),"cumulative_work":head.work.to_string(),
        "state_available":true,"ready":ready,"sync_status":if !activities_allowed { owner.reorganization_status() } else if conflict && !checkpoint_fork_choice {observer.gate_reason().map(super::checkpoint_observer::Error::code).unwrap_or("checkpoint_current_quorum_conflict")} else if header_error.is_some() {"header_relay_unavailable"} else if header_waiting {"awaiting_validated_parent_state"} else if ready && shared.network.checking_chain((head.height, head.id))? {"checking_current_chain"} else if ready {"caught_up"} else {"waiting_for_current_peer_tip"},
        "header_lanes":connections.header_lanes,"body_lanes":connections.body_lanes,
        "awaiting_validated_parent_state":header_waiting,
        "header_publication_deferred":header_deferred,
        "header_relay_error":header_error,
        "body_download_leases":body_leases,
        "piece_jobs":piece_jobs,
        "sync_progress":sync_progress,
        "sync_progress_clock":sync_progress_clock,
        "sync_progress_runs":progress_runs,
        "connections":connections.connections,"inbound_connections":connections.inbound_connections,
        "last_completed_round_age_ms":connections.last_round_age_ms,
        "ready_reason_code":ready_reason_code,
        "completed_rounds":connections.rounds,"inbound_listener":listening,"mining_enabled":mining,
        "pow_attempts":production.pow_attempts,"mined_blocks":production.blocks,
        "pow_progress_fresh":hold.is_none() && production.last_pow.is_some_and(|t|t.elapsed()<=READY_FRESHNESS),
        "padding_ready":owner.padding_count(),"padding_bytes":owner.padding_bytes(),
        "production_failure_stage":production.failure.map(production::Failure::stage),
        "production_failure_code":production.failure.map(production::Failure::code),
        "error_code":production.error,"updated_unix_ms":unix_ms()?,"elapsed_monotonic_ms":started.elapsed().as_millis().to_string(),
        "historical_proof_replay":false
    });
    let migration_state = bootstrap::migration_state(directory);
    status["checkpoint_migration"] = json!(migration_state.is_some());
    status["checkpoint_migration_state"] =
        migration_state.map_or(Value::Null, |state| json!(state));
    status["checkpoint_migration_reason"] =
        migration_state.map_or(Value::Null, |_| json!("lag_above_threshold"));
    let admitted = production.blocks;
    status["mining_accounting"] =
        production
            .mining_accounting
            .status(&owner, head.height, head.id, admitted);
    status["pow_search_threads"] = json!(production.pow_search_threads);
    #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
    {
        status["pow_mode"] = json!(production.randomx_mode.map(|mode| mode.name()));
    }
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    if let Some((height, timestamp)) = production.last_mined {
        status["last_mined_height"] = json!(height);
        status["last_mined_unix_ms"] = json!(timestamp);
    }
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    if let Some((parent, height, timing)) = production.template_timing {
        status["template_timing"] = json!({
            "parent_id": crate::local::hex(&parent), "template_height": height, "stages_us": timing,
        });
    }
    if hold.is_some() {
        status["pow_hashes_per_second"] = Value::Null;
        status["pow_hashes_per_second_1m"] = Value::Null;
        status["pow_hashes_per_second_10m"] = Value::Null;
    } else {
        production.publish_hashrate(&mut status, Instant::now());
    }
    if shared.mining_policy.is_some() {
        status["mining_hold_code"] = json!(hold.map(mining_policy::MiningHold::code));
    }
    status["pow_stall"] = json!(stall.map(|_| "mining_pow_counter_stalled"));
    status["pow_stall_age_ms"] = json!(stall.map(|(age, _)| age));
    status["pow_stall_episode"] = json!(stall.map(|(_, episode)| episode));
    status["pow_restart_waiting_for_worker"] = json!(production.pow_watchdog.restart_waiting());
    status["pow_restarts"] = json!(production.pow_watchdog.restarts());
    status["production_last_preparation_failure_code"] = json!(
        production
            .last_preparation_failure
            .map(super::driver::PrepareBlockError::code)
    );
    status["production_deferred_preparation_code"] = json!(
        production
            .deferred_preparation
            .map(super::driver::PrepareBlockError::code)
    );
    status["production_deferred_preparation_count"] = json!(production.deferred_preparation_count);
    // A slow status projection or fsync must not hold up native PoW progress
    // counters or the watchdog's five-minute stall decision.
    drop(production);
    status["body_registry_decision"] = shared.budget.body_registry_diagnostic();
    let (retained_failure, retained_budget_failures, retained_budget) = retained_diagnostic
        .map(|(failure, count, budget)| (failure, Some(count), budget))
        .unwrap_or_default();
    status["retained_restoration_failure"] = json!(retained_failure);
    status["retained_restoration_budget_failures"] = json!(retained_budget_failures);
    status["checkpoint_worker_budget"] = json!(retained_budget);
    status["proof_retention"] = json!(proof_retention);
    status["checkpoint_error"] = json!(checkpoint_error);
    status["checkpoint_tick_reason"] = json!(checkpoint_tick_reason);
    status["checkpoint_archive_error"] = json!(owner.last_archive_error());
    status["reorganization_status"] = json!(owner.reorganization_status());
    status["reorganization_alarm"] = json!(owner.reorganization_alarm());
    status["reorganization_depth_warning"] = json!(owner.reorganization_depth_warning());
    status["reorganization_shared_byte_budget"] = json!(owner.reorganization_memory_diagnostic());
    #[cfg(unix)]
    {
        status["reorganization_last_failure"] = json!(owner.reorganization_last_failure());
    }
    status["reorganization_depth"] = json!(event.map(|event| event.depth));
    status["reorganization_ancestor_height"] = json!(event.map(|event| event.ancestor_height));
    status["template_generation"] = json!(owner.template_generation());
    status["decoded_body_queue"] = shared.bodies.diagnostic();
    status["wallet_export_enabled"] = json!(wallet_export.is_some());
    status["wallet_export_paused"] = json!(wallet_export);
    status["wallet_export_stage"] = json!(wallet_diagnostic.map(|v| v.0));
    status["wallet_export_error"] = json!(wallet_diagnostic.and_then(|v| v.1));
    status["signed_bootstrap_available"] = json!(owner.bootstrap_available());
    status["signed_bootstrap_prepare_failed"] = json!(owner.bootstrap_refresh_failed());
    status["checkpoint_observation_error"] = json!(
        observer
            .error()
            .map(super::checkpoint_observer::Error::code)
    );
    status["checkpoint_observed_height"] = json!(observer.observed_height());
    let effective_checkpoint = owner.store().finality_fence().map(|(height, _)| height);
    status["checkpoint_effective_height"] = json!(effective_checkpoint);
    status["checkpoint_stalled"] =
        json!(peers::checkpoint_stalled(head.height, effective_checkpoint));
    status["checkpoint_conflict"] = json!(conflict);
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    {
        status["isolated_production_control"] = isolated_status;
    }
    status["operations_error"] = json!(operations_error(shared));
    #[cfg(unix)]
    if shared
        .operations
        .as_ref()
        .is_some_and(operations::Mailbox::refresh_templates)
    {
        status["operations_template_refresh"] = json!(true);
    }
    status["native_block_events"] = shared.block_events.diagnostic();
    let (enabled, dropped, error) = owner.accept_observation_diagnostic();
    status["native_accept_observation"] = json!({
        "enabled":enabled,"dropped_events":dropped,
        "error_code":error.map(super::accept_observation::DiagnosticError::code),
        "coverage_established":false,"scope":"ordinary-forward-admission",
    });
    let original_accept = status["native_accept_observation"].clone();
    let timing = owner.accept_timing_json(started);
    status["native_accept_observation"]["recent"] = timing["recent"].clone();
    status["native_accept_observation"]["overwritten"] = timing["overwritten"].clone();
    status["peer_round_observation"] = peer_observation.json(started);
    let upload = shared.network.upload_observation();
    status["mesh_upload"] = json!(upload);
    if let Some(mesh) = status["peer_round_observation"]["mesh_discovery"].as_object() {
        status["mesh_status"] = json!({
            "neighbors": connections.connections,
            "inbound_reachable": mesh["reachable"],
            "inbound_limit": mesh["inbound_limit"],
            "listen_port": mesh["listen_port"],
            "neighbor_diversity": mesh["neighbor_diversity"],
            "peer_scoring_enabled": mesh["optional_features"]["peer_scoring"],
            "data_served_bytes": upload.as_ref().map(|snapshot| snapshot.recent_block_served_bytes),
            "upload_used_bytes": upload.as_ref().map(|snapshot| snapshot.used_bytes),
            "upload_budget_bytes": upload.as_ref().map(|snapshot| snapshot.limit_bytes),
            "port_mapping": {
                "enabled": mesh["port_mapping_enabled"],
                "lease": mesh["port_mapping_lease"],
                "reachable": mesh["port_mapping_reachable"],
                "failure_code": mesh["port_mapping_failure_code"],
                "protocol": mesh["port_mapping_protocol"],
                "external_port": mesh["port_mapping_external_port"],
            },
            "checkpoint_stalled": peers::checkpoint_stalled(head.height, effective_checkpoint),
            "policy_sequence": mesh["policy_sequence"],
            "upgrade_hint": mesh["policy_upgrade_hint"],
        });
    }
    status["peer_round_observation"]["inputs"] = json!({
        "height":head.height,"tip":crate::local::hex(&head.id),"cumulative_work":head.work.to_string(),
        "activities_allowed":activities_allowed,"reorganization_status":owner.reorganization_status(),
        "checkpoint_conflict":conflict,"peer_reason":peer_readiness.code(),
    });
    drop(observer);
    drop(owner);
    bound_status_observations(&mut status, &original_accept);
    service::atomic_json(&directory.join(service::STATUS_FILE), &status)
}

fn status_bytes(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len().saturating_add(1))
}
fn bound_observation(value: &mut Value, records: &str, limit: usize) {
    let mut omitted = 0u64;
    value["omitted_by_byte_limit"] = json!(omitted);
    while status_bytes(value) > limit {
        if let Some(records) = value.get_mut(records).and_then(Value::as_array_mut)
            && !records.is_empty()
        {
            records.remove(0);
            omitted = omitted.saturating_add(1);
            value["omitted_by_byte_limit"] = json!(omitted);
        } else {
            if let Some(object) = value.as_object_mut() {
                object.remove("connections");
                object.remove("last_disconnect");
            }
            value["detail_unavailable"] = json!("byte_limit");
            break;
        }
    }
}
fn bound_status_observations(status: &mut Value, original_accept: &Value) {
    bound_observation(&mut status["peer_round_observation"], "rounds", 24 * 1024);
    bound_observation(&mut status["native_accept_observation"], "recent", 8 * 1024);
    if status_bytes(status) > 65_536 {
        // Preserve the exact pre-existing value and oversized-base behavior.
        status
            .as_object_mut()
            .unwrap()
            .remove("peer_round_observation");
        status["native_accept_observation"] = original_accept.clone();
        if status_bytes(status) > 65_536 {
            status.as_object_mut().unwrap().remove("sync_progress_runs");
        }
        if status_bytes(status) > 65_536
            && let Some(accounting) = status
                .get_mut("mining_accounting")
                .and_then(Value::as_object_mut)
        {
            accounting.remove("recent_templates");
        }
    }
}
fn resident_readiness(
    activities_allowed: bool,
    reorganization_status: &'static str,
    observer: &super::checkpoint_observer::Observer,
    checkpoint_fork_choice: bool,
    peer: peers::PeerReadiness,
) -> (bool, &'static str) {
    let checkpoint_blocks_chain = !checkpoint_fork_choice && observer.conflicted();
    let ready = activities_allowed && peer.is_ready() && !checkpoint_blocks_chain;
    let reason = if !activities_allowed {
        match reorganization_status {
            // With no reorganization pause, only the exportability check can
            // prevent activities. Never label ready=false with reason ready.
            "ready" | "unconfigured" => "canonical_state_unavailable",
            other => other,
        }
    } else if checkpoint_blocks_chain {
        observer
            .gate_reason()
            .map(super::checkpoint_observer::Error::code)
            .unwrap_or("checkpoint_current_quorum_conflict")
    } else {
        peer.code()
    };
    (ready, reason)
}

fn export_unavailable_status(
    directory: &Path,
    run_id: &str,
    started: Instant,
    sequence: u64,
    pow_attempts: Option<u64>,
    mining_accounting: Value,
) -> Result<(), String> {
    service::atomic_json(
        &directory.join(service::STATUS_FILE),
        &json!({
            "schema_version":2, "run_id":run_id, "process_id":std::process::id(), "sequence":sequence,
            "phase":"manual_recovery_required", "state_available":false, "ready":false,
            "sync_status":"canonical_state_unavailable", "height":null, "tip":null,
            "pow_attempts":pow_attempts, "mining_accounting":mining_accounting,
            "ready_reason_code":"canonical_state_unavailable",
            "reorganization_status":"manual_recovery_required", "reorganization_alarm":"canonical_state_unavailable",
            "wallet_export_paused":true, "signed_bootstrap_available":false,
            "checkpoint_migration":false, "checkpoint_migration_state":null,
            "checkpoint_migration_reason":null,
            "production_failure_stage":null,"production_failure_code":null,
            "pow_stall":null,"pow_stall_age_ms":null,"pow_stall_episode":null,
            "error_code":"canonical_state_unavailable", "updated_unix_ms":unix_ms()?,
            "elapsed_monotonic_ms":started.elapsed().as_millis().to_string(), "historical_proof_replay":false,
        }),
    )
}

#[cfg(unix)]
impl submission::Owner for Mutex<Driver> {
    fn submit(&self, packet: &[u8], deadline: &p2p::Deadline) -> Result<Hash, String> {
        loop {
            deadline
                .check()
                .map_err(|_| "local submission deadline elapsed")?;
            match self.try_lock() {
                Ok(mut owner) => {
                    deadline
                        .check()
                        .map_err(|_| "local submission deadline elapsed")?;
                    return owner.submit_local_transaction(packet, deadline);
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(_) => return Err("resident owner unavailable".into()),
            }
        }
    }
}

fn operations_error(shared: &Shared) -> Option<&'static str> {
    #[cfg(unix)]
    {
        shared.operations.as_ref().map_or(
            Some("local_operations_unavailable"),
            operations::Mailbox::error,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = shared;
        Some("local_operations_unsupported")
    }
}

fn check_windows_configuration(
    windows: bool,
    role: p2p::Role,
    listening: bool,
    signing: bool,
) -> Result<(), String> {
    if windows && (role != p2p::Role::Miner || listening || signing) {
        return Err(
            "Windows resident requires an outbound-only miner without checkpoint signing".into(),
        );
    }
    Ok(())
}
fn check_windows_admission(windows: bool, imported: Option<u64>) -> Result<(), String> {
    if windows && !imported.is_some_and(|height| height > 0) {
        return Err(
            "Windows resident requires a durably imported and authenticated signed checkpoint"
                .into(),
        );
    }
    Ok(())
}

pub fn run(directory: &Path, configuration: &Path, expected: &str) -> Result<(), String> {
    #[cfg(test)]
    {
        let directory = directory.to_owned();
        let configuration = configuration.to_owned();
        let expected = expected.to_owned();
        return std::thread::Builder::new()
            .name("eng2-test-resident".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                run_configured(
                    &directory,
                    &configuration,
                    &expected,
                    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
                    None,
                )
            })
            .map_err(|_| "resident test worker creation failed".to_owned())?
            .join()
            .map_err(|_| "resident test worker panicked".to_owned())?;
    }
    #[cfg(not(test))]
    run_configured(
        directory,
        configuration,
        expected,
        #[cfg(all(target_os = "linux", feature = "linux-miner"))]
        None,
    )
}

#[cfg(all(target_os = "linux", feature = "linux-miner"))]
pub struct LinuxMinerOptions {
    pub settings: crate::producer::MiningSettings,
    pub light: bool,
    pub threads: usize,
    pub stop: Arc<std::sync::atomic::AtomicBool>,
    pub mining_policy: Option<MiningPolicy>,
    /// Published blocks for a miner that no longer advances.
    pub files: Option<history_files::Files>,
}

#[cfg(all(target_os = "linux", feature = "linux-miner"))]
pub fn run_linux_miner(
    directory: &Path,
    configuration: &Path,
    expected: &str,
    options: LinuxMinerOptions,
) -> Result<(), String> {
    run_configured(directory, configuration, expected, Some(options))
}

#[cfg(all(target_os = "linux", feature = "linux-miner"))]
pub const MAX_LINUX_MINER_INBOUND: usize = 256;

#[cfg(all(target_os = "linux", feature = "linux-miner"))]
fn check_linux_miner(genesis: &Genesis, config: &config::Configuration) -> Result<(), String> {
    use super::proof_retention::{DEFAULT_MINER_BLOCKS, Policy};
    let valid_inbound = config
        .mesh_limits
        .is_some_and(|limits| match config.listen {
            None => limits.inbound == 0,
            Some(listener) => {
                listener.port() >= 1024
                    && !listener.ip().is_loopback()
                    && (1..=MAX_LINUX_MINER_INBOUND).contains(&limits.inbound)
                    && limits.inbound_ceiling == Some(limits.inbound)
            }
        });
    if config.role != p2p::Role::Miner
        || !config.mining
        || config.checkpoint_key.is_some()
        || !valid_inbound
        || !config.peers.iter().any(|peer| peer.dial && peer.mesh_seed)
        || config.proof_retention
            != Some(Policy::Miner {
                blocks: DEFAULT_MINER_BLOCKS,
            })
        || genesis.config().pow_algorithm() != siworld_core::pow::Algorithm::SiworldRandomX
    {
        return Err("Linux CLI requires a RandomX mesh miner with pinned seeds, 96-block proof retention and bounded optional inbound P2P.".into());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "linux-miner"))]
pub fn validate_linux_miner(
    directory: &Path,
    configuration: &Path,
    expected: &str,
) -> Result<(), String> {
    let genesis = load_genesis(directory, expected)?;
    let identity = NativeIdentity::load(directory, &genesis.peer_binding())
        .map_err(|_| "existing versioned identity unavailable")?;
    let config = config::Configuration::load(directory, configuration, &genesis, &identity)?;
    check_linux_miner(&genesis, &config)
}

fn run_configured(
    directory: &Path,
    configuration: &Path,
    expected: &str,
    #[cfg(all(target_os = "linux", feature = "linux-miner"))] mut linux: Option<LinuxMinerOptions>,
) -> Result<(), String> {
    if std::env::var_os("GITHUB_ACTIONS").is_some()
        || matches!(std::env::var("CI").as_deref(), Ok("true") | Ok("1"))
    {
        return Err("native resident execution requires an owner-operated environment".into());
    }
    if !cfg!(unix) {
        return Err(
            "versioned resident checkpoint transport is not available on this platform".into(),
        );
    }
    let _lease = service::Lease::acquire(directory)?;
    let genesis = Arc::new(load_genesis(directory, expected)?);
    let identity = Arc::new(
        NativeIdentity::load(directory, &genesis.peer_binding())
            .map_err(|_| "existing versioned identity unavailable; keys are never regenerated")?,
    );
    let mut config = config::Configuration::load(directory, configuration, &genesis, &identity)?;
    #[cfg(unix)]
    let directory_lookup_socket = match (config.directory_anchor, &config.directory_lookup_socket) {
        (Some(_), None) => Some(
            siworld_recipient_directory::wallet_lookup::prepare_runtime_socket(
                directory,
                rustix::process::geteuid().as_raw(),
            )
            .map_err(|error| format!("Directory lookup socket setup failed: {error}"))?,
        ),
        (_, socket) => socket.clone(),
    };
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    if linux.is_some() {
        check_linux_miner(&genesis, &config)?;
        // Old CLI profiles omitted the mapping flag. Keep those profiles
        // outbound-only unless this run explicitly configured a listener.
        config.mesh_port_mapping &= config.listen.is_some();
    }
    check_windows_configuration(
        cfg!(windows),
        config.role,
        config.listen.is_some(),
        config.checkpoint_key.is_some(),
    )?;
    #[cfg(unix)]
    let service_pruning = config.proof_retention == Some(super::proof_retention::Policy::Service);
    #[cfg(unix)]
    let mut proof_maintenance = config
        .proof_retention
        .map(super::store::ProofMaintenance::new)
        .transpose()?;
    #[cfg(unix)]
    let mut last_proof_deletion: Option<Value> = None;
    #[cfg(unix)]
    let mut proof_retention_status = None;
    #[cfg(not(unix))]
    let proof_retention_status: Option<Value> = None;
    #[cfg(not(unix))]
    if config.proof_retention.is_some() {
        return Err("proof retention maintenance is unavailable on this platform".into());
    }
    let mining = config.mining;
    #[cfg(target_os = "macos")]
    if let Some(mode) = config.randomx_mode {
        mode.admit()?;
    }
    #[cfg(unix)]
    let bootstrap_service = matches!(config.role, p2p::Role::Bootstrap | p2p::Role::Validator);
    #[cfg(unix)]
    let mesh_bootstrap_provider = !bootstrap_service
        && config.listen.is_some()
        && config.mesh_limits.is_some()
        && !config.mesh_pinned_only;
    if mining
        && (std::env::var("RAYON_NUM_THREADS").ok().as_deref() != Some("4")
            || std::env::var("SIWORLD_COMPOSITION_HIDING_WORKERS")
                .ok()
                .as_deref()
                != Some("2"))
    {
        return Err("native production requires RAYON_NUM_THREADS=4 and SIWORLD_COMPOSITION_HIDING_WORKERS=2".into());
    }
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    let settings = linux.as_ref().map(|options| options.settings.clone());
    #[cfg(not(all(target_os = "linux", feature = "linux-miner")))]
    let settings = None;
    let settings = match settings {
        Some(settings) => Some(settings),
        None if mining => Some(crate::mining::load(directory, genesis.config().network)?),
        None => None,
    };
    let store = resume_store(directory, Genesis::decode(&genesis.encode()?)?)?;
    check_windows_admission(cfg!(windows), store.imported_checkpoint_height())?;
    let budget = p2p::Budget::new(MEMORY_BYTES);
    if config.mesh_limits.is_some() {
        budget
            .enable_mesh_source_limit()
            .map_err(|_| "mesh body source limits unavailable")?;
    }
    #[cfg(unix)]
    let checkpoint_worker_budget_bytes =
        checkpoint_worker_bytes(config.checkpoint_worker_budget_bytes, mining);
    #[cfg(unix)]
    let checkpoint_budget = checkpoint_worker_budget_bytes
        .map(p2p::Budget::new)
        .unwrap_or_else(|| budget.clone());
    #[cfg(unix)]
    let checkpoint_budget_status = || {
        checkpoint_worker_budget_bytes.and_then(|maximum| {
            checkpoint_budget
                .reservation_peak()
                .ok()
                .map(|peak| json!({"maximum_bytes":maximum,"peak_reserved_bytes":peak}))
        })
    };
    let mut driver = Driver::new(store, NativeVerifier::for_genesis(&genesis)?, limits())?;
    #[cfg(unix)]
    if mesh_bootstrap_provider {
        driver.enable_mesh_bootstrap_provider();
    }
    let header_rules = super::selection::HeaderRules {
        network: genesis.config().network,
        genesis: genesis.id(),
        genesis_timestamp: genesis.config().genesis_timestamp,
        genesis_target: genesis.config().genesis_target,
        target_interval: genesis.config().target_interval,
        asert_half_life: genesis.config().asert_half_life(),
        pow_iterations: genesis.config().pow_iterations,
        pow_algorithm: genesis.config().pow_algorithm(),
        max_headers: 1_000_000,
    };
    let branch_limits = super::branches::Limits {
        maximum_headers: 1_100_000,
        maximum_body_bytes: 64 * 1024 * 1024 * 1024,
    };
    let branch_path = directory.join("branches.redb");
    let branches = if branch_path
        .try_exists()
        .map_err(|_| "branch archive path unavailable")?
    {
        super::branches::BranchStore::open(&branch_path, header_rules, branch_limits)?
    } else {
        super::branches::BranchStore::create(&branch_path, header_rules, branch_limits)?
    };
    driver.enable_reorganization_with_budget(branches, budget.clone())?;
    let running_binary = binary_hash()?;
    let run = service::RunIdentity::new(
        genesis.config().network,
        running_binary.clone(),
        config.digest.clone(),
        unix_ms()?,
    )?;
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    driver.configure_owner_fault(super::owner_fault::Controller::from_environment(
        directory,
        &run.run_id,
        &genesis,
        &running_binary,
    )?);
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    let isolated_production = super::isolated_production::Controller::from_environment(
        directory,
        &run.run_id,
        &genesis,
        &running_binary,
    )?;
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    if isolated_production.is_some() && !mining {
        return Err("isolated production selection requires a miner role".into());
    }
    #[cfg(not(all(unix, feature = "eng2-rehearsal")))]
    if std::env::var_os("SIWORLD_ENG2_ISOLATED_PRODUCTION").is_some()
        || !matches!(std::fs::symlink_metadata(directory.join("isolated-production")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err("isolated production control requires a supported rehearsal build".into());
    }
    let event_node = identity
        .descriptor()
        .ok()
        .map(|descriptor| descriptor.fingerprint());
    let block_events = Arc::new(block_events::Recorder::new(
        directory,
        genesis.config().network,
        genesis.id(),
        event_node,
        &run.run_id,
        &running_binary,
    ));
    #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
    {
        driver.stage_trace = super::driver::stage_trace::Binding::new(directory, &run.run_id);
    }
    driver.observe_commits(block_events.clone());
    // The same actual startup inputs initialize both diagnostic bindings.
    // An unavailable sink never changes resident admission or readiness.
    match super::accept_observation::RunIdentity::from_resident(
        genesis.config().network,
        genesis.id(),
        event_node,
        &run.run_id,
        &running_binary,
    ) {
        Some(binding) => {
            if !driver.attach_accept_observer(binding, block_events.clone()) {
                block_events.accept_binding_unavailable();
            }
        }
        None => block_events.accept_binding_unavailable(),
    }
    #[cfg(unix)]
    let operations = operations::Mailbox::open(
        directory,
        &run.run_id,
        genesis.config().network,
        genesis.id(),
    )
    .ok();
    let headers = Arc::new(header_lane::Hub::new(
        &driver,
        &budget,
        event_node.ok_or("local peer identity unavailable")?,
    )?);
    driver.observe_headers(headers.clone());
    let staged_mining = Arc::new(MiningStaging::default());
    if mining {
        driver.observe_mining(staged_mining.clone());
    }
    let mut checkpoint_observer = super::checkpoint_observer::Observer::new(&budget)?;
    if !genesis.checkpoint_fork_choice() {
        checkpoint_observer.observe_progress(&headers);
    }
    let relay = relay::Relay::new(&config, driver.engine().body_policy(), &budget)?;
    let pow_search_threads = config.pow_search_threads;
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    let pow_search_threads = linux
        .as_ref()
        .map(|options| options.threads)
        .or(pow_search_threads);
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    let randomx_mode = linux.as_ref().map(|options| {
        use super::producer::mac_mining::Mode;
        if options.light {
            Mode::Light
        } else {
            Mode::Fast
        }
    });
    let mapping = mesh_port_mapping::prepare(&mut config);
    let listening = config.listen.is_some();
    let shared = Arc::new(Shared {
        transfers: transfers::Transfers::new(&config, &budget)?,
        relay,
        bodies: body_admission::Queue::default(),
        headers,
        owner: Arc::new(Mutex::new(driver)),
        #[cfg(all(unix, feature = "eng2-rehearsal"))]
        isolated_production: Mutex::new(isolated_production),
        block_events,
        cancel: p2p::Cancellation::default(),
        network: Arc::new(
            peers::NetworkStatus::with_pinned_peers(
                config
                    .peers
                    .iter()
                    .map(|peer| (peer.expected.fingerprint(), peer.checkpoint_reference)),
            )
            .with_mesh_limits(config.mesh_limits)
            .with_mesh_upload_budget(config.mesh_upload_budget)
            .with_pinned_routes(config.pinned_routes())
            .with_concurrent_seed_sessions(
                matches!(config.role, p2p::Role::Miner | p2p::Role::Wallet)
                    && config.mesh_limits.is_some()
                    && !config.mesh_pinned_only,
            )
            .with_optional_mesh_features(config.mesh_hole_punching, config.mesh_peer_scoring),
        ),
        staged_mining,
        #[cfg(all(target_os = "linux", feature = "linux-miner"))]
        mining_policy: linux
            .as_mut()
            .and_then(|options| options.mining_policy.take()),
        #[cfg(not(all(target_os = "linux", feature = "linux-miner")))]
        mining_policy: None,
        production: Mutex::new(ProductionStatus {
            pow_expected: mining,
            phase: "starting",
            pow_search_threads,
            #[cfg(target_os = "macos")]
            randomx_mode: config.randomx_mode,
            #[cfg(all(target_os = "linux", feature = "linux-miner"))]
            randomx_mode,
            ..Default::default()
        }),
        checkpoint_observer: Mutex::new(checkpoint_observer),
        legacy_checkpoint_peers: config.legacy_checkpoint_peers.clone(),
        budget: budget.clone(),
        _pool_charge: budget
            .reserve(2 * crate::pool::MAX_BYTES)
            .map_err(|_| "resident proof queue budget unavailable")?,
        #[cfg(unix)]
        directory: config
            .directory_anchor
            .zip(directory_lookup_socket.as_deref())
            .and_then(|(anchor, socket)| {
                match directory::Directory::open(directory, &genesis, anchor, socket) {
                    Ok(directory) => Some(directory),
                    Err(_) => {
                        eprintln!("native-directory-unavailable reason=local_initialization");
                        None
                    }
                }
            }),
        #[cfg(unix)]
        operations,
        #[cfg(unix)]
        mailbox: Arc::new(CheckpointMailbox::new(budget.clone())),
    });
    let _cancel_on_return = CancelOnDrop(shared.cancel.clone());
    #[cfg(unix)]
    let _historical = historical::start(
        directory,
        &shared,
        &run,
        &running_binary,
        event_node.ok_or("historical source identity unavailable")?,
        &genesis,
    )?;
    service::write_run_receipt(directory, &run)?;
    let started = Instant::now();
    #[cfg(unix)]
    let mut checkpoint_host = {
        let root = directory.join("eng2-public");
        if !root.exists() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| "dedicated eng2 export directory creation failed")?;
        }
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "resident owner lock poisoned")?;
        shared
            .checkpoint_observer
            .lock()
            .map_err(|_| "checkpoint observer lock poisoned")?
            .open_evidence(&root, owner.store())?;
        let mut host = super::runtime_export::host::Host::open_resident(
            &root,
            owner.store(),
            limits(),
            config.checkpoint_key.as_deref(),
            &checkpoint_budget,
        )?;
        if !owner.activities_allowed() {
            host.pause_reorganization_exports()?;
            shared.mailbox.publish(&[])?;
        }
        host
    };
    #[cfg(unix)]
    if std::env::var_os("SIWORLD_ENG2_WALLET_EXPORT").is_some_and(|value| value == "1") {
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "resident owner lock poisoned")?;
        // Unavailable wallet exports remain visibly paused while the already
        // authorized checkpoint, peer and validation paths keep running.
        let _ = checkpoint_host.enable_wallet_export(
            owner.store(),
            super::runtime_export::WalletPolicy::default(),
            &shared.budget,
        );
        // Opening the publisher only restores private cursors and its lease;
        // publication waits for both the activity gate and a fresh peer round.
        if !owner.activities_allowed() {
            checkpoint_host.pause_reorganization_exports()?;
        }
    }
    #[cfg(not(unix))]
    if config.checkpoint_key.is_some() {
        return Err("checkpoint signing host is unavailable on this platform".into());
    }
    #[cfg(unix)]
    let submission = std::env::var_os("SIWORLD_ENG2_SUBMIT_SOCKET")
        .map(|path| {
            submission::Socket::bind(Path::new(&path), budget.clone(), shared.owner.clone())
        })
        .transpose()?;
    // A miner that uses only the peers its owner chose asks no other service.
    #[cfg(all(unix, feature = "linux-miner"))]
    let catch_up = {
        #[cfg(target_os = "linux")]
        let files = linux.as_mut().and_then(|options| options.files.take());
        #[cfg(target_os = "macos")]
        let files = history_files::Files::public(expected, history_files::system_download);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let files: Option<history_files::Files> = None;
        files.filter(|_| config.role == p2p::Role::Miner && !config.mesh_pinned_only)
    };
    #[cfg(all(unix, feature = "linux-miner"))]
    let restart = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(all(unix, feature = "linux-miner"))]
    let recovery = catch_up
        .as_ref()
        .map(|files| {
            let (shared, files) = (shared.clone(), files.renewed());
            let (directory, restart) = (directory.to_owned(), restart.clone());
            std::thread::Builder::new()
                .name("eng2-recovery".into())
                .spawn(move || recovery::run(shared, files, &directory, &restart))
                .map_err(|_| "resident recovery worker creation failed")
        })
        .transpose()?;
    #[cfg(all(unix, feature = "linux-miner"))]
    let catch_up = catch_up
        .map(|files| {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("eng2-catch-up".into())
                .spawn(move || catch_up::run(shared, files))
                .map_err(|_| "resident catch-up worker creation failed")
        })
        .transpose()?;
    let network_shared = shared.clone();
    let network_directory = directory.to_owned();
    let network_builder = std::thread::Builder::new().name("eng2-network-owner".into());
    // The mesh test harness exercises a large owner loop with many bounded
    // collections in scope. Keep the larger stack limited to tests so the
    // default production thread footprint remains unchanged.
    #[cfg(test)]
    let network_builder = network_builder.stack_size(16 * 1024 * 1024);
    let network = network_builder
        .spawn(move || {
            peers::run(
                &network_directory,
                config,
                mapping,
                genesis,
                identity,
                network_shared,
            )
        })
        .map_err(|_| "resident network worker creation failed")?;
    let mut producer = match settings {
        Some(settings) => {
            let search_threads = pow_search_threads.ok_or("configured PoW worker count missing")?;
            let producer_shared = shared.clone();
            let directory = directory.to_owned();
            Some(
                std::thread::Builder::new()
                    .name("eng2-native-producer".into())
                    .spawn(move || {
                        production::run(&directory, settings, search_threads, producer_shared)
                    })
                    .map_err(|_| "resident producer creation failed")?,
            )
        }
        None => None,
    };
    if !mining {
        shared.phase("networking")?;
    }
    #[cfg(unix)]
    let mut checkpoint_progress = progress_checkpoint::State::default();
    #[cfg(not(unix))]
    let checkpoint_progress = progress_checkpoint::State::default();
    let mut sequence = 0u64;
    let mut last_export = Instant::now() - Duration::from_secs(5);
    let mut last_checkpoint = Instant::now() - Duration::from_secs(1);
    #[cfg(unix)]
    let mut last_proof_maintenance = Instant::now() - Duration::from_secs(60);
    #[cfg(unix)]
    let mut last_block_file = Instant::now() - block_files::INTERVAL;
    #[cfg(unix)]
    let mut block_files = std::env::var_os(block_files::VARIABLE).and_then(|directory| {
        block_files::Writer::open(Path::new(&directory))
            .inspect_err(|error| eprintln!("{error}"))
            .ok()
    });
    #[cfg(unix)]
    let mut checkpoint_error = None;
    #[cfg(not(unix))]
    let checkpoint_error = None;
    #[cfg(unix)]
    let mut checkpoint_tick_reason = None;
    #[cfg(not(unix))]
    let checkpoint_tick_reason = None;
    #[cfg(not(unix))]
    let wallet_export = None;
    let result = (|| {
        while !shared.cancel.is_cancelled() {
            #[cfg(all(target_os = "linux", feature = "linux-miner"))]
            if linux
                .as_ref()
                .is_some_and(|options| options.stop.load(std::sync::atomic::Ordering::Relaxed))
            {
                break;
            }
            if service::stop_requested(directory, &run.run_id)? {
                break;
            }
            #[cfg(all(unix, feature = "linux-miner"))]
            if restart.load(std::sync::atomic::Ordering::Acquire) {
                return Err(recovery::RESTART.into());
            }
            if network.is_finished() {
                return Err("resident network owner exited unexpectedly".into());
            }
            if producer.as_ref().is_some_and(|worker| worker.is_finished()) {
                return Err("resident producer exited unexpectedly".into());
            }
            {
                let mut owner = shared
                    .owner
                    .lock()
                    .map_err(|_| "resident owner lock poisoned")?;
                shared.observe_mining_head(&owner);
                let _switch_result = owner.reorganization_tick(|ancestor_height| {
                    shared.headers.invalidate_progress_context();
                    shared.headers.revoke_forwarding_context();
                    shared.transfers.cancel();
                    shared.network.invalidate_head_evidence()?;
                    #[cfg(unix)]
                    {
                        checkpoint_host.pause_reorganization_exports_at(ancestor_height)?;
                        shared.mailbox.publish(&[])?;
                    }
                    #[cfg(not(unix))]
                    let _ = ancestor_height;
                    Ok(())
                });
                if owner.activities_allowed() {
                    let head = owner.head()?;
                    shared.check_mining_policy(head.height);
                    if shared.headers.tip()? != (head.height, head.id) {
                        shared
                            .headers
                            .after_commit(|| shared.headers.committed(&owner));
                    }
                    let retained = owner.capture_checkpoint_headers()?;
                    let mut observer = shared
                        .checkpoint_observer
                        .lock()
                        .map_err(|_| "checkpoint observer lock poisoned")?;
                    let was_conflicted = observer.conflicted();
                    observer.reconcile(owner.store(), &|height, id| {
                        retained
                            .as_ref()
                            .map(|headers| headers.header(height, id))
                            .transpose()
                            .map(Option::flatten)
                            .map_err(|_| super::checkpoint_observer::Error::Unavailable)
                    });
                    if !owner.engine().genesis().checkpoint_fork_choice()
                        && was_conflicted
                        && !observer.conflicted()
                    {
                        shared.network.invalidate_head_evidence()?;
                    }
                }
                if !owner.activities_allowed() {
                    #[cfg(unix)]
                    {
                        checkpoint_host.pause_reorganization_exports()?;
                        shared.mailbox.publish(&[])?;
                    }
                }
                shared.publish_progress(&owner, checkpoint_error, &checkpoint_progress)?;
                if owner.activities_allowed() {
                    let head = owner.head()?;
                    if shared.network.ready_at((head.height, head.id))? {
                        let _ = bootstrap::finalize_migration_archive(directory, true);
                    }
                }
            }
            if last_checkpoint.elapsed() >= Duration::from_secs(1) {
                #[cfg(unix)]
                {
                    let mut owner = shared
                        .owner
                        .lock()
                        .map_err(|_| "resident owner lock poisoned")?;
                    if owner.activities_allowed() {
                        if mesh_bootstrap_provider {
                            let head = owner.head()?;
                            let ready = shared.network.ready_at((head.height, head.id))?;
                            owner.refresh_mesh_bootstrap(
                                ready,
                                checkpoint_host.latest_checkpoint(),
                                &shared.budget,
                            );
                        }
                        let restored = checkpoint_host
                            .reconcile_retained_async(owner.store(), || {
                                owner.capture_checkpoint_headers()
                            });
                        if !matches!(restored, Ok(true)) {
                            // Restoration failure pauses only advertisements and
                            // signing; canonical validation and peers keep running.
                            shared.mailbox.publish(&[])?;
                            checkpoint_progress.restoration(&shared.headers, restored.is_err());
                            checkpoint_error =
                                Some(if checkpoint_host.restoration_stalled(Instant::now()) {
                                    "checkpoint_retained_restoration_stalled"
                                } else if restored.is_err() {
                                    "checkpoint_retained_restoration_failed"
                                } else {
                                    "checkpoint_retained_restoration_pending"
                                });
                            checkpoint_tick_reason = Some("retained_restoration");
                            // A miner follows the network again without help
                            // after its chain data was replaced by newer data.
                            if mining && restored.is_err() {
                                let _ =
                                    checkpoint_host.drop_publication_before_import(owner.store());
                            }
                        } else {
                            // Persist the authenticated restored floor before allowing a new
                            // checkpoint tick. Failure must not grant signing or export authority.
                            let restored_floor = {
                                let observer = shared
                                    .checkpoint_observer
                                    .lock()
                                    .map_err(|_| "checkpoint observer lock poisoned")?;
                                if owner.engine().genesis().checkpoint_fork_choice()
                                    && let Some(reason) = observer.gate_reason()
                                {
                                    Err(reason.code().to_owned())
                                } else {
                                    checkpoint_host
                                        .latest_checkpoint()
                                        .map(|checkpoint| {
                                            owner.retain_finalized_checkpoint(checkpoint)
                                        })
                                        .transpose()
                                }
                            };
                            let restored_floor_failed = restored_floor.is_err();
                            let incoming = shared
                                .mailbox
                                .drain_for(checkpoint_host.pending_statement(owner.store()))?;
                            let tick = restored_floor.and_then(|_| {
                                let observer = shared
                                    .checkpoint_observer
                                    .lock()
                                    .map_err(|_| "checkpoint observer lock poisoned")?;
                                checkpoint_host.tick_resident(
                                    owner.store_for_checkpoint(),
                                    unix_ms()? / 1000,
                                    &incoming.messages,
                                    &shared.network,
                                    &observer,
                                )
                            });
                            match tick {
                                Ok(tick) => {
                                    shared.mailbox.acknowledge(&incoming)?;
                                    shared.mailbox.publish(&tick.messages())?;
                                    checkpoint_error = None;
                                    checkpoint_tick_reason = None;
                                    if bootstrap_service
                                        && owner
                                            .refresh_bootstrap(
                                                checkpoint_host.latest_checkpoint(),
                                                &shared.budget,
                                            )
                                            .is_err()
                                    {
                                        checkpoint_progress.failed(&shared.headers);
                                        checkpoint_error = Some("signed_bootstrap_unavailable");
                                    } else {
                                        checkpoint_progress.recovered();
                                    }
                                }
                                Err(_) => {
                                    shared.mailbox.publish(&[])?;
                                    checkpoint_progress.failed(&shared.headers);
                                    checkpoint_error = Some(if restored_floor_failed {
                                        "checkpoint_restored_finality_unavailable"
                                    } else {
                                        "checkpoint_tick_rejected_or_unavailable"
                                    });
                                    checkpoint_tick_reason = checkpoint_host
                                        .tick_failure_reason()
                                        .map(super::runtime_export::host::TickFailureReason::code);
                                }
                            }
                            let head = owner.head()?;
                            if shared.network.ready_at((head.height, head.id))? {
                                let _ = checkpoint_host.tick_wallet_export(
                                    owner.store(),
                                    unix_ms()? / 1000,
                                    &shared.budget,
                                );
                            }
                        }
                    }
                    shared.publish_progress(&owner, checkpoint_error, &checkpoint_progress)?;
                }
                last_checkpoint = Instant::now();
            }
            #[cfg(unix)]
            if last_proof_maintenance.elapsed() >= Duration::from_secs(60) {
                if let Some(maintenance) = proof_maintenance.as_mut() {
                    let mut owner = shared
                        .owner
                        .lock()
                        .map_err(|_| "resident owner lock poisoned")?;
                    if owner.activities_allowed() {
                        // Storage failure pauses maintenance only. Signing and
                        // readiness continue to use their existing independent gates.
                        // Hold the observer gate through maintenance so a known
                        // checkpoint conflict cannot authorize deletion.
                        let observer = shared
                            .checkpoint_observer
                            .lock()
                            .map_err(|_| "checkpoint observer lock poisoned")?;
                        let checkpoint = if observer.conflicted() {
                            None
                        } else if service_pruning {
                            checkpoint_host.pruning_checkpoint(owner.store())
                        } else {
                            checkpoint_host.latest_checkpoint()
                        };
                        proof_retention_status = Some(
                            match owner.maintain_proofs(
                                maintenance,
                                checkpoint,
                                unix_ms()? / 1000,
                                started.elapsed().as_secs(),
                                &shared.budget,
                            ) {
                                Ok(report) => {
                                    if report.removed_blocks > 0 {
                                        last_proof_deletion = Some(json!({
                                            "height": owner.store().engine().state().height(),
                                            "checkpoint_height": checkpoint.map(|cp| cp.certificate().statement.checkpoint_height),
                                            "pruned_through": report.pruned_through,
                                            "removed_blocks": report.removed_blocks,
                                            "removed_encoded_bytes": report.removed_encoded_bytes,
                                        }));
                                    }
                                    json!({"enabled":true,"last_deletion":last_proof_deletion,"alarm":report.paused.map(super::proof_retention::Pause::code),"pruned_through":report.pruned_through,"removed_blocks":report.removed_blocks,"removed_encoded_bytes":report.removed_encoded_bytes,"removed_branch_blocks":report.removed_branch_blocks,"removed_branch_encoded_bytes":report.removed_branch_encoded_bytes,"more_eligible":report.more_eligible})
                                }
                                Err(_) => {
                                    json!({"enabled":true,"last_deletion":last_proof_deletion,"alarm":"proof_pruning_maintenance_failed"})
                                }
                            },
                        );
                    }
                }
                last_proof_maintenance = Instant::now();
            }
            #[cfg(unix)]
            if last_block_file.elapsed() >= block_files::INTERVAL
                && let Some(files) = block_files.as_mut()
            {
                let next = files.next(
                    shared
                        .owner
                        .lock()
                        .map_err(|_| "resident owner lock poisoned")?
                        .store(),
                    unix_ms()? / 1000,
                );
                last_block_file = Instant::now();
                // Publishing is optional. The node goes on and tries again.
                if let Err(error) = next.and_then(|next| match next {
                    Some((id, height, bytes)) => files.write(id, height, &bytes),
                    None => files.write_list(),
                }) {
                    eprintln!("{error}");
                    last_block_file += block_files::RETRY;
                }
            }
            if last_export.elapsed() >= Duration::from_secs(5) {
                sequence = sequence
                    .checked_add(1)
                    .ok_or("resident export sequence exhausted")?;
                export_status(
                    directory,
                    &run.run_id,
                    &shared,
                    started,
                    sequence,
                    (mining, listening),
                    ExportState {
                        checkpoint_error,
                        proof_retention: proof_retention_status.clone(),
                        retained_diagnostic: {
                            #[cfg(unix)]
                            {
                                Some((
                                    checkpoint_host.retained_failure_diagnostic(),
                                    checkpoint_host.retained_budget_failures(),
                                    checkpoint_budget_status(),
                                ))
                            }
                            #[cfg(not(unix))]
                            {
                                None
                            }
                        },
                        wallet_export: {
                            #[cfg(unix)]
                            {
                                checkpoint_host.wallet_export_state()
                            }
                            #[cfg(not(unix))]
                            {
                                wallet_export
                            }
                        },
                        checkpoint_tick_reason,
                        wallet_diagnostic: {
                            #[cfg(unix)]
                            {
                                Some(checkpoint_host.wallet_export_diagnostic())
                            }
                            #[cfg(not(unix))]
                            {
                                None
                            }
                        },
                    },
                )?;
                last_export = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    })();
    shared.cancel.cancel();
    let result = result.and(shared.phase("stopping"));
    #[cfg(unix)]
    let result = result.and(checkpoint_host.stop_preparation());
    #[cfg(unix)]
    drop(submission);
    let network_result = network
        .join()
        .map_err(|_| "resident network worker panicked".to_owned())
        .and_then(|result| result);
    #[cfg(all(unix, feature = "linux-miner"))]
    if let Some(worker) = catch_up {
        let _ = worker.join();
    }
    // After a request this worker stays to make sure that the process ends.
    #[cfg(all(unix, feature = "linux-miner"))]
    if let Some(worker) = recovery
        && !restart.load(std::sync::atomic::Ordering::Acquire)
    {
        let _ = worker.join();
    }
    let producer_result = producer.take().map_or(Ok(()), |worker| {
        worker
            .join()
            .map_err(|_| "resident producer panicked".to_owned())?
    });
    // Finish only after the producer has had a chance to persist the outcome
    // of any hash already in flight when the cancellation was signalled.
    shared.block_events.finish();
    let result = result.and(network_result).and(producer_result);
    shared.phase(if result.is_ok() { "stopped" } else { "error" })?;
    export_status(
        directory,
        &run.run_id,
        &shared,
        started,
        sequence.saturating_add(1),
        (mining, false),
        ExportState {
            checkpoint_error,
            proof_retention: proof_retention_status.clone(),
            retained_diagnostic: {
                #[cfg(unix)]
                {
                    Some((
                        checkpoint_host.retained_failure_diagnostic(),
                        checkpoint_host.retained_budget_failures(),
                        checkpoint_budget_status(),
                    ))
                }
                #[cfg(not(unix))]
                {
                    None
                }
            },
            wallet_export: {
                #[cfg(unix)]
                {
                    checkpoint_host.wallet_export_state()
                }
                #[cfg(not(unix))]
                {
                    wallet_export
                }
            },
            checkpoint_tick_reason,
            wallet_diagnostic: {
                #[cfg(unix)]
                {
                    Some(checkpoint_host.wallet_export_diagnostic())
                }
                #[cfg(not(unix))]
                {
                    None
                }
            },
        },
    )?;
    result
}
