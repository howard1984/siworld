//! Durable versioned history and authenticated locally committed-state recovery.
//!
//! Native verification precedes every canonical commit. Explicit audits replay
//! that history; ordinary recovery requires the same atomic accepted-state seal
//! and existing local identity, without treating imported state as accepted.

#[cfg(feature = "eng2-runtime")]
use super::runtime_export::budget_diagnostic;
use super::runtime_export::budget_diagnostic::Error as BudgetError;
#[cfg(any(test, feature = "eng2-runtime"))]
use super::runtime_export::budget_diagnostic::Operation;
use super::{
    body::Body,
    execution::{CommittedBlock, Engine},
    genesis::Genesis,
    header::{HEADER_BYTES, Header},
    state_components::Limits,
};
use crate::{proofs::NativeVerifier, wire::Hash};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::path::Path;
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod commitment_tests;
#[cfg(feature = "eng2-runtime")]
mod finality;
#[cfg(all(unix, feature = "eng2-runtime"))]
pub(super) mod generations;
#[cfg(feature = "eng2-runtime")]
pub(crate) mod history;
mod imported;
mod observation;
#[cfg(all(unix, feature = "eng2-runtime"))]
mod selected_generation;
#[cfg(all(unix, feature = "eng2-runtime"))]
pub(super) mod shadow_prefix;
#[cfg(feature = "eng2-rehearsal")]
pub use observation::Observation;
mod receipts;
mod retention;
pub use retention::{Maintenance as ProofMaintenance, Report as ProofRetentionReport};
mod replacement;
pub use replacement::{
    PrevalidatedReplacement, ReplacementBudget, ReplacementFailure, ReplacementReplay,
};
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod crash_tests;
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod long_replacement_tests;
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod replacement_tests;
mod restoration;
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod restoration_tests;
mod rollback;
pub use rollback::{RETAINED_STATES as ROLLBACK_RETAINED_STATES, RollbackPoint};

pub(super) const CHAIN_DATABASE_CACHE_BYTES: usize = 256 * 1024 * 1024;

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("eng2-canonical-meta-v1");
const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("eng2-canonical-blocks-v1");
const INDEX: TableDefinition<u64, &[u8]> = TableDefinition::new("eng2-canonical-index-v1");
const INDEX_BYTES: usize = HEADER_BYTES + 8;
const ANCHORS: TableDefinition<u64, &[u8]> =
    TableDefinition::new("eng2-committed-anchor-states-v1");
pub(crate) const PERMANENT_RECEIPTS: TableDefinition<u64, &[u8]> =
    TableDefinition::new("eng2-permanent-receipts-v1");
pub(crate) const PERMANENT_RECEIPT_IDS: TableDefinition<u64, &[u8]> =
    TableDefinition::new("eng2-permanent-receipt-ids-v1");

/// Arm only the explicitly selected owner-local full-frame crash test child.
#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
pub(crate) fn arm_full_frame_crash_boundary() {
    crash_tests::arm_full_frame();
}

/// A best-effort diagnostic observation after native verification and the
/// canonical database commit. It has no admission or rollback authority.
#[cfg(feature = "eng2-runtime")]
pub(crate) trait CommitObserver: Send + Sync {
    fn committed(&self, header: &Header);
}

pub struct Store {
    database: Database,
    #[cfg(feature = "eng2-runtime")]
    finalized: Option<finality::Floor>,
    #[cfg(all(unix, feature = "eng2-runtime"))]
    generation_control: Option<generations::GenerationControl>,
    #[cfg(windows)]
    _directory: siworld_miner_platform::Directory,
    #[cfg(windows)]
    file_identity: (u32, u64),
    #[cfg(all(unix, feature = "eng2-runtime"))]
    owner_file_identity: (u64, u64),
    engine: Engine,
    usable: bool,
    restart: Option<super::restart::Context>,
    imported_prefix: u64,
    import_seed: Hash,
    revision: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(feature = "eng2-runtime")]
    commit_observer: Option<std::sync::Arc<dyn CommitObserver>>,
    #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    owner_fault: Option<super::owner_fault::Controller>,
}
/// An immutable database transaction captured without reading snapshot bodies.
/// All archive/body allocation and decoding belongs to the existing worker.
#[derive(Clone)]
pub(crate) struct CheckpointArchiveRead {
    transaction: std::sync::Arc<redb::ReadTransaction>,
    network: Hash,
    head: u64,
    imported_prefix: u64,
    policy: super::body::Policy,
}

#[cfg(feature = "eng2-runtime")]
#[derive(Clone)]
pub(crate) struct CheckpointRevision {
    instance: std::sync::Arc<std::sync::atomic::AtomicU64>,
    revision: u64,
    height: u64,
    tip: Hash,
}
#[cfg(feature = "eng2-runtime")]
impl CheckpointRevision {
    /// Reject a different owner or inconsistent revision. A successfully
    /// authenticated capture from an older revision is obsolete, not current.
    pub(crate) fn is_current_revision(&self, store: &Store) -> Result<bool, String> {
        store.ensure_exportable()?;
        if !std::sync::Arc::ptr_eq(&self.instance, &store.revision) {
            return Err("checkpoint captured store identity changed".into());
        }
        let current = store.revision.load(std::sync::atomic::Ordering::Acquire);
        if self.revision > current {
            return Err("checkpoint canonical revision moved backward".into());
        }
        if self.revision < current {
            return Ok(false);
        }
        self.check(store)?;
        Ok(true)
    }
    /// Only a strictly longer chain preserving the captured tip qualifies.
    pub(crate) fn is_canonical_extension(&self, store: &Store) -> Result<bool, String> {
        if self.is_current_revision(store)? || self.height >= store.engine.state().height() {
            return Ok(false);
        }
        if self.height == 0 {
            return Ok(self.tip == store.engine.genesis().id());
        }
        let id = store
            .header(self.height)?
            .id()
            .map_err(|_| "checkpoint captured header identity invalid")?;
        Ok(id == self.tip)
    }
    pub(crate) fn check(&self, store: &Store) -> Result<(), String> {
        store.ensure_exportable()?;
        if !std::sync::Arc::ptr_eq(&self.instance, &store.revision)
            || self.revision != store.revision.load(std::sync::atomic::Ordering::Acquire)
            || self.height != store.engine.state().height()
            || self.tip != store.engine.state().tip()
        {
            return Err("checkpoint captured canonical revision changed".into());
        }
        Ok(())
    }
}

#[cfg(feature = "eng2-runtime")]
pub(crate) struct CheckpointRestoreRead {
    archive: CheckpointArchiveRead,
    genesis: Vec<u8>,
    genesis_id: Hash,
    rules: Hash,
    authorization: Option<Header>,
    roster: Hash,
    epoch: u64,
    revision: CheckpointRevision,
    _context_memory: crate::p2p::Reservation,
}
#[cfg(feature = "eng2-runtime")]
impl CheckpointRestoreRead {
    #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
    pub(crate) fn existing_public_fixture_for_test(
        source: &Path,
        limits: super::snapshot::ImportLimits,
        budget: &crate::p2p::Budget,
    ) -> (Self, u64, usize) {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        let genesis = std::fs::read(source.join("genesis.bin")).unwrap();
        let engine = Engine::new(Genesis::decode(&genesis).unwrap(), limits.chain).unwrap();
        let database = redb::ReadOnlyDatabase::open(source.join("chain.redb")).unwrap();
        let transaction = database.begin_read().unwrap();
        let head = {
            let table = transaction.open_table(META).unwrap();
            let row = table.get("head").unwrap().unwrap();
            u64::from_le_bytes(row.value()[..8].try_into().unwrap())
        };
        let target = super::runtime_export::eligible_checkpoint(head).unwrap();
        let archive_bytes = {
            let table = transaction.open_table(ANCHORS).unwrap();
            table.get(target).unwrap().unwrap().value().len()
        };
        let archive = CheckpointArchiveRead {
            transaction: std::sync::Arc::new(transaction),
            network: engine.state().network(),
            head,
            imported_prefix: 0,
            policy: engine.body_policy(),
        };
        let authorization = archive.compact(head).unwrap().0;
        let revision = CheckpointRevision {
            instance: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            revision: 0,
            height: head,
            tip: authorization.id().unwrap(),
        };
        let memory = budget
            .reserve(1024 * 1024 + std::mem::size_of::<Self>())
            .unwrap();
        (
            Self {
                archive,
                genesis,
                genesis_id: engine.genesis().id(),
                rules: engine.genesis().rules_commitment(),
                authorization: Some(authorization),
                roster: engine
                    .state()
                    .governance()
                    .active_roster()
                    .digest(engine.state().network()),
                epoch: engine.state().governance().active_roster().epoch_sequence,
                revision,
                _context_memory: memory,
            },
            target,
            archive_bytes,
        )
    }

    pub(crate) fn network(&self) -> Hash {
        self.archive.network
    }
    pub(crate) fn head(&self) -> u64 {
        self.archive.head
    }
    pub(crate) fn genesis_id(&self) -> Hash {
        self.genesis_id
    }
    pub(crate) fn rules(&self) -> Hash {
        self.rules
    }
    pub(crate) fn genesis_bytes(&self) -> &[u8] {
        &self.genesis
    }
    pub(crate) fn authorization(&self) -> Option<&Header> {
        self.authorization.as_ref()
    }
    pub(crate) fn roster(&self) -> Hash {
        self.roster
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn revision(&self) -> CheckpointRevision {
        self.revision.clone()
    }
    pub(crate) fn header(&self, height: u64) -> Result<Header, String> {
        self.archive.compact(height).map(|value| value.0)
    }
    /// Inspect the complete pinned reconstruction input without allocating a
    /// second native reconstruction workspace. This digest grants no authority.
    pub(crate) fn archive_input_digest(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
    ) -> Result<Hash, String> {
        self.archive.input_digest(height, limits)
    }
    pub(crate) fn archive(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
        budget: &crate::p2p::Budget,
    ) -> Result<CapturedArchiveBytes, BudgetError> {
        self.archive.read(height, limits, budget)
    }
}

pub(crate) struct CapturedArchiveBytes {
    pub(crate) base: Header,
    pub(crate) archive: Vec<u8>,
    pub(crate) suffix: CapturedSuffix,
    pub(crate) reservation: crate::p2p::Reservation,
    pub(crate) input_digest: Hash,
}
/// A pinned read cursor; no decoded proof body survives its loop iteration.
/// The immutable transaction is the same one used for the full input digest.
#[derive(Default)]
pub(crate) struct CapturedSuffix {
    read: Option<CheckpointArchiveRead>,
    next: u64,
    through: u64,
}
impl CapturedSuffix {
    pub(crate) fn is_empty(&self) -> bool {
        self.read.is_none() || self.next > self.through
    }
}
impl Iterator for CapturedSuffix {
    type Item = Result<(Header, Body), String>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.is_empty() {
            return None;
        }
        let height = self.next;
        self.next += 1;
        Some(
            self.read
                .as_ref()
                .expect("nonempty captured suffix")
                .body(height),
        )
    }
}
impl CheckpointArchiveRead {
    fn body(&self, height: u64) -> Result<(Header, Body), String> {
        if height <= self.imported_prefix {
            return Err("captured checkpoint proof body unavailable before imported prefix".into());
        }
        let (expected, length) = self.compact(height)?;
        let blocks = self
            .transaction
            .open_table(BLOCKS)
            .map_err(|_| "captured checkpoint blocks unavailable")?;
        let row = blocks
            .get(height)
            .map_err(|_| "captured checkpoint block read failed")?
            .ok_or("captured checkpoint block missing")?;
        let raw = row.value();
        if raw.len() != HEADER_BYTES + length
            || raw.get(..HEADER_BYTES)
                != Some(
                    expected
                        .encode()
                        .map_err(|_| "captured checkpoint header invalid")?
                        .as_slice(),
                )
        {
            return Err("captured checkpoint body differs from accepted index".into());
        }
        let body = Body::decode(&raw[HEADER_BYTES..], self.network, height, self.policy)?;
        if body.commitment(self.policy)? != expected.body_commitment {
            return Err("captured checkpoint body commitment differs".into());
        }
        Ok((expected, body))
    }
    pub(crate) fn compact(&self, height: u64) -> Result<(Header, usize), String> {
        if height == 0 || height > self.head {
            return Err("captured checkpoint header is outside the accepted prefix".into());
        }
        let table = self
            .transaction
            .open_table(INDEX)
            .map_err(|_| "captured checkpoint index unavailable")?;
        let row = table
            .get(height)
            .map_err(|_| "captured checkpoint index read failed")?
            .ok_or("captured checkpoint header missing")?;
        let value = decode_compact(row.value(), self.network)?;
        if value.0.height != height || value.1 > self.policy.max_body_bytes {
            return Err("captured checkpoint index context differs".into());
        }
        Ok(value)
    }
    #[cfg(feature = "eng2-runtime")]
    fn input_digest(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
    ) -> Result<Hash, String> {
        let table = self
            .transaction
            .open_table(ANCHORS)
            .map_err(|_| "captured checkpoint archive unavailable")?;
        let lower = height
            .saturating_sub(crate::eng2::runtime_export::LEGACY_CHECKPOINT_INTERVAL - 1)
            .max(1);
        let mut entries = table
            .range(lower..=height)
            .map_err(|_| "captured checkpoint archive range unavailable")?;
        let (key, bytes) = entries
            .next_back()
            .ok_or("captured checkpoint archive missing within bounded migration window")?
            .map_err(|_| "captured checkpoint archive read failed")?;
        if bytes.value().len() > limits.max_snapshot_bytes {
            return Err("captured checkpoint archive exceeds byte bound".into());
        }
        let base_height = key.value();
        let base = self.compact(base_height)?.0;
        let mut input = blake3::Hasher::new_derive_key(
            "siworld eng2 checkpoint captured reconstruction input v1",
        );
        input.update(
            &base
                .encode()
                .map_err(|_| "captured archive base header invalid")?,
        );
        input.update(&(bytes.value().len() as u64).to_le_bytes());
        input.update(bytes.value());
        let blocks = self
            .transaction
            .open_table(BLOCKS)
            .map_err(|_| "captured checkpoint blocks unavailable")?;
        for h in base_height + 1..=height {
            if h <= self.imported_prefix {
                return Err(
                    "captured checkpoint proof body unavailable before imported prefix".into(),
                );
            }
            let (expected, length) = self.compact(h)?;
            let row = blocks
                .get(h)
                .map_err(|_| "captured checkpoint block read failed")?
                .ok_or("captured checkpoint block missing")?;
            let raw = row.value();
            if raw.len() != HEADER_BYTES + length
                || raw.get(..HEADER_BYTES)
                    != Some(
                        expected
                            .encode()
                            .map_err(|_| "captured checkpoint header invalid")?
                            .as_slice(),
                    )
            {
                return Err("captured checkpoint body differs from accepted index".into());
            }
            // Hash every byte, including proofs. Only equality with a still-live
            // prior native validation permits reuse; a mismatch must revalidate.
            input.update(&(raw.len() as u64).to_le_bytes());
            input.update(raw);
        }
        Ok(*input.finalize().as_bytes())
    }
    pub(crate) fn read(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
        budget: &crate::p2p::Budget,
    ) -> Result<CapturedArchiveBytes, BudgetError> {
        let table = self
            .transaction
            .open_table(ANCHORS)
            .map_err(|_| "captured checkpoint archive unavailable")?;
        let lower = height
            .saturating_sub(crate::eng2::runtime_export::LEGACY_CHECKPOINT_INTERVAL - 1)
            .max(1);
        let mut entries = table
            .range(lower..=height)
            .map_err(|_| "captured checkpoint archive range unavailable")?;
        let (key, bytes) = entries
            .next_back()
            .ok_or("captured checkpoint archive missing within bounded migration window")?
            .map_err(|_| "captured checkpoint archive read failed")?;
        let base_height = key.value();
        if bytes.value().len() > limits.max_snapshot_bytes {
            return Err("captured checkpoint archive exceeds byte bound".into());
        }
        let base = self.compact(base_height)?.0;
        // Only one decoded body and its transient workspace can be live at a
        // time. State growth remains charged separately for the complete suffix.
        let maximum_body = (base_height + 1..=height).try_fold(0usize, |maximum, h| {
            Ok::<_, String>(maximum.max(self.compact(h)?.1))
        })?;
        let scan_reservation = if maximum_body == 0 {
            None
        } else {
            Some(super::runtime_export::archive_work::ArchiveWork::reserve(
                0,
                maximum_body,
                budget,
            )?)
        };
        let mut state_bytes = 0usize;
        let mut input = blake3::Hasher::new_derive_key(
            "siworld eng2 checkpoint captured reconstruction input v1",
        );
        input.update(
            &base
                .encode()
                .map_err(|_| "captured archive base header invalid")?,
        );
        input.update(&(bytes.value().len() as u64).to_le_bytes());
        input.update(bytes.value());
        let blocks = self
            .transaction
            .open_table(BLOCKS)
            .map_err(|_| "captured checkpoint blocks unavailable")?;
        for h in base_height + 1..=height {
            if h <= self.imported_prefix {
                return Err(
                    "captured checkpoint proof body unavailable before imported prefix".into(),
                );
            }
            let (expected, length) = self.compact(h)?;
            let row = blocks
                .get(h)
                .map_err(|_| "captured checkpoint block read failed")?
                .ok_or("captured checkpoint block missing")?;
            let raw = row.value();
            if raw.len() != HEADER_BYTES + length
                || raw.get(..HEADER_BYTES)
                    != Some(
                        expected
                            .encode()
                            .map_err(|_| "captured checkpoint header invalid")?
                            .as_slice(),
                    )
            {
                return Err("captured checkpoint body differs from accepted index".into());
            }
            input.update(&(raw.len() as u64).to_le_bytes());
            input.update(raw);
            let (_, body) = self.body(h)?;
            // Exclude only transaction and settlement proof buffers, which are
            // destroyed before reading the next body. All framing, public
            // records, governance and issuance material remain charged as
            // potential persistent state at the existing archive factor (16),
            // in addition to four times the largest complete encoded body.
            let proof_bytes =
                body.transactions
                    .iter()
                    .try_fold(body.settlement_proof.len(), |total, tx| {
                        total
                            .checked_add(tx.proof.len())
                            .ok_or("captured checkpoint proof byte bound overflow")
                    })?;
            let retained = length
                .checked_sub(proof_bytes)
                .ok_or("captured checkpoint proof length differs")?;
            state_bytes = state_bytes
                .checked_add(retained)
                .ok_or("captured checkpoint state growth bound overflow")?;
        }
        // No scan body remains live across this release and final admission.
        drop(scan_reservation);
        let state_bound = bytes
            .value()
            .len()
            .checked_add(state_bytes)
            .ok_or("captured checkpoint state workspace bound overflow")?;
        let reservation = super::runtime_export::archive_work::ArchiveWork::reserve(
            state_bound,
            maximum_body,
            budget,
        )?;
        let archive = bytes.value().to_vec();
        let suffix = if base_height == height {
            CapturedSuffix::default()
        } else {
            CapturedSuffix {
                read: Some(self.clone()),
                next: base_height + 1,
                through: height,
            }
        };
        Ok(CapturedArchiveBytes {
            base,
            archive,
            suffix,
            reservation,
            input_digest: *input.finalize().as_bytes(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyAvailability {
    Unavailable,
    Full { encoded_body_bytes: usize },
}
impl Store {
    #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    pub(crate) fn set_owner_fault(&mut self, controller: Option<super::owner_fault::Controller>) {
        self.owner_fault = controller;
    }
    #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    pub(crate) fn arm_owner_fault(
        &mut self,
        switch: super::owner_fault::Switch,
    ) -> Result<(), String> {
        if let Some(controller) = &mut self.owner_fault {
            controller.arm_switch(&switch)?;
        }
        Ok(())
    }
    #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    pub(crate) fn complete_owner_fault(&mut self) -> Result<(), String> {
        if let Some(controller) = &mut self.owner_fault {
            controller.complete_switch()?;
        }
        Ok(())
    }
    #[cfg(all(unix, feature = "eng2-runtime"))]
    fn owner_file_identity(file: &std::fs::File) -> Result<(u64, u64), String> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .map_err(|_| "canonical database descriptor unavailable")?;
        if !metadata.is_file() {
            return Err("canonical database descriptor is not a regular file".into());
        }
        Ok((metadata.dev(), metadata.ino()))
    }

    #[cfg(all(unix, feature = "eng2-runtime"))]
    pub(crate) fn matches_owner_path(&self, path: &Path) -> Result<bool, String> {
        use std::os::unix::fs::MetadataExt;
        let metadata =
            std::fs::symlink_metadata(path).map_err(|_| "canonical database path unavailable")?;
        Ok(metadata.is_file() && self.owner_file_identity == (metadata.dev(), metadata.ino()))
    }

    pub fn create(path: &Path, genesis: Genesis, limits: Limits) -> Result<Self, String> {
        #[cfg(windows)]
        let directory = siworld_miner_platform::Directory::open(
            path.parent().ok_or("versioned database parent missing")?,
        )?;
        #[cfg(windows)]
        let file =
            directory.create_file(path.file_name().ok_or("versioned database name missing")?)?;
        #[cfg(windows)]
        let file_identity = siworld_miner_platform::file_identity(&file)?;
        #[cfg(not(windows))]
        let file = {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
            }
            options
                .open(path)
                .map_err(|_| "new versioned database is unavailable or exists")?
        };
        #[cfg(all(unix, feature = "eng2-runtime"))]
        let owner_file_identity = Self::owner_file_identity(&file)?;
        let backend = redb::backends::FileBackend::new(file)
            .map_err(|_| "versioned database backend unavailable")?;
        let database = Database::builder()
            .set_cache_size(CHAIN_DATABASE_CACHE_BYTES)
            .create_with_backend(backend)
            .map_err(|_| "versioned database creation failed")?;
        let engine = Engine::new(genesis, limits)?;
        let mut txn = database
            .begin_write()
            .map_err(|_| "versioned database initialization failed")?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| "versioned database durability unavailable")?;
        // Record allocator state with two-phase commits so an interrupted
        // process can reopen without permitting a full database repair.
        txn.set_quick_repair(true);
        {
            let mut meta = txn
                .open_table(META)
                .map_err(|_| "versioned metadata unavailable")?;
            meta.insert("genesis", engine.genesis().encode()?.as_slice())
                .map_err(|_| "versioned genesis write failed")?;
            meta.insert("head", head(&engine, [0; 32]).as_slice())
                .map_err(|_| "versioned head write failed")?;
            txn.open_table(BLOCKS)
                .map_err(|_| "versioned block table unavailable")?;
            txn.open_table(INDEX)
                .map_err(|_| "versioned compact index unavailable")?;
        }
        txn.commit()
            .map_err(|_| "versioned database initialization commit failed")?;
        crate::store::sync_parent(path)?;
        Ok(Self {
            database,
            #[cfg(feature = "eng2-runtime")]
            finalized: None,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            generation_control: None,
            #[cfg(windows)]
            _directory: directory,
            #[cfg(windows)]
            file_identity,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            owner_file_identity,
            engine,
            usable: true,
            restart: None,
            imported_prefix: 0,
            import_seed: [0; 32],
            revision: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(feature = "eng2-runtime")]
            commit_observer: None,
            #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
            owner_fault: None,
        })
    }
    #[cfg(all(unix, feature = "linux-miner"))]
    pub(in crate::eng2) fn inspect_legacy_height_zero(
        path: &Path,
        genesis: &Genesis,
        limits: Limits,
        staged_import: bool,
        authenticated_selector: bool,
    ) -> Result<bool, String> {
        let database = Database::builder()
            .set_cache_size(CHAIN_DATABASE_CACHE_BYTES)
            .open_read_only(path)
            .map_err(
                |_| "cannot open the store without repair or while another writer is active",
            )?;
        let txn = database.begin_read().map_err(|_| "cannot read the store")?;
        let meta = txn
            .open_table(META)
            .map_err(|_| "missing canonical metadata")?;
        let encoded = genesis.encode()?;
        if meta
            .get("genesis")
            .map_err(|_| "cannot read store genesis")?
            .is_none_or(|value| value.value() != encoded.as_slice())
        {
            return Err("the store belongs to a different or unknown genesis".into());
        }
        let persisted = meta
            .get("head")
            .map_err(|_| "cannot read the store head")?
            .ok_or("missing canonical head")?;
        let bytes = persisted.value();
        if bytes.len() != 72 {
            return Err("malformed canonical head".into());
        }
        if bytes[..8] != [0; 8] {
            return Ok(false);
        }
        let decoded = Genesis::decode(&encoded)?;
        let engine = Engine::new(decoded, limits)?;
        if bytes != head(&engine, [0; 32]).as_slice()
            || !txn
                .open_table(BLOCKS)
                .map_err(|_| "missing canonical block table")?
                .is_empty()
                .map_err(|_| "cannot read canonical block table")?
            || !txn
                .open_table(INDEX)
                .map_err(|_| "missing canonical index")?
                .is_empty()
                .map_err(|_| "cannot read canonical index")?
        {
            return Err("height zero does not match the empty genesis state".into());
        }
        let bare = meta.len().map_err(|_| "cannot count canonical metadata")? == 2
            && txn
                .list_tables()
                .map_err(|_| "cannot inspect store tables")?
                .count()
                == 3
            && txn
                .list_multimap_tables()
                .map_err(|_| "cannot inspect store tables")?
                .next()
                .is_none();
        if bare && !authenticated_selector {
            return Ok(true);
        }
        if staged_import {
            return Err("staged import contains data beyond a freshly initialized store".into());
        }
        let identity = crate::identity::NativeIdentity::load(
            path.parent().ok_or("missing store directory")?,
            &genesis.peer_binding(),
        )
        .map_err(|_| "cannot read the existing restart identity")?;
        let state = observation::authenticate(&txn, Genesis::decode(&encoded)?, limits, &identity)?;
        if state.imported_prefix != 0 {
            return Err("height-zero store contains a signed import marker".into());
        }
        Ok(true)
    }

    /// Independently reconstruct every committed block and execution root and
    /// rebuild its compact index in the same explicit audit. Malformed,
    /// mismatched, empty or incomplete existing files are rejected atomically.
    pub fn audit_existing(
        path: &Path,
        genesis: Genesis,
        limits: Limits,
        verifier: &NativeVerifier,
    ) -> Result<Self, String> {
        if !verifier.authenticates(&genesis) {
            return Err("audit verifier differs from sealed salted genesis".into());
        }
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|_| "existing versioned database unavailable")?;
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            return Err("existing versioned database is not a nonempty regular file".into());
        }
        #[cfg(windows)]
        let directory = siworld_miner_platform::Directory::open(
            path.parent().ok_or("versioned database parent missing")?,
        )?;
        #[cfg(windows)]
        let file = directory.open_file(
            path.file_name().ok_or("versioned database name missing")?,
            true,
        )?;
        #[cfg(windows)]
        let file_identity = siworld_miner_platform::file_identity(&file)?;
        #[cfg(not(windows))]
        let file = {
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
            }
            options
                .open(path)
                .map_err(|_| "existing versioned database open failed")?
        };
        if file
            .metadata()
            .map_err(|_| "versioned file metadata unavailable")?
            .len()
            == 0
        {
            return Err("existing versioned database is empty".into());
        }
        #[cfg(all(unix, feature = "eng2-runtime"))]
        let owner_file_identity = Self::owner_file_identity(&file)?;
        let backend = redb::backends::FileBackend::new(file)
            .map_err(|_| "versioned database backend unavailable")?;
        let mut builder = Database::builder();
        builder.set_cache_size(CHAIN_DATABASE_CACHE_BYTES);
        builder.set_repair_callback(|session| session.abort());
        let database = builder
            .create_with_backend(backend)
            .map_err(|_| "damaged or incompatible versioned database")?;
        let mut engine = Engine::new(genesis, limits)?;
        let mut txn = database
            .begin_write()
            .map_err(|_| "versioned metadata read failed")?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| "versioned audit durability unavailable")?;
        txn.set_quick_repair(true);
        let meta = txn
            .open_table(META)
            .map_err(|_| "versioned metadata missing")?;
        let expected_genesis = engine.genesis().encode()?;
        if meta
            .get("genesis")
            .map_err(|_| "versioned genesis read failed")?
            .as_ref()
            .map(|v| v.value())
            != Some(expected_genesis.as_slice())
        {
            return Err("versioned database genesis differs from local selection".into());
        }
        let blocks = txn
            .open_table(BLOCKS)
            .map_err(|_| "versioned canonical history missing")?;
        let mut index = txn
            .open_table(INDEX)
            .map_err(|_| "versioned audit compact index unavailable")?;
        let mut commitment = [0; 32];
        for row in blocks.iter().map_err(|_| "versioned history scan failed")? {
            let (height, bytes) = row.map_err(|_| "versioned canonical record unavailable")?;
            let (header, body) = decode(&engine, bytes.value())?;
            if height.value() != header.height {
                return Err("versioned canonical key differs from header height".into());
            }
            let accepted = engine.apply(&header, &body, verifier)?;
            commitment = accepted.execution_commitment();
            let compact = compact_record(&header, bytes.value().len() - HEADER_BYTES)?;
            index
                .insert(height.value(), compact.as_slice())
                .map_err(|_| "versioned audit compact index write failed")?;
        }
        if index
            .len()
            .map_err(|_| "versioned compact index count unavailable")?
            != engine.state().height()
            || blocks
                .len()
                .map_err(|_| "versioned record count unavailable")?
                != engine.state().height()
            || meta
                .get("head")
                .map_err(|_| "versioned head read failed")?
                .as_ref()
                .map(|v| v.value())
                != Some(head(&engine, commitment).as_slice())
        {
            return Err("versioned durable head differs from independent native replay".into());
        }
        drop(index);
        drop(blocks);
        drop(meta);
        txn.commit()
            .map_err(|_| "versioned audit compact index durable commit failed")?;
        Ok(Self {
            database,
            #[cfg(feature = "eng2-runtime")]
            finalized: None,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            generation_control: None,
            #[cfg(windows)]
            _directory: directory,
            #[cfg(windows)]
            file_identity,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            owner_file_identity,
            engine,
            usable: true,
            restart: None,
            imported_prefix: 0,
            import_seed: [0; 32],
            revision: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(feature = "eng2-runtime")]
            commit_observer: None,
            #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
            owner_fault: None,
        })
    }
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn observe_commits(&mut self, observer: std::sync::Arc<dyn CommitObserver>) {
        self.commit_observer = Some(observer);
    }
    /// Resume the exact locally authenticated last committed state. This never
    /// verifies historical transaction or settlement proofs and never silently
    /// falls back to a history audit or regenerates a missing identity.
    pub fn resume_existing(path: &Path, genesis: Genesis, limits: Limits) -> Result<Self, String> {
        let directory = path.parent().ok_or("restart parent directory missing")?;
        let identity = crate::identity::NativeIdentity::load(directory, &genesis.peer_binding())
            .map_err(|_| "existing versioned restart identity unavailable")?;
        Self::resume_with_loaded_identity(path, genesis, limits, identity)
    }
    /// Resume only an owner-local public database copy under the already loaded
    /// fixture identity. Custody remains in its original private directory.
    #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
    pub(crate) fn resume_qualification_copy(
        path: &Path,
        genesis: Genesis,
        limits: Limits,
        identity: crate::identity::NativeIdentity,
    ) -> Result<Self, String> {
        Self::resume_with_loaded_identity(path, genesis, limits, identity)
    }
    fn resume_with_loaded_identity(
        path: &Path,
        genesis: Genesis,
        limits: Limits,
        identity: crate::identity::NativeIdentity,
    ) -> Result<Self, String> {
        if identity
            .descriptor()
            .map_err(|_| "versioned restart identity descriptor unavailable")?
            .binding()
            != genesis.peer_binding()
        {
            return Err("versioned restart identity binding differs".into());
        }
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|_| "existing versioned restart database unavailable")?;
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            return Err("invalid existing versioned restart database".into());
        }
        #[cfg(windows)]
        let directory = siworld_miner_platform::Directory::open(
            path.parent().ok_or("versioned database parent missing")?,
        )?;
        #[cfg(windows)]
        let file = directory.open_file(
            path.file_name().ok_or("versioned database name missing")?,
            true,
        )?;
        #[cfg(windows)]
        let file_identity = siworld_miner_platform::file_identity(&file)?;
        #[cfg(not(windows))]
        let file = {
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
            }
            options
                .open(path)
                .map_err(|_| "versioned restart database open failed")?
        };
        #[cfg(windows)]
        if file
            .metadata()
            .map_err(|_| "versioned restart file metadata unavailable")?
            .len()
            == 0
        {
            return Err("existing versioned restart database is empty".into());
        }
        #[cfg(all(unix, feature = "eng2-runtime"))]
        let owner_file_identity = Self::owner_file_identity(&file)?;
        let backend = redb::backends::FileBackend::new(file)
            .map_err(|_| "versioned restart backend unavailable")?;
        let mut builder = Database::builder();
        builder.set_cache_size(CHAIN_DATABASE_CACHE_BYTES);
        builder.set_repair_callback(|session| session.abort());
        let database = builder
            .create_with_backend(backend)
            .map_err(|_| "damaged versioned restart database")?;
        let txn = database
            .begin_read()
            .map_err(|_| "versioned restart read unavailable")?;
        let observation::Authenticated {
            engine,
            leaves,
            spends,
            index: index_digest,
            imported_prefix,
            import_seed,
        } = observation::authenticate(&txn, genesis, limits, &identity)?;
        drop(txn);
        #[allow(unused_mut)]
        let mut result = Self {
            database,
            #[cfg(feature = "eng2-runtime")]
            finalized: None,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            generation_control: None,
            #[cfg(windows)]
            _directory: directory,
            #[cfg(windows)]
            file_identity,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            owner_file_identity,
            engine,
            usable: true,
            restart: Some(super::restart::Context {
                identity,
                leaves,
                spends,
                index: index_digest,
            }),
            imported_prefix,
            import_seed,
            revision: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(feature = "eng2-runtime")]
            commit_observer: None,
            #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
            owner_fault: None,
        };
        result.ensure_exportable()?;
        #[cfg(feature = "eng2-runtime")]
        result.load_finalized_floor()?;
        result.remember_rollback_state()?;
        Ok(result)
    }
    /// Explicitly authenticate this already verified local head for later fast
    /// recovery. The supplied existing identity must bind this exact genesis.
    /// This one-time qualification scans permanent public rows; later accepted
    /// blocks append only their checked delta and a bounded current-state image.
    pub fn enable_authenticated_restart(
        &mut self,
        identity: crate::identity::NativeIdentity,
    ) -> Result<(), String> {
        self.ensure_exportable()?;
        let binding = self.engine.genesis().peer_binding();
        if identity
            .descriptor()
            .map_err(|_| "restart identity unavailable")?
            .binding()
            != binding
            || self.restart.is_some()
        {
            return Err("restart identity differs or handle is already qualified".into());
        }
        let state = self.engine.state();
        let parent = if state.height() == 0 {
            [0; 32]
        } else {
            self.header(state.height())?.parent
        };
        let root = state.execution_commitment(
            super::state_components::Binding {
                genesis: self.engine.genesis().id(),
                rules_commitment: self.engine.genesis().rules_commitment(),
                parent,
            },
            self.engine.limits(),
        )?;
        let bytes = super::restart::image(
            &super::restart::current_chain(state.chain())?,
            state.economics(),
            state.fund(),
            state.governance(),
            root,
            self.engine.limits(),
        )?;
        let mut txn = self
            .database
            .begin_write()
            .map_err(|_| "restart qualification unavailable")?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| "restart qualification durability unavailable")?;
        txn.set_quick_repair(true);
        let mut leaves = [0; 32];
        let mut spends = [0; 32];
        {
            let mut table = txn
                .open_table(super::restart::LEAVES)
                .map_err(|_| "restart leaf table unavailable")?;
            if table.len().map_err(|_| "restart leaf count unavailable")? != 0 {
                return Err("existing restart leaves require verified resume; preserved".into());
            }
            for (index, value) in state.chain().leaves.iter().enumerate() {
                let value = native::codec::encode_digest(value);
                leaves = super::restart::row_hash(leaves, index as u64, &value);
                table
                    .insert(index as u64, value.as_slice())
                    .map_err(|_| "restart leaf write failed")?;
            }
            let mut table = txn
                .open_table(super::restart::SPENDS)
                .map_err(|_| "restart spend table unavailable")?;
            if table.len().map_err(|_| "restart spend count unavailable")? != 0 {
                return Err("existing restart spends require verified resume; preserved".into());
            }
            for (index, value) in state.chain().spent.iter().enumerate() {
                spends = super::restart::row_hash(spends, index as u64, value);
                table
                    .insert(index as u64, value.as_slice())
                    .map_err(|_| "restart spend write failed")?;
            }
        }
        let context = super::restart::Context {
            identity,
            leaves,
            spends,
            index: authenticate_header_prefix_seed(
                &txn.open_table(INDEX)
                    .map_err(|_| "restart qualification compact index unavailable")?,
                self.engine.state().network(),
                self.engine.genesis().id(),
                self.engine.state().height(),
                self.engine.state().tip(),
                self.import_seed,
            )?,
        };
        context.write(
            &txn,
            self.engine.genesis(),
            &bytes,
            leaves,
            spends,
            context.index,
        )?;
        self.usable = false;
        txn.commit()
            .map_err(|_| "restart qualification durable commit failed")?;
        self.restart = Some(context);
        self.remember_rollback_state()?;
        self.usable = true;
        Ok(())
    }
    /// Check that this non-poisoned handle still exposes the exact durable
    /// canonical head. Call before deriving an externally publishable export.
    pub fn ensure_exportable(&self) -> Result<(), String> {
        if !self.usable {
            return Err("ambiguous versioned commit requires verified reopen before export".into());
        }
        let txn = self
            .database
            .begin_read()
            .map_err(|_| "versioned export metadata unavailable")?;
        let meta = txn
            .open_table(META)
            .map_err(|_| "versioned export head unavailable")?;
        let mut commitment = [0; 32];
        if self.engine.state().height() > 0 {
            let table = txn
                .open_table(INDEX)
                .map_err(|_| "versioned export history unavailable")?;
            let value = table
                .get(self.engine.state().height())
                .map_err(|_| "versioned export header unavailable")?
                .ok_or("versioned export header missing")?;
            let (header, _) = decode_compact(value.value(), self.engine.state().network())?;
            if header.height != self.engine.state().height()
                || header
                    .id()
                    .map_err(|_| "invalid versioned export identity")?
                    != self.engine.state().tip()
            {
                return Err("versioned export engine differs from durable header".into());
            }
            commitment = header.execution_commitment;
        }
        if meta
            .get("head")
            .map_err(|_| "versioned export head read failed")?
            .as_ref()
            .map(|value| value.value())
            != Some(head(&self.engine, commitment).as_slice())
        {
            return Err("versioned export metadata differs from actual engine head".into());
        }
        Ok(())
    }
    /// Archive only the actual current accepted state at a checkpoint boundary.
    /// Failure does not change validation or proof-retention permission.
    pub fn archive_checkpoint_anchor(
        &self,
        limits: super::snapshot::ImportLimits,
    ) -> Result<(), String> {
        self.ensure_exportable()?;
        let height = self.engine.state().height();
        if height == 0 || !height.is_multiple_of(crate::eng2::runtime_export::CHECKPOINT_INTERVAL) {
            return Err("checkpoint archive requires a positive checkpoint boundary".into());
        }
        let header = self.header(height)?;
        let binding = super::state_components::Binding {
            genesis: self.engine.genesis().id(),
            rules_commitment: self.engine.genesis().rules_commitment(),
            parent: header.parent,
        };
        let components = self
            .engine
            .state()
            .canonical_components(binding, limits.chain)?;
        if self
            .engine
            .state()
            .execution_commitment(binding, limits.chain)?
            != header.execution_commitment
        {
            return Err("checkpoint archive differs from actual accepted header".into());
        }
        let bytes = super::snapshot::encode_components(&components, limits)?;
        self.persist_checkpoint_archive(height, &bytes)
    }
    fn persist_checkpoint_archive(&self, height: u64, bytes: &[u8]) -> Result<(), String> {
        let mut txn = self
            .database
            .begin_write()
            .map_err(|_| "checkpoint archive transaction unavailable")?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| "checkpoint archive durability unavailable")?;
        txn.set_quick_repair(true);
        {
            let mut table = txn
                .open_table(ANCHORS)
                .map_err(|_| "checkpoint archive table unavailable")?;
            if let Some(existing) = table
                .get(height)
                .map_err(|_| "checkpoint archive read failed")?
                && existing.value() != bytes
            {
                return Err("existing checkpoint archive differs; preserved".into());
            }
            table
                .insert(height, bytes)
                .map_err(|_| "checkpoint archive write failed")?;
        }
        txn.commit()
            .map_err(|_| "checkpoint archive durable commit failed".into())
    }
    /// Pin a read-only transaction and compact immutable context only. Large
    /// archive/body reads, allocation and native validation run in the worker.
    pub fn capture_checkpoint_archive(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
        budget: &crate::p2p::Budget,
    ) -> Result<super::runtime_export::archive_work::ArchiveWork, String> {
        self.ensure_exportable()?;
        if height == 0 || height > self.engine.state().height() {
            return Err("invalid checkpoint preparation archive height".into());
        }
        let anchor = self.header(height)?;
        let transaction = self
            .database
            .begin_read()
            .map_err(|_| "checkpoint preparation archive read unavailable")?;
        let read = CheckpointArchiveRead {
            transaction: std::sync::Arc::new(transaction),
            network: self.engine.state().network(),
            head: self.engine.state().height(),
            imported_prefix: self.imported_prefix,
            policy: self.engine.body_policy(),
        };
        super::runtime_export::archive_work::ArchiveWork::capture_deferred(
            self, anchor, read, limits, budget,
        )
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn capture_checkpoint_restore(
        &self,
        budget: &crate::p2p::Budget,
    ) -> Result<CheckpointRestoreRead, BudgetError> {
        self.ensure_exportable()?;
        let memory = budget_diagnostic::reserve(
            budget,
            1024 * 1024 + std::mem::size_of::<CheckpointRestoreRead>(),
            Operation::RestoreContext,
            "checkpoint restore context budget unavailable",
        )?;
        let genesis = self.engine.genesis().encode()?;
        if genesis.len() > 1024 * 1024 {
            return Err("checkpoint restore genesis exceeds byte bound".into());
        }
        let head = self.engine.state().height();
        let authorization = if head == 0 {
            None
        } else {
            Some(self.header(head)?)
        };
        let transaction = self
            .database
            .begin_read()
            .map_err(|_| "checkpoint restore read transaction unavailable")?;
        Ok(CheckpointRestoreRead {
            archive: CheckpointArchiveRead {
                transaction: std::sync::Arc::new(transaction),
                network: self.engine.state().network(),
                head,
                imported_prefix: self.imported_prefix,
                policy: self.engine.body_policy(),
            },
            genesis,
            genesis_id: self.engine.genesis().id(),
            rules: self.engine.genesis().rules_commitment(),
            authorization,
            roster: self
                .engine
                .state()
                .governance()
                .active_roster()
                .digest(self.engine.state().network()),
            epoch: self
                .engine
                .state()
                .governance()
                .active_roster()
                .epoch_sequence,
            revision: self.checkpoint_revision()?,
            _context_memory: memory,
        })
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn checkpoint_revision(&self) -> Result<CheckpointRevision, String> {
        self.ensure_exportable()?;
        Ok(CheckpointRevision {
            instance: self.revision.clone(),
            revision: self.revision.load(std::sync::atomic::Ordering::Acquire),
            height: self.engine.state().height(),
            tip: self.engine.state().tip(),
        })
    }
    /// Reconstruct and recheck a prior explicitly archived actual state. The
    /// checkpoint publisher separately requires 24 later confirmations.
    pub fn checkpoint_anchor(
        &self,
        height: u64,
        limits: super::snapshot::ImportLimits,
    ) -> Result<super::snapshot::SnapshotState, String> {
        self.ensure_exportable()?;
        if height == 0 || height > self.engine.state().height() {
            return Err("invalid requested checkpoint archive height".into());
        }
        let header = self.header(height)?;
        let txn = self
            .database
            .begin_read()
            .map_err(|_| "checkpoint archive read unavailable")?;
        let table = txn
            .open_table(ANCHORS)
            .map_err(|_| "checkpoint archive is not available")?;
        if let Some(bytes) = table
            .get(height)
            .map_err(|_| "checkpoint archive lookup failed")?
        {
            return super::snapshot::SnapshotState::from_committed_components(
                self.engine.genesis(),
                &header,
                bytes.value(),
                limits,
            );
        }
        // A cadence upgrade can introduce a boundary absent from an older
        // archive. Reconstruct only a bounded suffix in an isolated engine;
        // normal committed-state recovery and canonical tables are unchanged.
        let lower =
            height.saturating_sub(crate::eng2::runtime_export::LEGACY_CHECKPOINT_INTERVAL - 1);
        let mut entries = table
            .range(lower..height)
            .map_err(|_| "checkpoint migration archive range unavailable")?;
        let (base_height, base_bytes) = loop {
            let (key, value) = entries
                .next_back()
                .ok_or("checkpoint archive missing within bounded migration window")?
                .map_err(|_| "checkpoint migration archive read failed")?;
            let candidate = key.value();
            if candidate > 0 {
                break (candidate, value.value().to_vec());
            }
        };
        drop(entries);
        drop(table);
        drop(txn);
        let base_header = self.header(base_height)?;
        let base = super::snapshot::SnapshotState::from_committed_components(
            self.engine.genesis(),
            &base_header,
            &base_bytes,
            limits,
        )?;
        let mut reconstructed = Engine::from_authenticated_local_state(
            Genesis::decode(&self.engine.genesis().encode()?)?,
            base,
            self.engine.limits(),
        )?;
        let verifier = NativeVerifier::for_genesis(self.engine.genesis())?;
        for current in base_height + 1..=height {
            let (header, body) = self.block(current)?;
            reconstructed.apply(&header, &body, &verifier)?;
        }
        let binding = super::state_components::Binding {
            genesis: self.engine.genesis().id(),
            rules_commitment: self.engine.genesis().rules_commitment(),
            parent: header.parent,
        };
        let components = reconstructed
            .state()
            .canonical_components(binding, limits.chain)?;
        let bytes = super::snapshot::encode_components(&components, limits)?;
        let state = super::snapshot::SnapshotState::from_committed_components(
            self.engine.genesis(),
            &header,
            &bytes,
            limits,
        )?;
        self.persist_checkpoint_archive(height, &bytes)?;
        Ok(state)
    }
    /// The sole successful return occurs after an immediate durable redb commit
    /// and in-memory publication of the same fully verified native block.
    pub fn append(
        &mut self,
        header: &Header,
        body: &Body,
        verifier: &NativeVerifier,
    ) -> Result<CommittedBlock, String> {
        if !self.usable {
            return Err(
                "versioned store requires verified reopen after publication failure".into(),
            );
        }
        let staged = self.engine.stage(header, body, verifier)?;
        self.append_staged(header, body, staged)
    }
    #[cfg(feature = "eng2-runtime")]
    pub(super) fn append_diagnosed_with_receipts(
        &mut self,
        header: &Header,
        body: &Body,
        verifier: &NativeVerifier,
        timing: &mut super::accept_observation::ValidationTiming,
        receipts: Option<&super::native_pipeline::CandidateReceipts>,
        on_staged: impl FnOnce(&Engine, &super::execution::StagedBlock),
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))] trace: Option<(
            &super::driver::stage_trace::Binding,
            bool,
        )>,
    ) -> Result<CommittedBlock, super::accept_observation::Failure> {
        use super::accept_observation::{CommitKnowledge, Failure, OtherClass, Phase};
        if !self.usable {
            return Err(Failure::other(
                "versioned store requires verified reopen after publication failure".into(),
                OtherClass::Storage,
                Phase::Storage,
                CommitKnowledge::Unknown,
            ));
        }
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        let span = trace.and_then(|(binding, produced)| binding.start(header, produced));
        // Every actual native verifier rejection precedes the write transaction.
        timing.start = Some(std::time::Instant::now());
        let staged = self
            .engine
            .stage_diagnosed_with_receipts(header, body, verifier, receipts);
        timing.end = Some(std::time::Instant::now());
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        if let (Some(span), Some(start), Some(end)) = (span, timing.start, timing.end) {
            span.finish(end.duration_since(start), staged.is_ok());
        }
        let staged = staged?;
        on_staged(&self.engine, &staged);
        // This unchanged writer may fail before or after the durable commit.
        // Such an error has no native token and no unchanged-chain assertion.
        self.append_staged(header, body, staged)
            .map_err(Failure::unclassified)
    }
    fn append_staged(
        &mut self,
        header: &Header,
        body: &Body,
        staged: super::execution::StagedBlock,
    ) -> Result<CommittedBlock, String> {
        let mut bytes = header
            .encode()
            .map_err(|_| "invalid versioned header")?
            .to_vec();
        body.write_to(&mut bytes, self.engine.body_policy())
            .map_err(|_| "versioned body encoding failed")?;
        let compact = compact_record(header, bytes.len() - HEADER_BYTES)?;
        let mut txn = self
            .database
            .begin_write()
            .map_err(|_| "versioned block transaction unavailable")?;
        txn.set_durability(Durability::Immediate)
            .map_err(|_| "versioned block durability unavailable")?;
        txn.set_quick_repair(true);
        {
            let mut index = txn
                .open_table(INDEX)
                .map_err(|_| "versioned compact index unavailable")?;
            if index
                .len()
                .map_err(|_| "versioned compact index count unavailable")?
                != self.engine.state().height()
                || index
                    .get(header.height)
                    .map_err(|_| "versioned compact index lookup failed")?
                    .is_some()
            {
                return Err("versioned compact index differs from accepted parent".into());
            }
            index
                .insert(header.height, compact.as_slice())
                .map_err(|_| "versioned compact index write failed")?;
        }
        let mut next_restart = None;
        if let Some(context) = &self.restart {
            let mut leaves = context.leaves;
            let mut spends = context.spends;
            {
                let mut table = txn
                    .open_table(super::restart::LEAVES)
                    .map_err(|_| "restart leaf table unavailable")?;
                let base = self.engine.state().chain().leaves.len() as u64;
                if table.len().map_err(|_| "restart leaf count unavailable")? != base {
                    return Err("restart leaf table differs from actual parent".into());
                }
                for (index, value) in staged.new_leaves().iter().enumerate() {
                    let index = base + index as u64;
                    let value = native::codec::encode_digest(value);
                    leaves = super::restart::row_hash(leaves, index, &value);
                    table
                        .insert(index, value.as_slice())
                        .map_err(|_| "restart leaf append failed")?;
                }
                let mut table = txn
                    .open_table(super::restart::SPENDS)
                    .map_err(|_| "restart spend table unavailable")?;
                let base = self.engine.state().chain().spent.len() as u64;
                if table.len().map_err(|_| "restart spend count unavailable")? != base {
                    return Err("restart spend table differs from actual parent".into());
                }
                for (index, value) in staged.new_spends().iter().enumerate() {
                    let index = base + index as u64;
                    spends = super::restart::row_hash(spends, index, value);
                    table
                        .insert(index, value.as_slice())
                        .map_err(|_| "restart spend append failed")?;
                }
            }
            context.write(
                &txn,
                self.engine.genesis(),
                &staged.restart_image(self.engine.state(), self.engine.limits())?,
                leaves,
                spends,
                index_row_hash(context.index, header.height, &compact),
            )?;
            next_restart = Some((
                leaves,
                spends,
                index_row_hash(context.index, header.height, &compact),
            ));
        }
        {
            let mut blocks = txn
                .open_table(BLOCKS)
                .map_err(|_| "versioned canonical table unavailable")?;
            if blocks
                .get(header.height)
                .map_err(|_| "versioned canonical lookup failed")?
                .is_some()
            {
                return Err("versioned canonical height already exists".into());
            }
            blocks
                .insert(header.height, bytes.as_slice())
                .map_err(|_| "versioned canonical write failed")?;
            let mut value = Vec::with_capacity(72);
            value.extend_from_slice(&header.height.to_le_bytes());
            value.extend_from_slice(&header.id().map_err(|_| "invalid versioned identity")?);
            value.extend_from_slice(&header.execution_commitment);
            txn.open_table(META)
                .map_err(|_| "versioned head metadata unavailable")?
                .insert("head", value.as_slice())
                .map_err(|_| "versioned head write failed")?;
        }
        // Ambiguous I/O failures poison this handle; never continue production
        // until a fresh verified reopen reconciles the durable commit boundary.
        self.usable = false;
        self.advance_revision()?;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("append_before_commit", header.height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::AppendBeforeCommit, header.height)?;
        }
        txn.commit()
            .map_err(|_| "versioned canonical durable commit failed")?;
        #[cfg(feature = "eng2-runtime")]
        if let Some(observer) = &self.commit_observer {
            observer.committed(header);
        }
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("append_after_commit", header.height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::AppendAfterCommit, header.height)?;
        }
        let result = self.engine.publish(staged)?;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("append_after_publish", header.height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::AppendAfterPublish, header.height)?;
        }
        if let (Some(context), Some((leaves, spends, index))) = (&mut self.restart, next_restart) {
            context.leaves = leaves;
            context.spends = spends;
            context.index = index;
        }
        if self.restart.is_some() {
            self.remember_rollback_state()?;
        }
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("append_after_capture", header.height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::AppendAfterCapture, header.height)?;
        }
        self.usable = true;
        Ok(result)
    }
    /// Restore one retained ancestor as a separately committed valid prefix.
    /// The owner must pause mining, signing and wallet exports for the complete
    /// branch change. Subsequent blocks use the ordinary fully verified append.
    /// Original branch bytes must already be retained outside this database.
    pub fn restore_ancestor(&mut self, height: u64, block_id: Hash) -> Result<(), String> {
        #[cfg(all(unix, feature = "eng2-runtime"))]
        if self.generation_control.is_some() {
            return Err("selected generation requires atomic shadow replay".into());
        }
        self.check_readable()?;
        #[cfg(feature = "eng2-runtime")]
        self.check_finalized_ancestor(height)?;
        let depth = self
            .engine
            .state()
            .height()
            .checked_sub(height)
            .ok_or("rollback ancestor is above accepted head")?;
        if depth > 24 {
            return Err("rollback depth exceeds retained transition limit".into());
        }
        let context = self
            .restart
            .as_ref()
            .ok_or("rollback requires authenticated committed-state recovery")?;
        let point = rollback::read(&self.database)?
            .into_iter()
            .find(|point| point.height == height && point.block_id == block_id)
            .ok_or("rollback ancestor savepoint is unavailable")?;
        let mut transaction = self
            .database
            .begin_write()
            .map_err(|_| "rollback ancestor transaction unavailable")?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(|_| "rollback ancestor durability unavailable")?;
        transaction.set_quick_repair(true);
        let saved = transaction
            .get_persistent_savepoint(point.savepoint)
            .map_err(|_| "rollback ancestor point is no longer retained")?;
        transaction
            .restore_savepoint(&saved)
            .map_err(|_| "rollback ancestor restoration failed")?;
        let restored = restoration::verify(
            &transaction,
            self.engine.genesis(),
            self.engine.limits(),
            &context.identity,
            point,
            self.imported_prefix,
            self.import_seed,
        )?;
        // Savepoints include user tables. Carry the current floor forward in
        // the *same transaction* before restoring any externally visible head.
        #[cfg(feature = "eng2-runtime")]
        if let Some(floor) = &self.finalized {
            floor.carry(&transaction)?;
        }
        // A verification failure above aborts the whole restore transaction.
        // Ambiguous commit failures below require verified reopen, never reuse.
        self.usable = false;
        self.advance_revision()?;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("restore_before_commit", height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::RestoreBeforeCommit, height)?;
        }
        transaction
            .commit()
            .map_err(|_| "rollback ancestor durable commit failed")?;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("restore_after_commit", height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::RestoreAfterCommit, height)?;
        }
        self.engine = restored.engine;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("restore_after_publish", height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::RestoreAfterPublish, height)?;
        }
        let context = self.restart.as_mut().expect("checked restart context");
        context.leaves = restored.leaves;
        context.spends = restored.spends;
        context.index = restored.index;
        // Redb invalidates later IDs. Capture this verified ancestor again in
        // a new clean transaction, and resolve (height, id) on every later use.
        self.remember_rollback_state()?;
        #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
        crash_tests::boundary("restore_after_capture", height);
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Some(controller) = &mut self.owner_fault {
            controller.boundary(super::owner_fault::Point::RestoreAfterCapture, height)?;
        }
        self.usable = true;
        Ok(())
    }
    fn advance_revision(&self) -> Result<(), String> {
        let mut previous = self.revision.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let next = previous
                .checked_add(1)
                .ok_or("canonical store revision exhausted")?;
            match self.revision.compare_exchange_weak(
                previous,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => previous = actual,
            }
        }
    }
    /// Return only the actual locally retained rollback states. An upgraded or
    /// checkpoint-imported database can initially have fewer than 25 points.
    pub fn rollback_points(&self) -> Result<Vec<RollbackPoint>, String> {
        self.check_readable()?;
        rollback::read(&self.database)
    }
    fn remember_rollback_state(&self) -> Result<(), String> {
        #[cfg(all(unix, feature = "eng2-runtime"))]
        if self.engine.genesis().checkpoint_fork_choice() {
            return Ok(());
        }
        let height = self.engine.state().height();
        let commitment = if height == 0 {
            [0; 32]
        } else {
            // This internal call also runs while publication is deliberately
            // poisoned, so read the exact durable head rather than public APIs.
            let txn = self
                .database
                .begin_read()
                .map_err(|_| "rollback canonical head read unavailable")?;
            let table = txn
                .open_table(INDEX)
                .map_err(|_| "rollback canonical index unavailable")?;
            let value = table
                .get(height)
                .map_err(|_| "rollback canonical header read failed")?
                .ok_or("rollback canonical header missing")?;
            let (header, _) = decode_compact(value.value(), self.engine.state().network())?;
            if header.height != height
                || header
                    .id()
                    .map_err(|_| "rollback header identity rejected")?
                    != self.engine.state().tip()
            {
                return Err("rollback canonical header differs from accepted state".into());
            }
            header.execution_commitment
        };
        rollback::remember(
            &self.database,
            height,
            self.engine.state().tip(),
            commitment,
        )
    }
    /// Return canonical public header/body bytes for explicit independent replay.
    pub fn block(&self, height: u64) -> Result<(Header, Body), String> {
        let (expected, length) = self.compact(height)?;
        if height <= self.imported_prefix {
            return Err("historical proof body is unavailable before imported checkpoint".into());
        }
        let txn = self
            .database
            .begin_read()
            .map_err(|_| "versioned block read unavailable")?;
        let table = txn
            .open_table(BLOCKS)
            .map_err(|_| "versioned block table unavailable")?;
        let value = table
            .get(height)
            .map_err(|_| "versioned block lookup failed")?
            .ok_or("versioned block missing")?;
        if value.value().len() != HEADER_BYTES + length
            || value.value().get(..HEADER_BYTES)
                != Some(
                    expected
                        .encode()
                        .map_err(|_| "invalid accepted compact header")?
                        .as_slice(),
                )
        {
            return Err("versioned body record differs from accepted compact index".into());
        }
        decode(&self.engine, value.value())
    }
    /// Read only the fixed-width persisted header, without allocating a body.
    pub fn header(&self, height: u64) -> Result<Header, String> {
        self.compact(height).map(|(header, _)| header)
    }
    fn compact(&self, height: u64) -> Result<(Header, usize), String> {
        self.check_readable()?;
        if height == 0 || height > self.engine.state().height() {
            return Err("versioned compact index height is not accepted".into());
        }
        let txn = self
            .database
            .begin_read()
            .map_err(|_| "versioned header read unavailable")?;
        let table = txn
            .open_table(INDEX)
            .map_err(|_| "versioned header table unavailable")?;
        let value = table
            .get(height)
            .map_err(|_| "versioned header lookup failed")?
            .ok_or("versioned header missing")?;
        let compact = decode_compact(value.value(), self.engine.state().network())?;
        if compact.0.height != height || compact.1 > self.engine.body_policy().max_body_bytes {
            return Err("invalid accepted compact index context or body bound".into());
        }
        Ok(compact)
    }
    /// Size the persisted body before callers reserve memory for decoding.
    pub fn block_size(&self, height: u64) -> Result<usize, String> {
        self.compact(height).map(|(_, length)| length)
    }
    /// Observe an actual body record separately from permanent compact length
    /// metadata. This checks framing and presence, not native proof validity.
    /// Callers reserve for the indexed size before reading the record.
    pub fn body_availability(&self, height: u64) -> Result<BodyAvailability, String> {
        self.check_readable()?;
        if height == 0 || height > self.engine.state().height() || height <= self.imported_prefix {
            return Ok(BodyAvailability::Unavailable);
        }
        let (header, length) = self.compact(height)?;
        let transaction = self
            .database
            .begin_read()
            .map_err(|_| "versioned body availability unavailable")?;
        let table = transaction
            .open_table(BLOCKS)
            .map_err(|_| "versioned body table unavailable")?;
        let Some(value) = table
            .get(height)
            .map_err(|_| "versioned body presence read failed")?
        else {
            return Ok(BodyAvailability::Unavailable);
        };
        if value.value().len() != HEADER_BYTES + length
            || value.value().get(..HEADER_BYTES)
                != Some(
                    header
                        .encode()
                        .map_err(|_| "invalid accepted compact header")?
                        .as_slice(),
                )
        {
            return Err("versioned body presence differs from accepted compact metadata".into());
        }
        Ok(BodyAvailability::Full {
            encoded_body_bytes: length,
        })
    }
    /// The exact accepted encoding of one body, when it is still kept.
    pub(crate) fn body_bytes(&self, height: u64) -> Result<Option<Vec<u8>>, String> {
        if self.body_availability(height)? == BodyAvailability::Unavailable {
            return Ok(None);
        }
        let transaction = self
            .database
            .begin_read()
            .map_err(|_| "versioned body read unavailable")?;
        let table = transaction
            .open_table(BLOCKS)
            .map_err(|_| "versioned body table unavailable")?;
        let row = table
            .get(height)
            .map_err(|_| "versioned body read failed")?;
        Ok(row.and_then(|row| row.value().get(HEADER_BYTES..).map(<[u8]>::to_vec)))
    }
    fn check_readable(&self) -> Result<(), String> {
        if self.usable {
            Ok(())
        } else {
            Err("ambiguous versioned commit requires verified reopen before reading".into())
        }
    }
}
fn head(engine: &Engine, commitment: Hash) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(72);
    bytes.extend_from_slice(&engine.state().height().to_le_bytes());
    bytes.extend_from_slice(&engine.state().tip());
    bytes.extend_from_slice(&commitment);
    bytes
}
fn compact_record(header: &Header, body_bytes: usize) -> Result<Vec<u8>, String> {
    let mut compact = header
        .encode()
        .map_err(|_| "invalid compact header")?
        .to_vec();
    compact.extend_from_slice(
        &u64::try_from(body_bytes)
            .map_err(|_| "body size overflow")?
            .to_le_bytes(),
    );
    Ok(compact)
}
fn decode_compact(bytes: &[u8], network: Hash) -> Result<(Header, usize), String> {
    if bytes.len() != INDEX_BYTES {
        return Err("invalid compact index width".into());
    }
    let header =
        Header::decode(&bytes[..HEADER_BYTES], &network).map_err(|_| "invalid compact header")?;
    let length = usize::try_from(u64::from_le_bytes(
        bytes[HEADER_BYTES..]
            .try_into()
            .expect("checked compact index"),
    ))
    .map_err(|_| "compact body length overflow")?;
    if length == 0 {
        return Err("empty compact body length".into());
    }
    Ok((header, length))
}
fn index_row_hash(previous: Hash, height: u64, bytes: &[u8]) -> Hash {
    let mut digest = blake3::Hasher::new_derive_key("siworld eng2 local accepted compact index v1");
    digest.update(&previous);
    digest.update(&height.to_le_bytes());
    digest.update(bytes);
    *digest.finalize().as_bytes()
}
/// Read only the separate fixed-width compact index, authenticate ancestry
/// from genesis to the sealed tip, and bind every recorded body length.
#[cfg(test)]
fn authenticate_header_prefix(
    index: &impl ReadableTable<u64, &'static [u8]>,
    network: Hash,
    genesis: Hash,
    height: u64,
    tip: Hash,
) -> Result<Hash, String> {
    authenticate_header_prefix_seed(index, network, genesis, height, tip, [0; 32])
}
fn authenticate_header_prefix_seed(
    index: &impl ReadableTable<u64, &'static [u8]>,
    network: Hash,
    genesis: Hash,
    height: u64,
    tip: Hash,
    seed: Hash,
) -> Result<Hash, String> {
    if index.len().map_err(|_| "restart index count unavailable")? != height {
        return Err("restart compact index count differs".into());
    }
    let mut expected = genesis;
    let mut digest = seed;
    for height in 1..=height {
        let record = index
            .get(height)
            .map_err(|_| "restart header prefix lookup failed")?
            .ok_or("restart header prefix missing")?;
        let (header, _) = decode_compact(record.value(), network)?;
        if header.height != height || header.parent != expected {
            return Err("restart accepted header prefix differs from sealed tip".into());
        }
        expected = header
            .id()
            .map_err(|_| "restart header prefix identity invalid")?;
        digest = index_row_hash(digest, height, record.value());
    }
    if expected != tip {
        return Err("restart accepted header prefix differs from sealed tip".into());
    }
    Ok(digest)
}
fn decode(engine: &Engine, bytes: &[u8]) -> Result<(Header, Body), String> {
    let header = Header::decode(
        bytes
            .get(..HEADER_BYTES)
            .ok_or("truncated versioned header")?,
        &engine.state().network(),
    )
    .map_err(|_| "invalid versioned canonical header")?;
    let body = Body::decode(
        &bytes[HEADER_BYTES..],
        header.network,
        header.height,
        engine.body_policy(),
    )?;
    if body.commitment(engine.body_policy())? != header.body_commitment {
        return Err("persisted canonical body differs from accepted header".into());
    }
    Ok((header, body))
}

#[cfg(test)]
mod tests {
    use super::super::genesis::FeeMode;
    use super::*;
    fn genesis() -> Genesis {
        let state = crate::eng2::snapshot::tests::bootstrap();
        Genesis::seal(
            state.chain.config.clone(),
            state.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap()
    }
    #[cfg(all(unix, feature = "linux-miner"))]
    #[test]
    fn legacy_bootstrap_leaves_positive_or_wrong_genesis_store_untouched() {
        let directory = private_directory("legacy-h0-head-gate");
        let path = directory.join("chain.redb");
        let expected = genesis();
        let chain = crate::eng2::resident::limits().chain;
        let store = Store::create(&path, genesis(), chain).unwrap();
        let mut positive_head = head(store.engine(), [0; 32]);
        positive_head[0] = 1;
        let mut txn = store.database.begin_write().unwrap();
        txn.set_quick_repair(true);
        txn.open_table(META)
            .unwrap()
            .insert("head", positive_head.as_slice())
            .unwrap();
        txn.commit().unwrap();
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        assert!(!Store::inspect_legacy_height_zero(&path, &expected, chain, false, false).unwrap());

        let state = crate::eng2::snapshot::tests::bootstrap_for([2; 32]);
        let wrong = Genesis::seal(
            state.chain.config.clone(),
            state.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        assert!(
            Store::inspect_legacy_height_zero(&path, &wrong, chain, false, false)
                .unwrap_err()
                .contains("different or unknown genesis")
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        fs_remove_fixture(directory);
    }

    fn private_directory(label: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "eng2-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }
    #[test]
    fn authenticated_genesis_retains_same_rollback_point_after_restart() {
        let directory = private_directory("rollback-restart");
        let selected = genesis();
        let identity =
            crate::identity::NativeIdentity::initialize(&directory, selected.peer_binding())
                .unwrap();
        let limits = Limits {
            max_leaves: 1024,
            max_nullifiers: 1024,
            max_component_bytes: 1024 * 1024,
        };
        let path = directory.join("chain.redb");
        let mut store = Store::create(&path, selected, limits).unwrap();
        assert!(store.rollback_points().unwrap().is_empty());
        store.enable_authenticated_restart(identity).unwrap();
        let points = store.rollback_points().unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].height, 0);
        assert_eq!(points[0].block_id, store.engine().state().tip());
        drop(store);
        let resumed = Store::resume_existing(&path, genesis(), limits).unwrap();
        assert_eq!(resumed.rollback_points().unwrap(), points);
        drop(resumed);
        fs_remove_fixture(directory);
    }
    #[cfg(feature = "eng2-rehearsal")]
    #[test]
    fn read_only_observation_preserves_missing_capture_and_rejected_seal() {
        let directory = private_directory("read-only-observation");
        let selected = genesis();
        let encoded = selected.encode().unwrap();
        let identity =
            crate::identity::NativeIdentity::initialize(&directory, selected.peer_binding())
                .unwrap();
        let limits = Limits {
            max_leaves: 1024,
            max_nullifiers: 1024,
            max_component_bytes: 1024 * 1024,
        };
        let path = directory.join("chain.redb");
        let mut store = Store::create(&path, selected, limits).unwrap();
        store.enable_authenticated_restart(identity).unwrap();
        // A crash can leave the committed head with a missing persistent capture.
        let mut write = store.database.begin_write().unwrap();
        write.set_quick_repair(true);
        let points: Vec<_> = write.list_persistent_savepoints().unwrap().collect();
        for point in points {
            write.delete_persistent_savepoint(point).unwrap();
        }
        write.commit().unwrap();
        drop(store);
        let unchanged = std::fs::read(&path).unwrap();
        let observed =
            Observation::open(&path, Genesis::decode(&encoded).unwrap(), limits).unwrap();
        assert_eq!(observed.engine().state().height(), 0);
        drop(observed);
        assert_eq!(std::fs::read(&path).unwrap(), unchanged);
        let database = Database::open(&path).unwrap();
        let mut write = database.begin_write().unwrap();
        write.set_quick_repair(true);
        {
            let mut table = write.open_table(super::super::restart::CACHE).unwrap();
            let mut seal = table.get("seal").unwrap().unwrap().value().to_vec();
            seal[0] ^= 1;
            table.insert("seal", seal.as_slice()).unwrap();
        }
        write.commit().unwrap();
        drop(database);
        let rejected = std::fs::read(&path).unwrap();
        assert!(Observation::open(&path, Genesis::decode(&encoded).unwrap(), limits).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), rejected);
        fs_remove_fixture(directory);
    }
    #[test]
    fn restoring_authenticated_genesis_recaptures_point_for_repeated_restoration() {
        let directory = private_directory("rollback-recapture");
        let selected = genesis();
        let identity =
            crate::identity::NativeIdentity::initialize(&directory, selected.peer_binding())
                .unwrap();
        let limits = Limits {
            max_leaves: 1024,
            max_nullifiers: 1024,
            max_component_bytes: 1024 * 1024,
        };
        let path = directory.join("chain.redb");
        let mut store = Store::create(&path, selected, limits).unwrap();
        store.enable_authenticated_restart(identity).unwrap();
        let first = store.rollback_points().unwrap()[0];
        store.restore_ancestor(0, first.block_id).unwrap();
        let second = store.rollback_points().unwrap()[0];
        assert_ne!(first.savepoint, second.savepoint);
        store.restore_ancestor(0, second.block_id).unwrap();
        let third = store.rollback_points().unwrap()[0];
        assert_ne!(second.savepoint, third.savepoint);
        assert_eq!(third.block_id, first.block_id);
        assert!(store.restore_ancestor(1, first.block_id).is_err());
        assert!(store.restore_ancestor(0, [0xff; 32]).is_err());
        store.ensure_exportable().unwrap();
        drop(store);
        let store = Store::resume_existing(&path, genesis(), limits).unwrap();
        assert_eq!(store.rollback_points().unwrap(), vec![third]);
        drop(store);
        fs_remove_fixture(directory);
    }
    #[cfg(feature = "eng2-runtime")]
    #[test]
    fn retained_input_scan_binds_complete_bytes_and_pinned_revision() {
        // Framing-only input cannot grant native validation or signing authority.
        let directory = private_directory("retained-input-scan");
        let database = Database::create(directory.join("input.redb")).unwrap();
        let engine = Engine::new(genesis(), crate::eng2::snapshot::tests::limits().chain).unwrap();
        let first = Header {
            network: engine.state().network(),
            height: 1,
            parent: engine.state().tip(),
            timestamp: 1,
            target: [0xff; 32],
            execution_commitment: [3; 32],
            body_commitment: [4; 32],
            nonce: 0,
        };
        let second = Header {
            height: 2,
            parent: first.id().unwrap(),
            timestamp: 2,
            ..first.clone()
        };
        let base = b"synthetic archive framing";
        let mut raw = second.encode().unwrap().to_vec();
        raw.extend_from_slice(b"synthetic proof bytes");
        let write = database.begin_write().unwrap();
        write
            .open_table(ANCHORS)
            .unwrap()
            .insert(1, base.as_slice())
            .unwrap();
        {
            let mut index = write.open_table(INDEX).unwrap();
            index
                .insert(1, compact_record(&first, 1).unwrap().as_slice())
                .unwrap();
            index
                .insert(
                    2,
                    compact_record(&second, raw.len() - HEADER_BYTES)
                        .unwrap()
                        .as_slice(),
                )
                .unwrap();
        }
        write
            .open_table(BLOCKS)
            .unwrap()
            .insert(2, raw.as_slice())
            .unwrap();
        write.commit().unwrap();
        let capture = || CheckpointArchiveRead {
            transaction: std::sync::Arc::new(database.begin_read().unwrap()),
            network: engine.state().network(),
            head: 2,
            imported_prefix: 0,
            policy: engine.body_policy(),
        };
        let limits = crate::eng2::snapshot::tests::limits();
        let pinned = capture();
        let original = pinned.input_digest(2, limits).unwrap();
        let mut expected = blake3::Hasher::new_derive_key(
            "siworld eng2 checkpoint captured reconstruction input v1",
        );
        expected.update(&first.encode().unwrap());
        expected.update(&(base.len() as u64).to_le_bytes());
        expected.update(base);
        expected.update(&(raw.len() as u64).to_le_bytes());
        expected.update(&raw);
        assert_eq!(original, *expected.finalize().as_bytes());
        // A proof-byte change changes the identity even though its header and
        // length are unchanged. The old pinned read remains the original input.
        *raw.last_mut().unwrap() ^= 1;
        let write = database.begin_write().unwrap();
        write
            .open_table(BLOCKS)
            .unwrap()
            .insert(2, raw.as_slice())
            .unwrap();
        write.commit().unwrap();
        assert_ne!(capture().input_digest(2, limits).unwrap(), original);
        assert_eq!(pinned.input_digest(2, limits).unwrap(), original);
        let write = database.begin_write().unwrap();
        write
            .open_table(ANCHORS)
            .unwrap()
            .insert(1, b"changed archive framing".as_slice())
            .unwrap();
        write.commit().unwrap();
        let changed_base = capture().input_digest(2, limits).unwrap();
        assert_ne!(changed_base, original);
        // Missing bodies and inconsistent accepted-index framing are errors.
        let write = database.begin_write().unwrap();
        write
            .open_table(BLOCKS)
            .unwrap()
            .insert(2, &raw[..raw.len() - 1])
            .unwrap();
        write.commit().unwrap();
        assert!(capture().input_digest(2, limits).is_err());
        let write = database.begin_write().unwrap();
        write.open_table(BLOCKS).unwrap().remove(2).unwrap();
        write.commit().unwrap();
        assert!(capture().input_digest(2, limits).is_err());
        drop(pinned);
        drop(database);
        fs_remove_fixture(directory);
    }
    #[test]
    fn restart_header_authentication_rejects_an_older_substituted_header_without_reading_proofs() {
        let directory = private_directory("header-prefix");
        let database = Database::create(directory.join("headers.redb")).unwrap();
        let mut first = Header {
            network: [1; 32],
            height: 1,
            parent: [2; 32],
            timestamp: 1,
            target: [0xff; 32],
            execution_commitment: [3; 32],
            body_commitment: [4; 32],
            nonce: 0,
        };
        let second = Header {
            height: 2,
            parent: first.id().unwrap(),
            timestamp: 2,
            ..first.clone()
        };
        let transaction = database.begin_write().unwrap();
        {
            let mut table = transaction.open_table(INDEX).unwrap();
            // No body table exists: this authenticates metadata, not proofs.
            table
                .insert(1, compact_record(&first, 4096).unwrap().as_slice())
                .unwrap();
            table
                .insert(2, compact_record(&second, 8192).unwrap().as_slice())
                .unwrap();
            let original = authenticate_header_prefix(
                &table,
                first.network,
                first.parent,
                2,
                second.id().unwrap(),
            )
            .unwrap();
            table
                .insert(2, compact_record(&second, 8191).unwrap().as_slice())
                .unwrap();
            assert_ne!(
                authenticate_header_prefix(
                    &table,
                    first.network,
                    first.parent,
                    2,
                    second.id().unwrap()
                )
                .unwrap(),
                original
            );
            first.nonce = 1;
            table
                .insert(1, compact_record(&first, 4096).unwrap().as_slice())
                .unwrap();
            assert!(
                authenticate_header_prefix(
                    &table,
                    first.network,
                    first.parent,
                    2,
                    second.id().unwrap()
                )
                .is_err()
            );
        }
        transaction.commit().unwrap();
        drop(database);
        fs_remove_fixture(directory);
    }
    fn fs_remove_fixture(directory: std::path::PathBuf) {
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "requires an existing owner-local public native Store fixture"]
    fn retained_budget_diagnostic_existing_store_workspace_pressure() {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        let source =
            std::path::PathBuf::from(std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE").unwrap());
        assert!(source.is_absolute());
        let genesis = Genesis::decode(&std::fs::read(source.join("genesis.bin")).unwrap()).unwrap();
        let limits = super::super::snapshot::ImportLimits {
            chain: Limits {
                max_leaves: 1_000_000,
                max_nullifiers: 1_000_000,
                max_component_bytes: 64 * 1024 * 1024,
            },
            max_snapshot_bytes: 512 * 1024 * 1024,
        };
        let engine = Engine::new(genesis, limits.chain).unwrap();
        let database = redb::ReadOnlyDatabase::open(source.join("chain.redb")).unwrap();
        let transaction = database.begin_read().unwrap();
        let head = {
            let meta = transaction.open_table(META).unwrap();
            let row = meta.get("head").unwrap().unwrap();
            u64::from_le_bytes(row.value()[..8].try_into().unwrap())
        };
        let target = crate::eng2::runtime_export::eligible_checkpoint(head).unwrap_or(head);
        let read = CheckpointArchiveRead {
            transaction: std::sync::Arc::new(transaction),
            network: engine.state().network(),
            head,
            imported_prefix: 0,
            policy: engine.body_policy(),
        };
        let (base_height, archive_bytes) = {
            let table = read.transaction.open_table(ANCHORS).unwrap();
            let lower = target
                .saturating_sub(crate::eng2::runtime_export::LEGACY_CHECKPOINT_INTERVAL - 1)
                .max(1);
            let mut rows = table.range(lower..=target).unwrap();
            let (height, bytes) = rows.next_back().unwrap().unwrap();
            (height.value(), bytes.value().len())
        };
        let lengths = (base_height + 1..=target)
            .map(|height| (height, read.compact(height).unwrap().1))
            .collect::<Vec<_>>();
        let suffix_bytes = lengths.iter().map(|(_, bytes)| *bytes).sum::<usize>();
        let scale = if suffix_bytes == 0 { 2 } else { 16 };
        let requested = archive_bytes * scale + 8 * 1024 * 1024 + suffix_bytes * 4;
        const MAXIMUM: usize = 1024 * 1024 * 1024;
        let budget = crate::p2p::Budget::new(MAXIMUM);
        let free = requested.saturating_sub(1).min(MAXIMUM);
        let held = budget.reserve(MAXIMUM - free).unwrap();
        let error = read.read(target, limits, &budget).err().unwrap();
        assert_eq!(error, "checkpoint archive preparation budget unavailable");
        let diagnostic = error.budget.unwrap();
        assert_eq!(diagnostic.operation, Operation::ArchivePreparation);
        assert_eq!(diagnostic.requested, Some(requested));
        assert_eq!(
            diagnostic.usage(),
            Some(crate::p2p::ByteUsage {
                maximum: MAXIMUM,
                used: MAXIMUM - free
            })
        );
        assert_eq!(budget.available().unwrap(), free);
        drop(held);
        assert_eq!(budget.available().unwrap(), MAXIMUM);
        println!(
            "{}",
            serde_json::json!({"result":"LOCAL_EXISTING_STORE_BUDGET_PRESSURE_REPRODUCED","head":head,"target":target,"base_height":base_height,"base_archive_bytes":archive_bytes,"suffix_body_lengths":lengths,"suffix_body_bytes":suffix_bytes,"requested":requested,"used":MAXIMUM-free,"maximum":MAXIMUM,"proof_generation":false,"body_reads":0,"database_writes":0,"production_cause_established":false})
        );
    }
    #[test]
    #[ignore = "requires a disposable copy of at least 24 accepted native blocks"]
    fn checkpoint_archive_migration_verifies_a_bounded_native_suffix_without_changing_head() {
        let directory = std::path::PathBuf::from(
            std::env::var_os("SIWORLD_CHECKPOINT_ARCHIVE_FIXTURE").unwrap(),
        );
        assert!(directory.is_absolute() && directory.file_name().unwrap() == "archive-fixture");
        assert!(directory.join("disposable-fixture").is_file());
        let path = directory.join("chain.redb");
        let genesis_bytes = std::fs::read(directory.join("genesis.bin")).unwrap();
        let genesis = || Genesis::decode(&genesis_bytes).unwrap();
        let records = {
            let database = Database::open(&path).unwrap();
            let txn = database.begin_write().unwrap();
            let mut blocks = txn.open_table(BLOCKS).unwrap();
            let records: Vec<Vec<u8>> = (13..=24)
                .map(|height| blocks.get(height).unwrap().unwrap().value().to_vec())
                .collect();
            let header = Header::decode(
                &blocks.get(12).unwrap().unwrap().value()[..HEADER_BYTES],
                &genesis().config().network,
            )
            .unwrap();
            let extra: Vec<u64> = blocks
                .range(13..)
                .unwrap()
                .map(|row| row.unwrap().0.value())
                .collect();
            for height in &extra {
                blocks.remove(*height).unwrap();
            }
            drop(blocks);
            let mut index = txn.open_table(INDEX).unwrap();
            for height in extra {
                index.remove(height).unwrap();
            }
            drop(index);
            let mut anchors = txn.open_table(ANCHORS).unwrap();
            let existing: Vec<u64> = anchors
                .iter()
                .unwrap()
                .map(|row| row.unwrap().0.value())
                .collect();
            for height in existing {
                anchors.remove(height).unwrap();
            }
            drop(anchors);
            let mut head = 12u64.to_le_bytes().to_vec();
            head.extend_from_slice(&header.id().unwrap());
            head.extend_from_slice(&header.execution_commitment);
            txn.open_table(META)
                .unwrap()
                .insert("head", head.as_slice())
                .unwrap();
            txn.commit().unwrap();
            records
        };
        let limits = super::super::snapshot::ImportLimits {
            chain: Limits {
                max_leaves: 1_000_000,
                max_nullifiers: 1_000_000,
                max_component_bytes: 64 * 1024 * 1024,
            },
            max_snapshot_bytes: 512 * 1024 * 1024,
        };
        let verifier = NativeVerifier::new().unwrap();
        let mut store = Store::audit_existing(&path, genesis(), limits.chain, &verifier).unwrap();
        store.archive_checkpoint_anchor(limits).unwrap();
        for record in &records {
            let (header, body) = decode(store.engine(), record).unwrap();
            store.append(&header, &body, &verifier).unwrap();
        }
        let before = head(
            store.engine(),
            store.header(24).unwrap().execution_commitment,
        );
        let original = records[0].clone();
        let mut corrupt = original.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let txn = store.database.begin_write().unwrap();
        txn.open_table(BLOCKS)
            .unwrap()
            .insert(13, corrupt.as_slice())
            .unwrap();
        txn.commit().unwrap();
        assert!(store.checkpoint_anchor(24, limits).is_err());
        assert_eq!(
            head(
                store.engine(),
                store.header(24).unwrap().execution_commitment
            ),
            before
        );
        let txn = store.database.begin_write().unwrap();
        assert!(txn.open_table(ANCHORS).unwrap().get(24).unwrap().is_none());
        txn.open_table(BLOCKS)
            .unwrap()
            .insert(13, original.as_slice())
            .unwrap();
        txn.commit().unwrap();
        let budget = crate::p2p::Budget::new(512 * 1024 * 1024);
        let mut worker = crate::eng2::runtime_export::archive_work::ArchiveWorker::default();
        worker
            .start(
                store
                    .capture_checkpoint_archive(24, limits, &budget)
                    .unwrap(),
            )
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        let independently_validated = loop {
            if let Some(value) = worker.try_complete().unwrap() {
                break value;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "native suffix replay deadline exceeded"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        independently_validated.check_current(&store).unwrap();
        assert_eq!(independently_validated.anchor().height, 24);
        // Independent preparation does not add an archive or alter canonical
        // history, even when it fully verifies a missing cadence boundary.
        {
            let txn = store.database.begin_read().unwrap();
            assert!(txn.open_table(ANCHORS).unwrap().get(24).unwrap().is_none());
        }
        let migrated = store.checkpoint_anchor(24, limits).unwrap();
        assert_eq!(migrated.height(), 24);
        let binding = crate::eng2::state_components::Binding {
            genesis: store.engine().genesis().id(),
            rules_commitment: store.engine().genesis().rules_commitment(),
            parent: store.header(24).unwrap().parent,
        };
        let canonical = crate::eng2::snapshot::encode_components(
            &migrated
                .canonical_components(binding, limits.chain)
                .unwrap(),
            limits,
        )
        .unwrap();
        assert_eq!(independently_validated.snapshot_bytes(), canonical);
        assert_eq!(
            head(
                store.engine(),
                store.header(24).unwrap().execution_commitment
            ),
            before
        );
        // Successful reconstruction is cached. It no longer reads the suffix.
        let txn = store.database.begin_write().unwrap();
        txn.open_table(BLOCKS)
            .unwrap()
            .insert(13, corrupt.as_slice())
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(store.checkpoint_anchor(24, limits).unwrap().height(), 24);
        println!(
            "bounded_checkpoint_archive_native_replay=passed blocks=12 accepted_head_unchanged=true corrupt_suffix_rejected=true"
        );
    }
    #[test]
    fn persisted_body_reads_reject_proof_byte_corruption_before_export() {
        let engine = Engine::new(genesis(), crate::eng2::snapshot::tests::limits().chain).unwrap();
        let mut body = crate::eng2::body::tests::body();
        body.profile = engine.body_policy().profile;
        body.network = engine.state().network();
        body.fund_claims.clear();
        body.governance.clear();
        body.transactions
            .sort_by_key(|tx| tx.record.statement_id(&body.network));
        let header = Header {
            network: body.network,
            height: body.height,
            parent: engine.state().tip(),
            timestamp: 1,
            target: [0xff; 32],
            execution_commitment: [2; 32],
            body_commitment: body.commitment(engine.body_policy()).unwrap(),
            nonce: 0,
        };
        let mut bytes = header.encode().unwrap().to_vec();
        body.write_to(&mut bytes, engine.body_policy()).unwrap();
        assert!(decode(&engine, &bytes).is_ok());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(
            decode(&engine, &bytes)
                .err()
                .unwrap()
                .contains("differs from accepted header")
        );
    }
    #[test]
    #[ignore = "requires an explicitly supplied completed native 28-block fixture"]
    fn real_native_fixture_qualifies_incremental_authenticated_restart() {
        use std::time::Instant;
        let source = std::path::PathBuf::from(
            std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE")
                .expect("set the completed native fixture directory"),
        );
        let destination = std::path::PathBuf::from(
            std::env::var_os("SIWORLD_ENG2_RESUME_FIXTURE")
                .expect("set a new disposable resume fixture directory"),
        );
        assert!(source.is_absolute() && destination.is_absolute());
        assert_eq!(source.canonicalize().unwrap(), source);
        assert!(
            std::fs::symlink_metadata(&source)
                .unwrap()
                .file_type()
                .is_dir()
        );
        assert!(!destination.exists());
        for name in ["genesis.bin", "chain.redb", "result.json"] {
            assert!(
                std::fs::symlink_metadata(source.join(name))
                    .unwrap()
                    .file_type()
                    .is_file()
            );
        }
        let completed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(source.join("result.json")).unwrap()).unwrap();
        assert_eq!(completed["native_proof_blocks"], "28");
        assert_eq!(completed["durable_reopen_audit"], "passed");
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&destination).unwrap();
        assert_eq!(destination.canonicalize().unwrap(), destination);
        let path = destination.join("chain.redb");
        // Only public genesis and the already closed canonical database are
        // copied. Wallet or governance custody is not read or copied.
        let genesis_bytes = std::fs::read(source.join("genesis.bin")).unwrap();
        std::fs::write(destination.join("genesis.bin"), &genesis_bytes).unwrap();
        std::fs::copy(source.join("chain.redb"), &path).unwrap();
        let limits = Limits {
            max_leaves: 1_000_000,
            max_nullifiers: 1_000_000,
            max_component_bytes: 64 * 1024 * 1024,
        };
        let genesis = || Genesis::decode(&genesis_bytes).unwrap();
        let (last_record, prefix_header) = {
            // Truncate only this newly created disposable copy to the actual
            // previous accepted record. The independent native audit below
            // authenticates the complete copied prefix before qualification.
            let database = Database::open(&path).unwrap();
            let transaction = database.begin_write().unwrap();
            let mut table = transaction.open_table(BLOCKS).unwrap();
            assert_eq!(table.len().unwrap(), 28);
            let record = table.get(28).unwrap().unwrap().value().to_vec();
            let prefix = Header::decode(
                &table.get(27).unwrap().unwrap().value()[..HEADER_BYTES],
                &genesis().config().network,
            )
            .unwrap();
            table.remove(28).unwrap();
            drop(table);
            transaction.open_table(INDEX).unwrap().remove(28).unwrap();
            let mut head = 27u64.to_le_bytes().to_vec();
            head.extend_from_slice(&prefix.id().unwrap());
            head.extend_from_slice(&prefix.execution_commitment);
            transaction
                .open_table(META)
                .unwrap()
                .insert("head", head.as_slice())
                .unwrap();
            transaction.commit().unwrap();
            (record, prefix)
        };
        let verifier = NativeVerifier::new().unwrap();
        let mut prefix = Store::audit_existing(&path, genesis(), limits, &verifier).unwrap();
        assert_eq!(prefix.engine().state().tip(), prefix_header.id().unwrap());
        let identity =
            crate::identity::NativeIdentity::initialize(&destination, genesis().peer_binding())
                .unwrap();
        prefix.enable_authenticated_restart(identity).unwrap();
        drop(prefix);
        let timer = Instant::now();
        let resumed = Store::resume_existing(&path, genesis(), limits).unwrap();
        let prefix_elapsed = timer.elapsed();
        assert_eq!(resumed.engine().state().height(), 27);
        assert_eq!(resumed.header(27).unwrap(), prefix_header);
        let prefix_leaves = resumed.engine().state().chain().leaves.len();
        let prefix_spends = resumed.engine().state().chain().spent.len();
        let (header, body) = decode(resumed.engine(), &last_record).unwrap();
        let mut driver = super::super::driver::Driver::new(
            resumed,
            verifier,
            super::super::snapshot::ImportLimits {
                chain: limits,
                max_snapshot_bytes: 512 * 1024 * 1024,
            },
        )
        .unwrap();
        let accepted = driver.accept(&header, &body).unwrap();
        assert_eq!(accepted.execution_commitment(), header.execution_commitment);
        assert_eq!(accepted.height(), 28);
        let final_leaves = driver.engine().state().chain().leaves.len();
        let final_spends = driver.engine().state().chain().spent.len();
        assert!(final_leaves > prefix_leaves && final_spends > prefix_spends);
        drop(driver);
        let timer = Instant::now();
        let resumed = Store::resume_existing(&path, genesis(), limits).unwrap();
        let full_elapsed = timer.elapsed();
        assert_eq!(resumed.engine().state().tip(), header.id().unwrap());
        assert_eq!(resumed.engine().state().height(), 28);
        assert_eq!(resumed.engine().state().chain().leaves.len(), final_leaves);
        assert_eq!(resumed.engine().state().chain().spent.len(), final_spends);
        assert_eq!(resumed.header(28).unwrap(), header);
        let actual_root = resumed
            .engine()
            .state()
            .execution_commitment(
                super::super::state_components::Binding {
                    genesis: genesis().id(),
                    rules_commitment: genesis().rules_commitment(),
                    parent: header.parent,
                },
                limits,
            )
            .unwrap();
        assert_eq!(actual_root, header.execution_commitment);
        assert!(prefix_elapsed.as_secs() < 300 && full_elapsed.as_secs() < 300);
        let original_compact = compact_record(
            &header,
            body.encoded_len(resumed.engine.body_policy()).unwrap(),
        )
        .unwrap();
        let mut changed_length = original_compact.clone();
        let length = u64::from_le_bytes(changed_length[HEADER_BYTES..].try_into().unwrap());
        changed_length[HEADER_BYTES..].copy_from_slice(&(length + 1).to_le_bytes());
        let transaction = resumed.database.begin_write().unwrap();
        transaction
            .open_table(INDEX)
            .unwrap()
            .insert(28, changed_length.as_slice())
            .unwrap();
        transaction.commit().unwrap();
        assert!(
            resumed
                .block(28)
                .err()
                .unwrap()
                .contains("differs from accepted compact index")
        );
        drop(resumed);
        assert!(
            Store::resume_existing(&path, genesis(), limits)
                .err()
                .unwrap()
                .contains("compact index differs from accepted local seal")
        );
        // Restore only the deliberately changed metadata in this registered
        // disposable copy, preserving a healthy fixture for review.
        let database = Database::open(&path).unwrap();
        let transaction = database.begin_write().unwrap();
        transaction
            .open_table(INDEX)
            .unwrap()
            .insert(28, original_compact.as_slice())
            .unwrap();
        transaction.commit().unwrap();
        drop(database);
        let restored = Store::resume_existing(&path, genesis(), limits).unwrap();
        assert_eq!(restored.engine().state().tip(), header.id().unwrap());
        let report = serde_json::json!({
            "scope":"copied-native-history-authenticated-restart", "proof_generation":false,
            "prefix_height":"27", "prefix_resume_ms":prefix_elapsed.as_millis().to_string(),
            "prefix_leaves":prefix_leaves.to_string(), "prefix_nullifiers":prefix_spends.to_string(),
            "height":"28", "resume_ms":full_elapsed.as_millis().to_string(),
            "leaves":final_leaves.to_string(), "nullifiers":final_spends.to_string(),
            "tip":crate::local::hex(&header.id().unwrap()),
            "execution_commitment":crate::local::hex(&actual_root),
            "exact_head_and_root":"passed", "incremental_native_commit":"passed",
            "native_driver_accept":"passed",
            "body_length_cross_check":"passed", "body_length_seal_tamper":"rejected",
            "under_five_minutes":"passed", "database_bytes":std::fs::metadata(&path).unwrap().len().to_string(),
        });
        std::fs::write(
            destination.join("resume-qualification.json"),
            serde_json::to_vec(&report).unwrap(),
        )
        .unwrap();
        println!("{report}");
        // The registered disposable copy is preserved for independent review.
    }
    #[test]
    fn authenticated_resume_requires_existing_identity_and_exact_committed_seal() {
        let limits = crate::eng2::snapshot::tests::limits().chain;
        let directory = private_directory("resume");
        let path = directory.join("chain.redb");
        let original = genesis();
        let identity =
            crate::identity::NativeIdentity::initialize(&directory, original.peer_binding())
                .unwrap();
        let mut store = Store::create(
            &path,
            Genesis::decode(&original.encode().unwrap()).unwrap(),
            limits,
        )
        .unwrap();
        store.enable_authenticated_restart(identity).unwrap();
        let expected = store
            .engine()
            .state()
            .execution_commitment(
                super::super::state_components::Binding {
                    genesis: original.id(),
                    rules_commitment: original.rules_commitment(),
                    parent: [0; 32],
                },
                limits,
            )
            .unwrap();
        drop(store);
        // There is no verifier argument or historical-proof fallback in resume.
        let store = Store::resume_existing(
            &path,
            Genesis::decode(&original.encode().unwrap()).unwrap(),
            limits,
        )
        .unwrap();
        assert_eq!(store.engine().state().height(), 0);
        assert_eq!(store.engine().state().tip(), original.id());
        assert_eq!(
            store
                .engine()
                .state()
                .execution_commitment(
                    super::super::state_components::Binding {
                        genesis: original.id(),
                        rules_commitment: original.rules_commitment(),
                        parent: [0; 32]
                    },
                    limits
                )
                .unwrap(),
            expected
        );
        let transaction = store.database.begin_write().unwrap();
        {
            let mut table = transaction
                .open_table(super::super::restart::CACHE)
                .unwrap();
            let mut state = table.get("state").unwrap().unwrap().value().to_vec();
            state[8] ^= 1;
            table.insert("state", state.as_slice()).unwrap();
        }
        transaction.commit().unwrap();
        drop(store);
        assert!(
            Store::resume_existing(
                &path,
                Genesis::decode(&original.encode().unwrap()).unwrap(),
                limits
            )
            .err()
            .unwrap()
            .contains("seal mismatch")
        );
        // Removing a synthetic test identity must not trigger key regeneration.
        let identity_path = directory.join("native-peer-identity.secret");
        std::fs::remove_file(&identity_path).unwrap();
        assert!(Store::resume_existing(&path, original, limits).is_err());
        assert!(!identity_path.exists());
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn authenticated_resume_rejects_row_or_head_tampering_and_wrong_binding() {
        let limits = crate::eng2::snapshot::tests::limits().chain;
        for corrupt_rows in [false, true] {
            let directory = private_directory("resume-tamper");
            let path = directory.join("chain.redb");
            let original = genesis();
            let identity =
                crate::identity::NativeIdentity::initialize(&directory, original.peer_binding())
                    .unwrap();
            let mut store = Store::create(
                &path,
                Genesis::decode(&original.encode().unwrap()).unwrap(),
                limits,
            )
            .unwrap();
            store.enable_authenticated_restart(identity).unwrap();
            let transaction = store.database.begin_write().unwrap();
            if corrupt_rows {
                transaction
                    .open_table(super::super::restart::LEAVES)
                    .unwrap()
                    .insert(0, [0u8; 48].as_slice())
                    .unwrap();
            } else {
                let mut wrong = head(store.engine(), [0; 32]);
                wrong[8] ^= 1;
                transaction
                    .open_table(META)
                    .unwrap()
                    .insert("head", wrong.as_slice())
                    .unwrap();
            }
            transaction.commit().unwrap();
            drop(store);
            assert!(
                Store::resume_existing(
                    &path,
                    Genesis::decode(&original.encode().unwrap()).unwrap(),
                    limits
                )
                .is_err()
            );
            let other = Genesis::seal(
                crate::state::Config::development(original.config().network, 1).unwrap(),
                original.initial_governance().clone(),
                FeeMode::LegacyMiner,
            )
            .unwrap();
            assert!(Store::resume_existing(&path, other, limits).is_err());
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
    #[test]
    fn durable_genesis_audit_rejects_overwrite_wrong_genesis_and_corrupted_head() {
        let directory =
            std::env::temp_dir().join(format!("eng2-native-store-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("chain.redb");
        let make_genesis = || {
            let state = crate::eng2::snapshot::tests::bootstrap();
            Genesis::seal(
                state.chain.config.clone(),
                state.governance.clone(),
                FeeMode::LegacyMiner,
            )
            .unwrap()
        };
        let limits = Limits {
            max_leaves: 10_000,
            max_nullifiers: 10_000,
            max_component_bytes: 16 * 1024 * 1024,
        };
        let store = Store::create(&path, make_genesis(), limits).unwrap();
        assert!(Store::create(&path, make_genesis(), limits).is_err());
        drop(store);
        let original = make_genesis();
        let verifier = NativeVerifier::for_genesis(&original).unwrap();
        let other = Genesis::seal(
            crate::state::Config::development(original.config().network, 1).unwrap(),
            original.initial_governance().clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        assert!(Store::audit_existing(&path, other, limits, &verifier).is_err());
        let mut store = Store::audit_existing(&path, make_genesis(), limits, &verifier).unwrap();
        assert_eq!(store.engine().state().height(), 0);
        store.ensure_exportable().unwrap();
        store.usable = false;
        assert!(store.ensure_exportable().is_err());
        store.usable = true;
        let txn = store.database.begin_write().unwrap();
        txn.open_table(META)
            .unwrap()
            .insert("head", [0u8; 72].as_slice())
            .unwrap();
        txn.commit().unwrap();
        assert!(store.ensure_exportable().is_err());
        drop(store);
        assert!(Store::audit_existing(&path, make_genesis(), limits, &verifier).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
