//! Replay an eligible branch away from the selected chain. Only a completed
//! and sealed generation can cross the owner's canonical publication barrier.

use super::*;
use crate::eng2::{
    branches::{CandidatePath, ShadowBranch},
    genesis::Genesis,
    store::{
        generations::{Generation, Record},
        shadow_prefix::ShadowPrefix,
    },
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const LIVE_DISK_HEADROOM: u64 = 4 * 1024 * 1024 * 1024;
const RETRY_AFTER: Duration = Duration::from_secs(60);
const PARKED_LIFETIME: Duration = Duration::from_secs(300);
/// One replay step can take minutes on a machine with a small CPU share.
/// Expiry discards the whole copy, so only a hung worker may reach it.
const ACTIVE_IDLE_LIMIT: Duration = Duration::from_secs(900);
const MAX_DEFERRED: usize = 64;
const SCAN_INTERVAL: Duration = Duration::from_secs(2);
/// Replay keeps a charge for every block after the retained prefix until the
/// switch is complete. Body downloads, checkpoint restoration and mining use the
/// resident budget, so a long or waiting replay must not hold their share.
const REPLAY_BUDGET_BYTES: usize = 4 * 1024 * 1024 * 1024;

pub(super) struct Scheduler {
    memory: crate::p2p::Budget,
    active: Option<Job>,
    parked: Option<Parked>,
    deferred: VecDeque<(Hash, Instant)>,
    scanned: Option<Instant>,
    empty_scan: Option<ScanKey>,
    forward_scan: Option<(u64, Hash)>,
    alarm: Option<&'static str>,
    last_failure: Option<String>,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self {
            memory: crate::p2p::Budget::new(REPLAY_BUDGET_BYTES),
            active: None,
            parked: None,
            deferred: VecDeque::new(),
            scanned: None,
            empty_scan: None,
            forward_scan: None,
            alarm: None,
            last_failure: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ScanKey {
    revision: u64,
    tip: Hash,
    fence: Option<(u64, Hash)>,
}

impl Scheduler {
    pub(super) fn active(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn alarm(&self) -> Option<&'static str> {
        self.alarm
    }

    /// Last reason a retained branch could not be adopted. Diagnostic only.
    pub(super) fn last_failure(&self) -> Option<&str> {
        self.last_failure.as_deref()
    }

    /// Reconsider every retained branch now. A running replay is not touched.
    pub(super) fn retry_now(&mut self) {
        self.deferred.clear();
        self.scanned = None;
        self.empty_scan = None;
        self.forward_scan = None;
    }

    fn defer(&mut self, id: Hash, now: Instant) {
        self.deferred
            .retain(|(other, expiry)| *other != id && *expiry > now);
        if self.deferred.len() >= MAX_DEFERRED {
            self.deferred.pop_front();
        }
        self.deferred.push_back((id, now + RETRY_AFTER));
        self.empty_scan = None;
        self.forward_scan = None;
        self.alarm = Some("reorganization_shadow_replay_deferred");
    }
}

struct Job {
    candidate: Hash,
    expected: Record,
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<ReplayOutcome, String>>>,
    progress: Arc<Mutex<Instant>>,
    park_expires: Option<Instant>,
}

struct Parked {
    replay: Box<Replay>,
    expected: Record,
    retry_at: Instant,
    expires: Instant,
}

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.cancel.store(true, Ordering::Release);
            let _ = thread.join();
        }
    }
}

impl Job {
    fn spawn(
        candidate: Hash,
        expected: Record,
        cancel: Arc<AtomicBool>,
        progress: Arc<Mutex<Instant>>,
        park_expires: Option<Instant>,
        work: impl FnOnce() -> Result<ReplayOutcome, String> + Send + 'static,
    ) -> Result<Self, String> {
        let thread = std::thread::Builder::new()
            .name("eng2-shadow-replay".into())
            .spawn(work)
            .map_err(|_| "shadow replay worker unavailable")?;
        Ok(Self {
            candidate,
            expected,
            cancel,
            thread: Some(thread),
            progress,
            park_expires,
        })
    }
}

struct Scratch {
    path: PathBuf,
    store: Option<Store>,
    preserve: bool,
}

impl Scratch {
    fn store(&self) -> &Store {
        self.store.as_ref().expect("open shadow store")
    }

    fn store_mut(&mut self) -> &mut Store {
        self.store.as_mut().expect("open shadow store")
    }

    fn disk_room(&self, next: usize) -> Result<(), String> {
        let disk = rustix::fs::statvfs(&self.path).map_err(|_| "shadow disk probe unavailable")?;
        let available = (disk.f_bavail as u128) * (disk.f_frsize as u128);
        let metadata =
            std::fs::symlink_metadata(&self.path).map_err(|_| "shadow database unavailable")?;
        let estimate = (next as u128) * 4 + 64 * 1024 * 1024;
        if u128::from(metadata.len()) + estimate > u128::from(MAX_FILE_BYTES) {
            return Err("shadow database exceeds file budget".into());
        }
        if available < u128::from(LIVE_DISK_HEADROOM) + estimate {
            return Err("shadow disk budget deferred".into());
        }
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.preserve
            && self
                .store
                .as_ref()
                .is_some_and(|store| store.matches_owner_path(&self.path) == Ok(true))
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct Ready {
    scratch: Scratch,
    prefix: ShadowPrefix,
    generation: Generation,
    candidate: Hash,
    _memory: Vec<crate::p2p::Reservation>,
}

struct Inputs {
    prefix: ShadowPrefix,
    archive: ShadowBranch,
    path: CandidatePath,
    candidate: Hash,
    generation: Generation,
    target: PathBuf,
    genesis: Vec<u8>,
    limits: super::super::ImportLimits,
    memory: crate::p2p::Budget,
    verifier: Arc<NativeVerifier>,
    cancel: Arc<AtomicBool>,
    progress: Arc<Mutex<Instant>>,
}

struct Replay {
    inputs: Inputs,
    scratch: Scratch,
    retained: Vec<crate::p2p::Reservation>,
    initialized: bool,
    replacement_done: usize,
}

enum ReplayOutcome {
    Ready(Box<Ready>),
    Deferred(Box<Replay>),
}

fn checkpoint_archive(store: &Store, limits: super::super::ImportLimits) -> Result<(), String> {
    if store
        .engine()
        .state()
        .height()
        .is_multiple_of(crate::eng2::runtime_export::CHECKPOINT_INTERVAL)
    {
        store.archive_checkpoint_anchor(limits)?;
    }
    Ok(())
}

impl Replay {
    fn new(inputs: Inputs) -> Result<Self, String> {
        inputs.checkpoint_progress()?;
        let store = Store::create(
            &inputs.target,
            Genesis::decode(&inputs.genesis)?,
            inputs.limits.chain,
        )?;
        Ok(Self {
            scratch: Scratch {
                path: inputs.target.clone(),
                store: Some(store),
                preserve: false,
            },
            inputs,
            retained: Vec::new(),
            initialized: false,
            replacement_done: 0,
        })
    }

    fn execute(&mut self, header: Header, body: Body) -> Result<(), String> {
        let policy = self.scratch.store().engine().body_policy();
        let nonproof = body
            .transactions
            .iter()
            .try_fold(body.settlement_proof.len(), |n, tx| {
                n.checked_add(tx.proof.len())
            })
            .and_then(|proof_bytes| body.encoded_len(policy).ok()?.checked_sub(proof_bytes))
            .ok_or("shadow state growth accounting failed")?;
        // Account for state growth and allocation overhead across the full
        // replay. The transient proof buffers are separately charged per row.
        let growth = nonproof
            .checked_mul(16)
            .ok_or("shadow state byte accounting overflow")?;
        let reservation = self
            .inputs
            .memory
            .reserve(growth)
            .map_err(|_| "shadow state memory deferred")?;
        self.scratch
            .store_mut()
            .append(&header, &body, &self.inputs.verifier)?;
        self.retained.push(reservation);
        checkpoint_archive(self.scratch.store(), self.inputs.limits)
    }

    fn advance(&mut self) -> Result<(), String> {
        if !self.initialized {
            loop {
                self.inputs.checkpoint_progress()?;
                let bytes = self.inputs.prefix.next_bytes()?;
                self.scratch.disk_room(bytes)?;
                if !self
                    .inputs
                    .prefix
                    .copy_next(self.scratch.store(), &self.inputs.memory)?
                {
                    break;
                }
            }
            self.scratch
                .disk_room(self.inputs.prefix.snapshot_bytes()?)?;
            self.retained.push(
                self.inputs
                    .prefix
                    .start_replay(self.scratch.store_mut(), &self.inputs.memory)?,
            );
            self.initialized = true;
        }
        while self.scratch.store().engine().state().height() < self.inputs.path.ancestor_height {
            self.inputs.checkpoint_progress()?;
            let height = self.scratch.store().engine().state().height() + 1;
            let bytes = self.inputs.prefix.canonical_size(height)?;
            let _scratch = block_budget(&self.inputs.memory, bytes)?;
            self.scratch.disk_room(bytes)?;
            let (header, body) = self
                .inputs
                .prefix
                .canonical_block(self.scratch.store(), height)?;
            self.execute(header, body)?;
        }
        if self.replacement_done == 0
            && self.scratch.store().engine().state().tip() != self.inputs.path.ancestor_id
        {
            return Err("shadow replay ancestor differs".into());
        }
        while let Some(&id) = self.inputs.path.replacement.get(self.replacement_done) {
            self.inputs.checkpoint_progress()?;
            let bytes = self.inputs.archive.size(id)?;
            let _scratch = block_budget(&self.inputs.memory, bytes)?;
            self.scratch.disk_room(bytes)?;
            let (header, body) = self
                .inputs
                .archive
                .block(id, self.scratch.store().engine().body_policy())?;
            self.execute(header, body)?;
            self.replacement_done += 1;
        }
        self.inputs.checkpoint_progress()?;
        let state = self.scratch.store().engine().state();
        if state.tip() != self.inputs.candidate
            || state.chain().cumulative_work != self.inputs.path.cumulative_work
        {
            return Err("shadow verified work or tip differs".into());
        }
        Ok(())
    }

    fn run(mut self) -> Result<ReplayOutcome, String> {
        match self.advance() {
            Ok(()) => Ok(ReplayOutcome::Ready(Box::new(Ready {
                scratch: self.scratch,
                prefix: self.inputs.prefix,
                generation: self.inputs.generation,
                candidate: self.inputs.candidate,
                _memory: self.retained,
            }))),
            Err(error) if resumable_budget_error(&error) => {
                Ok(ReplayOutcome::Deferred(Box::new(self)))
            }
            Err(error) => Err(error),
        }
    }
}

impl Inputs {
    fn checkpoint_progress(&self) -> Result<(), String> {
        let mut progress = self
            .progress
            .lock()
            .map_err(|_| "shadow progress unavailable")?;
        let now = Instant::now();
        check_liveness(&self.cancel, *progress, now)?;
        *progress = now;
        Ok(())
    }
}

fn check_liveness(cancel: &AtomicBool, progress: Instant, now: Instant) -> Result<(), String> {
    if now.saturating_duration_since(progress) >= ACTIVE_IDLE_LIMIT {
        return Err("shadow replay progress expired".into());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("shadow replay canceled".into());
    }
    Ok(())
}

fn resumable_budget_error(error: &str) -> bool {
    // Only waits before a write are resumable. Verification, archive and
    // storage errors discard the candidate rather than retrying a commit.
    matches!(
        error,
        "shadow disk budget deferred"
            | "shadow prefix shared byte budget deferred"
            | "shadow checkpoint prefix memory deferred"
            | "shadow state memory deferred"
            | "shadow proof memory deferred"
    )
}

fn block_budget(
    memory: &crate::p2p::Budget,
    bytes: usize,
) -> Result<crate::p2p::Reservation, String> {
    let charge = bytes
        .checked_mul(4)
        .and_then(|value| value.checked_add(64 * 1024))
        .ok_or("shadow proof byte bound overflow")?;
    memory
        .reserve(charge)
        .map_err(|_| "shadow proof memory deferred".into())
}

fn owner_identity(
    directory: &Path,
    store: &Store,
) -> Result<crate::identity::NativeIdentity, String> {
    crate::identity::NativeIdentity::load(directory, &store.engine().genesis().peer_binding())
        .map_err(|_| "existing shadow sealing identity unavailable".into())
}

impl Driver {
    /// A child can finish downloading before its parent is accepted and is then
    /// retained as a competitor. Once the parent is canonical it is an ordinary
    /// extension: append it with full validation instead of replaying a branch.
    pub(super) fn extend_from_retained(&mut self) -> Result<bool, String> {
        if !self.activities_allowed() {
            return Ok(false);
        }
        let (tip, height) = {
            let state = self.store.engine().state();
            (state.tip(), state.height())
        };
        let now = Instant::now();
        let Some(state) = &mut self.reorganization else {
            return Ok(false);
        };
        let count = state.shadow.deferred.len();
        state.shadow.deferred.retain(|(_, expiry)| *expiry > now);
        if count != state.shadow.deferred.len() {
            state.shadow.empty_scan = None;
            state.shadow.forward_scan = None;
        }
        let key = (state.branches.selection_revision(), tip);
        if state.shadow.forward_scan == Some(key) {
            return Ok(false);
        }
        let child = state.branches.select_forward_child(tip, height, |id| {
            state.shadow.deferred.iter().any(|(other, _)| *other == id)
        })?;
        let Some(child) = child else {
            state.shadow.forward_scan = Some(key);
            return Ok(false);
        };
        let bytes = state
            .branches
            .body_size(child)?
            .ok_or("retained forward body missing")?;
        let memory = state.shadow.memory.clone();
        let result = block_budget(&memory, bytes).and_then(|_charge| {
            let (header, body) = self.branch_block(child)?;
            self.accept_observed(&header, &body, None).map(|_| ())
        });
        if let Err(error) = result {
            if let Some(state) = &mut self.reorganization {
                state.shadow.defer(child, now);
                state.shadow.last_failure = Some(error);
            }
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn shadow_tick(
        &mut self,
        state: &mut Reorganization,
        before_publish: impl FnOnce(u64) -> Result<(), String>,
    ) -> Result<(), String> {
        let now = Instant::now();
        if let Some(job) = &state.shadow.active {
            let idle = job
                .progress
                .lock()
                .map(|progress| now.saturating_duration_since(*progress) >= ACTIVE_IDLE_LIMIT)
                .unwrap_or(true);
            if idle || self.store.generation_record()? != job.expected {
                job.cancel.store(true, Ordering::Release);
            }
            if !job.thread.as_ref().is_some_and(JoinHandle::is_finished) {
                return Ok(());
            }
            let mut job = state.shadow.active.take().expect("active replay");
            let ready = job.thread.take().expect("active replay thread").join();
            match ready {
                Ok(Ok(ReplayOutcome::Ready(ready))) if !job.cancel.load(Ordering::Acquire) => {
                    if self.install_shadow(state, &job.expected, *ready, before_publish)? {
                        state.shadow.parked = None;
                        state.shadow.alarm = None;
                        return Ok(());
                    }
                }
                Ok(Ok(ReplayOutcome::Deferred(replay)))
                    if state.shadow.parked.is_none()
                        && job
                            .park_expires
                            .is_none_or(|expiry| now + RETRY_AFTER < expiry)
                        && self.store.generation_record()? == job.expected =>
                {
                    state.shadow.last_failure = Some("shadow replay parked for resources".into());
                    state.shadow.parked = Some(Parked {
                        replay,
                        expected: job.expected.clone(),
                        retry_at: now + RETRY_AFTER,
                        expires: job.park_expires.unwrap_or(now + PARKED_LIFETIME),
                    });
                }
                Ok(Err(error)) => state.shadow.last_failure = Some(error),
                Ok(Ok(_)) => {
                    state.shadow.last_failure = Some("shadow replay canceled or expired".into());
                }
                Err(_) => state.shadow.last_failure = Some("shadow replay worker panicked".into()),
            }
            state.shadow.defer(job.candidate, now);
            return Ok(());
        }
        if let Some(parked) = &state.shadow.parked {
            if parked.expires <= now || self.store.generation_record()? != parked.expected {
                state.shadow.parked = None;
            } else if parked.retry_at <= now {
                let parked = state.shadow.parked.take().expect("parked replay");
                let candidate = parked.replay.inputs.candidate;
                let cancel = parked.replay.inputs.cancel.clone();
                let progress = parked.replay.inputs.progress.clone();
                *progress.lock().map_err(|_| "shadow progress unavailable")? = now;
                state.shadow.active = Some(Job::spawn(
                    candidate,
                    parked.expected,
                    cancel,
                    progress,
                    Some(parked.expires),
                    move || (*parked.replay).run(),
                )?);
                return Ok(());
            }
        }
        if state
            .shadow
            .scanned
            .is_some_and(|last| now.duration_since(last) < SCAN_INTERVAL)
        {
            return Ok(());
        }
        state.shadow.scanned = Some(now);
        let deferred_count = state.shadow.deferred.len();
        state.shadow.deferred.retain(|(_, expiry)| *expiry > now);
        let fence = checkpoint_fence(&self.store);
        let scan_key = ScanKey {
            revision: state.branches.selection_revision(),
            tip: self.store.engine().state().tip(),
            fence,
        };
        if deferred_count == state.shadow.deferred.len()
            && state.shadow.empty_scan == Some(scan_key)
        {
            return Ok(());
        }
        state.shadow.empty_scan = None;
        state.best_candidate(&self.store)?;
        let candidate = state.branches.select_shadow_candidate(
            &self.store,
            fence,
            &state.shadow.memory,
            |id| {
                state.shadow.deferred.iter().any(|(other, _)| *other == id)
                    || state
                        .shadow
                        .parked
                        .as_ref()
                        .is_some_and(|job| job.replay.inputs.candidate == id)
            },
        );
        let Some(candidate) = (match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                state.shadow.alarm = Some("reorganization_shadow_candidate_scan_deferred");
                return Err(error);
            }
        }) else {
            if state.shadow.alarm == Some("reorganization_shadow_candidate_scan_deferred") {
                state.shadow.alarm = None;
            }
            state.shadow.empty_scan = Some(scan_key);
            return Ok(());
        };
        let expected = self.store.generation_record()?;
        let path = state
            .branches
            .candidate_path(self.store.engine().state().tip(), candidate)?;
        if fence.is_some_and(|(height, id)| {
            path.ancestor_height < height
                || (path.ancestor_height == height && path.ancestor_id != id)
        }) {
            state.cached_checkpoint_conflict = Some(candidate);
            return Ok(());
        }
        if let Some(warning) = ForkDepthWarning::from_path(&path, now) {
            state.depth_warning = Some(warning);
        }
        let prefix = match self
            .store
            .capture_shadow_prefix(expected.clone(), self.imports)
        {
            Ok(prefix) => prefix,
            Err(error) => {
                state.shadow.last_failure = Some(error);
                state.shadow.defer(candidate, now);
                return Ok(());
            }
        };
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| "shadow generation entropy unavailable")?;
        let generation = expected.generation().successor(id)?;
        let target = generation.path(self.store.generation_directory()?);
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Mutex::new(now));
        let inputs = Inputs {
            prefix,
            archive: state.branches.capture_shadow_branch()?,
            path,
            candidate,
            generation,
            target,
            genesis: self.store.engine().genesis().encode()?,
            limits: self.imports,
            memory: state.shadow.memory.clone(),
            verifier: self.verifier.clone(),
            cancel: cancel.clone(),
            progress: progress.clone(),
        };
        state.shadow.active = Some(Job::spawn(
            candidate,
            expected,
            cancel,
            progress,
            None,
            move || Replay::new(inputs)?.run(),
        )?);
        Ok(())
    }

    fn install_shadow(
        &mut self,
        state: &mut Reorganization,
        expected: &Record,
        mut ready: Ready,
        before_publish: impl FnOnce(u64) -> Result<(), String>,
    ) -> Result<bool, String> {
        let current = self.store.engine().state();
        if &self.store.generation_record()? != expected
            || ready
                .scratch
                .store()
                .engine()
                .state()
                .chain()
                .cumulative_work
                <= current.chain().cumulative_work
        {
            return Ok(false);
        }
        let tip = current.tip();
        let Ok(path) = state.branches.candidate_path(tip, ready.candidate) else {
            return Ok(false);
        };
        if path.ancestor_height < ready.prefix.height() {
            return Ok(false);
        }
        let template = self
            .template_generation
            .checked_add(1)
            .ok_or("template generation exhausted")?;
        let pending = pending_pool(current.network())?;
        let identity = owner_identity(self.store.generation_directory()?, &self.store)?;
        ready.scratch.disk_room(0)?;
        self.store
            .seal_shadow_prefix(&ready.prefix, ready.scratch.store_mut(), identity)?;
        before_publish(path.ancestor_height)?;
        if let Err(error) = self.store.publish_shadow_generation(
            expected,
            ready.generation,
            &mut ready.scratch.store,
        ) {
            ready.scratch.preserve = self.store.ensure_exportable().is_err();
            return Err(error);
        }
        self.invalidate_verification();
        self.template_generation = template;
        self.padding = Pool::new(self.store.engine().state().network());
        self.pending = pending;
        let now = Instant::now();
        state
            .recent
            .retain(|time| now.saturating_duration_since(*time) < Duration::from_secs(3600));
        state.recent.push_back(now);
        if state.recent.len() > 4 {
            state.recent.pop_front();
        }
        state.last = Some(SwitchEvent {
            depth: path.removed.len(),
            ancestor_height: path.ancestor_height,
            old_tip: tip,
            new_tip: ready.candidate,
            frequent: state.recent.len() > 3,
        });
        self.bootstrap = crate::eng2::bootstrap::leases::Registry::default();
        self.bootstrap_receipt_height = 0;
        state.invalidate_progress();
        state.cached_revision = 0;
        state.pending_restart = false;
        self.last_archive_error = None;
        self.store.remove_superseded_generations();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eng2::{header::HEADER_BYTES, selection::HeaderRules};
    use redb::{ReadableDatabase, TableDefinition};

    #[test]
    fn waiting_replay_leaves_the_resident_budget_to_block_downloads() {
        let resident = crate::p2p::Budget::new(1024 * 1024 * 1024);
        let replay = Scheduler::default().memory;
        // Restoring a 100 MiB state is charged sixteen times its size.
        let _state = replay.reserve(16 * 100 * 1024 * 1024).unwrap();
        let _block = block_budget(&replay, 64 * 1024 * 1024).unwrap();
        assert_eq!(resident.available().unwrap(), 1024 * 1024 * 1024);
    }

    #[test]
    fn shadow_replay_idle_timeout_and_cancellation_prevent_more_work() {
        let start = Instant::now();
        let deadline = start + ACTIVE_IDLE_LIMIT;
        let cancel = AtomicBool::new(false);
        assert_eq!(check_liveness(&cancel, start, start), Ok(()));
        assert_eq!(
            check_liveness(&cancel, start, deadline),
            Err("shadow replay progress expired".into())
        );
        cancel.store(true, Ordering::Release);
        assert_eq!(
            check_liveness(&cancel, start, start),
            Err("shadow replay canceled".into())
        );
    }

    /// A child block finished downloading one second before its parent was
    /// accepted. It must join the chain without a replay from the checkpoint.
    #[test]
    #[ignore = "owner-local qualification with a closed native RandomX chain of three blocks"]
    fn a_child_received_before_its_parent_extends_the_chain_directly() {
        use std::os::unix::fs::DirBuilderExt;
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        let source = PathBuf::from(
            std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE").expect("closed fixture directory"),
        );
        let bytes = std::fs::read(source.join("genesis.bin")).unwrap();
        let genesis = || Genesis::decode(&bytes).unwrap();
        assert!(genesis().checkpoint_fork_choice());
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "eng2-forward-child-{}",
            crate::local::hex(&entropy)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let limits = crate::eng2::resident::limits();
        let owner =
            crate::identity::NativeIdentity::initialize(&directory, genesis().peer_binding())
                .unwrap();
        let store = Store::initialize_selected(&directory, genesis(), limits.chain, owner).unwrap();
        let policy = store.engine().body_policy();
        let parsed = genesis();
        let config = parsed.config();
        let blocks: Vec<(Header, Body)> = {
            let db = redb::ReadOnlyDatabase::open(source.join("chain.redb")).unwrap();
            let txn = db.begin_read().unwrap();
            let table = txn
                .open_table(TableDefinition::<u64, &[u8]>::new(
                    "eng2-canonical-blocks-v1",
                ))
                .unwrap();
            (1..=3)
                .map(|height| {
                    let row = table.get(height).unwrap().unwrap();
                    let raw = row.value();
                    (
                        Header::decode(&raw[..HEADER_BYTES], &config.network).unwrap(),
                        Body::decode(&raw[HEADER_BYTES..], config.network, height, policy).unwrap(),
                    )
                })
                .collect()
        };
        let rules = HeaderRules {
            network: config.network,
            genesis: parsed.id(),
            genesis_timestamp: config.genesis_timestamp,
            genesis_target: config.genesis_target,
            target_interval: config.target_interval,
            asert_half_life: config.asert_half_life(),
            pow_algorithm: config.pow_algorithm(),
            pow_iterations: config.pow_iterations,
            max_headers: 8,
        };
        let branches = BranchStore::create(
            &directory.join("branches.redb"),
            rules.clone(),
            crate::eng2::branches::Limits {
                maximum_headers: 8,
                maximum_body_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap();
        let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();
        let mut driver = Driver::new(store, verifier, limits).unwrap();
        // The resident allowance is exhausted, as it was on the affected miner.
        let resident = crate::p2p::Budget::new(256 * 1024 * 1024);
        driver
            .enable_reorganization_with_budget(branches, resident.clone())
            .unwrap();
        let restart_rules = rules.clone();
        let headers: Vec<_> = blocks.iter().map(|(header, _)| header.clone()).collect();
        driver
            .retain_competing_headers(&VerifiedHeaders::verify(rules, headers).unwrap())
            .unwrap();
        let _held = resident.reserve(resident.available().unwrap()).unwrap();
        let [first, second, third] = <[_; 3]>::try_from(blocks).unwrap();
        driver.accept(&first.0, &first.1).unwrap();
        // The third block arrives first and cannot connect yet.
        assert!(driver.retain_fast_body(&third.0, &third.1).unwrap());
        assert!(!driver.extend_from_retained().unwrap());
        assert_eq!(driver.head().unwrap().height, 1);
        driver.accept(&second.0, &second.1).unwrap();
        assert_eq!(driver.head().unwrap().height, 2);
        driver
            .reorganization_tick(|_| panic!("a direct extension removes nothing"))
            .unwrap();
        assert_eq!(driver.reorganization_last_failure(), None);
        assert_eq!(driver.head().unwrap().id, third.0.id().unwrap());
        assert_eq!(driver.reorganization_status(), "ready");
        assert!(!driver.extend_from_retained().unwrap());
        drop(driver);
        let reopened = Store::resume_selected(&directory, genesis(), limits.chain).unwrap();
        assert_eq!(reopened.engine().state().tip(), third.0.id().unwrap());
        // A restart must not repeat the work checks of the archived chain.
        let checked = || crate::eng2::proof_of_work::VERIFIED.with(std::cell::Cell::get);
        let branches = BranchStore::open(
            &directory.join("branches.redb"),
            restart_rules,
            crate::eng2::branches::Limits {
                maximum_headers: 8,
                maximum_body_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap();
        let verifier = NativeVerifier::for_genesis(reopened.engine().genesis()).unwrap();
        let mut restarted = Driver::new(reopened, verifier, limits).unwrap();
        let before = checked();
        restarted.enable_reorganization(branches).unwrap();
        assert_eq!(checked() - before, 0);
        drop(restarted);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Switch between two real branches while busy threads compete for the CPU.
    /// Set SIWORLD_ENG2_FORK_CGROUP to a limited group to measure a small share.
    #[test]
    #[ignore = "owner-local measurement with two closed native branches"]
    fn a_fork_switch_completes_while_mining_threads_compete_for_a_small_cpu_share() {
        use std::os::unix::fs::DirBuilderExt;
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        let source = PathBuf::from(
            std::env::var_os("SIWORLD_ENG2_FORK_FIXTURE").expect("directory with both branches"),
        );
        let count = |name: &str| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
        };
        let bytes = std::fs::read(source.join("genesis.bin")).unwrap();
        let genesis = || Genesis::decode(&bytes).unwrap();
        let limits = crate::eng2::resident::limits();
        let policy = crate::eng2::execution::Engine::new(genesis(), limits.chain)
            .unwrap()
            .body_policy();
        let network = genesis().config().network;
        let read = |name: &str| -> Vec<(Header, Body)> {
            let db = redb::ReadOnlyDatabase::open(source.join(name)).unwrap();
            let txn = db.begin_read().unwrap();
            let table = txn
                .open_table(TableDefinition::<u64, &[u8]>::new(
                    "eng2-canonical-blocks-v1",
                ))
                .unwrap();
            (1..)
                .map_while(|height| table.get(height).unwrap().map(|row| (height, row)))
                .map(|(height, row)| {
                    let raw = row.value();
                    (
                        Header::decode(&raw[..HEADER_BYTES], &network).unwrap(),
                        Body::decode(&raw[HEADER_BYTES..], network, height, policy).unwrap(),
                    )
                })
                .collect()
        };
        let old = read("old.redb");
        let new = read("new.redb");
        let shared = old.iter().zip(&new).take_while(|(a, b)| a.0 == b.0).count();
        let take = count("SIWORLD_ENG2_FORK_BLOCKS")
            .unwrap_or(4)
            .min(new.len());
        println!(
            "old {} new {} shared {shared} take {take}",
            old.len(),
            new.len()
        );
        assert!(shared < old.len() && take > old.len());
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("eng2-fork-share-{}", crate::local::hex(&entropy)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let owner =
            crate::identity::NativeIdentity::initialize(&directory, genesis().peer_binding())
                .unwrap();
        let store = Store::initialize_selected(&directory, genesis(), limits.chain, owner).unwrap();
        let parsed = genesis();
        let config = parsed.config();
        let rules = HeaderRules {
            network,
            genesis: parsed.id(),
            genesis_timestamp: config.genesis_timestamp,
            genesis_target: config.genesis_target,
            target_interval: config.target_interval,
            asert_half_life: config.asert_half_life(),
            pow_algorithm: config.pow_algorithm(),
            pow_iterations: config.pow_iterations,
            max_headers: 1_000,
        };
        let branches = BranchStore::create(
            &directory.join("branches.redb"),
            rules.clone(),
            crate::eng2::branches::Limits {
                maximum_headers: 1_000,
                maximum_body_bytes: 1024 * 1024 * 1024,
            },
        )
        .unwrap();
        let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();
        let mut driver = Driver::new(store, verifier, limits).unwrap();
        driver.enable_reorganization(branches).unwrap();
        let started = Instant::now();
        for (header, body) in &old {
            driver.accept(header, body).unwrap();
        }
        println!(
            "setup_ms_per_block {}",
            started.elapsed().as_millis() / old.len() as u128
        );
        if let Some(group) = std::env::var_os("SIWORLD_ENG2_FORK_CGROUP") {
            std::fs::write(
                PathBuf::from(group).join("cgroup.procs"),
                std::process::id().to_string(),
            )
            .unwrap();
        }
        let busy = Arc::new(AtomicBool::new(true));
        let miners: Vec<_> = (0..count("SIWORLD_ENG2_FORK_MINERS").unwrap_or(0))
            .map(|_| {
                let busy = busy.clone();
                std::thread::spawn(move || {
                    let mut value = 1u64;
                    while busy.load(Ordering::Relaxed) {
                        value = std::hint::black_box(value.wrapping_mul(6_364_136_223_846_793_005));
                    }
                })
            })
            .collect();
        let started = Instant::now();
        let headers: Vec<_> = new[..take]
            .iter()
            .map(|(header, _)| header.clone())
            .collect();
        driver
            .retain_competing_headers(&VerifiedHeaders::verify(rules, headers).unwrap())
            .unwrap();
        println!("headers_s {:.1}", started.elapsed().as_secs_f32());
        for (header, body) in &new[shared..take] {
            driver.retain_competing_body(header, body).unwrap();
        }
        println!("bodies_s {:.1}", started.elapsed().as_secs_f32());
        let target = new[take - 1].0.id().unwrap();
        let mut failure = None;
        while driver.head().unwrap().id != target {
            driver.reorganization_tick(|_| Ok(())).unwrap();
            let last = driver.reorganization_last_failure().map(str::to_owned);
            if last != failure {
                println!("{:.1}s failure {last:?}", started.elapsed().as_secs_f32());
                failure = last;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5400),
                "switch did not finish"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        println!("switched_s {:.1}", started.elapsed().as_secs_f32());
        busy.store(false, Ordering::Relaxed);
        for miner in miners {
            miner.join().unwrap();
        }
        assert_eq!(driver.reorganization_status(), "ready");
        drop(driver);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "owner-local qualification with an existing closed native RandomX block"]
    fn resumes_a_native_candidate_after_shared_memory_is_released() {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
        let source = PathBuf::from(
            std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE").expect("closed fixture directory"),
        );
        assert_eq!(source.canonicalize().unwrap(), source);
        let bytes = std::fs::read(source.join("genesis.bin")).unwrap();
        let genesis = || Genesis::decode(&bytes).unwrap();
        assert!(genesis().checkpoint_fork_choice());
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "eng2-shadow-resume-{}",
            crate::local::hex(&entropy)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let limits = crate::eng2::resident::limits();
        let identity = || {
            crate::identity::NativeIdentity::load(&directory, &genesis().peer_binding()).unwrap()
        };
        let owner =
            crate::identity::NativeIdentity::initialize(&directory, genesis().peer_binding())
                .unwrap();
        let mut canonical =
            Store::initialize_selected(&directory, genesis(), limits.chain, owner).unwrap();
        let (header, body) = {
            let db = redb::ReadOnlyDatabase::open(source.join("chain.redb")).unwrap();
            let txn = db.begin_read().unwrap();
            let table = txn
                .open_table(TableDefinition::<u64, &[u8]>::new(
                    "eng2-canonical-blocks-v1",
                ))
                .unwrap();
            let row = table.get(1).unwrap().unwrap();
            let raw = row.value();
            let network = genesis().config().network;
            let header = Header::decode(&raw[..HEADER_BYTES], &network).unwrap();
            let body = Body::decode(
                &raw[HEADER_BYTES..],
                network,
                1,
                canonical.engine().body_policy(),
            )
            .unwrap();
            (header, body)
        };
        let config = canonical.engine().genesis().config();
        let rules = HeaderRules {
            network: config.network,
            genesis: canonical.engine().genesis().id(),
            genesis_timestamp: config.genesis_timestamp,
            genesis_target: config.genesis_target,
            target_interval: config.target_interval,
            asert_half_life: config.asert_half_life(),
            pow_algorithm: config.pow_algorithm(),
            pow_iterations: config.pow_iterations,
            max_headers: 8,
        };
        let mut branches = BranchStore::create(
            &directory.join("branches.redb"),
            rules.clone(),
            crate::eng2::branches::Limits {
                maximum_headers: 8,
                maximum_body_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap();
        let qualified = VerifiedHeaders::verify(rules, vec![header.clone()]).unwrap();
        branches.retain_verified_headers(&qualified).unwrap();
        branches
            .retain_body(&header, &body, canonical.engine().body_policy())
            .unwrap();
        let candidate = header.id().unwrap();
        let path = branches
            .candidate_path(canonical.engine().state().tip(), candidate)
            .unwrap();
        let expected = canonical.generation_record().unwrap();
        let generation = expected.generation().successor([7; 32]).unwrap();
        let target = generation.path(&directory);
        let memory = crate::p2p::Budget::new(256 * 1024 * 1024);
        let hold = memory.reserve(250 * 1024 * 1024).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Mutex::new(Instant::now()));
        let inputs = Inputs {
            prefix: canonical
                .capture_shadow_prefix(expected.clone(), limits)
                .unwrap(),
            archive: branches.capture_shadow_branch().unwrap(),
            path,
            candidate,
            generation,
            target: target.clone(),
            genesis: bytes.clone(),
            limits,
            memory,
            verifier: Arc::new(NativeVerifier::for_genesis(canonical.engine().genesis()).unwrap()),
            cancel: cancel.clone(),
            progress: progress.clone(),
        };
        let mut first = Job::spawn(
            candidate,
            expected.clone(),
            cancel.clone(),
            progress.clone(),
            None,
            move || Replay::new(inputs)?.run(),
        )
        .unwrap();
        let ReplayOutcome::Deferred(parked) = first.thread.take().unwrap().join().unwrap().unwrap()
        else {
            panic!("resource pressure must defer before native append");
        };
        drop(first);
        assert!(parked.initialized);
        assert_eq!(parked.scratch.store().engine().state().height(), 0);
        assert_eq!(canonical.engine().state().height(), 0);
        let inode = std::fs::symlink_metadata(&target).unwrap().ino();
        drop(hold);
        let mut resumed = Job::spawn(
            candidate,
            expected.clone(),
            cancel,
            progress,
            Some(Instant::now() + PARKED_LIFETIME),
            move || (*parked).run(),
        )
        .unwrap();
        let ReplayOutcome::Ready(mut ready) =
            resumed.thread.take().unwrap().join().unwrap().unwrap()
        else {
            panic!("released memory must allow native replay");
        };
        assert_eq!(std::fs::symlink_metadata(&target).unwrap().ino(), inode);
        canonical
            .seal_shadow_prefix(&ready.prefix, ready.scratch.store_mut(), identity())
            .unwrap();
        canonical
            .publish_shadow_generation(&expected, generation, &mut ready.scratch.store)
            .unwrap();
        drop(ready);
        drop(canonical);
        let reopened = Store::resume_selected(&directory, genesis(), limits.chain).unwrap();
        assert_eq!(reopened.engine().state().tip(), candidate);
        assert_eq!(reopened.header(1).unwrap(), header);
        drop(reopened);
        drop(branches);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
