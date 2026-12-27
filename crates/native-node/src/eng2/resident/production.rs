//! One bounded native producer; proving and nonce search hold no owner lock.

use super::super::{
    body::Body,
    driver::PrepareBlockError,
    execution::CommittedBlock,
    header::Header,
    producer::{Batch, NonceCursor, ProducedBlock, SearchControl},
};
use super::*;
use crate::{pool::FillError, producer::MiningSettings};
use block_events::{TemplateTiming, micros};
use header_lane::SearchGate;
use mining_accounting::Template;

pub(super) fn search_control(
    headers: &header_lane::Hub,
    candidate_revision: u64,
    cancelled: bool,
) -> SearchControl {
    if cancelled || headers.canonical_revision() != candidate_revision {
        return SearchControl::Cancel;
    }
    match headers.search_gate() {
        SearchGate::Open | SearchGate::HeaderOnly => SearchControl::Continue,
        SearchGate::ReceivingBody => SearchControl::Pause,
        SearchGate::Blocked => SearchControl::Cancel,
    }
}

mod failure;
mod padding;
mod request;
mod staged;
pub(super) use failure::Failure;
pub(in crate::eng2) use staged::Staging;

fn below_rehearsal_ceiling(
    directory: &Path,
    shared: &Shared,
    required: bool,
) -> Result<bool, String> {
    #[cfg(feature = "eng2-rehearsal")]
    {
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "resident owner lock poisoned")?;
        let ceiling = crate::eng2::rehearsal::partition::production_ceiling(
            directory,
            owner.engine().genesis(),
        )?;
        if required && ceiling.is_none() {
            return Err("partition production budget disappeared".into());
        }
        Ok(ceiling.is_none_or(|maximum| owner.engine().state().height() < maximum))
    }
    #[cfg(not(feature = "eng2-rehearsal"))]
    {
        let _ = (directory, shared, required);
        Ok(true)
    }
}

// Every control poll runs under the same canonical owner used for admission.
// Revisions invalidate work prepared or proved under an earlier local policy.
fn isolated_permission(
    shared: &Shared,
    owner: &Driver,
    expected: Option<u64>,
) -> Result<(bool, u64), String> {
    #[cfg(all(unix, feature = "eng2-rehearsal"))]
    {
        let mut slot = shared
            .isolated_production
            .lock()
            .map_err(|_| "isolated production control lock poisoned")?;
        if let Some(control) = slot.as_mut() {
            return control.permission(
                owner.engine().state().height(),
                &owner.engine().state().tip(),
                expected,
            );
        }
    }
    let _ = (shared, owner, expected);
    Ok((true, 0))
}

// The caller supplies the current production/readiness gates before any
// expensive proving keys or preprocessing are constructed.
fn ready_prover<T>(
    slot: &mut Option<Result<T, String>>,
    ready: bool,
    initialize: impl FnOnce() -> Result<T, String>,
) -> Result<Option<&T>, Failure> {
    if !ready {
        return Ok(None);
    }
    slot.get_or_insert_with(initialize)
        .as_ref()
        .map(Some)
        .map_err(|_| Failure::ProverInit)
}

/// Only an expected shortfall after pruning may return to refill. Other
/// preparation failures indicate a bad configuration, exhausted permanent
/// reservations, or an invariant violation and must not blindly retry.
#[derive(Default)]
struct PreparationRetry {
    head: Option<Hash>,
    attempts: u8,
    required_padding: usize,
}
impl PreparationRetry {
    fn defer(&mut self, head: Hash, error: PrepareBlockError) -> bool {
        const MAX_RETRIES_PER_HEAD: u8 = 3;
        let PrepareBlockError::Padding(FillError::Insufficient { required }) = error else {
            return false;
        };
        if self.head != Some(head) {
            self.head = Some(head);
            self.attempts = 0;
        }
        if self.attempts == MAX_RETRIES_PER_HEAD {
            return false;
        }
        self.attempts += 1;
        self.required_padding = required;
        true
    }

    fn required_padding(&self, head: Hash) -> usize {
        if self.head == Some(head) {
            self.required_padding
        } else {
            0
        }
    }

    fn shortfall(&self, owner: &Driver, minimum_positions: usize) -> usize {
        self.padding_shortfall(
            owner.engine().state().tip(),
            owner.ready_positions(),
            owner.padding_count(),
            minimum_positions,
        )
    }

    #[cfg(test)]
    fn positions_sufficient(
        &self,
        head: Hash,
        ready_positions: usize,
        padding_count: usize,
        minimum_positions: usize,
    ) -> bool {
        self.padding_shortfall(head, ready_positions, padding_count, minimum_positions) == 0
    }

    fn padding_shortfall(
        &self,
        head: Hash,
        ready_positions: usize,
        padding_count: usize,
        minimum_positions: usize,
    ) -> usize {
        minimum_positions
            .saturating_sub(ready_positions)
            .max(self.required_padding(head).saturating_sub(padding_count))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchPurpose {
    Search,
    Resume,
}

struct Candidate {
    generation: u64,
    header_revision: u64,
    policy_revision: u64,
    reservations: Vec<Hash>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SearchedParent {
    id: Hash,
    generation: u64,
    header_revision: u64,
    policy_revision: u64,
}

/// How often an unfinished search moves its block time forward.
const BLOCK_TIME_REFRESH: Duration = Duration::from_secs(60);

impl Candidate {
    fn searched_parent(&self, id: Hash) -> SearchedParent {
        SearchedParent {
            id,
            generation: self.generation,
            header_revision: self.header_revision,
            policy_revision: self.policy_revision,
        }
    }

    fn revalidate(
        &self,
        owner: &Driver,
        header: &crate::eng2::header::Header,
    ) -> Result<bool, Failure> {
        let state = owner.engine().state().chain();
        let now = unix_ms().map_err(|_| Failure::PrepareClock)? / 1000;
        Ok(header.timestamp > state.median_time_past()
            && !siworld_core::pow::beyond_future_limit(header.timestamp, now)
            && owner.private_template_is_valid(&self.reservations))
    }

    fn may_search(
        &self,
        directory: &Path,
        shared: &Shared,
        round: &p2p::Cancellation,
        ceiling_required: bool,
        header: &crate::eng2::header::Header,
        purpose: SearchPurpose,
    ) -> Result<bool, Failure> {
        let mut recheck = purpose != SearchPurpose::Search;
        loop {
            let gate = shared.headers.search_gate();
            if shared.cancel.is_cancelled()
                || round.is_cancelled()
                || shared.headers.canonical_revision() != self.header_revision
                || gate == SearchGate::Blocked
                || !below_rehearsal_ceiling(directory, shared, ceiling_required)
                    .map_err(|_| Failure::RehearsalControl)?
            {
                return Ok(false);
            }

            let eligible = matches!(gate, SearchGate::Open | SearchGate::HeaderOnly);
            {
                let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
                let head = owner.head().map_err(|_| Failure::WorkHead)?;
                if !owner.activities_allowed()
                    || shared.check_mining_policy(head.height).is_some()
                    || owner.template_generation() != self.generation
                    || head.id != header.parent
                    || !shared
                        .network
                        .mining_ready_at((head.height, head.id))
                        .map_err(|_| Failure::Readiness)?
                    || shared
                        .checkpoint_blocks_chain(&owner)
                        .map_err(|_| Failure::Readiness)?
                    || !isolated_permission(shared, &owner, Some(self.policy_revision))
                        .map_err(|_| Failure::ProductionControl)?
                        .0
                    || recheck && eligible && !self.revalidate(&owner, header)?
                {
                    return Ok(false);
                }
            }

            if eligible {
                if recheck {
                    shared.phase("mining").map_err(|_| Failure::StatusUpdate)?;
                }
                return Ok(true);
            }

            // Keep exactly one private candidate while the same-head body
            // transfer is pending. No replacement proof is prepared while paused.
            recheck = true;
            shared
                .phase("awaiting_validated_parent_state")
                .map_err(|_| Failure::StatusUpdate)?;
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

enum Solution<T> {
    Committed(T),
    Discarded(&'static str),
    CommitUnresolved,
}

fn observe_solution<T>(
    events: &block_events::Recorder,
    production: &Mutex<ProductionStatus>,
    header: &Header,
    template: Template,
    resolve: impl FnOnce() -> Result<Solution<T>, Failure>,
) -> Result<Solution<T>, Failure> {
    events.produced(header, template.id);
    let result = (|| {
        production
            .lock()
            .map_err(|_| Failure::StatusUpdate)?
            .mining_accounting
            .produced += 1;
        resolve()
    })();
    let discarded = match &result {
        Ok(Solution::Committed(_)) => {
            // The durable append is already complete. A subsequent status or
            // reward receipt error cannot turn this solution into a discard.
            let id = header.id().map_err(|_| Failure::CommitBlock)?;
            let mut status = production.lock().map_err(|_| Failure::StatusUpdate)?;
            status.blocks += 1;
            status.mining_accounting.record_commit(header.height, id);
            #[cfg(all(target_os = "linux", feature = "linux-miner"))]
            {
                status.last_mined = Some((header.height, unix_ms().ok()));
            }
            None
        }
        Ok(Solution::Discarded(reason)) => Some(*reason),
        Ok(Solution::CommitUnresolved) => {
            events.solution_unresolved(header, template.id, "canonical_commit_unresolved");
            if let Ok(mut status) = production.lock() {
                status.mining_accounting.unresolved += 1;
            }
            None
        }
        Err(failure) => Some(failure.code()),
    };
    if let Some(reason) = discarded {
        events.solution_discarded(header, template.id, reason);
        if let Ok(mut status) = production.lock() {
            status.mining_accounting.discarded += 1;
        }
    }
    result
}

fn resolve_verified_solution<T>(
    header: &Header,
    verification: &mut staged::SettlementVerification,
    current: impl FnMut() -> Result<bool, Failure>,
    commit: impl FnOnce(&staged::VerifiedTemplate) -> Result<Solution<T>, Failure>,
) -> Result<Solution<T>, Failure> {
    match verification.authorize(header, current)? {
        Ok(verified) => commit(&verified),
        Err(reason) => Ok(Solution::Discarded(reason)),
    }
}

impl Candidate {
    fn invalid_binding(
        &self,
        header: &Header,
        head: Hash,
        generation: u64,
        header_revision: u64,
    ) -> Option<&'static str> {
        if head != header.parent {
            Some("stale_parent")
        } else if generation != self.generation {
            Some("stale_template_generation")
        } else if header_revision != self.header_revision {
            Some("stale_canonical_revision")
        } else {
            None
        }
    }

    fn commit_solution(
        &self,
        directory: &Path,
        shared: &Shared,
        ceiling_required: bool,
        header: &Header,
        body: Body,
        verified: &staged::VerifiedTemplate,
    ) -> Result<Solution<CommittedBlock>, Failure> {
        if !verified.matches(header) {
            return Ok(Solution::Discarded("settlement_template_binding_changed"));
        }
        let body = Arc::new(body);
        loop {
            if shared.cancel.is_cancelled() {
                return Ok(Solution::Discarded("shutdown"));
            }
            let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            let head = owner.head().map_err(|_| Failure::CommitHead)?;
            if let Some(reason) = self.invalid_binding(
                header,
                head.id,
                owner.template_generation(),
                shared.headers.canonical_revision(),
            ) {
                return Ok(Solution::Discarded(reason));
            }
            if !owner.activities_allowed() {
                return Ok(Solution::Discarded("canonical_activities_paused"));
            }
            if shared
                .checkpoint_blocks_chain(&owner)
                .map_err(|_| Failure::Readiness)?
            {
                return Ok(Solution::Discarded("checkpoint_current_quorum_conflict"));
            }
            if !isolated_permission(shared, &owner, Some(self.policy_revision))
                .map_err(|_| Failure::ProductionControl)?
                .0
            {
                return Ok(Solution::Discarded("isolated_production_policy_changed"));
            }
            #[cfg(feature = "eng2-rehearsal")]
            {
                let ceiling = crate::eng2::rehearsal::partition::production_ceiling(
                    directory,
                    owner.engine().genesis(),
                )
                .map_err(|_| Failure::RehearsalControl)?;
                if ceiling_required && ceiling.is_none() {
                    return Err(Failure::RehearsalControl);
                }
                if ceiling.is_some_and(|maximum| head.height >= maximum) {
                    return Ok(Solution::Discarded("rehearsal_production_paused"));
                }
            }
            #[cfg(not(feature = "eng2-rehearsal"))]
            let _ = (directory, ceiling_required);
            if !self.revalidate(&owner, header)? {
                return Ok(Solution::Discarded("template_no_longer_valid"));
            }
            match shared.headers.search_gate() {
                SearchGate::Open | SearchGate::HeaderOnly => {}
                SearchGate::ReceivingBody => {
                    // Keep the winner private while an authenticated competing
                    // body is being fetched. A header alone cannot block it.
                    drop(owner);
                    shared
                        .phase("awaiting_validated_parent_state")
                        .map_err(|_| Failure::StatusUpdate)?;
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                SearchGate::Blocked => return Ok(Solution::Discarded("header_gate_closed")),
            }
            if !shared
                .network
                .mining_ready_at((head.height, head.id))
                .map_err(|_| Failure::Readiness)?
            {
                // A transient peer readiness gap does not invalidate a
                // solution bound to the current canonical parent.
                drop(owner);
                shared
                    .phase("networking")
                    .map_err(|_| Failure::StatusUpdate)?;
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            if shared.cancel.is_cancelled() {
                return Ok(Solution::Discarded("shutdown"));
            }
            if let Some(hold) = shared.check_mining_policy(head.height) {
                return Ok(Solution::Discarded(hold.code()));
            }
            // Mark the reservation before any publication attempt; an
            // ambiguous failure must not release this candidate.
            owner.mark_template_published();
            shared
                .headers
                .produced(header.clone(), body.clone())
                .map_err(|_| Failure::HeaderPublish)?;
            #[cfg(all(test, unix, feature = "eng2-rehearsal"))]
            if let Some(binding) = &mut owner.stage_trace {
                binding.produced = true;
            }
            return match owner.accept(header, &body) {
                Ok(committed) => {
                    shared.observe_mining_head(&owner);
                    Ok(Solution::Committed(committed))
                }
                Err(_) if owner.head().is_ok_and(|current| current.id == head.id) => {
                    // The same exportable canonical head rules out a durable
                    // append. A separate diagnostic failure must not erase it.
                    let _ = shared.headers.rejected(header);
                    Ok(Solution::Discarded("commit_rejected"))
                }
                Err(_) => {
                    // The store may have crossed the durable boundary before
                    // failing. Reopen is required to determine the outcome.
                    let _ = shared.headers.rejected(header);
                    Ok(Solution::CommitUnresolved)
                }
            };
        }
    }
}

fn publish_template_timing(
    shared: &Shared,
    header: &crate::eng2::header::Header,
    timing: TemplateTiming,
) -> Result<(), Failure> {
    shared
        .production
        .lock()
        .map_err(|_| Failure::StatusUpdate)?
        .template_timing = Some((header.parent, header.height, timing));
    Ok(())
}

#[cfg(unix)]
fn operations_requested(
    headers: &header_lane::Hub,
    mailbox: Option<&operations::Mailbox>,
    has_submission: bool,
) -> bool {
    !has_submission
        && !headers.waiting()
        && mailbox.is_some_and(operations::Mailbox::refresh_requested)
}

#[cfg(unix)]
fn discard_template_for_refresh(shared: &Shared) -> Result<bool, Failure> {
    let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
    // The gate can close while checking the mailbox or waiting for the owner.
    // Keep the existing reservations and cursor until replacement is allowed.
    shared
        .headers
        .with_open_search_gate(|| owner.discard_unpublished_template())
        .map_err(|_| Failure::Readiness)
}

struct ProofWorkspace {
    prover: NativeProver,
    // Cold refill and foreground template work retain their original serialization.
    foreground: Mutex<()>,
    // Share old nonce work with optional refill. The successor prover takes
    // exclusive ownership after both have left their CPU work.
    prior_work: std::sync::RwLock<()>,
}

enum TemplatePreparation {
    Fresh(
        super::super::producer::PreparedBlock,
        Option<std::num::NonZeroUsize>,
    ),
    Staged(staged::Published),
}

/// Waits for shared memory instead of failing the production service.
fn wait_for_budget(
    budget: &p2p::Budget,
    bytes: usize,
    interval: Duration,
    cancelled: impl Fn() -> bool,
) -> Result<Option<p2p::Reservation>, Failure> {
    loop {
        if cancelled() {
            return Ok(None);
        }
        match budget.reserve(bytes) {
            Ok(charge) => return Ok(Some(charge)),
            Err(p2p::Error::ResourceExhausted) => std::thread::sleep(interval),
            Err(_) => return Err(Failure::Budget),
        }
    }
}

fn continuous(
    directory: &Path,
    settings: &MiningSettings,
    shared: &Shared,
    workers: &Arc<rayon::ThreadPool>,
    search_workers: &rayon::ThreadPool,
    round: &p2p::Cancellation,
) -> Result<(), Failure> {
    debug_assert!(workers.current_thread_index().is_none());
    // Downloads share this budget. A busy moment delays mining, never ends it.
    let Some(_charge) = wait_for_budget(
        &shared.budget,
        256 * 1024 * 1024,
        Duration::from_millis(250),
        || shared.cancel.is_cancelled() || round.is_cancelled(),
    )?
    else {
        return Ok(());
    };
    let proof_genesis = {
        let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
        let encoded = owner
            .engine()
            .genesis()
            .encode()
            .map_err(|_| Failure::ProverInit)?;
        crate::eng2::genesis::Genesis::decode(&encoded).map_err(|_| Failure::ProverInit)?
    };
    #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "linux-miner")))]
    let mode = shared
        .production
        .lock()
        .map_err(|_| Failure::WorkProgress)?
        .randomx_mode
        .unwrap_or(super::super::producer::mac_mining::Mode::Fast);
    #[cfg(unix)]
    let refresh_mailbox = shared.operations.as_ref();
    let minimum_positions = proof_genesis.slot_rule().minimum();
    let mut prover = None;
    let mut padding = padding::Pipeline::default();
    let mut stock = padding::StockRefill::new(
        minimum_positions,
        search_workers.current_num_threads(),
        workers.current_num_threads(),
    );
    let mut preparation_retry = PreparationRetry::default();
    let mut cursor = NonceCursor::new(search_workers);
    let mut peer_ready = None;
    let mut last_searched: Option<SearchedParent> = None;
    #[cfg(feature = "eng2-rehearsal")]
    let ceiling_required = {
        let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
        crate::eng2::rehearsal::partition::production_ceiling(directory, owner.engine().genesis())
            .map_err(|_| Failure::RehearsalControl)?
            .is_some()
    };
    #[cfg(not(feature = "eng2-rehearsal"))]
    let ceiling_required = false;
    let cancelled = || shared.cancel.is_cancelled() || round.is_cancelled();
    'template: while !cancelled() {
        let below_ceiling = below_rehearsal_ceiling(directory, shared, ceiling_required)
            .map_err(|_| Failure::RehearsalControl)?;
        let (isolated_ready, policy_revision) = {
            let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            // Every worker borrowing the preceding candidate has returned.
            // Published candidates have already transferred their reservations.
            owner.discard_unpublished_template();
            isolated_permission(shared, &owner, None).map_err(|_| Failure::ProductionControl)?
        };
        let peers_ready = {
            let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            let head = owner.head().map_err(|_| Failure::PrepareHead)?;
            let production_allowed =
                owner.activities_allowed() && shared.check_mining_policy(head.height).is_none();
            let ready = production_allowed
                && !shared
                    .checkpoint_blocks_chain(&owner)
                    .map_err(|_| Failure::Readiness)?
                && shared
                    .network
                    .mining_ready_at((head.height, head.id))
                    .map_err(|_| Failure::Readiness)?;
            if peer_ready.is_none_or(|(parent, _)| parent != head.id) {
                peer_ready = ready.then(|| (head.id, Instant::now()));
            }
            ready && !shared.headers.waiting()
        };
        let ready = below_ceiling && isolated_ready && peers_ready;
        let prover = match ready_prover(&mut prover, ready, || {
            workers.install(|| {
                NativeProver::for_genesis(&proof_genesis).map(|prover| {
                    Arc::new(ProofWorkspace {
                        prover,
                        foreground: Mutex::new(()),
                        prior_work: std::sync::RwLock::new(()),
                    })
                })
            })
        })? {
            Some(prover) => prover,
            None => {
                shared
                    .phase(if shared.mining_hold().is_some() {
                        "update_paused"
                    } else if shared.headers.error().is_some() {
                        "header_relay_unavailable"
                    } else if shared.headers.waiting() {
                        "awaiting_validated_parent_state"
                    } else if below_ceiling && isolated_ready {
                        "networking"
                    } else {
                        "rehearsal_paused"
                    })
                    .map_err(|_| Failure::StatusUpdate)?;
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        shared
            .phase("refilling")
            .map_err(|_| Failure::StatusUpdate)?;
        let may_overlap = |owner: &Driver, shortfall| {
            padding::template_overlap_allowed(
                last_searched.map(|parent| parent.id),
                owner.engine().state().tip(),
                shortfall,
            )
        };
        let overlap_eligible = {
            let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            may_overlap(
                &owner,
                preparation_retry.shortfall(&owner, minimum_positions),
            )
        };
        let overlap = overlap_eligible
            .then(|| padding::overlap_width(workers.current_num_threads()))
            .flatten();
        padding.maintain(
            shared,
            round,
            prover,
            workers,
            policy_revision,
            padding::RefillStage {
                retry: &preparation_retry,
                last_searched_parent: last_searched.map(|parent| parent.id),
                defer_to_template: overlap.is_some(),
            },
        )?;
        let overlap = overlap.filter(|_| padding.idle());
        let can_prepare = |owner: &Driver| {
            let shortfall = preparation_retry.shortfall(owner, minimum_positions);
            shortfall == 0 || (overlap.is_some() && may_overlap(owner, shortfall))
        };
        {
            let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            if cancelled()
                || !owner.activities_allowed()
                || !can_prepare(&owner)
                || !isolated_permission(shared, &owner, Some(policy_revision))
                    .map_err(|_| Failure::ProductionControl)?
                    .0
            {
                drop(owner);
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        }
        if !shared.mining_ready().map_err(|_| Failure::Readiness)? {
            continue;
        }
        shared
            .phase("preparing")
            .map_err(|_| Failure::StatusUpdate)?;
        let preparing_started = Instant::now();
        let (
            generation,
            prepared,
            selection,
            pending_revision,
            mut submission,
            ready_at,
            accepted_at,
            assembly,
        ) = {
            let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            if cancelled()
                || !owner.activities_allowed()
                || !can_prepare(&owner)
                || !isolated_permission(shared, &owner, Some(policy_revision))
                    .map_err(|_| Failure::ProductionControl)?
                    .0
            {
                continue;
            }
            let timestamp = (unix_ms().map_err(|_| Failure::PrepareClock)? / 1000).max(
                owner
                    .engine()
                    .state()
                    .chain()
                    .median_time_past()
                    .checked_add(1)
                    .ok_or(Failure::PrepareClock)?,
            );
            let head = owner.head().map_err(|_| Failure::PrepareHead)?;
            if shared.check_mining_policy(head.height).is_some()
                || shared.headers.waiting()
                || !shared
                    .network
                    .mining_ready_at((head.height, head.id))
                    .map_err(|_| Failure::Readiness)?
                || shared
                    .checkpoint_blocks_chain(&owner)
                    .map_err(|_| Failure::Readiness)?
            {
                continue;
            }
            if peer_ready.is_none_or(|(parent, _)| parent != head.id) {
                peer_ready = Some((head.id, Instant::now()));
            }
            let ready_at = peer_ready.map(|(_, at)| at);
            let mut submission = request::Request::take(shared, &head);
            if !submission.is_some()
                && let Some(draft) = shared.staged_mining.take(
                    shared,
                    owner.template_generation(),
                    head.id,
                    policy_revision,
                )
            {
                preparation_retry = PreparationRetry::default();
                let selection = draft.selection().to_vec();
                let assembly = draft.assembly();
                (
                    owner.template_generation(),
                    TemplatePreparation::Staged(draft),
                    selection,
                    owner.template_pending_revision(),
                    submission,
                    ready_at,
                    shared.block_events.accepted_at(head.id),
                    assembly,
                )
            } else {
                let assembly_started = Instant::now();
                let (operations, issuances) = submission.inputs().unwrap_or_default();
                let overlap = overlap.filter(|_| {
                    may_overlap(
                        &owner,
                        preparation_retry.shortfall(&owner, minimum_positions),
                    )
                });
                let prepared = match overlap {
                    Some(_) => owner.prepare_overlapping_template(
                        minimum_positions,
                        timestamp,
                        settings,
                        operations,
                        issuances,
                    ),
                    None => owner.prepare_private_template(
                        minimum_positions,
                        timestamp,
                        settings,
                        operations,
                        issuances,
                    ),
                };
                let (prepared, selection) = match prepared {
                    Ok(prepared) => {
                        preparation_retry = PreparationRetry::default();
                        prepared
                    }
                    Err(error) if preparation_retry.defer(head.id, error) => {
                        submission.fail("preparation_deferred_padding");
                        drop(owner);
                        shared
                            .production
                            .lock()
                            .map_err(|_| Failure::StatusUpdate)?
                            .prepared_deferred(error);
                        shared
                            .phase("waiting_for_padding")
                            .map_err(|_| Failure::StatusUpdate)?;
                        // Do not wait or generate proofs while holding the owner.
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    Err(error) => {
                        shared
                            .production
                            .lock()
                            .map_err(|_| Failure::StatusUpdate)?
                            .last_preparation_failure = Some(error);
                        if matches!(error, PrepareBlockError::Candidate(_)) && submission.is_some()
                        {
                            submission.fail(error.code());
                            continue;
                        }
                        if submission.is_some() {
                            submission.fail(error.code());
                        }
                        return Err(Failure::PrepareBlock(error));
                    }
                };
                let assembly_finished = Instant::now();
                (
                    owner.template_generation(),
                    TemplatePreparation::Fresh(prepared, overlap),
                    selection,
                    owner.template_pending_revision(),
                    submission,
                    ready_at,
                    shared.block_events.accepted_at(head.id),
                    (assembly_started, assembly_finished),
                )
            }
        };
        let (assembly_started, assembly_finished) = assembly;
        {
            let owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            if cancelled()
                || !owner.activities_allowed()
                || owner.template_generation() != generation
                || !isolated_permission(shared, &owner, Some(policy_revision))
                    .map_err(|_| Failure::ProductionControl)?
                    .0
            {
                if submission.is_some() {
                    submission.fail("isolated_production_policy_changed");
                }
                continue;
            }
        }
        let wait_started = Instant::now();
        let (proof_result, proof_started, proof_finished, mut staged_draft, check_selection) =
            match prepared {
                TemplatePreparation::Staged(draft) => {
                    let Some(proved) = draft.prove(|| {
                        #[cfg(unix)]
                        if operations_requested(
                            &shared.headers,
                            refresh_mailbox,
                            submission.is_some(),
                        ) {
                            return false;
                        }
                        !cancelled()
                            && draft.revision() == shared.headers.canonical_revision()
                            && shared.headers.search_gate() != SearchGate::Blocked
                            && shared.owner.try_lock().map_or_else(
                                |error| matches!(error, std::sync::TryLockError::WouldBlock),
                                |mut owner| {
                                    owner.activities_allowed()
                                        && owner.template_generation() == generation
                                        && isolated_permission(
                                            shared,
                                            &owner,
                                            Some(policy_revision),
                                        )
                                        .is_ok_and(|(allowed, _)| allowed)
                                        && (owner.template_pending_revision() == pending_revision
                                            || owner.template_selection_matches(
                                                minimum_positions,
                                                &selection,
                                            ))
                                },
                            )
                    }) else {
                        continue 'template;
                    };
                    (
                        Ok(proved.block),
                        proved.started,
                        proved.finished,
                        Some(draft),
                        true,
                    )
                }
                TemplatePreparation::Fresh(prepared, overlap) => {
                    // One prover workspace is shared with background refill. Waiting
                    // here never retains the canonical owner or a chain-state borrow.
                    let foreground = prover.foreground.lock().map_err(|_| Failure::ProverInit)?;
                    #[cfg(unix)]
                    let foreground = if operations_requested(
                        &shared.headers,
                        refresh_mailbox,
                        submission.is_some(),
                    ) {
                        drop(foreground);
                        if discard_template_for_refresh(shared)? {
                            continue 'template;
                        }
                        prover.foreground.lock().map_err(|_| Failure::ProverInit)?
                    } else {
                        foreground
                    };
                    let _prior = prover.prior_work.write().map_err(|_| Failure::ProverInit)?;
                    let proof_started = Instant::now();
                    let result = workers.install(|| match overlap {
                        Some(width) => prepared.prove_overlapping(&prover.prover, workers, width),
                        None => prepared.prove(&prover.prover),
                    });
                    drop(foreground);
                    (
                        result,
                        proof_started,
                        Instant::now(),
                        None,
                        overlap.is_some(),
                    )
                }
            };
        let proved = match proof_result {
            Ok(proved) => proved,
            Err(_) => {
                if submission.is_some() {
                    submission.fail("proving_rejected");
                    continue;
                }
                return Err(Failure::ProveBlock);
            }
        };
        if cancelled() {
            break;
        }
        #[cfg(unix)]
        if operations_requested(&shared.headers, refresh_mailbox, submission.is_some())
            && discard_template_for_refresh(shared)?
        {
            continue 'template;
        }
        let (mut work, candidate, settlement_check, prepare_work_started, prepare_work_finished) = loop {
            let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            let head = owner.head().map_err(|_| Failure::WorkHead)?;
            let gate = shared.headers.search_gate();
            if cancelled()
                || gate == SearchGate::Blocked
                || !owner.activities_allowed()
                || !isolated_permission(shared, &owner, Some(policy_revision))
                    .map_err(|_| Failure::ProductionControl)?
                    .0
                || owner.template_generation() != generation
                || head.id != proved.parent()
                || !shared
                    .network
                    .mining_ready_at((head.height, head.id))
                    .map_err(|_| Failure::Readiness)?
                || shared
                    .checkpoint_blocks_chain(&owner)
                    .map_err(|_| Failure::Readiness)?
            {
                if submission.is_some() {
                    submission.fail("stale_parent");
                }
                continue 'template;
            }
            if gate == SearchGate::ReceivingBody {
                // A transfer can start while the proof is in flight. Keep the
                // result private and defer prepare_work until the wait clears.
                drop(owner);
                shared
                    .phase("awaiting_validated_parent_state")
                    .map_err(|_| Failure::StatusUpdate)?;
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            if check_selection && !owner.template_selection_matches(minimum_positions, &selection) {
                submission.fail("pending_selection_changed");
                continue 'template;
            }
            let prepare_work_started = Instant::now();
            let work = if let Some(draft) = staged_draft.take() {
                if !draft.reserve(
                    shared,
                    &mut owner,
                    head.id,
                    policy_revision,
                    minimum_positions,
                ) {
                    continue 'template;
                }
                let driver = &mut *owner;
                let Some((work, check)) = workers.install(|| driver.prepare_staged_work(proved))
                else {
                    continue 'template;
                };
                Ok((work, Some((check, owner.native_verifier()))))
            } else {
                let driver = &mut *owner;
                workers
                    .install(|| driver.prepare_work(proved))
                    .map(|work| (work, None))
            };
            let prepare_work_finished = Instant::now();
            match work {
                Ok((work, settlement_check)) => {
                    break (
                        work,
                        Candidate {
                            generation,
                            header_revision: shared.headers.canonical_revision(),
                            policy_revision,
                            reservations: owner.private_template_reservations().to_vec(),
                        },
                        settlement_check,
                        prepare_work_started,
                        prepare_work_finished,
                    );
                }
                Err(_) => {
                    if submission.is_some() {
                        submission.fail("engine_rejected");
                        continue 'template;
                    }
                    return Err(Failure::WorkPrepare);
                }
            }
        };
        let mut first_hash = {
            let timing = TemplateTiming {
                accepted_to_peer_ready_us: ready_at
                    .and_then(|ready| ready.checked_duration_since(accepted_at?).map(micros)),
                peer_ready_to_assembly_us: ready_at
                    .and_then(|ready| assembly_started.checked_duration_since(ready).map(micros)),
                assembly_us: micros(assembly_finished.duration_since(assembly_started)),
                assembly_to_prover_wait_us: micros(wait_started.duration_since(assembly_finished)),
                prover_wait_us: micros(proof_started.saturating_duration_since(wait_started)),
                proving_us: micros(proof_finished.duration_since(proof_started)),
                proof_to_prepare_work_us: micros(
                    prepare_work_started.duration_since(proof_finished),
                ),
                prepare_work_us: micros(prepare_work_finished.duration_since(prepare_work_started)),
                prepare_work_to_first_hash_us: None,
            };
            publish_template_timing(shared, work.header(), timing)?;
            Some((work.header().clone(), timing))
        };
        let template = Template::new(work.header()).map_err(|_| Failure::WorkPrepare)?;
        #[cfg(feature = "eng2-rehearsal")]
        let (observation, observed) = std::sync::mpsc::sync_channel(1);
        let mut verification = if let Some((check, verifier)) = settlement_check {
            shared
                .staged_mining
                .settlement_check(template.id, move |permit| {
                    #[cfg(feature = "eng2-rehearsal")]
                    let began = Instant::now();
                    let accepted = check
                        .verify(
                            &verifier,
                            #[cfg(siworld_native_node)]
                            permit,
                        )
                        .is_ok();
                    #[cfg(not(siworld_native_node))]
                    let _ = permit;
                    #[cfg(feature = "eng2-rehearsal")]
                    let _ = observation.try_send((began, Instant::now(), accepted));
                    accepted
                })
        } else {
            staged::SettlementVerification::ready(template.id)
        };
        shared.block_events.template_ready(
            work.header(),
            template.id,
            preparing_started.elapsed(),
            first_hash.as_ref().map(|(_, timing)| *timing),
        );
        shared.phase("mining").map_err(|_| Failure::StatusUpdate)?;
        cursor.reset();
        let mut recheck = false;
        let mut check_refresh_at = Instant::now();
        let mut advance_time_at = Instant::now() + BLOCK_TIME_REFRESH;
        let mut checked_pending = pending_revision;
        loop {
            let settlement_rejected = verification.rejected();
            #[cfg(feature = "eng2-rehearsal")]
            if let Ok((began, finished, accepted)) = observed.try_recv() {
                shared
                    .block_events
                    .settlement_self_check(work.header(), began, finished, accepted);
            }
            if settlement_rejected {
                submission.fail("template_settlement_self_check_failed");
                break;
            }
            if !candidate.may_search(
                directory,
                shared,
                round,
                ceiling_required,
                work.header(),
                if recheck {
                    SearchPurpose::Resume
                } else {
                    SearchPurpose::Search
                },
            )? {
                if submission.is_some() {
                    submission.fail("stale_parent");
                }
                break;
            }
            recheck = false;
            verification.try_start().map_err(|_| Failure::WorkPrepare)?;
            // Refresh only between search batches. Once a batch returns a
            // winner, the existing publication path owns its disposition.
            if Instant::now() >= check_refresh_at {
                check_refresh_at = Instant::now() + Duration::from_millis(250);
                #[cfg(unix)]
                if operations_requested(&shared.headers, refresh_mailbox, submission.is_some())
                    && discard_template_for_refresh(shared)?
                {
                    break;
                }
                if !submission.is_some()
                    && shared.headers.search_gate() == SearchGate::Open
                    && let Ok(mut owner) = shared.owner.try_lock()
                    && checked_pending != owner.template_pending_revision()
                {
                    if owner.template_selection_matches(minimum_positions, &selection) {
                        checked_pending = owner.template_pending_revision();
                    } else if shared
                        .headers
                        .with_open_search_gate(|| owner.discard_unpublished_template())
                        .map_err(|_| Failure::Readiness)?
                    {
                        break;
                    }
                }
            }
            // The next block's target follows the time in this header. Keep it
            // close to when the block is found, not to when the search began.
            if Instant::now() >= advance_time_at {
                advance_time_at = Instant::now() + BLOCK_TIME_REFRESH;
                let before = work.header().clone();
                let now = unix_ms().map_err(|_| Failure::PrepareClock)? / 1000;
                if work.advance_time(now).map_err(|_| Failure::WorkPrepare)?
                    && !verification.follow_time(&before, work.header())
                {
                    submission.fail("stale_parent");
                    break;
                }
            }
            let searched_parent = candidate.searched_parent(work.header().parent);
            // Optional stock work can resume only after an actual search on this revision.
            if last_searched == Some(searched_parent) {
                stock.maintain(shared, round, prover, &candidate)?;
            }
            let prior = match prover.prior_work.try_read() {
                Ok(prior) => prior,
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return Err(Failure::ProverInit),
            };
            let rejected = verification.rejection_probe();
            let (searched, attempts, interval) = work
                .search_parallel(
                    search_workers,
                    #[cfg(any(
                        target_os = "macos",
                        all(target_os = "linux", feature = "linux-miner")
                    ))]
                    mode,
                    &mut cursor,
                    || {
                        search_control(
                            &shared.headers,
                            candidate.header_revision,
                            cancelled() || rejected() || shared.mining_hold().is_some(),
                        )
                    },
                )
                .map_err(|_| Failure::WorkSearch)?;
            drop(prior);
            if attempts != 0 && last_searched != Some(searched_parent) && verification.confirmed() {
                last_searched = Some(searched_parent);
                shared.staged_mining.arm(
                    shared,
                    searched_parent.id,
                    &candidate,
                    settings,
                    round,
                    prover,
                    workers,
                );
            }
            let mut record_progress = || -> Result<(), Failure> {
                if attempts != 0 {
                    let elapsed =
                        interval.map_or(Duration::ZERO, |(start, end)| end.duration_since(start));
                    let mut status = shared
                        .production
                        .lock()
                        .map_err(|_| Failure::WorkProgress)?;
                    status
                        .record_pow(Instant::now(), elapsed, attempts)
                        .map_err(|_| Failure::WorkProgress)?;
                    status.mining_accounting.record_batch(template, attempts);
                }
                if let Some((at, _)) = interval
                    && let Some((header, mut timing)) = first_hash.take()
                {
                    timing.prepare_work_to_first_hash_us =
                        at.checked_duration_since(prepare_work_finished).map(micros);
                    publish_template_timing(shared, &header, timing)?;
                    shared
                        .block_events
                        .template_first_hash(&header, template.id, at, timing);
                }
                Ok(())
            };
            if !matches!(searched, Batch::Found(_)) {
                record_progress()?;
            }
            match searched {
                Batch::Pending(next) => work = next,
                Batch::Paused(next) => {
                    work = next;
                    recheck = true;
                }
                Batch::Warming(next) => {
                    work = next;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Batch::Cancelled => {
                    submission.fail(if verification.rejected() {
                        "template_settlement_self_check_failed"
                    } else if cancelled() {
                        "production_interrupted"
                    } else {
                        "stale_parent"
                    });
                    break;
                }
                Batch::Exhausted => return Err(Failure::WorkSearch),
                Batch::Found(ProducedBlock {
                    header,
                    body,
                    reward_secret,
                }) => {
                    let resolution = observe_solution(
                        &shared.block_events,
                        &shared.production,
                        &header,
                        template,
                        || {
                            record_progress()?;
                            resolve_verified_solution(
                                &header,
                                &mut verification,
                                || {
                                    if cancelled()
                                        || shared.headers.canonical_revision()
                                            != candidate.header_revision
                                    {
                                        return Ok(false);
                                    }
                                    let owner =
                                        shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
                                    Ok(owner.engine().state().tip() == header.parent
                                        && owner.template_generation() == candidate.generation
                                        && owner.activities_allowed()
                                        && isolated_permission(
                                            shared,
                                            &owner,
                                            Some(candidate.policy_revision),
                                        )
                                        .map_err(|_| Failure::ProductionControl)?
                                        .0)
                                },
                                |verified| {
                                    shared
                                        .phase("committing")
                                        .map_err(|_| Failure::StatusUpdate)?;
                                    workers.install(|| {
                                        candidate.commit_solution(
                                            directory,
                                            shared,
                                            ceiling_required,
                                            &header,
                                            body,
                                            verified,
                                        )
                                    })
                                },
                            )
                        },
                    )?;
                    #[cfg(feature = "eng2-rehearsal")]
                    if let Ok((began, finished, accepted)) = observed.try_recv() {
                        shared
                            .block_events
                            .settlement_self_check(&header, began, finished, accepted);
                    }
                    match resolution {
                        Solution::Discarded(reason) => {
                            let requested = submission.is_some();
                            submission.fail(match reason {
                                "stale_template_generation"
                                | "stale_canonical_revision"
                                | "template_no_longer_valid" => "stale_parent",
                                "shutdown" => "production_interrupted",
                                other => other,
                            });
                            if reason == "commit_rejected" && !requested {
                                return Err(Failure::CommitBlock);
                            }
                        }
                        Solution::CommitUnresolved => {
                            submission.fail("canonical_commit_unresolved");
                            return Err(Failure::CommitBlock);
                        }
                        Solution::Committed(committed) => {
                            if submission.is_some() {
                                let owner =
                                    shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
                                submission.committed(&committed, owner.store());
                            }
                            crate::local::save_reward(directory, &committed.id(), &reward_secret)
                                .map_err(|_| Failure::RewardWrite)?;
                        }
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}
pub(super) fn run(
    directory: &Path,
    settings: MiningSettings,
    search_threads: usize,
    shared: Arc<Shared>,
) -> Result<(), String> {
    let observer_stop = p2p::Cancellation::default();
    std::thread::scope(|scope| {
        // The watchdog cannot borrow the canonical owner or depend on the
        // status writer, so a stalled producer cannot silence its alarm.
        let _observer = std::thread::Builder::new()
            .name("eng2-pow-watchdog".into())
            .spawn_scoped(scope, || watch_rounds(&shared, &observer_stop))
            .map_err(|_| "resident PoW watchdog creation failed")?;
        let _stop = CancelOnDrop(observer_stop.clone());
        supervise(directory, settings, search_threads, &shared).map_err(|failure| {
            if let Ok(mut status) = shared.production.lock() {
                status.fail(failure);
            }
            // Validation and networking do not depend on recoverable mining.
            while !shared.cancel.is_cancelled() {
                std::thread::sleep(Duration::from_millis(100));
            }
            "native_production_failed".into()
        })
    })
}

fn watch_rounds(shared: &Shared, stop: &p2p::Cancellation) {
    while !shared.cancel.is_cancelled() && !stop.is_cancelled() {
        let (new_alarm, stage, code) = match shared.production.lock() {
            Ok(mut status) => {
                let expected = status.pow_expected
                    && status.phase != "rehearsal_paused"
                    && shared.mining_hold().is_none();
                let last_pow = status.last_pow;
                (
                    status.pow_watchdog.poll(Instant::now(), expected, last_pow),
                    status.phase,
                    status.failure.map(Failure::code),
                )
            }
            Err(_) => return,
        };
        if new_alarm {
            // Unlike the status projection this is emitted even if the main
            // owner is stalled. Only stable operational codes are logged.
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr().lock(),
                "mining_pow_counter_stalled phase={stage} failure={}",
                code.unwrap_or("none")
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn supervise(
    directory: &Path,
    settings: MiningSettings,
    search_threads: usize,
    shared: &Shared,
) -> Result<(), Failure> {
    let workers = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .thread_name(|i| format!("eng2-prover-{i}"))
            .build()
            .map_err(|_| Failure::WorkerPool)?,
    );
    let search_workers = rayon::ThreadPoolBuilder::new()
        .num_threads(search_threads)
        .stack_size(256 * 1024)
        .thread_name(|i| format!("eng2-pow-{i}"))
        .build()
        .map_err(|_| Failure::SearchPool)?;

    while !shared.cancel.is_cancelled() {
        let round = {
            let mut status = shared
                .production
                .lock()
                .map_err(|_| Failure::StatusUpdate)?;
            status.error = None;
            status.pow_watchdog.begin_round()
        };
        // The producer waits for network state and staged proof results on
        // its own thread. A parked coordinator must not consume a proof worker.
        let result = continuous(
            directory,
            &settings,
            shared,
            &workers,
            &search_workers,
            &round,
        );
        // The foreground template/nonce batch is gone, and Pipeline::drop
        // has joined any refill first. Only then release a private reservation.
        shared
            .owner
            .lock()
            .map_err(|_| Failure::OwnerAccess)?
            .discard_unpublished_template();
        if let Err(failure) = result {
            shared
                .production
                .lock()
                .map_err(|_| Failure::StatusUpdate)?
                .fail(failure);
            if !failure.permits_watchdog_retry() {
                shared
                    .production
                    .lock()
                    .map_err(|_| Failure::StatusUpdate)?
                    .pow_watchdog
                    .finish_round();
                return Err(failure);
            }
            // Let the monotonic no-progress threshold and episode dedupe
            // determine whether the failed native round can be restarted.
            while !shared.cancel.is_cancelled() && !round.is_cancelled() {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let mut status = shared
            .production
            .lock()
            .map_err(|_| Failure::StatusUpdate)?;
        status.pow_watchdog.finish_round();
        if shared.cancel.is_cancelled() {
            return Ok(());
        }
        if !round.is_cancelled() {
            return result;
        }
        status.pow_watchdog.restarted();
    }
    Ok(())
}

#[cfg(test)]
mod budget_wait_tests {
    use super::{Duration, p2p, wait_for_budget};

    #[test]
    fn a_busy_memory_budget_delays_mining_instead_of_ending_it() {
        let budget = p2p::Budget::new(100);
        let busy = budget.reserve(80).unwrap();
        let waiting = budget.clone();
        let miner = std::thread::spawn(move || {
            wait_for_budget(&waiting, 50, Duration::from_millis(5), || false)
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!miner.is_finished());
        drop(busy);
        assert!(miner.join().unwrap().unwrap().is_some());

        let _busy = budget.reserve(80).unwrap();
        assert!(
            wait_for_budget(&budget, 50, Duration::from_millis(5), || true)
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
mod deferred_prover_tests {
    use super::{Failure, ready_prover};
    use std::cell::Cell;

    #[test]
    fn paused_start_and_pause_after_resume_never_initialize_a_prover() {
        let calls = Cell::new(0);
        let mut slot = None;
        let initialize = || {
            calls.set(calls.get() + 1);
            Ok(41u8)
        };
        assert!(
            ready_prover(&mut slot, false, initialize)
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            *ready_prover(&mut slot, true, initialize).unwrap().unwrap(),
            41
        );
        assert_eq!(calls.get(), 1);
        assert!(
            ready_prover(&mut slot, false, initialize)
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            *ready_prover(&mut slot, true, initialize).unwrap().unwrap(),
            41
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn initialization_failure_propagates_without_a_second_initialization() {
        let calls = Cell::new(0);
        let mut slot: Option<Result<u8, String>> = None;
        let initialize = || {
            calls.set(calls.get() + 1);
            Err("initialization failed".into())
        };
        assert!(
            ready_prover(&mut slot, false, initialize)
                .unwrap()
                .is_none()
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            ready_prover(&mut slot, true, initialize).unwrap_err(),
            Failure::ProverInit
        );
        assert_eq!(
            ready_prover(&mut slot, true, initialize).unwrap_err(),
            Failure::ProverInit
        );
        assert_eq!(calls.get(), 1);
    }
}

#[cfg(test)]
mod preparation_tests {
    use super::*;

    #[test]
    fn stock_requires_completed_hashes_on_current_parent_revision() {
        let mut candidate = Candidate {
            generation: 1,
            header_revision: 2,
            policy_revision: 3,
            reservations: vec![],
        };
        let parent = [1; 32];
        let last_searched = Some(candidate.searched_parent(parent));
        assert!(last_searched == Some(candidate.searched_parent(parent)));
        assert!(last_searched != Some(candidate.searched_parent([2; 32])));
        candidate.header_revision += 1;
        assert!(last_searched != Some(candidate.searched_parent(parent)));
        candidate.header_revision -= 1;
        candidate.generation += 1;
        assert!(last_searched != Some(candidate.searched_parent(parent)));
        candidate.generation -= 1;
        candidate.policy_revision += 1;
        assert!(last_searched != Some(candidate.searched_parent(parent)));
    }

    #[test]
    fn only_pruned_stock_shortfalls_can_defer_and_same_head_retries_are_bounded() {
        let mut recovery = PreparationRetry::default();
        for fatal in [
            PrepareBlockError::Activities,
            PrepareBlockError::Store,
            PrepareBlockError::SlotCount,
            PrepareBlockError::Pending,
            PrepareBlockError::Padding(FillError::PrivateTemplateActive),
            PrepareBlockError::Padding(FillError::ReservationsExhausted),
            PrepareBlockError::Padding(FillError::Network),
        ] {
            assert!(!recovery.defer([1; 32], fatal));
        }
        let shortfall = PrepareBlockError::Padding(FillError::Insufficient { required: 4 });
        for _ in 0..3 {
            assert!(recovery.defer([1; 32], shortfall));
        }
        // Another reported position must not substitute for missing padding.
        assert!(!recovery.positions_sufficient([1; 32], 16, 3, 16));
        assert!(recovery.positions_sufficient([1; 32], 17, 4, 16));
        assert!(recovery.positions_sufficient([2; 32], 16, 3, 16));
        assert!(!recovery.defer([1; 32], shortfall));
        assert!(recovery.defer([2; 32], shortfall));
    }
}

#[cfg(test)]
mod solution_tests;
