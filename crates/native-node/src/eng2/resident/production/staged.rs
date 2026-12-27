//! Private successor preparation while the verified parent is being written.

use super::super::super::{
    driver::preview_template_positions,
    execution::{Engine, StagedBlock},
    producer::{self as versioned, ProvedBlock},
};
use super::*;
use crate::{admission::Mempool, pool::Pool, producer::TemplateState};
use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    mpsc::{Receiver, RecvTimeoutError, sync_channel},
};

const DRAFT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
pub(in crate::eng2) struct Staging {
    armed: Mutex<Option<Arm>>,
    published: Mutex<Option<Published>>,
    in_flight: Arc<AtomicBool>,
    verification_active: Arc<AtomicBool>,
}

#[derive(Clone)]
struct Arm {
    parent: Hash,
    generation: u64,
    policy: u64,
    settings: MiningSettings,
    round: p2p::Cancellation,
    prover: std::sync::Weak<ProofWorkspace>,
    workers: std::sync::Weak<rayon::ThreadPool>,
    budget: p2p::Budget,
    shutdown: p2p::Cancellation,
}

struct Active(Arc<AtomicBool>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(in crate::eng2) struct Unpublished {
    parent: Hash,
    execution_commitment: Hash,
    generation: u64,
    policy: u64,
    real: Vec<Hash>,
    padding: Vec<Hash>,
    cancel: p2p::Cancellation,
    proof: Receiver<Option<Proved>>,
    assembly: (Instant, Instant),
    _bytes: Arc<p2p::Reservation>,
}

impl Drop for Unpublished {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(super) struct Published {
    draft: Unpublished,
    header_revision: u64,
}

pub(super) struct Proved {
    pub(super) block: ProvedBlock,
    pub(super) started: Instant,
    pub(super) finished: Instant,
}

impl Staging {
    pub(super) fn settlement_check(
        &self,
        seed: Hash,
        check: impl FnOnce(&VerificationPermit) -> bool + Send + 'static,
    ) -> SettlementVerification {
        SettlementVerification {
            seed,
            pending: Some(VerificationJob {
                result: Arc::new(AtomicU8::new(QUEUED)),
                active: Arc::clone(&self.verification_active),
                check: Some(Box::new(check)),
            }),
        }
    }

    pub(super) fn arm(
        &self,
        shared: &Shared,
        parent: Hash,
        candidate: &Candidate,
        settings: &MiningSettings,
        round: &p2p::Cancellation,
        prover: &Arc<ProofWorkspace>,
        workers: &Arc<rayon::ThreadPool>,
    ) {
        if let Ok(mut armed) = self.armed.try_lock() {
            *armed = Some(Arm {
                parent,
                generation: candidate.generation,
                policy: candidate.policy_revision,
                settings: settings.clone(),
                round: round.clone(),
                prover: Arc::downgrade(prover),
                workers: Arc::downgrade(workers),
                budget: shared.budget.clone(),
                shutdown: shared.cancel.clone(),
            });
        }
    }

    // Called as soon as execution fixes the parent state, before the writer runs.
    // Only an owned candidate crosses to the proof worker.
    pub(in crate::eng2) fn start_verified(
        &self,
        engine: &Engine,
        staged: &StagedBlock,
        header: &Header,
        pending: &Mempool,
        padding: &Pool,
    ) -> Option<Unpublished> {
        if self.in_flight.load(Ordering::Acquire)
            || engine.state().fee_mode() != crate::eng2::genesis::FeeMode::LegacyMiner
        {
            return None;
        }
        // A failed write or preview must not consume the arm for the live parent.
        let arm = self.armed.try_lock().ok()?.as_ref()?.clone();
        if arm.shutdown.is_cancelled()
            || arm.round.is_cancelled()
            || arm.parent != engine.state().tip()
        {
            return None;
        }
        let prover = arm.prover.upgrade()?;
        let workers = arm.workers.upgrade()?;
        let (state, economics) = staged.template_inputs(engine.state()).ok()?;
        let count = engine.genesis().slot_rule().minimum();
        let assembly_start = Instant::now();
        let reservation = Arc::new(arm.budget.reserve(DRAFT_BYTES).ok()?);
        let selection = preview_template_positions(pending, padding, &state, count, DRAFT_BYTES)?;
        let timestamp = (unix_ms().ok()? / 1000).max(state.median_time_past().checked_add(1)?);
        let prepared = versioned::prepare_for_state(
            engine,
            &state,
            economics,
            selection
                .positions
                .into_iter()
                .map(crate::producer::CandidatePosition::Ready)
                .collect(),
            timestamp,
            &arm.settings,
            None,
            Vec::new(),
        )
        .ok()?;
        let assembly = (assembly_start, Instant::now());
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return None;
        }
        let active = Active(self.in_flight.clone());
        let (send, proof) = sync_channel(1);
        let cancel = arm.round.child();
        let worker_cancel = cancel.clone();
        let stop = arm.shutdown;
        let worker_reservation = reservation.clone();
        // The drain may wait for a nonce batch launched by the proving pool.
        // Keep that wait off the pool so its worker can return from the batch.
        std::thread::Builder::new()
            .name("eng2-successor".into())
            .spawn(move || {
                let (_active, _reservation) = (active, worker_reservation);
                let result = (|| {
                    if stop.is_cancelled() || worker_cancel.is_cancelled() {
                        return None;
                    }
                    let _foreground = prover.foreground.try_lock().ok()?;
                    let _prior = prover.prior_work.write().ok()?;
                    if stop.is_cancelled() || worker_cancel.is_cancelled() {
                        return None;
                    }
                    workers.install(|| {
                        if stop.is_cancelled() || worker_cancel.is_cancelled() {
                            return None;
                        }
                        let started = Instant::now();
                        let block = prepared.prove(&prover.prover).ok()?;
                        (!stop.is_cancelled() && !worker_cancel.is_cancelled()).then(|| Proved {
                            block,
                            started,
                            finished: Instant::now(),
                        })
                    })
                })();
                let _ = send.send(result);
            })
            .ok()?;
        Some(Unpublished {
            parent: state.tip(),
            execution_commitment: header.execution_commitment,
            generation: arm.generation,
            policy: arm.policy,
            real: selection.real,
            padding: selection.padding,
            cancel,
            proof,
            assembly,
            _bytes: reservation,
        })
    }

    pub(in crate::eng2) fn published(
        &self,
        draft: Unpublished,
        id: Hash,
        execution_commitment: Hash,
        generation: u64,
        header_revision: u64,
    ) {
        if draft.bound_to(id, generation)
            && draft.execution_commitment == execution_commitment
            && let Ok(mut slot) = self.published.lock()
        {
            *slot = Some(Published {
                draft,
                header_revision,
            });
        }
    }

    pub(super) fn take(
        &self,
        shared: &Shared,
        generation: u64,
        parent: Hash,
        policy: u64,
    ) -> Option<Published> {
        let draft = self.published.try_lock().ok()?.take()?;
        draft
            .matches(shared, generation, parent, policy)
            .then_some(draft)
    }
}

impl Unpublished {
    fn bound_to(&self, parent: Hash, generation: u64) -> bool {
        !self.cancel.is_cancelled() && self.parent == parent && self.generation == generation
    }
}

impl Published {
    fn matches(&self, shared: &Shared, generation: u64, parent: Hash, policy: u64) -> bool {
        !shared.cancel.is_cancelled()
            && self.matches_identity(
                generation,
                parent,
                policy,
                shared.headers.canonical_revision(),
            )
    }

    fn matches_identity(
        &self,
        generation: u64,
        parent: Hash,
        policy: u64,
        header_revision: u64,
    ) -> bool {
        self.draft.bound_to(parent, generation)
            && self.draft.policy == policy
            && self.header_revision == header_revision
    }

    pub(super) fn selection(&self) -> &[Hash] {
        &self.draft.real
    }

    pub(super) fn assembly(&self) -> (Instant, Instant) {
        self.draft.assembly
    }

    pub(super) fn prove(&self, current: impl Fn() -> bool) -> Option<Proved> {
        while current() {
            match self.draft.proof.recv_timeout(Duration::from_millis(20)) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Disconnected) => return None,
                Err(RecvTimeoutError::Timeout) => (),
            }
        }
        None
    }

    pub(super) fn reserve(
        self,
        shared: &Shared,
        owner: &mut Driver,
        parent: Hash,
        policy: u64,
        count: usize,
    ) -> bool {
        self.matches(shared, owner.template_generation(), parent, policy)
            && owner.reserve_staged_template(count, &self.draft.real, &self.draft.padding)
    }

    pub(super) fn revision(&self) -> u64 {
        self.header_revision
    }
}

const QUEUED: u8 = 0;
const RUNNING: u8 = 1;
const VERIFIED: u8 = 2;
const REJECTED: u8 = 3;
const RETIRED: u8 = 4;

#[cfg(siworld_native_node)]
type VerificationPermit = crate::verification_executor::Permit;
#[cfg(not(siworld_native_node))]
type VerificationPermit = ();
type Verify = Box<dyn FnOnce(&VerificationPermit) -> bool + Send>;

pub(super) struct SettlementVerification {
    seed: Hash,
    pending: Option<VerificationJob>,
}

struct VerificationJob {
    result: Arc<AtomicU8>,
    active: Arc<AtomicBool>,
    check: Option<Verify>,
}

struct RejectPending<'a>(&'a AtomicU8);

impl Drop for RejectPending<'_> {
    fn drop(&mut self) {
        let _ = self
            .0
            .compare_exchange(RUNNING, REJECTED, Ordering::Release, Ordering::Relaxed);
    }
}

impl Drop for VerificationJob {
    fn drop(&mut self) {
        // A running decoder owns only input bytes and its permits. It may
        // finish, but it cannot hold up reservation release or authorize work.
        self.result.store(RETIRED, Ordering::Release);
    }
}

/// Permission to submit only the exact nonce-independent header checked by
/// this template's normal synchronous or staged independent verifier.
#[derive(Debug)]
pub(super) struct VerifiedTemplate(Hash);

impl VerifiedTemplate {
    pub(super) fn matches(&self, header: &Header) -> bool {
        header.pow_seed().is_ok_and(|seed| seed == self.0)
    }
}

impl SettlementVerification {
    pub(super) fn ready(seed: Hash) -> Self {
        Self {
            seed,
            pending: None,
        }
    }

    /// The checked settlement covers the body, not the block time. Follow the
    /// same template to its later time, and nothing else.
    pub(super) fn follow_time(&mut self, before: &Header, after: &Header) -> bool {
        let mut moved = before.clone();
        moved.timestamp = after.timestamp;
        moved.execution_commitment = after.execution_commitment;
        let (Ok(old), Ok(new)) = (before.pow_seed(), after.pow_seed()) else {
            return false;
        };
        if old != self.seed || moved != *after || after.timestamp <= before.timestamp {
            return false;
        }
        self.seed = new;
        true
    }

    pub(super) fn try_start(&mut self) -> std::io::Result<()> {
        let Some(job) = &mut self.pending else {
            return Ok(());
        };
        if job.check.is_none()
            || job
                .active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return Ok(());
        }
        let active = Active(Arc::clone(&job.active));
        #[cfg(siworld_native_node)]
        let Some(permit) = crate::verification_executor::try_acquire() else {
            return Ok(());
        };
        #[cfg(not(siworld_native_node))]
        let permit = ();
        let check = job.check.take().expect("queued settlement check");
        let status = Arc::clone(&job.result);
        let _worker = std::thread::Builder::new()
            .name("eng2-settlement-check".into())
            .spawn(move || {
                let (_active, permit) = (active, permit);
                if status
                    .compare_exchange(QUEUED, RUNNING, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return;
                }
                let _reject_on_unwind = RejectPending(&status);
                let outcome = if check(&permit) { VERIFIED } else { REJECTED };
                let _ =
                    status.compare_exchange(RUNNING, outcome, Ordering::Release, Ordering::Relaxed);
            })?;
        Ok(())
    }

    fn state(&self) -> u8 {
        let Some(job) = &self.pending else {
            return VERIFIED;
        };
        job.result.load(Ordering::Acquire)
    }

    pub(super) fn confirmed(&mut self) -> bool {
        if self.state() == VERIFIED {
            self.pending = None;
            true
        } else {
            false
        }
    }

    // Search workers only observe the atomic result. The coordinator retains
    // exclusive ownership of the queued one-shot verifier.
    pub(super) fn rejection_probe(&self) -> impl Fn() -> bool + Sync + Copy + '_ {
        let result = self.pending.as_ref().map(|job| job.result.as_ref());
        move || result.is_some_and(|state| state.load(Ordering::Acquire) == REJECTED)
    }

    pub(super) fn rejected(&self) -> bool {
        self.state() == REJECTED
    }

    pub(super) fn authorize(
        &mut self,
        header: &Header,
        mut current: impl FnMut() -> Result<bool, Failure>,
    ) -> Result<Result<VerifiedTemplate, &'static str>, Failure> {
        if header.pow_seed().ok() != Some(self.seed) {
            return Ok(Err("settlement_template_binding_changed"));
        }
        loop {
            if !current()? {
                return Ok(Err("stale_parent"));
            }
            match self.state() {
                VERIFIED => return Ok(Ok(VerifiedTemplate(self.seed))),
                QUEUED => self.try_start().map_err(|_| Failure::WorkPrepare)?,
                RUNNING => {}
                _ => return Ok(Err("template_settlement_self_check_failed")),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template_header() -> Header {
        Header {
            network: [1; 32],
            height: 2,
            parent: [3; 32],
            timestamp: 1,
            target: [255; 32],
            execution_commitment: [4; 32],
            body_commitment: [5; 32],
            nonce: 0,
        }
    }

    #[test]
    fn held_winner_requires_success_for_the_exact_current_template() {
        let mut header = template_header();
        let seed = header.pow_seed().unwrap();
        let staging = Staging::default();
        let (send, wait) = sync_channel(1);
        let mut check = staging.settlement_check(seed, move |_| wait.recv().unwrap());
        assert_eq!(check.state(), QUEUED);
        assert_eq!(
            check.authorize(&header, || Ok(false)).unwrap().unwrap_err(),
            "stale_parent"
        );
        header.nonce += 1;
        let mut unrelated = header.clone();
        unrelated.body_commitment = [6; 32];
        assert_eq!(
            check
                .authorize(&unrelated, || Ok(true))
                .unwrap()
                .unwrap_err(),
            "settlement_template_binding_changed"
        );
        send.send(true).unwrap();
        let verified = check.authorize(&header, || Ok(true)).unwrap().unwrap();
        assert!(verified.matches(&header));
        assert!(!verified.matches(&unrelated));
        assert_eq!(
            check.authorize(&header, || Ok(false)).unwrap().unwrap_err(),
            "stale_parent"
        );
    }

    #[test]
    fn a_later_block_time_keeps_the_settlement_check_of_the_same_template() {
        let before = template_header();
        let mut check = Staging::default().settlement_check(before.pow_seed().unwrap(), |_| true);
        let mut after = before.clone();
        after.timestamp += 60;
        after.execution_commitment = [8; 32];
        for change in [
            |header: &mut Header| header.body_commitment = [6; 32],
            |header: &mut Header| header.parent = [6; 32],
            |header: &mut Header| header.target = [6; 32],
            |header: &mut Header| header.timestamp = 1,
        ] {
            let mut other = after.clone();
            change(&mut other);
            assert!(!check.follow_time(&before, &other));
        }
        assert!(check.follow_time(&before, &after));
        assert!(!check.follow_time(&before, &after));
        let verified = check.authorize(&after, || Ok(true)).unwrap().unwrap();
        assert!(verified.matches(&after) && !verified.matches(&before));
    }

    #[test]
    fn failed_settlement_cannot_authorize_a_held_winner() {
        let header = template_header();
        let seed = header.pow_seed().unwrap();
        let mut check = Staging::default().settlement_check(seed, |_| false);
        assert_eq!(
            check.authorize(&header, || Ok(true)).unwrap().unwrap_err(),
            "template_settlement_self_check_failed"
        );
        assert!(check.rejected());
    }

    #[cfg(siworld_native_node)]
    #[test]
    fn saturated_verifier_does_not_launch_a_retired_check() {
        let held = crate::verification_executor::acquire_all_for_test();
        let staging = Staging::default();
        let header = template_header();
        let seed = header.pow_seed().unwrap();
        let (invoked, seen) = sync_channel(1);
        let mut retired = staging.settlement_check(seed, move |_| {
            invoked.send(()).unwrap();
            true
        });
        retired.try_start().unwrap();
        assert_eq!(retired.state(), QUEUED);
        assert!(!staging.verification_active.load(Ordering::Acquire));
        drop(retired);
        drop(held);
        assert!(matches!(
            seen.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
        let mut replacement = staging.settlement_check(seed, |_| true);
        replacement
            .authorize(&header, || Ok(true))
            .unwrap()
            .unwrap();
    }

    #[test]
    fn retired_running_check_releases_the_producer_before_releasing_its_slot() {
        let staging = Staging::default();
        let header = template_header();
        let seed = header.pow_seed().unwrap();
        let (began, started) = sync_channel(1);
        let (release, held) = sync_channel(1);
        let mut old = staging.settlement_check(seed, move |_| {
            began.send(()).unwrap();
            held.recv().unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while old.state() == QUEUED {
            assert!(Instant::now() < deadline);
            old.try_start().unwrap();
            std::thread::yield_now();
        }
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let status = Arc::clone(&old.pending.as_ref().unwrap().result);
        let (retired, done) = sync_channel(1);
        let dropper = std::thread::spawn(move || {
            drop(old);
            retired.send(()).unwrap();
        });
        let released_producer = done.recv_timeout(Duration::from_secs(5));
        let mut replacement = staging.settlement_check(seed, |_| true);
        replacement.try_start().unwrap();
        let replacement_before_release = replacement.state();
        release.send(true).unwrap();
        dropper.join().unwrap();
        released_producer.unwrap();
        assert_eq!(replacement_before_release, QUEUED);
        replacement
            .authorize(&header, || Ok(true))
            .unwrap()
            .unwrap();
        assert_eq!(status.load(Ordering::Acquire), RETIRED);
    }

    fn draft(budget: &p2p::Budget) -> Unpublished {
        let (_, proof) = sync_channel(1);
        let now = Instant::now();
        Unpublished {
            parent: [3; 32],
            execution_commitment: [4; 32],
            generation: 7,
            policy: 8,
            real: vec![],
            padding: vec![],
            cancel: p2p::Cancellation::default(),
            proof,
            assembly: (now, now),
            _bytes: Arc::new(budget.reserve(1).unwrap()),
        }
    }

    #[test]
    fn uncommitted_or_wrong_parent_draft_is_not_visible_and_is_cancelled() {
        let staging = Staging::default();
        let budget = p2p::Budget::new(1024);
        let uncommitted = draft(&budget);
        let cancellation = uncommitted.cancel.clone();
        assert!(staging.published.lock().unwrap().is_none());
        drop(uncommitted);
        assert!(cancellation.is_cancelled());
        staging.published(draft(&budget), [2; 32], [4; 32], 7, 9);
        staging.published(draft(&budget), [3; 32], [4; 32], 6, 9);
        let wrong_execution = draft(&budget);
        let cancellation = wrong_execution.cancel.clone();
        staging.published(wrong_execution, [3; 32], [5; 32], 7, 9);
        assert!(cancellation.is_cancelled());
        assert!(staging.published.lock().unwrap().is_none());
    }

    #[test]
    fn staged_wait_leaves_every_proof_worker_available() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let budget = p2p::Budget::new(1024);
        let (finish, proof) = sync_channel(1);
        let mut draft = draft(&budget);
        draft.proof = proof;
        let published = Published {
            draft,
            header_revision: 9,
        };
        let (ready, waiting) = sync_channel(1);

        std::thread::scope(|scope| {
            let worker_pool = &pool;
            let execute = scope.spawn(move || {
                waiting.recv_timeout(Duration::from_secs(2)).unwrap();
                let lanes = worker_pool.broadcast(|worker| worker.index());
                finish.send(None).unwrap();
                lanes
            });
            assert!(pool.current_thread_index().is_none());
            let deadline = Instant::now() + Duration::from_secs(2);
            assert!(
                published
                    .prove(|| {
                        let _ = ready.try_send(());
                        Instant::now() < deadline
                    })
                    .is_none()
            );
            assert_eq!(execute.join().unwrap(), vec![0, 1, 2, 3]);
        });
    }

    #[test]
    fn successful_parent_publication_yields_one_private_draft() {
        let staging = Staging::default();
        let budget = p2p::Budget::new(1024);
        staging.published(draft(&budget), [3; 32], [4; 32], 7, 9);
        let mut slot = staging.published.lock().unwrap();
        let published = slot.take().unwrap();
        assert!(published.matches_identity(7, [3; 32], 8, 9));
        assert!(!published.matches_identity(7, [3; 32], 10, 9));
        assert!(!published.matches_identity(7, [3; 32], 8, 10));
        assert!(slot.take().is_none());
    }
}
