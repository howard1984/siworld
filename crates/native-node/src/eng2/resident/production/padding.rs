//! One bounded refill batch shares the existing proof pool. Its completed
//! proofs return through the ordinary independent queue verifier.
use super::*;
use crate::pool::{Padding, VerifiedPadding};
use rayon::prelude::*;
use std::num::NonZeroUsize;
use std::thread::JoinHandle;

// Provisional resource limits for additional simultaneous proof traces.
const MAX_REFILL_WIDTH: usize = 3;
const MEMORY_RESERVE: u64 = 2 << 30;
const MEMORY_PER_EXTRA_PROOF: u64 = 1 << 30;

struct Task<T> {
    worker: Option<JoinHandle<T>>,
}
impl<T> Default for Task<T> {
    fn default() -> Self {
        Self { worker: None }
    }
}
impl<T: Send + 'static> Task<T> {
    fn busy(&self) -> bool {
        self.worker.is_some()
    }
    fn start(&mut self, work: impl FnOnce() -> T + Send + 'static) -> Result<(), Failure> {
        if self.busy() {
            return Err(Failure::PaddingProve);
        }
        self.worker = Some(
            std::thread::Builder::new()
                .name("eng2-padding-refill".into())
                .spawn(work)
                .map_err(|_| Failure::PaddingProve)?,
        );
        Ok(())
    }
    fn poll(&mut self) -> Result<Option<T>, Failure> {
        if !self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            return Ok(None);
        }
        self.worker
            .take()
            .expect("finished padding task")
            .join()
            .map(Some)
            .map_err(|_| Failure::PaddingProve)
    }
}
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        // A proof operation has no interruption API. Preserve ownership until
        // it returns; no prover or witness is detached on cancellation/error.
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) struct RefillStage<'a> {
    pub(super) retry: &'a PreparationRetry,
    pub(super) last_searched_parent: Option<Hash>,
    pub(super) defer_to_template: bool,
}

impl RefillStage<'_> {
    fn demand(&self, owner: &Driver) -> usize {
        let head = owner.engine().state().tip();
        let shortfall = self.retry.padding_shortfall(
            head,
            owner.ready_positions(),
            owner.padding_count(),
            owner.engine().genesis().slot_rule().minimum(),
        );
        if self.defer_to_template
            && template_overlap_allowed(self.last_searched_parent, head, shortfall)
        {
            0
        } else {
            refill_demand(self.last_searched_parent, head, shortfall)
        }
    }
}

fn idle_preparation(last_searched_parent: Option<Hash>, head: Hash) -> bool {
    last_searched_parent != Some(head)
}

pub(super) fn template_overlap_allowed(
    last_searched_parent: Option<Hash>,
    head: Hash,
    shortfall: usize,
) -> bool {
    idle_preparation(last_searched_parent, head) && (1..=crate::wire::GROUP).contains(&shortfall)
}

fn refill_demand(last_searched_parent: Option<Hash>, head: Hash, shortfall: usize) -> usize {
    let width = if idle_preparation(last_searched_parent, head) {
        MAX_REFILL_WIDTH
    } else {
        1
    };
    shortfall.min(width)
}

fn allowed_width(cpus: usize, proof_workers: usize, available: Option<u64>) -> usize {
    // The existing proof pool can use all its workers inside one proof.
    // Require a CPU outside that pool before adding a second proof.
    if cpus <= proof_workers {
        return 1;
    }
    let spare = available.unwrap_or(0).saturating_sub(MEMORY_RESERVE);
    1 + (spare / MEMORY_PER_EXTRA_PROOF).min((MAX_REFILL_WIDTH - 1) as u64) as usize
}

fn available_memory() -> Option<u64> {
    #[cfg(target_os = "macos")]
    return super::super::super::producer::mac_mining::effective_available()
        .map(|(_, bytes)| bytes);
    #[cfg(target_os = "linux")]
    return siworld_miner_platform::hardware::Hardware::detect().effective_available_memory_bytes;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return None;
}

pub(super) fn overlap_width(proof_workers: usize) -> Option<NonZeroUsize> {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let memory = (cpus > proof_workers).then(available_memory).flatten();
    NonZeroUsize::new(allowed_width(cpus, proof_workers, memory) - 1)
}

fn dispatch_refill(
    positions_sufficient: bool,
    refill: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    if positions_sufficient {
        return Ok(());
    }
    refill()
}

struct Completed {
    generation: u64,
    policy_revision: u64,
    proofs: Vec<Padding>,
}
#[derive(Default)]
pub(super) struct Pipeline {
    task: Task<Result<Completed, Failure>>,
}
impl Pipeline {
    pub(super) fn idle(&self) -> bool {
        !self.task.busy()
    }

    pub(super) fn maintain(
        &mut self,
        shared: &Shared,
        round: &p2p::Cancellation,
        prover: &Arc<ProofWorkspace>,
        workers: &Arc<rayon::ThreadPool>,
        policy_revision: u64,
        stage: RefillStage<'_>,
    ) -> Result<(), Failure> {
        if let Some(completed) = self.task.poll()? {
            let completed = completed?;
            for proof in completed.proofs {
                let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
                if shared.cancel.is_cancelled()
                    || round.is_cancelled()
                    || !owner.activities_allowed()
                    || owner.template_generation() != completed.generation
                    || !isolated_permission(shared, &owner, Some(completed.policy_revision))
                        .map_err(|_| Failure::ProductionControl)?
                        .0
                {
                    break;
                }
                if owner
                    .engine()
                    .state()
                    .chain()
                    .snapshot(proof.transaction.record.snapshot)
                    .is_ok()
                {
                    owner
                        .insert_padding(proof)
                        .map_err(|_| Failure::PaddingInsert)?;
                }
            }
        }
        if self.task.busy()
            || shared.cancel.is_cancelled()
            || round.is_cancelled()
            || !shared.mining_ready().map_err(|_| Failure::Readiness)?
        {
            return Ok(());
        }
        let mut owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
        let mut demand = stage.demand(&owner);
        if demand > 1 {
            drop(owner);
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            let proof_workers = workers.current_num_threads();
            let memory = (cpus > proof_workers).then(available_memory).flatten();
            let width = allowed_width(cpus, proof_workers, memory);
            if !shared.mining_ready().map_err(|_| Failure::Readiness)? {
                return Ok(());
            }
            // Newly admitted real transactions can reduce the shortfall while
            // resource measurement runs outside the owner lock.
            owner = shared.owner.lock().map_err(|_| Failure::OwnerAccess)?;
            demand = width.min(stage.demand(&owner));
        }
        if shared.cancel.is_cancelled()
            || round.is_cancelled()
            || !owner.activities_allowed()
            || shared.headers.waiting()
            || !isolated_permission(shared, &owner, Some(policy_revision))
                .map_err(|_| Failure::ProductionControl)?
                .0
        {
            return Ok(());
        }
        dispatch_refill(demand == 0, || {
            let generation = owner.template_generation();
            let batch = owner
                .prepare_padding_batch(demand)
                .map_err(|_| Failure::PaddingPrepare)?;
            drop(owner);
            if batch.is_empty() {
                return Ok(());
            }
            let prover = prover.clone();
            let workers = workers.clone();
            self.task.start(move || {
                workers.install(|| {
                    let _foreground = prover.foreground.lock().map_err(|_| Failure::ProverInit)?;
                    let prover = &prover.prover;
                    let prove = |task: crate::producer::PreparedPadding| {
                        task.prove(prover).map_err(|_| Failure::PaddingProve)
                    };
                    let proofs = if batch.len() == 1 {
                        batch
                            .into_iter()
                            .map(prove)
                            .collect::<Result<Vec<_>, _>>()?
                    } else {
                        batch
                            .into_par_iter()
                            .map(prove)
                            .collect::<Result<Vec<_>, _>>()?
                    };
                    Ok(Completed {
                        generation,
                        policy_revision,
                        proofs,
                    })
                })
            })
        })
    }
}

struct StockProof {
    header_revision: u64,
    stock_epoch: u64,
    generation: u64,
    policy_revision: u64,
    proof: VerifiedPadding,
}

// Idle-capacity work owns one proving thread and never takes the foreground
// prover gate. The owner is borrowed only for a bounded snapshot or insertion.
pub(super) struct StockRefill {
    positions: usize,
    search_threads: usize,
    proof_threads: usize,
    task: Task<Option<StockProof>>,
    completed: Option<StockProof>,
    next_dispatch: Option<Instant>,
}

impl StockRefill {
    pub(super) fn new(positions: usize, search_threads: usize, proof_threads: usize) -> Self {
        Self {
            positions,
            search_threads,
            proof_threads,
            task: Task::default(),
            completed: None,
            next_dispatch: None,
        }
    }

    pub(super) fn maintain(
        &mut self,
        shared: &Shared,
        round: &p2p::Cancellation,
        prover: &Arc<ProofWorkspace>,
        candidate: &Candidate,
    ) -> Result<(), Failure> {
        if let Ok(Some(proof)) = self.task.poll() {
            self.completed = proof;
        }
        if self.task.busy() || !stock_allowed(shared, round) {
            return Ok(());
        }
        let now = Instant::now();
        let dispatch = self.next_dispatch.is_none_or(|next| now >= next);
        if !dispatch && self.completed.is_none() {
            return Ok(());
        }
        let Ok(mut owner) = shared.owner.try_lock() else {
            return Ok(());
        };
        if !stock_allowed(shared, round)
            || shared.headers.canonical_revision() != candidate.header_revision
            || owner.template_generation() != candidate.generation
            || !owner.activities_allowed()
            || !isolated_permission(shared, &owner, Some(candidate.policy_revision))
                .map_err(|_| Failure::ProductionControl)?
                .0
        {
            return Ok(());
        }
        if let Some(completed) = self.completed.take()
            && completed.generation == candidate.generation
            && completed.policy_revision == candidate.policy_revision
        {
            // The independent verifier ran without the owner. Recheck live
            // ancestry, conflicts, one-use reservations and capacity here.
            shared.headers.with_current_stock_proof(
                completed.header_revision,
                completed.stock_epoch,
                || {
                    let _ = owner.insert_verified_padding(completed.proof);
                },
            );
        }
        if !dispatch {
            return Ok(());
        }
        self.next_dispatch = Some(now + Duration::from_secs(1));
        let target = stock_target(self.positions, owner.pending_count());
        if owner.padding_count() >= target || !owner.padding_can_grow() {
            return Ok(());
        }
        let state = owner.engine().state().chain();
        let network = state.config.network;
        let recent_root = state.tip_snapshot().recent_root;
        let snapshots = state.snapshots.clone();
        let verifier = owner.native_verifier();
        #[cfg(feature = "eng2-rehearsal")]
        let diagnostic = (
            shared.block_events.clone(),
            (
                owner.engine().state().height(),
                owner.engine().state().tip(),
            ),
        );
        drop(owner);

        let search_threads = self.search_threads;
        let proof_threads = self.proof_threads;
        let policy_revision = candidate.policy_revision;
        let generation = candidate.generation;
        let prover = prover.clone();
        let cancel = shared.cancel.clone();
        let round = round.clone();
        let headers = shared.headers.clone();
        let header_revision = candidate.header_revision;
        // Failure of optional stock production does not stop current search.
        let _ = self.task.start(move || {
            let permitted = || {
                !cancel.is_cancelled()
                    && !round.is_cancelled()
                    && headers.canonical_revision() == header_revision
                    && headers.search_gate() == SearchGate::Open
            };
            if !permitted()
                || !background_headroom(
                    std::thread::available_parallelism().map_or(1, usize::from),
                    search_threads,
                    proof_threads,
                    available_memory,
                )
            {
                return None;
            }
            let worker = rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .thread_name(|_| "eng2-padding-stock".into())
                .build()
                .ok()?;
            worker.install(|| {
                if !permitted() {
                    return None;
                }
                let prior = prover.prior_work.try_read().ok()?;
                let stock_epoch = headers.try_authorize_stock_proof(header_revision)?;
                let active =
                    || permitted() && headers.stock_proof_current(header_revision, stock_epoch);
                #[cfg(feature = "eng2-rehearsal")]
                let started = Instant::now();
                let result = (|| {
                    let prepared =
                        crate::producer::prepare_stock_padding(network, &snapshots).ok()?;
                    if !active() {
                        return None;
                    }
                    // The sealed backend has no internal cancellation points.
                    let value = prepared.prove(&prover.prover).ok()?;
                    if !active() {
                        return None;
                    }
                    let proof =
                        VerifiedPadding::verify(value, network, recent_root, verifier.as_ref())
                            .ok()?;
                    active().then_some(StockProof {
                        header_revision,
                        stock_epoch,
                        generation,
                        policy_revision,
                        proof,
                    })
                })();
                #[cfg(feature = "eng2-rehearsal")]
                let (finished, current) = (Instant::now(), active());
                drop(prior);
                #[cfg(feature = "eng2-rehearsal")]
                diagnostic
                    .0
                    .stock_task_exit(diagnostic.1, started, finished, current);
                result
            })
        });
        Ok(())
    }
}

fn stock_allowed(shared: &Shared, round: &p2p::Cancellation) -> bool {
    !shared.cancel.is_cancelled()
        && !round.is_cancelled()
        && shared.headers.search_gate() == SearchGate::Open
}

fn stock_target(positions: usize, eligible_real: usize) -> usize {
    let group = crate::wire::GROUP;
    // An accepted block can consume the entire real selection at once.
    let shortfall = positions
        .saturating_sub(eligible_real)
        .max(positions.min(group));
    shortfall
        .saturating_add(group)
        .min(crate::pool::MAX_ENTRIES)
}

fn background_headroom(
    cpus: usize,
    search_threads: usize,
    proof_threads: usize,
    memory: impl FnOnce() -> Option<u64>,
) -> bool {
    cpus > search_threads.saturating_add(proof_threads)
        && memory().is_some_and(|bytes| bytes >= MEMORY_RESERVE + MEMORY_PER_EXTRA_PROOF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn cold_and_changed_parent_refill_can_use_multiple_lanes() {
        let old = [1; 32];
        let new = [2; 32];
        assert_eq!(refill_demand(None, new, 15), 3);
        assert_eq!(refill_demand(Some(old), old, 15), 1);
        assert_eq!(refill_demand(Some(old), new, 15), 3);
        assert_eq!(refill_demand(Some(old), new, 2), 2);
        assert_eq!(refill_demand(Some(old), new, 0), 0);
    }

    #[test]
    fn cold_template_overlap_accepts_one_group_and_rejects_same_parent() {
        let old = [1; 32];
        let new = [2; 32];
        let group = crate::wire::GROUP;
        assert!(template_overlap_allowed(None, new, group));
        assert!(template_overlap_allowed(Some(old), new, group));
        assert!(!template_overlap_allowed(Some(old), old, group));
        assert!(!template_overlap_allowed(None, new, 0));
        assert!(!template_overlap_allowed(None, new, group + 1));
    }

    #[test]
    fn parallel_refill_reserves_cpu_and_memory_for_other_work() {
        let two_proofs = MEMORY_RESERVE + MEMORY_PER_EXTRA_PROOF;
        assert_eq!(allowed_width(4, 4, Some(u64::MAX)), 1);
        assert_eq!(allowed_width(5, 4, None), 1);
        assert_eq!(allowed_width(5, 4, Some(two_proofs - 1)), 1);
        assert_eq!(allowed_width(5, 4, Some(two_proofs)), 2);
        assert_eq!(
            allowed_width(5, 4, Some(two_proofs + MEMORY_PER_EXTRA_PROOF)),
            3
        );
        assert_eq!(allowed_width(5, 4, Some(u64::MAX)), 3);
    }

    #[test]
    fn background_stock_covers_a_template_and_one_additional_group() {
        let group = crate::wire::GROUP;
        assert_eq!(stock_target(group, 0), group * 2);
        assert_eq!(stock_target(group, group), group * 2);
        assert_eq!(stock_target(group * 4, group), group * 4);
        assert_eq!(stock_target(usize::MAX, 0), crate::pool::MAX_ENTRIES);
    }

    #[test]
    fn background_stock_leaves_headroom_for_search_and_validation() {
        let minimum = MEMORY_RESERVE + MEMORY_PER_EXTRA_PROOF;
        assert!(!background_headroom(6, 2, 4, || panic!("no CPU spare")));
        assert!(!background_headroom(7, 2, 4, || None));
        assert!(!background_headroom(7, 2, 4, || Some(minimum - 1)));
        assert!(background_headroom(7, 2, 4, || Some(minimum)));
    }

    #[test]
    fn one_inflight_task_is_drained_and_its_failure_is_not_retried() {
        let (release, wait) = mpsc::sync_channel(1);
        let mut task = Task::default();
        task.start(move || {
            wait.recv_timeout(Duration::from_secs(1)).unwrap();
            Err::<(), _>(Failure::PaddingProve)
        })
        .unwrap();
        assert!(task.poll().unwrap().is_none());
        assert!(task.start(|| Ok(())).is_err());
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = loop {
            if let Some(result) = task.poll().unwrap() {
                break result;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        };
        assert_eq!(result, Err(Failure::PaddingProve));
        assert!(!task.busy());
        assert!(task.poll().unwrap().is_none());
    }

    #[test]
    fn dropping_pipeline_waits_for_its_owned_task() {
        let (finished, done) = mpsc::sync_channel(1);
        let mut task = Task::default();
        task.start(move || finished.send(()).unwrap()).unwrap();
        drop(task);
        done.recv_timeout(Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn ready_stock_runs_foreground_before_refill_and_nonce_search_restarts_background_work() {
        let prover = Arc::new(Mutex::new(Vec::new()));
        let mut task = Task::default();
        // This closure would start a competing non-preemptible workspace user.
        dispatch_refill(true, || {
            task.start(|| panic!("ready assembly must not dispatch refill"))
        })
        .unwrap();
        assert!(!task.busy());
        prover.try_lock().unwrap().push("assembly");
        let (entered, receive) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::sync_channel(1);
        let background = prover.clone();
        dispatch_refill(false, || {
            task.start(move || {
                let mut guard = background.lock().unwrap();
                guard.push("refill");
                entered.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(1)).unwrap();
            })
        })
        .unwrap();
        receive.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(task.busy());
        assert!(prover.try_lock().is_err());
        release.send(()).unwrap();
        drop(task);
        assert_eq!(*prover.lock().unwrap(), vec!["assembly", "refill"]);
        let mut prepared = false;
        dispatch_refill(false, || {
            prepared = true;
            Ok(())
        })
        .unwrap();
        assert!(prepared);
    }
}
