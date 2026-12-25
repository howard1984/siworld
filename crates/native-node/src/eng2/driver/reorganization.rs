//! Bounded canonical switching through authenticated ancestor restore and append.

use super::*;
use crate::eng2::{
    branches::{BranchStore, SwitchReplay},
    selection::VerifiedHeaders,
    store::{ReplacementBudget, ReplacementFailure, ReplacementReplay},
};
use std::{collections::VecDeque, time::Instant};
#[cfg(all(unix, feature = "eng2-runtime"))]
mod shadow;
mod shared_memory;
use shared_memory::MemoryAdmission;

const DEEP_REFUSAL: &str = "reorganization_depth_exceeds_twenty_four";
fn refuse_depth(
    stopped: &mut Option<&'static str>,
    persist: impl FnOnce() -> Result<(), String>,
) -> Result<bool, String> {
    // Stop first: even an unavailable transaction must leave activities gated.
    *stopped = Some(DEEP_REFUSAL);
    persist()?;
    Err("reorganization depth exceeds retained window".into())
}

struct Active {
    plan: SwitchReplay,
    replay: ReplacementReplay,
    _raw_memory: crate::p2p::Reservation,
}

pub(super) struct Reorganization {
    #[cfg(feature = "eng2-runtime")]
    pub(super) progress_hub: Option<std::sync::Weak<super::super::resident::header_lane::Hub>>,
    pub(super) branches: BranchStore,
    pub(super) discovery: crate::eng2::branches::discovery::runtime::Discovery,
    memory: crate::p2p::Budget,
    memory_admission: MemoryAdmission,
    active: Option<Active>,
    #[cfg(all(unix, feature = "eng2-runtime"))]
    shadow: shadow::Scheduler,
    pending_restart: bool,
    #[cfg(feature = "eng2-runtime")]
    depth_warning: Option<ForkDepthWarning>,
    cached_candidate: Option<Hash>,
    cached_revision: u64,
    cached_fence: Option<(u64, Hash)>,
    cached_checkpoint_conflict: Option<Hash>,
    pub(super) stopped: Option<&'static str>,
    recent: VecDeque<Instant>,
    last: Option<SwitchEvent>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchEvent {
    pub depth: usize,
    pub ancestor_height: u64,
    pub old_tip: Hash,
    pub new_tip: Hash,
    pub frequent: bool,
}

#[cfg(feature = "eng2-runtime")]
#[derive(Clone, Copy)]
struct ForkDepthWarning {
    depth: usize,
    observed: Instant,
    ancestor_height: u64,
    fork: [Hash; 2],
}

#[cfg(feature = "eng2-runtime")]
impl ForkDepthWarning {
    fn from_path(path: &crate::eng2::branches::CandidatePath, observed: Instant) -> Option<Self> {
        let depth = path.removed.len();
        if depth < 12 {
            return None;
        }
        let mut fork = [*path.removed.last()?, *path.replacement.first()?];
        fork.sort_unstable();
        Some(Self {
            depth,
            observed,
            ancestor_height: path.ancestor_height,
            fork,
        })
    }

    fn status_at(self, now: Instant) -> Option<serde_json::Value> {
        // Read-only polling must see a short-lived warning even if the switch
        // completes between two samples. Expiry never affects the owner gate.
        (now.saturating_duration_since(self.observed).as_secs() < 120).then(|| {
            serde_json::json!({
                "depth": self.depth,
                "ancestor_height": self.ancestor_height,
                "fork": self.fork.map(|id| crate::local::hex(&id)),
            })
        })
    }
}

#[cfg(all(test, feature = "eng2-runtime"))]
#[test]
fn short_lived_depth_warning_survives_poll_and_is_scoped_to_the_fork() {
    let mut path = crate::eng2::branches::CandidatePath {
        ancestor_height: 20,
        ancestor_id: [7; 32],
        ancestor_execution_commitment: None,
        removed: vec![[3; 32]; 11],
        replacement: vec![[4; 32]],
        cumulative_work: 1.into(),
        first_seen: 0,
    };
    let now = Instant::now();
    assert!(ForkDepthWarning::from_path(&path, now).is_none());
    path.removed.push([5; 32]);
    let warning = ForkDepthWarning::from_path(&path, now).unwrap();
    let status = warning
        .status_at(now + std::time::Duration::from_secs(30))
        .unwrap();
    assert_eq!(status["depth"], 12);
    assert_eq!(
        status["fork"],
        serde_json::json!(["04".repeat(32), "05".repeat(32)])
    );
    assert!(
        warning
            .status_at(now + std::time::Duration::from_secs(120))
            .is_none()
    );
}

fn current_alarm_at(
    stopped: Option<&'static str>,
    memory_waiting: bool,
    last: Option<SwitchEvent>,
    recent: &VecDeque<Instant>,
    now: Instant,
) -> Option<&'static str> {
    stopped.or_else(|| {
        if memory_waiting {
            return Some("reorganization_shared_byte_budget_waiting");
        }
        if last.is_some_and(|event| event.depth > 6) {
            return Some("reorganization_depth_exceeds_six");
        }
        // Keep the recorded SwitchEvent unchanged. Only the current frequency
        // alarm expires as retained switch instants leave the rolling hour.
        let active = recent
            .iter()
            .filter(|time| now.saturating_duration_since(**time).as_secs() < 3600)
            .count();
        (active > 3).then_some("reorganization_frequency_exceeds_three_per_hour")
    })
}

fn checkpoint_fence(store: &Store) -> Option<(u64, Hash)> {
    #[cfg(feature = "eng2-runtime")]
    {
        store.finality_fence()
    }
    #[cfg(not(feature = "eng2-runtime"))]
    {
        let _ = store;
        None
    }
}

impl Reorganization {
    fn invalidate_progress(&self) {
        #[cfg(feature = "eng2-runtime")]
        if let Some(hub) = self
            .progress_hub
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            hub.invalidate_progress_context();
        }
    }
    pub(super) fn stop(&mut self, reason: &'static str) {
        self.invalidate_progress();
        self.stopped = Some(reason);
    }

    fn best_candidate(&mut self, store: &Store) -> Result<Option<Hash>, String> {
        let revision = self.branches.selection_revision();
        let fence = checkpoint_fence(store);
        if revision != self.cached_revision || fence != self.cached_fence {
            let (best, conflict) = self.branches.select_candidate(fence)?;
            self.cached_candidate = best;
            self.cached_checkpoint_conflict = conflict;
            self.cached_revision = revision;
            self.cached_fence = fence;
        }
        Ok(self.cached_candidate)
    }
    pub(super) fn paused(&self) -> bool {
        self.active.is_some() || self.stopped.is_some() || self.memory_admission.is_waiting()
    }
}

impl Driver {
    #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    pub(crate) fn configure_owner_fault(
        &mut self,
        controller: Option<super::super::owner_fault::Controller>,
    ) {
        self.store.set_owner_fault(controller);
    }
    // Checkpoint archives commit after canonical savepoint capture. A restore
    // or a crash at that boundary can therefore require the current archive
    // to be recreated from the authenticated committed state.
    fn archive_reorganization_boundary(&mut self) -> Result<(), String> {
        let height = self.store.engine().state().height();
        if height > 0 && height.is_multiple_of(crate::eng2::runtime_export::CHECKPOINT_INTERVAL) {
            match self.store.archive_checkpoint_anchor(self.imports) {
                Ok(()) => self.last_archive_error = None,
                Err(error) => {
                    self.last_archive_error = Some(error.clone());
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    /// Seed the accepted header order before any competing header is received.
    /// The raw archive is a separate database, never a canonical savepoint table.
    pub fn enable_reorganization(&mut self, branches: BranchStore) -> Result<(), String> {
        self.enable_reorganization_with_budget(branches, crate::p2p::Budget::new(256 * 1024 * 1024))
    }
    pub fn enable_reorganization_with_budget(
        &mut self,
        mut branches: BranchStore,
        memory: crate::p2p::Budget,
    ) -> Result<(), String> {
        if self.reorganization.is_some() {
            return Err("reorganization archive already configured".into());
        }
        if self
            .forward_discovery
            .as_ref()
            .is_some_and(|discovery| !discovery.uses_budget(&memory))
        {
            return Err("body lifecycle budget differs from original discovery owner".into());
        }
        let height = self.store.engine().state().height();
        let refused = !self.store.engine().genesis().checkpoint_fork_choice()
            && branches.has_deep_refusal(height, self.store.engine().state().tip())?;
        branches.archive_canonical_suffix(&self.store, height)?;
        self.archive_reorganization_boundary()?;
        #[cfg(all(unix, feature = "eng2-runtime"))]
        self.store.remove_superseded_generations();
        let discovery = match self.forward_discovery.take() {
            Some(discovery) => discovery,
            None => crate::eng2::branches::discovery::runtime::Discovery::new(
                self.store.engine().state().network(),
                self.store.engine().genesis().id(),
                crate::eng2::branches::discovery::runtime::resident_limits(),
                crate::eng2::network::discovery_now_ms(),
                memory.clone(),
            )
            .map_err(|e| e.to_string())?,
        };
        let cached_fence = checkpoint_fence(&self.store);
        let (cached_candidate, cached_checkpoint_conflict) =
            branches.select_candidate(cached_fence)?;
        let cached_revision = branches.selection_revision();
        let pending_restart = !self.store.engine().genesis().checkpoint_fork_choice()
            && cached_candidate
                .is_some_and(|candidate| candidate != self.store.engine().state().tip());
        self.reorganization = Some(Reorganization {
            #[cfg(feature = "eng2-runtime")]
            progress_hub: self.header_hub.as_ref().map(std::sync::Arc::downgrade),
            branches,
            discovery,
            memory,
            memory_admission: MemoryAdmission::default(),
            active: None,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            shadow: shadow::Scheduler::default(),
            pending_restart,
            #[cfg(feature = "eng2-runtime")]
            depth_warning: None,
            cached_candidate,
            cached_revision,
            cached_fence,
            cached_checkpoint_conflict,
            stopped: refused.then_some(DEEP_REFUSAL),
            recent: VecDeque::new(),
            last: None,
        });
        Ok(())
    }

    pub fn activities_allowed(&self) -> bool {
        self.store.ensure_exportable().is_ok()
            && self
                .reorganization
                .as_ref()
                .is_none_or(|state| !state.paused() && !state.pending_restart)
    }

    pub fn template_generation(&self) -> u64 {
        self.template_generation
    }

    pub fn reorganization_status(&self) -> &'static str {
        match &self.reorganization {
            Some(state) if state.stopped.is_some() => "manual_recovery_required",
            Some(state) if state.active.is_some() => "applying_validated_branch",
            #[cfg(all(unix, feature = "eng2-runtime"))]
            Some(state) if state.shadow.active() => "verifying_shadow_branch",
            Some(state) if state.memory_admission.is_waiting() => "waiting_for_shared_byte_budget",
            Some(state) if state.pending_restart => "resuming_best_branch",
            Some(_) => "ready",
            None => "unconfigured",
        }
    }

    pub fn reorganization_alarm(&self) -> Option<&'static str> {
        self.reorganization.as_ref().and_then(|state| {
            #[cfg(all(unix, feature = "eng2-runtime"))]
            if let Some(alarm) = state.shadow.alarm() {
                return Some(alarm);
            }
            current_alarm_at(
                state.stopped,
                state.memory_admission.is_waiting(),
                state.last,
                &state.recent,
                Instant::now(),
            )
            .or_else(|| {
                state
                    .cached_checkpoint_conflict
                    .map(|_| "reorganization_checkpoint_conflict")
            })
        })
    }

    /// Recent independently verified competing path; advisory only.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn reorganization_depth_warning(&self) -> Option<serde_json::Value> {
        self.reorganization
            .as_ref()?
            .depth_warning?
            .status_at(Instant::now())
    }

    #[cfg(all(unix, feature = "eng2-runtime"))]
    pub(crate) fn reorganization_last_failure(&self) -> Option<&str> {
        self.reorganization.as_ref()?.shadow.last_failure()
    }

    /// One bounded numeric admission observation, independent of completed switches.
    pub fn reorganization_memory_diagnostic(&self) -> Option<serde_json::Value> {
        self.reorganization
            .as_ref()
            .and_then(|state| state.memory_admission.diagnostic())
    }

    pub fn last_reorganization(&self) -> Option<SwitchEvent> {
        self.reorganization.as_ref().and_then(|state| state.last)
    }

    pub fn retain_competing_headers(&mut self, headers: &VerifiedHeaders) -> Result<(), String> {
        if !self.activities_allowed() {
            return Err("canonical switching pauses competitor admission".into());
        }
        self.reorganization
            .as_mut()
            .ok_or("independent branch archive unavailable")?
            .branches
            .retain_verified_headers(headers)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn admit_fast_competitor(
        &mut self,
        header: &Header,
        peer: Hash,
    ) -> Result<bool, String> {
        if !self.store.engine().genesis().checkpoint_fork_choice() {
            return Ok(true);
        }
        let Some(state) = &mut self.reorganization else {
            return Ok(false);
        };
        state.discovery.admit_fast_competitor(
            header,
            peer,
            crate::eng2::network::discovery_now_ms(),
        )
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn retain_fast_headers(&mut self, headers: &[Header]) -> Result<(), String> {
        if !self.activities_allowed() {
            return Ok(());
        }
        if let Some(state) = &mut self.reorganization {
            for header in headers {
                if !state.branches.retain_incremental_header(header)? {
                    break;
                }
            }
        }
        Ok(())
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn retain_fast_body(
        &mut self,
        header: &Header,
        body: &Body,
    ) -> Result<bool, String> {
        if !self.activities_allowed() {
            return Ok(false);
        }
        let policy = self.store.engine().body_policy();
        let Some(state) = &mut self.reorganization else {
            return Ok(false);
        };
        if !state.branches.retain_incremental_header(header)? {
            return Ok(false);
        }
        state.branches.retain_body(header, body, policy)?;
        Ok(true)
    }
    pub fn retain_competing_body(&mut self, header: &Header, body: &Body) -> Result<(), String> {
        if !self.activities_allowed() {
            return Err("canonical switching pauses competitor admission".into());
        }
        let policy = self.store.engine().body_policy();
        self.reorganization
            .as_mut()
            .ok_or("independent branch archive unavailable")?
            .branches
            .retain_body(header, body, policy)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn capture_checkpoint_headers(
        &self,
    ) -> Result<Option<crate::eng2::branches::CheckpointHeaders>, String> {
        self.reorganization
            .as_ref()
            .map(|state| state.branches.capture_checkpoint_headers())
            .transpose()
    }
    pub(super) fn branch_header(&self, id: Hash) -> Result<Option<Header>, String> {
        self.reorganization
            .as_ref()
            .map(|state| state.branches.entry(id))
            .transpose()
            .map(|entry| entry.flatten().map(|entry| entry.header))
    }
    pub(super) fn branch_block_size(&self, id: Hash) -> Result<Option<usize>, String> {
        self.reorganization
            .as_ref()
            .map(|state| state.branches.body_size(id))
            .transpose()
            .map(Option::flatten)
    }
    pub(super) fn branch_executed(&self, id: Hash) -> Result<bool, String> {
        let Some(state) = self.reorganization.as_ref() else {
            return Ok(false);
        };
        Ok(state
            .branches
            .entry(id)?
            .is_some_and(|entry| entry.status == crate::eng2::branches::Status::Executed))
    }
    pub(super) fn branch_block(&self, id: Hash) -> Result<(Header, Body), String> {
        let state = self
            .reorganization
            .as_ref()
            .ok_or("independent branch archive unavailable")?;
        let header = state
            .branches
            .entry(id)?
            .ok_or("retained branch header missing")?
            .header;
        let body = state
            .branches
            .body(id, self.store.engine().body_policy())?
            .ok_or("retained branch body missing")?;
        Ok((header, body))
    }

    /// Called only after the fixed candidate has complete independent materials.
    /// Prevalidation failure leaves the old canonical state untouched.
    fn begin_reorganization(
        &mut self,
        candidate: Hash,
        before_restore: impl FnOnce(u64) -> Result<(), String>,
    ) -> Result<bool, String> {
        let mut state = self
            .reorganization
            .take()
            .ok_or("independent branch archive unavailable")?;
        let result = self.begin_switch_inner(&mut state, candidate, before_restore);
        if result.is_err() && state.stopped.is_none() {
            state.stop("reorganization_preflight_unavailable");
        }
        self.reorganization = Some(state);
        result
    }

    fn begin_switch_inner(
        &mut self,
        state: &mut Reorganization,
        candidate: Hash,
        before_restore: impl FnOnce(u64) -> Result<(), String>,
    ) -> Result<bool, String> {
        if state.stopped.is_some() || state.active.is_some() {
            return Err("canonical switching is already paused".into());
        }
        let current = self.store.engine().state().tip();
        if candidate == current {
            state.memory_admission.cancel_wait();
            state.pending_restart = false;
            return Ok(false);
        }
        match state.memory_admission.ready_for_retry(Instant::now()) {
            Ok(true) => (),
            Ok(false) => return Ok(false),
            Err(failure) => {
                state.stop(failure.alarm());
                return Err(failure.alarm().into());
            }
        }
        let path = state.branches.candidate_path(current, candidate)?;
        if self.store.engine().genesis().checkpoint_fork_choice() {
            if checkpoint_fence(&self.store).is_some_and(|(height, id)| {
                path.ancestor_height < height
                    || (path.ancestor_height == height && path.ancestor_id != id)
            }) {
                state.cached_checkpoint_conflict = Some(candidate);
                state.pending_restart = false;
                return Ok(false);
            }
            if path.cumulative_work <= self.store.engine().state().chain().cumulative_work {
                state.pending_restart = false;
                return Ok(false);
            }
        }
        #[cfg(feature = "eng2-runtime")]
        if let Some(warning) = ForkDepthWarning::from_path(&path, Instant::now()) {
            state.depth_warning = Some(warning);
        }
        if path.removed.len() > 24 {
            state.invalidate_progress();
            return refuse_depth(&mut state.stopped, || {
                state.branches.persist_deep_refusal(
                    self.store.engine().state().height(),
                    current,
                    candidate,
                    &path,
                )
            });
        }
        let policy = self.store.engine().body_policy();
        let budget = ReplacementBudget {
            max_blocks: 256,
            max_body_bytes: 4 * 1024 * 1024 * 1024,
            max_elapsed: std::time::Duration::from_secs(900),
        };
        if path.replacement.len() > budget.max_blocks {
            state.stop("reorganization_local_block_budget_deferred");
            return Err("replacement exceeds local block budget".into());
        }
        // Read only persisted lengths before any archive copy, body decode or
        // replay-plan construction. Missing new material remains pending.
        let mut body_bytes = 0u64;
        let mut largest_body = 0usize;
        for id in &path.replacement {
            let Some(bytes) = state.branches.body_size(*id)? else {
                return Ok(false);
            };
            body_bytes = body_bytes
                .checked_add(bytes as u64)
                .ok_or("replay byte budget overflow")?;
            largest_body = largest_body.max(bytes);
        }
        for height in path.ancestor_height + 1..=self.store.engine().state().height() {
            let bytes = self.store.block_size(height)?;
            body_bytes = body_bytes
                .checked_add(bytes as u64)
                .ok_or("replay byte budget overflow")?;
            largest_body = largest_body.max(bytes);
        }
        if body_bytes > budget.max_body_bytes || largest_body > policy.max_body_bytes {
            state.stop("reorganization_local_byte_budget_deferred");
            return Err("replay materials exceed local byte budget".into());
        }
        // Plans and append load one body at a time. Hold the shared reservation
        // through preflight, prevalidation and every replay transaction. This
        // accounts for encoded/decoded proof-byte scratch, not total process RSS.
        state.invalidate_progress();
        let raw_memory =
            match state
                .memory_admission
                .try_acquire(&state.memory, largest_body, Instant::now())
            {
                Ok(Some(reservation)) => reservation,
                // No restore, body allocation, blocking wait or permanent refusal.
                // The caller releases the owner lock before the next bounded tick;
                // existing network guards can finish and release their own charge.
                Ok(None) => return Ok(false),
                Err(failure) => {
                    state.stop(failure.alarm());
                    return Err(failure.alarm().into());
                }
            };
        let prepared = (|| {
            state
                .branches
                .archive_canonical_suffix(&self.store, path.ancestor_height)?;
            state.branches.prepare_switch(current, candidate, policy)
        })();
        let plan = match prepared {
            Ok(plan) => plan,
            Err(error) => {
                state.stop("reorganization_original_material_or_preflight_failed");
                return Err(error);
            }
        };

        let (height, ancestor, _) = plan.replacement.ancestor();
        let preview = self.store.prevalidate_replacement(
            height,
            ancestor,
            &plan.path.replacement,
            budget,
            self.verifier.as_ref(),
            |index| {
                state
                    .branches
                    .replay_block(&plan.replacement, index, policy)
            },
        );
        let preview = match preview {
            Ok(preview) => preview,
            Err(ReplacementFailure::Rejected { index, .. }) => {
                let id = *plan
                    .path
                    .replacement
                    .get(index)
                    .ok_or("rejected index missing")?;
                if let Err(error) = state.branches.mark_invalid(id) {
                    state.stop("reorganization_invalid_mark_unavailable");
                    return Err(error);
                }
                state.pending_restart = state
                    .best_candidate(&self.store)?
                    .is_some_and(|candidate| candidate != current);
                return Ok(false);
            }
            Err(error) => {
                state.stop("reorganization_prevalidation_deferred");
                return Err(error.to_string());
            }
        };
        if preview.tip() != candidate || preview.cumulative_work() != plan.path.cumulative_work {
            state.stop("reorganization_verified_work_or_identity_differs");
            return Err("complete replacement differs from qualified header path".into());
        }
        let generation = match self.template_generation.checked_add(1) {
            Some(value) => value,
            None => {
                state.stop("reorganization_template_generation_exhausted");
                return Err("template generation exhausted".into());
            }
        };
        if let Err(error) = before_restore(height) {
            state.stop("reorganization_output_barrier_failed");
            return Err(error);
        }
        #[cfg(feature = "eng2-runtime")]
        self.invalidate_verification();
        self.template_generation = generation;
        self.padding.discard_unpublished_template();
        // Do not automatically resurrect transactions from the removed suffix.
        self.pending = match pending_pool(self.store.engine().state().network()) {
            Ok(pool) => pool,
            Err(error) => {
                state.stop("reorganization_pending_pool_unavailable");
                return Err(error);
            }
        };
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        self.store
            .arm_owner_fault(super::super::owner_fault::Switch {
                old_tip: current,
                candidate,
                ancestor_id: ancestor,
                ancestor_height: height,
                replacement_height: height
                    .checked_add(plan.path.replacement.len() as u64)
                    .ok_or("owner fault replacement height overflow")?,
            })?;
        let replay = match self.store.begin_prevalidated_replacement(preview, |index| {
            state
                .branches
                .replay_block(&plan.replacement, index, policy)
        }) {
            Ok(replay) => replay,
            Err(error) => {
                state.stop("reorganization_ancestor_restore_failed");
                return Err(error.to_string());
            }
        };
        if let Err(error) = self.archive_reorganization_boundary() {
            state.stop("reorganization_ancestor_checkpoint_archive_failed");
            return Err(error);
        }
        state.active = Some(Active {
            plan,
            replay,
            _raw_memory: raw_memory,
        });
        Ok(true)
    }

    /// At most one normal append transaction per owner turn. Every intermediate
    /// prefix is committed, authenticated and recoverable through ordinary sync.
    pub fn advance_reorganization(&mut self) -> Result<bool, String> {
        let Some(mut state) = self.reorganization.take() else {
            return Ok(false);
        };
        let result = self.advance_switch_inner(&mut state);
        if result.is_err() && state.stopped.is_none() {
            state.stop("reorganization_completion_unavailable");
        }
        self.reorganization = Some(state);
        result
    }

    fn advance_switch_inner(&mut self, state: &mut Reorganization) -> Result<bool, String> {
        if state.stopped.is_some() {
            return Ok(false);
        }
        let Some(mut active) = state.active.take() else {
            return Ok(false);
        };
        let result = (|| {
            let index = active.replay.next_index();
            let (header, body) = state.branches.replay_block(
                &active.plan.replacement,
                index,
                self.store.engine().body_policy(),
            )?;
            let committed = self
                .store
                .append_prevalidated(&mut active.replay, &header, &body, self.verifier.as_ref())
                .map_err(|error| error.to_string())?;
            state.branches.record_execution(&committed)?;
            self.archive_reorganization_boundary()?;
            Ok::<(), String>(())
        })();
        if let Err(error) = result {
            // Unexpected storage/material/re-execution failures are local. They
            // must not permanently invalidate a branch or release activity gates.
            state.stop("reorganization_append_or_material_failed");
            state.active = Some(active);
            return Err(error);
        }
        if !active.replay.is_complete() {
            state.active = Some(active);
            return Ok(true);
        }
        if let Err(error) = self.store.ensure_exportable() {
            state.stop("reorganization_final_authentication_failed");
            state.active = Some(active);
            return Err(error);
        }
        if self.store.engine().state().tip() != active.replay.tip() {
            state.stop("reorganization_final_state_differs");
            return Err("replacement final identity differs".into());
        }
        #[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        if let Err(error) = self.store.complete_owner_fault() {
            state.stop("owner_fault_boundary_not_reached");
            state.active = Some(active);
            return Err(error);
        }
        // Unused private proofs can retain an ancestor anchor across a switch.
        // Prune only against the complete authenticated replacement, while the
        // activity gate still excludes producers and wallet admissions.
        self.padding.prune(self.store.engine().state().chain())?;
        let now = Instant::now();
        while state
            .recent
            .front()
            .is_some_and(|time| now.duration_since(*time).as_secs() >= 3600)
        {
            state.recent.pop_front();
        }
        state.recent.push_back(now);
        while state.recent.len() > 4 {
            state.recent.pop_front();
        }
        state.last = Some(SwitchEvent {
            depth: active.plan.path.removed.len(),
            ancestor_height: active.plan.path.ancestor_height,
            old_tip: active
                .plan
                .path
                .removed
                .first()
                .copied()
                .unwrap_or(active.plan.path.ancestor_id),
            new_tip: active.replay.tip(),
            frequent: state.recent.len() > 3,
        });
        self.bootstrap
            .reconcile(now, |provider| provider.check_current(&self.store).is_ok());
        self.bootstrap_receipt_height = 0;
        state.pending_restart = state
            .best_candidate(&self.store)?
            .is_some_and(|candidate| candidate != self.store.engine().state().tip());
        Ok(true)
    }

    /// Search for other branches as if the node had just started. The selected
    /// chain, retained blocks and a running switch are not changed.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn restart_branch_search(&mut self) -> Result<(), String> {
        let Some(state) = &mut self.reorganization else {
            return Ok(());
        };
        state
            .discovery
            .restart(crate::eng2::network::discovery_now_ms())?;
        #[cfg(unix)]
        state.shadow.retry_now();
        Ok(())
    }

    /// This inspects only persisted, qualified candidates. Raw discovery and
    /// complete body acquisition remain separately bounded network operations.
    pub fn reorganization_tick(
        &mut self,
        before_restore: impl FnOnce(u64) -> Result<(), String>,
    ) -> Result<(), String> {
        if let Some(state) = &mut self.reorganization {
            state
                .discovery
                .renew_body_window(crate::eng2::network::discovery_now_ms())?;
        }
        #[cfg(all(unix, feature = "eng2-runtime"))]
        if self.store.engine().genesis().checkpoint_fork_choice() {
            if self.extend_from_retained()? {
                return Ok(());
            }
            let Some(mut state) = self.reorganization.take() else {
                return Ok(());
            };
            let result = self.shadow_tick(&mut state, before_restore);
            self.reorganization = Some(state);
            return result;
        }
        if self
            .reorganization
            .as_ref()
            .is_some_and(|state| state.active.is_some() || state.stopped.is_some())
        {
            self.advance_reorganization()?;
            return Ok(());
        }
        let candidate = match self
            .reorganization
            .as_mut()
            .map(|state| state.best_candidate(&self.store))
            .transpose()
        {
            Ok(candidate) => candidate.flatten(),
            Err(error) => {
                if let Some(state) = &mut self.reorganization {
                    state.stop("reorganization_branch_store_unavailable");
                }
                return Err(error);
            }
        };
        if let Some(candidate) = candidate {
            self.begin_reorganization(candidate, before_restore)?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
mod tests;

#[cfg(test)]
mod refusal_tests {
    use super::*;
    #[test]
    fn persistent_write_failure_stops_before_propagating_and_never_relabels_success() {
        for persist_result in [Ok(()), Err("write unavailable".into())] {
            let mut stopped = None;
            let result = refuse_depth(&mut stopped, || persist_result);
            assert_eq!(stopped, Some(DEEP_REFUSAL));
            assert!(result.is_err());
            assert_ne!(result, Ok(true));
        }
    }
}

#[cfg(test)]
mod memory_gate_tests {
    use super::*;
    #[test]
    fn shared_memory_wait_uses_the_live_activity_gate_and_releases_after_admission() {
        let fixture = crate::eng2::branches::tests::Fixture::new();
        let rules = crate::eng2::selection::HeaderRules {
            network: [17; 32],
            genesis: [2; 32],
            genesis_timestamp: 1,
            genesis_target: [255; 32],
            target_interval: 300,
            asert_half_life: siworld_core::pow::AsertHalfLife::FourHours,
            pow_iterations: 0,
            pow_algorithm: siworld_core::pow::Algorithm::SequentialBlake3,
            max_headers: 128,
        };
        let branches = BranchStore::create(
            &fixture.path(),
            rules,
            crate::eng2::branches::Limits {
                maximum_headers: 128,
                maximum_body_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        let discovery = crate::eng2::branches::discovery::runtime::Discovery::new(
            [17; 32],
            [2; 32],
            crate::eng2::branches::discovery::Limits {
                maximum_candidates: 8,
                maximum_peers: 8,
                maximum_requests: 1024,
                maximum_headers: 2048,
                maximum_headers_per_candidate: 256,
                maximum_body_bytes: 4 * 1024 * 1024 * 1024,
                maximum_attempts_per_header: 4,
                candidate_lifetime_ms: 900_000,
                window_ms: 3_600_000,
            },
            0,
            crate::p2p::Budget::default(),
        )
        .unwrap();
        let mut state = Reorganization {
            #[cfg(feature = "eng2-runtime")]
            progress_hub: None,
            branches,
            discovery,
            memory: crate::p2p::Budget::new(65540),
            memory_admission: MemoryAdmission::default(),
            active: None,
            #[cfg(all(unix, feature = "eng2-runtime"))]
            shadow: shadow::Scheduler::default(),
            pending_restart: false,
            #[cfg(feature = "eng2-runtime")]
            depth_warning: None,
            cached_candidate: None,
            cached_revision: 0,
            cached_fence: None,
            cached_checkpoint_conflict: None,
            stopped: None,
            recent: VecDeque::new(),
            last: None,
        };
        let now = Instant::now();
        assert!(!state.paused());
        let held = state.memory.reserve(1).unwrap();
        assert!(
            state
                .memory_admission
                .try_acquire(&state.memory, 1, now)
                .unwrap()
                .is_none()
        );
        assert!(state.paused());
        assert!(state.stopped.is_none() && state.active.is_none() && state.last.is_none());
        drop(held);
        let reservation = state
            .memory_admission
            .try_acquire(&state.memory, 1, now + shared_memory::RETRY_INTERVAL)
            .unwrap()
            .unwrap();
        assert!(!state.paused());
        assert!(state.stopped.is_none() && state.active.is_none() && state.last.is_none());
        drop(reservation);
        assert_eq!(state.memory.available().unwrap(), 65540);
    }
}
