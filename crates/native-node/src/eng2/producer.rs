//! Concrete legacy native production using the versioned economic reward plan.

use super::{body::Body, execution::Engine, genesis::FeeMode, header::Header};
use crate::{
    pool::Padding,
    producer::{
        CandidateError, CandidatePosition, MiningSettings, PreparedCandidate, TemplateState,
        prepare_candidate_positions, prove_candidate,
    },
    proofs::{NativeProver, NativeVerifier},
    wire::Hash,
};
use zeroize::Zeroizing;

#[cfg(all(
    feature = "eng2-runtime",
    any(target_os = "macos", all(target_os = "linux", feature = "linux-miner"))
))]
pub(super) mod mac_mining;
#[cfg(feature = "eng2-runtime")]
mod parallel;
#[cfg(feature = "eng2-runtime")]
pub(crate) use parallel::{Batch, NonceCursor, SearchControl};

pub struct ProducedBlock {
    pub header: Header,
    pub body: Body,
    /// Private encryption receipts. Never publish or log this material.
    pub reward_secret: Zeroizing<Vec<u8>>,
}

/// Create actual native settlement, derive the execution template through the
/// same verifier path as admission, then search a bounded native nonce range.
/// This operation changes no canonical state or durable storage.
#[allow(clippy::too_many_arguments)]
pub fn assemble(
    engine: &Engine,
    prover: &NativeProver,
    verifier: &NativeVerifier,
    positions: Vec<Padding>,
    timestamp: u64,
    settings: &MiningSettings,
    max_attempts: u64,
) -> Result<ProducedBlock, String> {
    assemble_with_operations(
        engine,
        prover,
        verifier,
        positions,
        timestamp,
        settings,
        max_attempts,
        None,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_with_operations(
    engine: &Engine,
    prover: &NativeProver,
    verifier: &NativeVerifier,
    positions: Vec<Padding>,
    timestamp: u64,
    settings: &MiningSettings,
    max_attempts: u64,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
) -> Result<ProducedBlock, String> {
    if max_attempts == 0 {
        return Err("production requires a positive work budget".into());
    }
    prepare(
        engine, positions, timestamp, settings, operations, issuances,
    )?
    .prove(prover)?
    .prepare_work(engine, verifier)?
    .mine(max_attempts)
}

/// Bounded current-parent material. No chain carrier or permanent row is owned.
pub struct PreparedBlock {
    parent: Hash,
    timestamp: u64,
    profile: Hash,
    candidate: PreparedCandidate,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
}
pub struct ProvedBlock {
    parent: Hash,
    timestamp: u64,
    body: Body,
    reward_secret: Zeroizing<Vec<u8>>,
}
pub struct Work {
    header: Header,
    body: Body,
    pow_iterations: u64,
    randomx: Option<super::proof_of_work::MiningKeys>,
    reward_secret: Zeroizing<Vec<u8>>,
    clock: Option<super::state_components::CommitmentClock>,
}

#[cfg(all(test, feature = "eng2-runtime"))]
pub(super) fn search_fixture(header: Header) -> Work {
    Work {
        header,
        body: crate::eng2::body::tests::body(),
        pow_iterations: 0,
        randomx: None,
        reward_secret: Zeroizing::new(Vec::new()),
        clock: None,
    }
}

#[cfg(all(test, feature = "eng2-runtime"))]
pub(super) fn proved_fixture(parent: Hash, timestamp: u64, body: Body) -> ProvedBlock {
    ProvedBlock {
        parent,
        timestamp,
        body,
        reward_secret: Zeroizing::new(Vec::new()),
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Search {
    Found(ProducedBlock),
    Pending(Work),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrepareError {
    FeeMode,
    Height,
    FundAllocation,
    Economics,
    Candidate(CandidateError),
}
impl PrepareError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::FeeMode => "production_requires_legacy_fee_mode",
            Self::Height => "production_height_overflow",
            Self::FundAllocation => "production_fund_allocation_missing",
            Self::Economics => "production_reward_plan_rejected",
            Self::Candidate(error) => error.code(),
        }
    }
}

/// Prepare against the current state while the owner is briefly borrowed.
/// Native settlement proving and nonce search are explicit later operations.
pub fn prepare(
    engine: &Engine,
    positions: Vec<Padding>,
    timestamp: u64,
    settings: &MiningSettings,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
) -> Result<PreparedBlock, String> {
    prepare_checked(
        engine, positions, timestamp, settings, operations, issuances,
    )
    .map_err(|error| error.code().into())
}

pub(crate) fn prepare_checked(
    engine: &Engine,
    positions: Vec<Padding>,
    timestamp: u64,
    settings: &MiningSettings,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
) -> Result<PreparedBlock, PrepareError> {
    prepare_positions(
        engine,
        positions
            .into_iter()
            .map(CandidatePosition::Ready)
            .collect(),
        timestamp,
        settings,
        operations,
        issuances,
    )
}

pub(super) fn prepare_positions(
    engine: &Engine,
    positions: Vec<CandidatePosition>,
    timestamp: u64,
    settings: &MiningSettings,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
) -> Result<PreparedBlock, PrepareError> {
    let state = engine.state();
    if state.fee_mode() != FeeMode::LegacyMiner {
        return Err(PrepareError::FeeMode);
    }
    prepare_for_state(
        engine,
        state.chain(),
        state.economics(),
        positions,
        timestamp,
        settings,
        operations,
        issuances,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_for_state(
    engine: &Engine,
    state: &impl TemplateState,
    economics: &crate::eng2_economics::EconomicState,
    positions: Vec<CandidatePosition>,
    timestamp: u64,
    settings: &MiningSettings,
    operations: Option<crate::eng2_operations::PendingOperations>,
    issuances: Vec<crate::issuance::IssuanceRecord>,
) -> Result<PreparedBlock, PrepareError> {
    let height = state.height().checked_add(1).ok_or(PrepareError::Height)?;
    let allocation = engine
        .state()
        .chain()
        .config
        .fund_allocation
        .as_ref()
        .ok_or(PrepareError::FundAllocation)?;
    let (_, reward) = economics
        .prepare(height, settings.mode, allocation)
        .map_err(|_| PrepareError::Economics)?;
    let candidate = prepare_candidate_positions(
        state,
        positions,
        timestamp,
        settings,
        crate::state::plan_from_allocation(&reward),
        engine.genesis().slot_rule(),
    )
    .map_err(PrepareError::Candidate)?;
    Ok(PreparedBlock {
        parent: state.tip(),
        timestamp,
        profile: engine.body_policy().profile,
        candidate,
        operations,
        issuances,
    })
}

impl PreparedBlock {
    /// Run the actual prover without borrowing the live chain owner.
    pub fn prove(self, prover: &NativeProver) -> Result<ProvedBlock, String> {
        self.prove_with(|candidate| prove_candidate(prover, candidate))
    }

    #[cfg(feature = "eng2-runtime")]
    pub(super) fn prove_overlapping(
        self,
        prover: &NativeProver,
        workers: &rayon::ThreadPool,
        parallel_padding: std::num::NonZeroUsize,
    ) -> Result<ProvedBlock, String> {
        self.prove_with(|candidate| candidate.prove_overlapping(prover, workers, parallel_padding))
    }

    fn prove_with(
        self,
        prove: impl FnOnce(PreparedCandidate) -> Result<crate::producer::ProducedBlock, String>,
    ) -> Result<ProvedBlock, String> {
        let produced = prove(self.candidate)?;
        let mut body = Body {
            network: produced.block.network,
            height: produced.block.height,
            profile: self.profile,
            transactions: produced.block.transactions,
            reward_mode: produced.block.reward_mode,
            rewards: produced.block.rewards,
            fee_output: super::execution::legacy_fee_output(),
            fund_claims: Vec::new(),
            governance: Vec::new(),
            issuances: self.issuances,
            settlement_proof: produced.block.settlement_proof,
        };
        if let Some(operations) = self.operations {
            operations.attach_to(&mut body)?;
        }
        Ok(ProvedBlock {
            parent: self.parent,
            timestamp: self.timestamp,
            body,
            reward_secret: produced.reward_secret,
        })
    }
}
impl ProvedBlock {
    pub fn parent(&self) -> Hash {
        self.parent
    }
    /// Independently verify the real proof and derive the current execution
    /// template. A changed parent rejects the stale candidate before work.
    pub fn prepare_work(self, engine: &Engine, verifier: &NativeVerifier) -> Result<Work, String> {
        self.check_parent(engine)?;
        let (header, clock) = engine.prepare_timed_header(&self.body, self.timestamp, verifier)?;
        self.into_work(engine, header, clock)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(super) fn prepare_staged_search(
        self,
        engine: &Engine,
        verifier: &NativeVerifier,
    ) -> Result<(Work, super::execution::SettlementCheck), String> {
        self.check_parent(engine)?;
        let (header, (check, clock)) =
            engine.prepare_staged_search_header(&self.body, self.timestamp, verifier)?;
        Ok((self.into_work(engine, header, clock)?, check))
    }

    fn check_parent(&self, engine: &Engine) -> Result<(), String> {
        if engine.state().tip() != self.parent
            || engine.state().height().checked_add(1) != Some(self.body.height)
        {
            return Err("proved candidate parent changed".into());
        }
        Ok(())
    }

    fn into_work(
        self,
        engine: &Engine,
        header: Header,
        clock: super::state_components::CommitmentClock,
    ) -> Result<Work, String> {
        let config = &engine.state().chain().config;
        let randomx = if config.pow_algorithm() == siworld_core::pow::Algorithm::SiworldRandomX {
            Some(super::proof_of_work::MiningKeys::for_template(
                engine.genesis().id(),
                &header,
                engine.state().chain(),
            )?)
        } else {
            None
        };
        let commitment = header.execution_commitment;
        Ok(Work {
            header,
            body: self.body,
            pow_iterations: config.pow_iterations,
            randomx,
            reward_secret: self.reward_secret,
            // Without an exact match the template simply keeps its first time.
            clock: (clock.commitment_at(self.timestamp)? == commitment).then_some(clock),
        })
    }
}
impl Work {
    /// Move an unpublished template to a later block time. The body, its proofs
    /// and the reward stay the same. Search has no progress that could be lost.
    /// Returns whether the header changed.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn advance_time(&mut self, now: u64) -> Result<bool, String> {
        let Some(clock) = self.clock.as_ref().filter(|_| now > self.header.timestamp) else {
            return Ok(false);
        };
        self.header.execution_commitment = clock.commitment_at(now)?;
        self.header.timestamp = now;
        Ok(true)
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn header(&self) -> &Header {
        &self.header
    }
    pub fn parent(&self) -> Hash {
        self.header.parent
    }
    pub fn next_nonce(&self) -> u64 {
        self.header.nonce
    }
    /// Search outside the owner lock. Admission still checks the exact current
    /// parent, all proofs and complete state commitment before durable commit.
    pub fn mine(self, max_attempts: u64) -> Result<ProducedBlock, String> {
        match self.search(max_attempts)? {
            Search::Found(block) => Ok(block),
            Search::Pending(_) => Err("native production work budget exhausted".into()),
        }
    }
    /// One bounded slice permits resident cancellation, parent refresh and
    /// progress export between slices without rebuilding a proved template.
    pub fn search(self, max_attempts: u64) -> Result<Search, String> {
        self.search_until(max_attempts, || false)
    }
    /// Cancellation is checked before each hash, preserving the same immutable
    /// candidate body and returning ownership of unfinished nonce work.
    pub(crate) fn search_until(
        mut self,
        max_attempts: u64,
        mut stopped: impl FnMut() -> bool,
    ) -> Result<Search, String> {
        if max_attempts == 0 {
            return Err("production requires a positive work budget".into());
        }
        let seed = self
            .header
            .pow_seed()
            .map_err(|_| "invalid production header")?;
        let dataset = if let Some(keys) = self.randomx {
            let Some(dataset) = super::proof_of_work::fast_dataset(keys, 1)? else {
                return Ok(Search::Pending(self));
            };
            Some(dataset)
        } else {
            None
        };
        let mut vm = dataset.as_ref().map(|dataset| dataset.vm()).transpose()?;
        for _ in 0..max_attempts {
            if stopped() {
                return Ok(Search::Pending(self));
            }
            let nonce = self.header.nonce;
            let digest = if let Some(vm) = &mut vm {
                vm.hash_header(seed, nonce)
            } else {
                siworld_core::pow::pow_hash(&seed, nonce, self.pow_iterations)
            };
            if siworld_core::pow::meets_target(&digest, &self.header.target) {
                self.header.nonce = nonce;
                return Ok(Search::Found(ProducedBlock {
                    header: self.header,
                    body: self.body,
                    reward_secret: self.reward_secret,
                }));
            }
            self.header.nonce = nonce.checked_add(1).ok_or("native nonce range exhausted")?;
        }
        Ok(Search::Pending(self))
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    #[test]
    fn stale_header_cancellation_returns_the_same_unpublished_candidate_before_hashing() {
        let body = crate::eng2::body::tests::body();
        let original = body.transactions[0].proof.clone();
        let work = Work {
            header: Header {
                network: [1; 32],
                height: 1,
                parent: [2; 32],
                timestamp: 1,
                target: [255; 32],
                execution_commitment: [3; 32],
                body_commitment: [4; 32],
                nonce: 17,
            },
            body,
            pow_iterations: 0,
            randomx: None,
            reward_secret: Zeroizing::new(Vec::new()),
            clock: None,
        };
        let mut polls = 0;
        let searched = work
            .search_until(1, || {
                polls += 1;
                true
            })
            .unwrap();
        let Search::Pending(work) = searched else {
            panic!("cancelled candidate performed nonce work");
        };
        assert_eq!(polls, 1);
        assert_eq!(work.next_nonce(), 17);
        assert_eq!(work.body.transactions[0].proof, original);
    }
}
