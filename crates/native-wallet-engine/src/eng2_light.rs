//! Engineering-v2 header/receipt wallet state under explicit full-node trust.
//!
//! The native default verifies complete header work. The browser relies on
//! checkpoint signatures for RandomX finality and treats the service's suffix
//! as provisional. Both modes verify receipt inclusion. Neither verifies
//! transaction proofs or imports checkpoint state.
use crate::{
    eng2_governance::GovernanceState,
    eng2_history::{Context, HEADER_BYTES, Header, ReceiptBlock},
    paths::OwnedPaths,
    state::{CanonicalSnapshot, SNAPSHOT_WINDOW, State, base_fee},
    wallet::Wallet,
    wire::{Block, DigestBytes, Hash, Snapshot},
};
use native::{
    codec::{PublicTransaction, decode_digest, encode_digest},
    multi_asset::{Hasher, RecentRoots},
};
use serde_json::json;
use siworld_core::pow;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[path = "eng2_light_cache.rs"]
mod cache;
#[path = "eng2_light_checkpoint.rs"]
mod checkpoint;
pub use checkpoint::VerifiedCheckpoint;
#[path = "eng2_light_companions.rs"]
mod companions;
pub use companions::MAX_COMPANION_CACHE;
#[path = "eng2_payments.rs"]
mod payments;
pub use payments::PaymentAnchor;
#[cfg(not(siworld_native_node))]
#[path = "eng2_consolidation.rs"]
mod consolidation;
#[cfg(not(siworld_native_node))]
pub use consolidation::{
    ConsolidationDraft, ConsolidationPlanning, ConsolidationReleaseDraft, ConsolidationSubmission,
    MAX_CONSOLIDATION_SUBMISSION_BYTES,
};
/// Exact immutable native proof profile compiled into this client.
pub fn native_profile() -> Hash {
    crate::proofs::protocol_profile_fingerprint()
}
pub const MAX_HEADERS: usize = 100_000;
pub const TRUST: &str = "eng2-header-work-and-body-receipt-authenticated-full-node-consensus";

pub const CHECKPOINT_TRUST: &str =
    "eng2-genesis-checkpoint-and-body-receipt-authenticated-service-suffix";

/// Public header work and receipt inclusion verification for desktop prefetch.
/// This state has no wallet, and does not classify payments or grant finality.
pub struct PublicReceiptChain {
    context: Context,
    state: State,
    headers: Vec<Header>,
    work_hashes: Vec<Hash>,
}

impl PublicReceiptChain {
    pub fn new(genesis: &[u8], expected: Hash) -> Result<Self, String> {
        let context = Context::from_genesis(genesis, expected)?;
        let mut state = State::new(context.config().clone())?;
        state.tip = context.genesis();
        Ok(Self {
            context,
            state,
            headers: Vec::new(),
            work_hashes: Vec::new(),
        })
    }

    pub fn context(&self) -> &Context {
        &self.context
    }

    pub fn height(&self) -> u64 {
        self.state.height
    }

    pub fn tip(&self) -> Hash {
        self.state.tip
    }

    pub fn header(&self, height: u64) -> Option<&Header> {
        self.headers
            .get(usize::try_from(height.checked_sub(1)?).ok()?)
    }

    pub fn cumulative_work(&self) -> pow::Work {
        self.state.cumulative_work
    }

    /// Work hash obtained by full verification of this chain's header.
    #[doc(hidden)]
    pub fn work_hash(&self, height: u64) -> Option<Hash> {
        self.work_hashes
            .get(usize::try_from(height.checked_sub(1)?).ok()?)
            .copied()
    }

    pub fn append(&mut self, raw_header: &[u8], receipt: &[u8]) -> Result<(), String> {
        if self.headers.len() >= MAX_HEADERS {
            return Err("eng2 wallet header capacity exceeded".into());
        }
        let header = Header::decode(raw_header, &self.context.config().network)
            .map_err(|_| "eng2 wallet header encoding rejected")?;
        verify_header_shape(&self.state, &header)?;
        let work_hash = verify_header_work(&self.context, &self.state, &self.headers, &header)?;
        let encoded = raw_header
            .try_into()
            .map_err(|_| "eng2 wallet header width rejected")?;
        ReceiptBlock::decode(&self.context, encoded, receipt)?;
        advance_header(&mut self.state, &header, HeaderValidation::FullWork)?;
        self.headers.push(header);
        self.work_hashes.push(work_hash);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderValidation {
    FullWork,
    CheckpointAuthenticated,
}

impl HeaderValidation {
    fn for_browser(context: &Context) -> Self {
        match context.config().pow_algorithm() {
            pow::Algorithm::SequentialBlake3 => Self::FullWork,
            pow::Algorithm::SiworldRandomX => Self::CheckpointAuthenticated,
        }
    }
}

/// Block identities whose proof of work another wallet state on this computer
/// has already computed. The identity covers the whole header with its nonce.
pub struct VerifiedHeaders {
    binding: Hash,
    ids: Vec<Hash>,
}

impl VerifiedHeaders {
    pub fn height(&self) -> u64 {
        self.ids.len() as u64
    }

    fn covers(&self, binding: &Hash, header: &Header) -> bool {
        self.binding == *binding
            && header
                .height
                .checked_sub(1)
                .and_then(|index| self.ids.get(usize::try_from(index).ok()?))
                .is_some_and(|known| header.id().is_ok_and(|id| id == *known))
    }
}

enum HeaderWork<'a> {
    Compute,
    Attested(Hash),
    Known(&'a VerifiedHeaders),
}

pub struct Eng2LightState {
    header_validation: HeaderValidation,
    context: Context,
    state: State,
    wallet: Wallet,
    paths: OwnedPaths,
    headers: Vec<Header>,
    genesis_governance: Option<GovernanceState>,
    checkpoint_governance: Option<GovernanceState>,
    checkpoint_replay_required: bool,
    prover: Option<native::multi_asset_transaction::TransactionProver>,
    pub(crate) prepared: Option<crate::wallet::PreparedTransfer>,
    companions: Vec<companions::Companion>,
}
impl Eng2LightState {
    pub fn new(
        genesis: &[u8],
        expected: Hash,
        seed: Zeroizing<[u8; 32]>,
        account: u32,
    ) -> Result<Self, String> {
        let (context, genesis_governance) = Self::wallet_genesis(genesis, expected)?;
        Self::from_context(
            context,
            genesis_governance,
            seed,
            account,
            HeaderValidation::FullWork,
        )
    }
    /// Explicit browser entry point. A RandomX view is provisional outside its
    /// independently verified checkpoint; no RandomX VM is constructed.
    pub fn new_for_browser(
        genesis: &[u8],
        expected: Hash,
        seed: Zeroizing<[u8; 32]>,
        account: u32,
    ) -> Result<Self, String> {
        let (context, genesis_governance) = Self::wallet_genesis(genesis, expected)?;
        let validation = HeaderValidation::for_browser(&context);
        Self::from_context(context, genesis_governance, seed, account, validation)
    }
    fn wallet_genesis(
        genesis: &[u8],
        expected: Hash,
    ) -> Result<(Context, Option<GovernanceState>), String> {
        let (context, governance_bytes) =
            Context::from_genesis_with_governance_bytes(genesis, expected)?;
        let governance =
            GovernanceState::decode_component(governance_bytes, context.config().network)
                .ok()
                .filter(|state| state.height() == 0);
        Ok((context, governance))
    }
    fn from_context(
        context: Context,
        genesis_governance: Option<GovernanceState>,
        seed: Zeroizing<[u8; 32]>,
        account: u32,
        header_validation: HeaderValidation,
    ) -> Result<Self, String> {
        // State is only a private note/tree carrier. Its V1 genesis, execution
        // function and economic ledger are never used to validate eng2 blocks.
        let mut state = State::new(context.config().clone())?;
        state.tip = context.genesis();
        state
            .snapshots
            .back_mut()
            .ok_or("missing initial wallet root")?
            .selector
            .block_id = context.genesis();
        let wallet = Wallet::from_seed(context.config().network, seed, account)?;
        Self::from_wallet_context(
            context,
            genesis_governance,
            state,
            wallet,
            header_validation,
        )
    }
    /// Fresh scan from an authenticated existing custody wallet; no seed export.
    pub fn from_existing_wallet(
        genesis: &[u8],
        expected: Hash,
        wallet: Wallet,
    ) -> Result<Self, String> {
        let (context, genesis_governance) = Self::wallet_genesis(genesis, expected)?;
        let mut state = State::new(context.config().clone())?;
        state.tip = context.genesis();
        state
            .snapshots
            .back_mut()
            .ok_or("missing initial wallet root")?
            .selector
            .block_id = context.genesis();
        Self::from_wallet_context(
            context,
            genesis_governance,
            state,
            wallet,
            HeaderValidation::FullWork,
        )
    }
    fn from_wallet_context(
        context: Context,
        genesis_governance: Option<GovernanceState>,
        state: State,
        mut wallet: Wallet,
        header_validation: HeaderValidation,
    ) -> Result<Self, String> {
        if wallet.head().is_some() || !wallet.receipts().is_empty() {
            return Err("eng2 wallet requires a fresh existing custody view".into());
        }
        wallet.scan_light_data(&state, &[], &[], false)?;
        let checkpoint_governance = genesis_governance.clone();
        Ok(Self {
            header_validation,
            context,
            state,
            wallet,
            paths: OwnedPaths::new(),
            headers: Vec::new(),
            genesis_governance,
            checkpoint_governance,
            checkpoint_replay_required: false,
            prover: None,
            prepared: None,
            companions: Vec::new(),
        })
    }
    pub fn fresh(&self, seed: Zeroizing<[u8; 32]>, account: u32) -> Result<Self, String> {
        Self::from_context(
            self.context.clone(),
            self.genesis_governance.clone(),
            seed,
            account,
            self.header_validation,
        )
    }
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn height(&self) -> u64 {
        self.state.height
    }
    pub fn tip(&self) -> Hash {
        self.state.tip
    }
    /// Returns zero in the browser RandomX view, which never credits declared work.
    pub fn cumulative_work(&self) -> pow::Work {
        self.state.cumulative_work
    }
    pub fn header_pow_verified(&self) -> bool {
        self.header_validation == HeaderValidation::FullWork
    }
    pub fn wallet(&self) -> &Wallet {
        &self.wallet
    }
    pub fn root(&self) -> DigestBytes {
        encode_digest(&self.state.tree.root())
    }
    /// Number of public output commitments scanned into the local frontier.
    pub fn output_count(&self) -> u64 {
        self.state.tree.count
    }
    /// Latest authenticated public root snapshot retained by this wallet.
    pub fn tip_snapshot(&self) -> &CanonicalSnapshot {
        self.state.tip_snapshot()
    }
    /// Public asset registry reconstructed from authenticated receipts.
    pub fn asset_registry(&self) -> &crate::issuance::AssetRegistry {
        &self.state.assets
    }
    /// Number of public asset declarations scanned from authenticated receipts.
    pub fn asset_count(&self) -> usize {
        self.state.assets.len()
    }
    pub fn header(&self, height: u64) -> Option<&Header> {
        usize::try_from(height.checked_sub(1)?)
            .ok()
            .and_then(|index| self.headers.get(index))
    }
    pub fn fork(&self, seed: Zeroizing<[u8; 32]>, account: u32) -> Result<Self, String> {
        let mut result = Self::from_context(
            self.context.clone(),
            self.genesis_governance.clone(),
            seed,
            account,
            self.header_validation,
        )?;
        result.wallet.copy_light_receipts(&self.wallet)?;
        result.state = self.state.clone();
        result.paths = self.paths.clone();
        result.headers = self.headers.clone();
        result.checkpoint_governance = self.checkpoint_governance.clone();
        result.checkpoint_replay_required = self.checkpoint_replay_required;
        Ok(result)
    }
    /// Only complete candidate scans may replace an accepted local wallet.
    pub fn check_head(
        &self,
        height: u64,
        tip: Hash,
        previous: Option<&Self>,
    ) -> Result<(), String> {
        if self.height() != height || self.tip() != tip || self.headers.len() as u64 != height {
            return Err("eng2 wallet candidate does not reach the pinned head".into());
        }
        if previous.is_some_and(|previous| {
            binding(&self.context) != binding(&previous.context)
                || self.wallet.address() != previous.wallet.address()
                || self.header_validation != previous.header_validation
                || self.header_pow_verified()
                    && self.tip() != previous.tip()
                    && self.cumulative_work() <= previous.cumulative_work()
        }) {
            return Err("eng2 wallet candidate context or greater-work requirement failed".into());
        }
        Ok(())
    }
    /// No accepted private field changes until work, authentication, note and
    /// tree/path checks all succeed. No omitted receipt prefix is accepted.
    pub fn append(&mut self, raw_header: &[u8], bytes: &[u8]) -> Result<(), String> {
        self.append_observed(raw_header, bytes, |_| ())
    }

    /// Identical verifier with a caller observation around private note scanning.
    /// The observer receives only phase boundaries, never note or key material.
    pub fn append_observed(
        &mut self,
        raw_header: &[u8],
        bytes: &[u8],
        note_scan_active: impl FnMut(bool),
    ) -> Result<(), String> {
        self.append_receipt(raw_header, bytes, HeaderWork::Compute, note_scan_active)
    }

    /// The headers of a state that computed every proof of work itself.
    pub fn verified_headers(&self) -> Option<VerifiedHeaders> {
        if !self.header_pow_verified()
            || self.headers.first().is_some_and(|first| first.height != 1)
        {
            return None;
        }
        let ids = self
            .headers
            .iter()
            .map(Header::id)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        Some(VerifiedHeaders {
            binding: self.context.genesis(),
            ids,
        })
    }

    /// Another address of the same phrase reads the chain again. Proof of work
    /// is computed only for headers that `known` does not contain. Continuity,
    /// difficulty and every receipt and wallet rule are checked as always.
    pub fn append_with_known_headers(
        &mut self,
        raw_header: &[u8],
        bytes: &[u8],
        known: &VerifiedHeaders,
        note_scan_active: impl FnMut(bool),
    ) -> Result<(), String> {
        self.append_receipt(
            raw_header,
            bytes,
            HeaderWork::Known(known),
            note_scan_active,
        )
    }

    /// Reuse the computed PoW hash from a locally attested public receipt.
    /// The caller must authenticate its association with the exact header,
    /// receipt bytes, and network using the desktop credential store first.
    /// This still checks header continuity, difficulty, the work hash against
    /// the target, cumulative work, and every receipt and wallet state rule.
    #[doc(hidden)]
    pub fn append_locally_attested_receipt(
        &mut self,
        raw_header: &[u8],
        bytes: &[u8],
        work_hash: Hash,
        note_scan_active: impl FnMut(bool),
    ) -> Result<(), String> {
        self.append_receipt(
            raw_header,
            bytes,
            HeaderWork::Attested(work_hash),
            note_scan_active,
        )
    }

    fn append_receipt(
        &mut self,
        raw_header: &[u8],
        bytes: &[u8],
        work: HeaderWork<'_>,
        mut note_scan_active: impl FnMut(bool),
    ) -> Result<(), String> {
        if self.headers.len() >= MAX_HEADERS {
            return Err("eng2 wallet header capacity exceeded".into());
        }
        let header = Header::decode(raw_header, &self.context.config().network)
            .map_err(|_| "eng2 wallet header encoding rejected")?;
        let mut trial = self.state.clone();
        match work {
            HeaderWork::Attested(work) => {
                verify_header_shape(&trial, &header)?;
                if self.header_validation != HeaderValidation::FullWork
                    || !pow::meets_target(&work, &header.target)
                {
                    return Err("eng2 wallet attested header work rejected".into());
                }
            }
            HeaderWork::Known(known) if known.covers(&self.context.genesis(), &header) => {
                verify_header_shape(&trial, &header)?;
            }
            HeaderWork::Known(_) | HeaderWork::Compute => verify_header(
                &self.context,
                &trial,
                &self.headers,
                &header,
                self.header_validation,
            )?,
        }
        let encoded: [u8; HEADER_BYTES] = raw_header
            .try_into()
            .map_err(|_| "eng2 wallet header width rejected")?;
        let receipt = ReceiptBlock::decode(&self.context, &encoded, bytes)?;
        let governance = self.checkpoint_after_receipt(&receipt);
        note_scan_active(true);
        let staged = receipt.scan_receipts(&self.wallet);
        note_scan_active(false);
        let staged = staged?;
        let owned_nullifiers = self
            .wallet
            .receipts()
            .iter()
            .chain(&staged)
            .map(|row| row.nullifier)
            .collect::<BTreeSet<_>>();
        let mut nullifiers = BTreeSet::new();
        for record in receipt.transactions() {
            trial.snapshot(record.snapshot)?;
            let public = PublicTransaction::decode(&record.body)
                .map_err(|_| "eng2 wallet transaction public fields rejected")?;
            for nullifier in public.nf {
                let bytes = encode_digest(&nullifier);
                if !nullifiers.insert(bytes) {
                    return Err("eng2 wallet duplicate block nullifier".into());
                }
                if owned_nullifiers.contains(&bytes) && !trial.spent.insert(bytes) {
                    return Err("eng2 wallet owned nullifier already spent".into());
                }
            }
        }
        for issuance in receipt.issuances() {
            trial.assets.apply(issuance, header.height)?;
        }
        let owned_outputs = staged
            .iter()
            .filter(|row| row.note().value > 0 && !trial.spent.contains(&row.nullifier))
            .map(|row| row.commitment)
            .collect::<BTreeSet<_>>();
        // Companions are optional. One that cannot continue never stops the
        // wallet they accompany; they are dropped and read separately later.
        let mut companions = self
            .stage_companions(&receipt, &nullifiers)
            .unwrap_or_default();
        let mut paths = self.paths.clone();
        for row in self.wallet.receipts() {
            if trial.spent.contains(&row.nullifier) {
                paths.remove(&row.commitment);
            }
        }
        let mut outputs = BTreeSet::new();
        for bytes in receipt.outputs()? {
            if !outputs.insert(bytes) {
                return Err("eng2 wallet duplicate block output".into());
            }
            let retain = owned_outputs.contains(&bytes);
            if retain && !trial.commitments.insert(bytes) {
                return Err("eng2 wallet owned commitment already present".into());
            }
            let leaf =
                decode_digest(&bytes).map_err(|_| "eng2 wallet commitment field rejected")?;
            if companions.iter_mut().any(|row| !row.output(&bytes)) {
                companions.clear();
            }
            trial.tree.append(leaf)?;
            paths.append_shared(leaf, retain, &mut companions, |row| &mut row.path)?;
        }
        if paths.root() != trial.tree.root() || paths.count() != trial.tree.count {
            return Err("eng2 wallet private path frontier differs".into());
        }
        let id = header
            .id()
            .map_err(|_| "eng2 wallet header identity rejected")?;
        let mut roots = RecentRoots::new();
        let hasher = Hasher::new();
        for snapshot in &trial.snapshots {
            if header.height - snapshot.selector.height < SNAPSHOT_WINDOW as u64 {
                roots.insert(
                    &hasher,
                    snapshot.selector.height,
                    &decode_digest(&snapshot.commitment_root)
                        .map_err(|_| "eng2 wallet local root rejected")?,
                    base_fee(snapshot.selector.height),
                );
            }
        }
        roots.insert(
            &hasher,
            header.height,
            &trial.tree.root(),
            base_fee(header.height),
        );
        trial.snapshots.push_back(CanonicalSnapshot {
            selector: Snapshot {
                height: header.height,
                block_id: id,
            },
            commitment_root: encode_digest(&trial.tree.root()),
            recent_root: encode_digest(&roots.tree(&hasher).root()),
        });
        while trial.snapshots.len() > SNAPSHOT_WINDOW {
            trial.snapshots.pop_front();
        }
        advance_header(&mut trial, &header, self.header_validation)?;
        // This carrier supplies only a canonical receipt timestamp to the
        // private wallet. It is never encoded, executed or passed to V1 sync.
        let timestamp = Block {
            network: header.network,
            height: header.height,
            parent: header.parent,
            timestamp: header.timestamp,
            target: header.target,
            nonce: header.nonce,
            transactions: Vec::new(),
            reward_mode: receipt.reward_mode(),
            rewards: Vec::new(),
            fund_spends: Vec::new(),
            issuances: Vec::new(),
            settlement_proof: Vec::new(),
        };
        self.commit_companions(&mut trial, companions, &timestamp);
        self.wallet
            .commit_light_receipts(&trial, staged, &[timestamp], true);
        self.state = trial;
        self.paths = paths;
        self.headers.push(header);
        self.checkpoint_governance = governance;
        Ok(())
    }
    pub fn balance_json(&self) -> Result<String, String> {
        let balances = self.wallet.balance_details(&self.state)?;
        let assets = balances
            .available
            .keys()
            .chain(balances.locked.keys())
            .collect::<BTreeSet<_>>();
        let rows = assets.into_iter().map(|asset| json!({"asset": crate::local::hex(&asset.0), "available_atoms":balances.available.get(asset).copied().unwrap_or(0).to_string(),"locked_atoms":balances.locked.get(asset).copied().unwrap_or(0).to_string()})).collect::<Vec<_>>();
        let tranches = balances.tranches.iter().map(|row| json!({"asset":crate::local::hex(&row.asset.0),"amount_atoms":row.amount.to_string(),"unlock_height":row.unlock_height,"estimated_timestamp":row.estimated_timestamp})).collect::<Vec<_>>();
        Ok(json!({"version":2,"network":crate::local::hex(&self.context.config().network),"genesis":crate::local::hex(&self.context.genesis()),"rules":crate::local::hex(&self.context.rules()),"profile":crate::local::hex(&self.context.profile()),"fee_mode":self.context.fee_mode(),"height":self.height(),"tip":crate::local::hex(&self.tip()),"trust":if self.header_pow_verified() { TRUST } else { CHECKPOINT_TRUST },"header_pow_verified":self.header_pow_verified(),"full_node_consensus_verified":false,"send_supported":false,"rows":rows,"locked_tranches":tranches}).to_string())
    }
    pub fn history_json(&self) -> String {
        self.checkpoint_history_json(None)
    }
    /// Each incoming row comes from the exact locally authenticated wallet
    /// receipt, including after reopening its encrypted persisted history.
    pub fn checkpoint_history_json(&self, floor: Option<VerifiedCheckpoint>) -> String {
        serde_json::Value::Array(self.wallet.receipts().iter().filter(|row| row.note().value > 0 && row.output_index != 1 && row.output_index != 2).map(|row| json!({"id":crate::local::hex(&row.commitment),"block_id":crate::local::hex(&row.block_id),"height":row.height,"checkpoint_covered":floor.is_some_and(|floor| self.checkpoint_covers_inclusion(floor, Snapshot { height: row.height, block_id: row.block_id })),"asset":crate::local::hex(&row.note().asset_id.0),"amount_atoms":row.note().value.to_string(),"unlock_height":row.note().unlock_height,"spent":row.spent,"kind":if row.output_index == 0 { "received" } else if row.output_index < 8 { "mining" } else { "allocation" }})).collect()).to_string()
    }
}
fn binding(context: &Context) -> Vec<u8> {
    let mut result = Vec::with_capacity(129);
    for value in [
        context.config().network,
        context.genesis(),
        context.rules(),
        context.profile(),
    ] {
        result.extend_from_slice(&value);
    }
    result.push(context.fee_mode());
    result
}
fn verify_header(
    context: &Context,
    state: &State,
    verified_prefix: &[Header],
    header: &Header,
    validation: HeaderValidation,
) -> Result<(), String> {
    verify_header_shape(state, header)?;
    if validation == HeaderValidation::CheckpointAuthenticated {
        return Ok(());
    }
    verify_header_work(context, state, verified_prefix, header).map(|_| ())
}

fn verify_header_shape(state: &State, header: &Header) -> Result<(), String> {
    if header.network != state.config.network
        || header.height
            != state
                .height
                .checked_add(1)
                .ok_or("eng2 wallet height overflow")?
        || header.parent != state.tip
        || header.timestamp <= state.median_time_past()
    {
        return Err("eng2 wallet header continuity or time rejected".into());
    }
    if header.target != state.next_target() {
        return Err("eng2 wallet header difficulty rejected".into());
    }
    Ok(())
}

fn verify_header_work(
    context: &Context,
    state: &State,
    verified_prefix: &[Header],
    header: &Header,
) -> Result<Hash, String> {
    let input = header
        .pow_seed()
        .map_err(|_| "eng2 wallet header work seed rejected")?;
    let work = match state.config.pow_algorithm() {
        pow::Algorithm::SequentialBlake3 => {
            pow::pow_hash(&input, header.nonce, state.config.pow_iterations)
        }
        pow::Algorithm::SiworldRandomX => {
            let epoch = pow::randomx_epoch_key(context.genesis(), header.height, |height| {
                let index = usize::try_from(height.checked_sub(1)?).ok()?;
                let ancestor = verified_prefix.get(index)?;
                if ancestor.height != height {
                    return None;
                }
                ancestor.id().ok()
            })
            .ok_or("eng2 wallet RandomX key ancestor unavailable")?;
            randomx_hash(epoch, input, header.nonce)?
        }
    };
    if !pow::meets_target(&work, &header.target) {
        return Err("eng2 wallet header work rejected".into());
    }
    Ok(work)
}
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(
        target_os = "linux",
        target_os = "macos",
        all(target_os = "windows", target_env = "msvc")
    )
))]
fn randomx_hash(epoch: Hash, input: Hash, nonce: u64) -> Result<Hash, &'static str> {
    use siworld_randomx_pow::{Cache, Implementation};
    use std::sync::Mutex;
    static LIGHT: Mutex<Option<(Hash, Cache)>> = Mutex::new(None);
    let mut slot = LIGHT
        .lock()
        .map_err(|_| "eng2 wallet RandomX cache poisoned")?;
    if slot.as_ref().is_none_or(|(key, _)| *key != epoch) {
        *slot = None;
        // The hardened desktop wallet is not entitled to run JIT code.
        #[cfg(target_os = "macos")]
        let implementation = Implementation::Portable;
        #[cfg(not(target_os = "macos"))]
        let implementation = Implementation::Hardware;
        *slot = Some((epoch, Cache::new(&epoch, implementation)?));
    }
    let mut vm = slot
        .as_ref()
        .ok_or("eng2 wallet RandomX cache unavailable")?
        .1
        .vm()?;
    Ok(vm.hash_header(input, nonce))
}

#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(
        target_os = "linux",
        target_os = "macos",
        all(target_os = "windows", target_env = "msvc")
    )
)))]
fn randomx_hash(_: Hash, _: Hash, _: u64) -> Result<Hash, &'static str> {
    Err("eng2 wallet RandomX verification unavailable on this target")
}

fn advance_header(
    state: &mut State,
    header: &Header,
    validation: HeaderValidation,
) -> Result<(), String> {
    let id = header
        .id()
        .map_err(|_| "eng2 wallet header identity rejected")?;
    if validation == HeaderValidation::FullWork {
        state.cumulative_work = state
            .cumulative_work
            .checked_add(pow::block_work(&header.target))
            .ok_or("eng2 wallet cumulative work overflow")?;
    }
    state.height = header.height;
    state.tip = id;
    state.timestamps.push_back(header.timestamp);
    while state.timestamps.len() > siworld_core::params::MEDIAN_TIME_PAST_WINDOW {
        state.timestamps.pop_front();
    }
    Ok(())
}
