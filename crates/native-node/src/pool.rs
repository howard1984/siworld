//! Bounded private queue of independently verified pre-generated positions.
//! Entries move into one candidate only; no queue metadata is exported.
use crate::wire::{
    DigestBytes, GROUP, Hash, MAX_SLOTS, MAX_TX_PROOF, MIN_SLOTS, SIDECAR_BYTES, TX_PREFIX_BYTES,
    Transaction,
};
use crate::{
    producer::TemplateState,
    state::{BlockVerifier, State},
};
use native::codec::{ProofContext, PublicTransaction, decode_digest, encode_digest};
use native::confidential_fees::FeeOpening;
use native::multi_asset::{Digest, Hasher};
use std::collections::{BTreeMap, BTreeSet};

pub const MIN_READY: usize = 64;
pub const MAX_ENTRIES: usize = 128;
pub const MAX_BYTES: usize = 65 * 1024 * 1024;
const MAX_CONSUMED: usize = 1024;
const RESERVATION_BYTES: usize = 32 + 5 * 48 + 256;

/// Move-only private proof and its settlement opening.
pub struct Padding {
    pub(crate) transaction: Transaction,
    pub(crate) opening: FeeOpening,
}
/// Evidence from the independent verifier for an immutable local proof.
#[cfg(feature = "eng2-runtime")]
pub(crate) struct VerifiedPadding {
    value: Padding,
    network: Hash,
    recent_root: DigestBytes,
}

#[cfg(feature = "eng2-runtime")]
impl VerifiedPadding {
    pub(crate) fn verify(
        value: Padding,
        network: Hash,
        recent_root: DigestBytes,
        verifier: &impl BlockVerifier,
    ) -> Result<Self, String> {
        let public = PublicTransaction::decode(&value.transaction.record.body)
            .map_err(|_| "invalid private queue public fields")?;
        let root = decode_digest(&recent_root).map_err(|_| "invalid canonical recent root")?;
        verify_position(network, &value, &public, &root, verifier)?;
        Ok(Self {
            value,
            network,
            recent_root,
        })
    }
}

fn verify_position(
    network: Hash,
    value: &Padding,
    public: &PublicTransaction,
    root: &Digest,
    verifier: &impl BlockVerifier,
) -> Result<(), String> {
    let selector = value.transaction.record.snapshot;
    let context = ProofContext::for_snapshot(network, selector.height, selector.block_id);
    let fee = decode_digest(&value.transaction.record.fee_commit)
        .map_err(|_| "invalid private fee commitment")?;
    verifier.transaction(public, &context, &fee, root, &value.transaction.proof)
}

#[derive(Default)]
pub(crate) struct SelectionKeys {
    inputs: BTreeSet<DigestBytes>,
    outputs: BTreeSet<DigestBytes>,
}

impl SelectionKeys {
    pub(crate) fn from_positions(positions: &[Padding]) -> Result<Self, ()> {
        let mut keys = Self::default();
        for position in positions {
            let public =
                PublicTransaction::decode(&position.transaction.record.body).map_err(|_| ())?;
            keys.inputs
                .extend(public.nf.map(|value| encode_digest(&value)));
            keys.outputs
                .extend(public.cm.map(|value| encode_digest(&value)));
        }
        Ok(keys)
    }

    fn excludes(&self, entry: &Reserved) -> bool {
        entry.inputs.iter().any(|value| self.inputs.contains(value))
            || entry
                .outputs
                .iter()
                .any(|value| self.outputs.contains(value))
    }
}

struct Reserved {
    value: Padding,
    inputs: [DigestBytes; 2],
    outputs: [DigestBytes; 3],
    bytes: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FillError {
    Limit,
    Network,
    Insufficient { required: usize },
    ReservationsExhausted,
    PrivateTemplateActive,
}
impl FillError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Limit => "candidate padding shortfall exceeds 576",
            Self::Network => "private queue network mismatch",
            Self::Insufficient { .. } => "private queue not ready",
            Self::ReservationsExhausted => "consumed reservation limit reached",
            Self::PrivateTemplateActive => "previous private template is still owned",
        }
    }
}

struct Consumed {
    inputs: [DigestBytes; 2],
    outputs: [DigestBytes; 3],
}
pub struct Pool {
    network: Hash,
    entries: BTreeMap<Hash, Reserved>,
    inputs: BTreeSet<DigestBytes>,
    outputs: BTreeSet<DigestBytes>,
    consumed: BTreeMap<Hash, Consumed>,
    // Only one resident producer owns a private candidate at a time. These
    // identify reservations that have never crossed the publication edge.
    private_template: Vec<Hash>,
    bytes: usize,
}
impl Pool {
    pub fn new(network: Hash) -> Self {
        Self {
            network,
            entries: BTreeMap::new(),
            inputs: BTreeSet::new(),
            outputs: BTreeSet::new(),
            consumed: BTreeMap::new(),
            private_template: Vec::new(),
            bytes: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn ready(&self) -> bool {
        self.len() >= MIN_READY
    }
    /// Reserve enough room for a maximum-sized next proof before starting work.
    pub fn can_grow(&self) -> bool {
        self.growth_capacity() != 0
    }

    /// Number of additional entries the queue can retain at the maximum proof size.
    pub(crate) fn growth_capacity(&self) -> usize {
        let maximum = TX_PREFIX_BYTES
            + MAX_TX_PROOF
            + SIDECAR_BYTES
            + RESERVATION_BYTES
            + std::mem::size_of::<Reserved>();
        (MAX_ENTRIES - self.len()).min((MAX_BYTES - self.bytes) / maximum)
    }
    fn network(&self, state: &State) -> Result<(), String> {
        if self.network != state.config.network {
            return Err("private queue network mismatch".into());
        }
        Ok(())
    }
    fn public(
        state: &impl TemplateState,
        value: &Padding,
    ) -> Result<(PublicTransaction, Digest), String> {
        let tx = &value.transaction;
        tx.record.validate()?;
        if tx.proof.is_empty() || tx.proof.len() > MAX_TX_PROOF {
            return Err("private queue proof byte limit".into());
        }
        let snapshot = state
            .snapshot_checked(tx.record.snapshot)
            .map_err(|error| match error {
                crate::state::SnapshotError::OutOfRange => "expired or future canonical snapshot",
                crate::state::SnapshotError::NotCanonical => {
                    "unknown or removed canonical snapshot"
                }
            })?;
        let root =
            decode_digest(&snapshot.recent_root).map_err(|_| "invalid canonical recent root")?;
        let public = PublicTransaction::decode(&tx.record.body)
            .map_err(|_| "invalid private queue public fields")?;
        let inputs = public.nf.map(|nf| encode_digest(&nf));
        let outputs = public.cm.map(|cm| encode_digest(&cm));
        if inputs[0] == inputs[1]
            || outputs.iter().collect::<BTreeSet<_>>().len() != outputs.len()
            || inputs.iter().any(|nf| state.spent(nf))
            || outputs.iter().any(|cm| state.committed(cm))
        {
            return Err("private queue canonical-state conflict".into());
        }
        if value.opening.fee != 0
            || !value.opening.dummy
            || value.opening.priority
            || encode_digest(&Hasher::new().fee_commit(value.opening.fee, &value.opening.blind))
                != tx.record.fee_commit
        {
            return Err("private queue fee opening mismatch".into());
        }
        Ok((public, root))
    }
    /// Verify through the independent block verifier before reserving any input,
    /// output, identity or byte budget. A rejected insertion leaves the queue unchanged.
    pub fn insert(
        &mut self,
        state: &State,
        value: Padding,
        verifier: &impl BlockVerifier,
    ) -> Result<(), String> {
        self.insert_checked(state, value, |value, public, root| {
            verify_position(state.config.network, value, public, root, verifier)
        })
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn insert_verified(
        &mut self,
        state: &State,
        verified: VerifiedPadding,
    ) -> Result<(), String> {
        self.insert_checked(state, verified.value, |_, _, root| {
            if verified.network != state.config.network
                || verified.recent_root != encode_digest(root)
            {
                return Err("private proof verification context changed".into());
            }
            Ok(())
        })
    }

    fn insert_checked(
        &mut self,
        state: &State,
        mut value: Padding,
        verify: impl FnOnce(&Padding, &PublicTransaction, &Digest) -> Result<(), String>,
    ) -> Result<(), String> {
        self.network(state)?;
        let (public, root) = Self::public(state, &value)?;
        // Serialization may leave a growing Vec with capacity above its wire
        // length. Normalize before retention so reserved capacity is bounded.
        value.transaction.proof = value.transaction.proof.into_boxed_slice().into_vec();
        let id = value.transaction.record.statement_id(&self.network);
        let inputs = public.nf.map(|nf| encode_digest(&nf));
        let outputs = public.cm.map(|cm| encode_digest(&cm));
        let bytes = TX_PREFIX_BYTES
            .checked_add(value.transaction.proof.capacity())
            .and_then(|n| {
                n.checked_add(SIDECAR_BYTES + RESERVATION_BYTES + std::mem::size_of::<Reserved>())
            })
            .ok_or("private queue byte accounting overflow")?;
        if self.entries.len() >= MAX_ENTRIES
            || self.bytes.checked_add(bytes).is_none_or(|n| n > MAX_BYTES)
        {
            return Err("private queue capacity limit".into());
        }
        if self.entries.contains_key(&id)
            || self.consumed.contains_key(&id)
            || inputs.iter().any(|nf| {
                self.inputs.contains(nf) || self.consumed.values().any(|c| c.inputs.contains(nf))
            })
            || outputs.iter().any(|cm| {
                self.outputs.contains(cm) || self.consumed.values().any(|c| c.outputs.contains(cm))
            })
        {
            return Err("private queue reservation conflict".into());
        }
        verify(&value, &public, &root)?;
        self.inputs.extend(inputs);
        self.outputs.extend(outputs);
        self.bytes += bytes;
        self.entries.insert(
            id,
            Reserved {
                value,
                inputs,
                outputs,
                bytes,
            },
        );
        Ok(())
    }
    pub fn prune(&mut self, state: &State) -> Result<usize, String> {
        self.network(state)?;
        let removed: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| Self::public(state, &entry.value).is_err().then_some(*id))
            .collect();
        for id in &removed {
            let entry = self
                .entries
                .remove(id)
                .expect("selected private queue entry");
            for nf in entry.inputs {
                self.inputs.remove(&nf);
            }
            for cm in entry.outputs {
                self.outputs.remove(&cm);
            }
            self.bytes -= entry.bytes;
        }
        // Accepted canonical spends absorb their tombstones. Publication
        // retains uncommitted entries even if a snapshot later expires.
        self.consumed
            .retain(|_, entry| !entry.inputs.iter().all(|nf| state.spent.contains(nf)));
        Ok(removed.len())
    }
    pub fn take(&mut self, state: &State, count: usize) -> Result<Vec<Padding>, String> {
        if !(MIN_SLOTS..=MAX_SLOTS).contains(&count) || !count.is_multiple_of(GROUP) {
            return Err("candidate positions must be 64 through 576 in groups of 16".into());
        }
        self.take_reserved(state, count, false)
            .map_err(|error| error.message().into())
    }
    /// Fill an exact shortfall; a shortfall may be any count, including zero.
    /// Ordinary callers retain every consumed reservation. Resident private
    /// templates may release only their unpublished reservations.
    pub(crate) fn take_for_fill(
        &mut self,
        state: &State,
        count: usize,
    ) -> Result<Vec<Padding>, String> {
        self.take_reserved(state, count, false)
            .map_err(|error| error.message().into())
    }

    #[cfg(all(test, feature = "eng2-runtime"))]
    pub(crate) fn take_for_fill_with_visibility(
        &mut self,
        state: &State,
        count: usize,
        private: bool,
    ) -> Result<Vec<Padding>, FillError> {
        self.take_reserved(state, count, private)
    }

    pub(crate) fn compatible_count(&self, excluded: &SelectionKeys) -> usize {
        self.entries
            .values()
            .filter(|entry| !excluded.excludes(entry))
            .count()
    }

    pub(crate) fn take_compatible(
        &mut self,
        state: &State,
        count: usize,
        private: bool,
        excluded: &SelectionKeys,
    ) -> Result<Vec<Padding>, FillError> {
        self.take_matching(state, count, private, |_, entry| !excluded.excludes(entry))
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn private_template_reservations(&self) -> &[Hash] {
        &self.private_template
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn reserve_private_padding(
        &mut self,
        witnesses: &[crate::producer::PreparedPadding],
    ) -> Result<(), String> {
        if witnesses.len() > self.growth_capacity()
            || self.consumed.len().saturating_add(witnesses.len()) > MAX_CONSUMED
        {
            return Err("deferred padding reservation limit".into());
        }
        let mut reservations = BTreeMap::<Hash, Consumed>::new();
        for witness in witnesses {
            let record = witness.record();
            let id = record.statement_id(&self.network);
            let public = PublicTransaction::decode(&record.body)
                .map_err(|_| "invalid deferred padding public fields")?;
            let inputs = public.nf.map(|nf| encode_digest(&nf));
            let outputs = public.cm.map(|cm| encode_digest(&cm));
            if self.entries.contains_key(&id)
                || self.consumed.contains_key(&id)
                || reservations.contains_key(&id)
                || inputs.iter().any(|nf| self.inputs.contains(nf))
                || outputs.iter().any(|cm| self.outputs.contains(cm))
                || self
                    .consumed
                    .values()
                    .chain(reservations.values())
                    .any(|other| {
                        inputs.iter().any(|nf| other.inputs.contains(nf))
                            || outputs.iter().any(|cm| other.outputs.contains(cm))
                    })
            {
                return Err("deferred padding reservation conflict".into());
            }
            reservations.insert(id, Consumed { inputs, outputs });
        }
        self.private_template.extend(reservations.keys().copied());
        self.consumed.extend(reservations);
        Ok(())
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn private_template_is_valid(&self, state: &State, expected: &[Hash]) -> bool {
        self.private_template == expected
            && expected.iter().all(|id| {
                self.consumed.get(id).is_some_and(|reservation| {
                    reservation
                        .inputs
                        .iter()
                        .all(|input| !state.spent.contains(input))
                        && reservation
                            .outputs
                            .iter()
                            .all(|output| !state.commitments.contains(output))
                })
            })
    }

    pub(crate) fn discard_unpublished_template(&mut self) {
        for id in self.private_template.drain(..) {
            // Only reservation metadata is released. Proofs and witnesses
            // left the queue when selected and are never returned to it.
            self.consumed.remove(&id);
        }
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn mark_template_published(&mut self) {
        // An attempted or ambiguous publication is treated as disclosed.
        self.private_template.clear();
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn preview_positions(
        &self,
        state: &impl TemplateState,
        count: usize,
        excluded: &SelectionKeys,
        remaining_bytes: &mut usize,
    ) -> Option<(Vec<Hash>, Vec<Padding>)> {
        if count > MAX_SLOTS || state.network() != self.network {
            return None;
        }
        let mut ids = Vec::with_capacity(count);
        let mut positions = Vec::with_capacity(count);
        for (id, entry) in self
            .entries
            .iter()
            .filter(|(_, entry)| {
                !excluded.excludes(entry) && Self::public(state, &entry.value).is_ok()
            })
            .take(count)
        {
            *remaining_bytes = remaining_bytes.checked_sub(entry.bytes)?;
            ids.push(*id);
            positions.push(Padding {
                transaction: entry.value.transaction.clone(),
                opening: entry.value.opening.clone(),
            });
        }
        (ids.len() == count).then_some((ids, positions))
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn reserve_preview(&mut self, state: &State, expected: &[Hash]) -> bool {
        self.take_matching(state, expected.len(), true, |id, _| {
            expected.binary_search(id).is_ok()
        })
        .is_ok()
    }

    fn take_reserved(
        &mut self,
        state: &State,
        count: usize,
        private: bool,
    ) -> Result<Vec<Padding>, FillError> {
        self.take_matching(state, count, private, |_, _| true)
    }

    fn take_matching(
        &mut self,
        state: &State,
        count: usize,
        private: bool,
        eligible: impl Fn(&Hash, &Reserved) -> bool,
    ) -> Result<Vec<Padding>, FillError> {
        if count > MAX_SLOTS {
            return Err(FillError::Limit);
        }
        if private && !self.private_template.is_empty() {
            return Err(FillError::PrivateTemplateActive);
        }
        self.prune(state).map_err(|_| FillError::Network)?;
        let ids: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| eligible(id, entry).then_some(*id))
            .take(count)
            .collect();
        if ids.len() < count {
            return Err(FillError::Insufficient { required: count });
        }
        if self
            .consumed
            .len()
            .checked_add(count)
            .is_none_or(|n| n > MAX_CONSUMED)
        {
            return Err(FillError::ReservationsExhausted);
        }
        if private {
            self.private_template.extend(&ids);
        }
        let mut selected = Vec::with_capacity(count);
        for id in ids {
            let entry = self
                .entries
                .remove(&id)
                .expect("selected private queue entry");
            for nf in entry.inputs {
                self.inputs.remove(&nf);
            }
            for cm in entry.outputs {
                self.outputs.remove(&cm);
            }
            self.bytes -= entry.bytes;
            self.consumed.insert(
                id,
                Consumed {
                    inputs: entry.inputs,
                    outputs: entry.outputs,
                },
            );
            selected.push(entry.value);
        }
        Ok(selected)
    }
}
#[cfg(test)]
mod tests;
