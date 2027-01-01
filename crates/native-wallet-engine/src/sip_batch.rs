//! Private payment reservations and submission records shared by desktop and browser wallets.

use crate::{
    SipBatchQuote, SipPaymentPart, SipPaymentPlanError,
    consolidation_auth::ConsolidationSigner,
    consolidation_reservations::{ForegroundReservationDraft, ReservationSnapshot},
    eng2_light::{Eng2LightState, PaymentAnchor, VerifiedCheckpoint},
    wire::{
        DigestBytes, Hash, MAX_ENVELOPE_BYTES, SIDECAR_BYTES, Sidecar, Snapshot, borrowed_envelope,
    },
};
use native::{
    codec::{decode_digest, encode_digest},
    encryption::PaymentAddress,
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

mod combine;
pub use combine::{
    SipCombinePlan, SipCombineQuote, SipCombineRelease, SipPaymentRequest, SipRequestState,
    is_sip_combine,
};

const RECORD_MAGIC: [u8; 8] = *b"SW2SIP01";
const INDEX_MAGIC: [u8; 8] = *b"SW2SIX01";
pub const MAX_SIP_BATCH_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_SIP_BATCH_IN_FLIGHT: usize = 4;
const ATTEMPT_INDEX_MAGIC: [u8; 8] = *b"SW2SIX02";
const DETACHED_INDEX_MAGIC: [u8; 8] = *b"SW2SIX03";
const FINAL_ABSENCE_INDEX_MAGIC: [u8; 8] = *b"SW2SIX04";
const REPLACEMENT_INDEX_MAGIC: [u8; 8] = *b"SW2SIX05";
type EncodedFinalAbsence = (Hash, u64, Hash);
type EncodedReplacementIndex<'a> = (
    [u8; 8],
    Hash,
    u64,
    Vec<&'a [u8]>,
    Vec<EncodedReference>,
    Vec<EncodedFinalAbsence>,
    Vec<EncodedReference>,
);
type EncodedFinalAbsenceIndex<'a> = (
    [u8; 8],
    Hash,
    u64,
    Vec<&'a [u8]>,
    Vec<EncodedAttempt<'a>>,
    Vec<EncodedReference>,
    Vec<EncodedFinalAbsence>,
);
type EncodedReference = (Hash, u32, Hash, u64, u64, Hash, Hash);
type EncodedDetachedIndex<'a> = ([u8; 8], Hash, u64, Vec<&'a [u8]>, Vec<EncodedReference>);
type EncodedAttempt<'a> = (Hash, u32, Hash, u64, &'a [u8]);
type EncodedAttemptIndex<'a> = ([u8; 8], Hash, u64, Vec<&'a [u8]>, Vec<EncodedAttempt<'a>>);
type EncodedIndex<'a> = ([u8; 8], Hash, u64, Vec<&'a [u8]>);
type EncodedPart<'a> = (u64, u64, &'a [u8], Option<&'a [u8]>);
type EncodedReservation<'a> = (
    [u8; 8],
    Hash,
    Hash,
    u64,
    Hash,
    &'a [u8],
    &'a [u8],
    u128,
    u128,
    bool,
    Vec<EncodedPart<'a>>,
);

/// The payment terms covered by a single user confirmation.
/// A retry must carry the same ID and exact terms.
pub struct SipBatchConfirmation<'a> {
    pub id: Hash,
    pub recipient: &'a PaymentAddress,
    pub amount_atoms: u128,
    pub fee_ceiling_atoms: u128,
    pub priority: bool,
}

/// An authorized payment and its complete input reservation. A host must
/// encrypt the record and atomically persist it under the wallet payment lock
/// before preparing any part. This record contains no signed packets.
pub struct SipBatchReservation {
    id: Hash,
    scope: Hash,
    anchor: Snapshot,
    recipient: PaymentAddress,
    amount_atoms: u128,
    fee_ceiling_atoms: u128,
    priority: bool,
    parts: Vec<SipPaymentPart>,
}

impl SipBatchReservation {
    pub fn id(&self) -> Hash {
        self.id
    }

    pub fn anchor(&self) -> Snapshot {
        self.anchor
    }

    pub fn recipient(&self) -> &PaymentAddress {
        &self.recipient
    }

    /// Return the native receiving address for local payment history.
    pub fn recipient_bytes(&self) -> [u8; 1232] {
        let mut bytes = [0; 1232];
        bytes[..48].copy_from_slice(&encode_digest(&self.recipient.owner()));
        bytes[48..].copy_from_slice(self.recipient.encapsulation_key());
        bytes
    }

    pub fn amount_atoms(&self) -> u128 {
        self.amount_atoms
    }

    pub fn fee_ceiling_atoms(&self) -> u128 {
        self.fee_ceiling_atoms
    }

    pub fn priority(&self) -> bool {
        self.priority
    }

    /// Recover the preview terms for an existing confirmation without reselecting inputs.
    pub fn quote(&self) -> SipBatchQuote {
        SipBatchQuote::from_parts(&self.parts)
    }

    pub fn parts(&self) -> &[SipPaymentPart] {
        &self.parts
    }

    /// Return private plaintext only to the host's authenticated local store.
    pub fn local_record(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let inputs = self
            .parts
            .iter()
            .map(|part| {
                let first = part.inputs[0].as_ref().expect("validated batch part");
                let second = part.inputs[1].as_ref().map(|value| value.as_slice());
                (part.amount_atoms, part.fee_atoms, first.as_slice(), second)
            })
            .collect::<Vec<_>>();
        let owner = encode_digest(&self.recipient.owner());
        let record = postcard::to_allocvec(&(
            RECORD_MAGIC,
            self.id,
            self.scope,
            self.anchor.height,
            self.anchor.block_id,
            owner.as_slice(),
            self.recipient.encapsulation_key().as_slice(),
            self.amount_atoms,
            self.fee_ceiling_atoms,
            self.priority,
            inputs,
        ))
        .map_err(|_| "eng2 payment reservation encoding failed")?;
        let record = Zeroizing::new(record);
        if record.len() > MAX_SIP_BATCH_INDEX_BYTES {
            return Err("eng2 payment reservation exceeds its storage bound".into());
        }
        Ok(record)
    }

    fn validate(&self) -> Result<(), String> {
        if self.id == [0; 32] || self.anchor.height == 0 || self.parts.is_empty() {
            return Err("eng2 payment reservation requires an ID, anchor and inputs".into());
        }
        let mut inputs = BTreeSet::new();
        let mut amount = 0u128;
        let mut fees = 0u128;
        for part in &self.parts {
            if part.amount_atoms == 0
                || part.amount_atoms.checked_add(part.fee_atoms).is_none()
                || part.inputs[0].is_none()
                || part
                    .inputs
                    .iter()
                    .flatten()
                    .any(|input| !inputs.insert(input))
            {
                return Err("eng2 payment reservation contains invalid or repeated inputs".into());
            }
            amount += u128::from(part.amount_atoms);
            fees += u128::from(part.fee_atoms);
        }
        if amount != self.amount_atoms || fees > self.fee_ceiling_atoms {
            return Err(
                "eng2 payment reservation differs from the confirmed amount or fee ceiling".into(),
            );
        }
        Ok(())
    }
}

/// A locally proved part bound to its exact reservation and index revision.
/// Only the durable index exposes its packet to the submission transport.
pub struct SipBatchPacket {
    scope: Hash,
    revision: u64,
    authorization: Hash,
    batch_id: Hash,
    part: u32,
    statement_id: Hash,
    anchor: Snapshot,
    packet: Zeroizing<Vec<u8>>,
    opening: Zeroizing<Hash>,
}

impl SipBatchPacket {
    pub fn statement_id(&self) -> Hash {
        self.statement_id
    }

    /// What the sender needs to make this payment public. It is not in the
    /// packet and cannot be recovered later. Keep it only for a payment that
    /// the user chose to publish, and before the packet is recorded.
    pub fn opening(&self) -> &Hash {
        &self.opening
    }
}

/// A locally proved replacement. Only the wallet can stage it after checking
/// the original statement again on the same verified view.
pub struct SipBatchReplacement {
    packet: SipBatchPacket,
    original: Hash,
}

impl SipBatchReplacement {
    pub fn part(&self) -> (Hash, u32) {
        (self.packet.batch_id, self.packet.part)
    }

    pub fn packet(&self) -> &SipBatchPacket {
        &self.packet
    }
}

/// A new attempt whose packet is stored separately from the journal index.
/// Store the authenticated packet under `packet_hash` before publishing the
/// index, or store both in one atomic transaction. Transmit only after reading
/// the committed attempt and checking the packet against it.
pub struct SipBatchDetachedAttempt {
    pub index: Zeroizing<Vec<u8>>,
    pub packet_hash: Hash,
    pub packet: Zeroizing<Vec<u8>>,
}

enum AttemptPacket {
    Inline(Zeroizing<Vec<u8>>),
    Detached(Hash),
}

#[derive(Clone, Copy)]
struct AttemptRecord<'a> {
    statement_id: Hash,
    anchor: Snapshot,
    attempted_at: u64,
    packet: &'a AttemptPacket,
}

/// A persisted submission attempt. A timeout or lost reply leaves this record
/// recoverable and the input reserved.
pub struct SipBatchAttempt {
    statement_id: Hash,
    anchor: Snapshot,
    attempted_at: u64,
    packet: AttemptPacket,
}

impl SipBatchAttempt {
    pub fn statement_id(&self) -> Hash {
        self.statement_id
    }

    pub fn anchor(&self) -> Snapshot {
        self.anchor
    }

    pub fn attempted_at(&self) -> u64 {
        self.attempted_at
    }

    pub fn inline_packet(&self) -> Option<&[u8]> {
        match &self.packet {
            AttemptPacket::Inline(packet) => Some(packet.as_slice()),
            AttemptPacket::Detached(_) => None,
        }
    }

    pub fn packet_reference(&self) -> Option<Hash> {
        match self.packet {
            AttemptPacket::Detached(hash) => Some(hash),
            AttemptPacket::Inline(_) => None,
        }
    }

    fn record(&self) -> AttemptRecord<'_> {
        AttemptRecord {
            statement_id: self.statement_id,
            anchor: self.anchor,
            attempted_at: self.attempted_at,
            packet: &self.packet,
        }
    }

    fn detached_record(&self, id: Hash, part: u32) -> Result<EncodedReference, String> {
        let hash = self
            .packet_reference()
            .ok_or("eng2 retired payment requires a detached packet")?;
        Ok((
            id,
            part,
            self.statement_id,
            self.attempted_at,
            self.anchor.height,
            self.anchor.block_id,
            hash,
        ))
    }
}

/// Current eligibility of the original packet on the verified chain view.
/// A held packet remains reserved until separately reconciled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SipBatchOriginal {
    Current,
    AnchorExpired,
    AnchorUnavailable,
    InputUnavailable,
}

/// The exact local index and authority update for a replanned payment.
pub struct CoordinatedSipBatchReplan {
    pub index: Zeroizing<Vec<u8>>,
    pub reservation: ForegroundReservationDraft,
}

/// Canonical, checkpoint-covered receipts for every active part of a batch.
/// Constructed only after checking all retired attempts for final absence.
pub struct SipBatchFinalization<'a> {
    pub(crate) reservation: &'a SipBatchReservation,
    pub(crate) network: Hash,
    pub(crate) genesis: Hash,
    checkpoint: Snapshot,
    inclusions: Vec<(Hash, Snapshot)>,
}

impl SipBatchFinalization<'_> {
    pub fn id(&self) -> Hash {
        self.reservation.id()
    }

    pub fn checkpoint(&self) -> Snapshot {
        self.checkpoint
    }

    pub fn inclusions(&self) -> &[(Hash, Snapshot)] {
        &self.inclusions
    }
}

/// An authenticated snapshot of reservations and their original signed packets.
pub struct SipBatchIndex {
    scope: Hash,
    revision: u64,
    reservations: BTreeMap<Hash, SipBatchReservation>,
    attempts: BTreeMap<(Hash, u32), SipBatchAttempt>,
    retired: BTreeMap<(Hash, u32), SipBatchAttempt>,
    final_absences: BTreeMap<Hash, Snapshot>,
}

impl SipBatchIndex {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn reservations(&self) -> impl Iterator<Item = &SipBatchReservation> {
        self.reservations.values()
    }

    pub fn reservation(&self, id: &Hash) -> Option<&SipBatchReservation> {
        self.reservations.get(id)
    }

    pub fn attempt(&self, batch_id: &Hash, part: u32) -> Option<&SipBatchAttempt> {
        self.attempts.get(&(*batch_id, part))
    }

    pub fn attempts(&self) -> impl Iterator<Item = ((Hash, u32), &SipBatchAttempt)> {
        self.attempts.iter().map(|(&key, attempt)| (key, attempt))
    }

    /// Retired statements still require receipt tracking after reopening.
    pub fn retired_attempts(&self) -> impl Iterator<Item = ((Hash, u32), &SipBatchAttempt)> {
        self.retired.iter().map(|(&key, attempt)| (key, attempt))
    }

    /// Return the recorded floor used to rule out this original statement.
    /// A host must confirm this floor against its current verified view.
    pub fn final_absence_checkpoint(&self, statement: Hash) -> Option<Snapshot> {
        self.final_absences.get(&statement).copied()
    }

    /// Count attempts that still need a gateway slot. Only a verified
    /// inclusion or verified final non-inclusion can release the slot.
    pub fn in_flight_attempts(&self, mut reconciled: impl FnMut(Hash) -> bool) -> usize {
        self.attempts
            .values()
            .filter(|attempt| !reconciled(attempt.statement_id))
            .count()
    }

    fn has_submission_slot(
        &self,
        gateway_slots: usize,
        reconciled: impl FnMut(Hash) -> bool,
    ) -> bool {
        self.in_flight_attempts(reconciled) < gateway_slots.min(MAX_SIP_BATCH_IN_FLIGHT)
    }

    pub fn reserved_inputs(&self) -> impl Iterator<Item = &DigestBytes> {
        self.reservations
            .values()
            .flat_map(|reservation| reservation.parts.iter())
            .flat_map(|part| part.inputs.iter().flatten())
    }

    /// Build one replacement index containing every input of the new batch.
    /// The host must compare the revision and publish the encrypted replacement
    /// atomically under the wallet lock before treating any part as reserved.
    pub fn stage(
        &self,
        reservation: &SipBatchReservation,
        reserved_elsewhere: &[DigestBytes],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if reservation.scope != self.scope || self.reservations.contains_key(&reservation.id) {
            return Err(
                "eng2 batch index already contains this ID or belongs to another wallet".into(),
            );
        }
        let mut reserved: BTreeSet<_> = self.reserved_inputs().chain(reserved_elsewhere).collect();
        if reservation
            .parts
            .iter()
            .flat_map(|part| part.inputs.iter().flatten())
            .any(|input| !reserved.insert(input))
        {
            return Err("eng2 payment inputs are already reserved".into());
        }
        self.encode_replacement(Some(reservation), None, None, &self.final_absences)
    }

    /// Record the original packet and its first submission attempt together.
    /// Publish and read back this revision under the wallet lock before sending.
    pub fn stage_attempt(
        &self,
        packet: SipBatchPacket,
        attempted_at: u64,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.check_new_attempt(&packet, attempted_at)?;
        let key = (packet.batch_id, packet.part);
        let signed = AttemptPacket::Inline(packet.packet);
        self.encode_replacement(
            None,
            Some((
                key,
                AttemptRecord {
                    statement_id: packet.statement_id,
                    anchor: packet.anchor,
                    attempted_at,
                    packet: &signed,
                },
            )),
            None,
            &self.final_absences,
        )
    }

    /// Use separate immutable packet storage for a new batch journal.
    /// Journals with inline attempts can still use their original encoding.
    pub fn stage_detached_attempt(
        &self,
        packet: SipBatchPacket,
        attempted_at: u64,
    ) -> Result<SipBatchDetachedAttempt, String> {
        self.check_new_attempt(&packet, attempted_at)?;
        self.stage_detached(packet, attempted_at, None)
    }

    fn stage_detached(
        &self,
        packet: SipBatchPacket,
        attempted_at: u64,
        retire: Option<&SipBatchAttempt>,
    ) -> Result<SipBatchDetachedAttempt, String> {
        let key = (packet.batch_id, packet.part);
        let packet_hash = *blake3::hash(&packet.packet).as_bytes();
        let reference = AttemptPacket::Detached(packet_hash);
        let index = self.encode_replacement(
            None,
            Some((
                key,
                AttemptRecord {
                    statement_id: packet.statement_id,
                    anchor: packet.anchor,
                    attempted_at,
                    packet: &reference,
                },
            )),
            retire.map(|entry| (key, entry)),
            &self.final_absences,
        )?;
        Ok(SipBatchDetachedAttempt {
            index,
            packet_hash,
            packet: packet.packet,
        })
    }

    fn check_new_attempt(&self, packet: &SipBatchPacket, attempted_at: u64) -> Result<(), String> {
        if self.attempts.contains_key(&(packet.batch_id, packet.part)) {
            return Err("eng2 payment packet already has an attempt".into());
        }
        self.check_attempt_packet(packet, attempted_at)
    }

    fn check_attempt_packet(
        &self,
        packet: &SipBatchPacket,
        attempted_at: u64,
    ) -> Result<(), String> {
        if packet.scope != self.scope
            || packet.revision != self.revision
            || self
                .attempts
                .values()
                .chain(self.retired.values())
                .any(|entry| entry.statement_id == packet.statement_id)
            || attempted_at == 0
        {
            return Err("eng2 payment packet does not match a new attempt at this revision".into());
        }
        let reservation = self
            .reservation(&packet.batch_id)
            .ok_or("eng2 packet reservation is missing")?;
        if *blake3::hash(&reservation.local_record()?).as_bytes() != packet.authorization {
            return Err("eng2 packet reservation changed after proving".into());
        }
        Ok(())
    }

    /// Renew the attempt time without changing its transaction ID or packet.
    /// The host must first reconcile against its authenticated wallet view.
    pub fn stage_retry(
        &self,
        batch_id: Hash,
        part: u32,
        attempted_at: u64,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let key = (batch_id, part);
        let entry = self
            .attempts
            .get(&key)
            .ok_or("eng2 payment attempt is missing")?;
        if attempted_at <= entry.attempted_at {
            return Err("eng2 retry must advance the payment attempt time".into());
        }
        self.encode_replacement(
            None,
            Some((
                key,
                AttemptRecord {
                    attempted_at,
                    ..entry.record()
                },
            )),
            None,
            &self.final_absences,
        )
    }

    fn encode_replacement(
        &self,
        reservation: Option<&SipBatchReservation>,
        replacement: Option<((Hash, u32), AttemptRecord<'_>)>,
        retire: Option<((Hash, u32), &SipBatchAttempt)>,
        final_absences: &BTreeMap<Hash, Snapshot>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        self.encode_revision(
            reservation,
            replacement,
            retire,
            final_absences,
            &BTreeSet::new(),
        )
    }

    /// The next revision without the reservations, attempts and observations
    /// of `released`. The caller must have settled every one of them.
    fn encode_without(&self, released: &BTreeSet<Hash>) -> Result<Zeroizing<Vec<u8>>, String> {
        let statements = self
            .attempts()
            .chain(self.retired_attempts())
            .filter(|((id, _), _)| released.contains(id))
            .map(|(_, attempt)| attempt.statement_id)
            .collect::<BTreeSet<_>>();
        let mut final_absences = self.final_absences.clone();
        final_absences.retain(|id, _| !statements.contains(id));
        self.encode_revision(None, None, None, &final_absences, released)
    }

    fn encode_revision(
        &self,
        reservation: Option<&SipBatchReservation>,
        replacement: Option<((Hash, u32), AttemptRecord<'_>)>,
        retire: Option<((Hash, u32), &SipBatchAttempt)>,
        final_absences: &BTreeMap<Hash, Snapshot>,
        released: &BTreeSet<Hash>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let revision = self
            .revision
            .checked_add(1)
            .ok_or("eng2 batch revision overflow")?;
        let rows = self
            .reservations
            .values()
            .filter(|saved| {
                !released.contains(&saved.id)
                    && !reservation.is_some_and(|next| next.id == saved.id)
            })
            .chain(reservation)
            .map(SipBatchReservation::local_record)
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows.iter().map(|row| row.as_slice()).collect::<Vec<_>>();
        let mut inline = Vec::new();
        let mut detached = Vec::new();
        for ((id, part), entry) in self
            .attempts
            .iter()
            .filter(|(key, _)| {
                !released.contains(&key.0)
                    && !replacement.is_some_and(|(replace, _)| **key == replace)
            })
            .map(|(&key, entry)| (key, entry.record()))
            .chain(replacement)
        {
            match entry.packet {
                AttemptPacket::Inline(bytes) => {
                    inline.push((
                        id,
                        part,
                        entry.statement_id,
                        entry.attempted_at,
                        bytes.as_slice(),
                    ));
                }
                AttemptPacket::Detached(hash) => {
                    detached.push((
                        id,
                        part,
                        entry.statement_id,
                        entry.attempted_at,
                        entry.anchor.height,
                        entry.anchor.block_id,
                        *hash,
                    ));
                }
            }
        }
        if !inline.is_empty() && !detached.is_empty() {
            return Err("eng2 batch index mixes inline and detached attempts".into());
        }
        let floors = final_absences
            .iter()
            .map(|(&id, floor)| (id, floor.height, floor.block_id))
            .collect::<Vec<_>>();
        let history = self
            .retired_attempts()
            .filter(|((id, _), _)| !released.contains(id))
            .chain(retire)
            .collect::<Vec<_>>();
        let encoded = if !history.is_empty() {
            let history = history
                .into_iter()
                .map(|((id, part), entry)| entry.detached_record(id, part))
                .collect::<Result<Vec<_>, _>>()?;
            postcard::to_allocvec(&(
                REPLACEMENT_INDEX_MAGIC,
                self.scope,
                revision,
                rows,
                detached,
                floors,
                history,
            ))
        } else if !floors.is_empty() {
            postcard::to_allocvec(&(
                FINAL_ABSENCE_INDEX_MAGIC,
                self.scope,
                revision,
                rows,
                inline,
                detached,
                floors,
            ))
        } else if !detached.is_empty() {
            postcard::to_allocvec(&(DETACHED_INDEX_MAGIC, self.scope, revision, rows, detached))
        } else if !inline.is_empty() {
            postcard::to_allocvec(&(ATTEMPT_INDEX_MAGIC, self.scope, revision, rows, inline))
        } else {
            postcard::to_allocvec(&(INDEX_MAGIC, self.scope, revision, rows))
        }
        .map_err(|_| "eng2 batch index encoding failed")?;
        let encoded = Zeroizing::new(encoded);
        if encoded.len() > MAX_SIP_BATCH_INDEX_BYTES {
            return Err("eng2 batch index exceeds its storage bound".into());
        }
        Ok(encoded)
    }
}

impl Eng2LightState {
    fn sip_batch_scope(&self) -> Hash {
        let mut hasher = blake3::Hasher::new_derive_key("siworld eng2 SIP batch scope v1");
        hasher.update(&self.context().config().network);
        hasher.update(&self.context().genesis());
        let address = self.wallet().address();
        hasher.update(&encode_digest(&address.owner()));
        hasher.update(address.encapsulation_key());
        *hasher.finalize().as_bytes()
    }

    /// Replan the confirmed amount at the current verified tip. For Send All,
    /// pass the exact net amount shown at confirmation. The host must read the
    /// active reservations and publish the returned record in one wallet lock.
    pub fn sip_batch_reservation(
        &self,
        id: Hash,
        recipient: &PaymentAddress,
        amount_atoms: u128,
        fee_ceiling_atoms: u128,
        priority: bool,
        reserved: &[DigestBytes],
    ) -> Result<SipBatchReservation, String> {
        let parts = self.sip_payment_plan(Some(amount_atoms), priority, reserved)?;
        let reservation = SipBatchReservation {
            id,
            scope: self.sip_batch_scope(),
            anchor: self.tip_snapshot().selector,
            recipient: recipient.clone(),
            amount_atoms,
            fee_ceiling_atoms,
            priority,
            parts,
        };
        reservation.validate()?;
        Ok(reservation)
    }

    /// Stage a first confirmation at the current verified tip, or recover an
    /// identical one without rewriting. The host publishes any returned bytes
    /// with a compare-and-set on the revision of the authenticated index.
    pub fn confirm_sip_batch(
        &self,
        index: &SipBatchIndex,
        confirmation: &SipBatchConfirmation<'_>,
        legacy_reserved: Option<&[DigestBytes]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        if let Some(saved) = index.reservation(&confirmation.id) {
            if &saved.recipient == confirmation.recipient
                && saved.amount_atoms == confirmation.amount_atoms
                && saved.fee_ceiling_atoms == confirmation.fee_ceiling_atoms
                && saved.priority == confirmation.priority
            {
                return Ok(None);
            }
            return Err("eng2 batch ID already belongs to different payment terms".into());
        }
        let legacy_reserved = legacy_reserved.ok_or("eng2 pending payment has unknown inputs")?;
        let reserved = index
            .reserved_inputs()
            .chain(legacy_reserved)
            .copied()
            .collect::<Vec<_>>();
        let reservation = self.sip_batch_reservation(
            confirmation.id,
            confirmation.recipient,
            confirmation.amount_atoms,
            confirmation.fee_ceiling_atoms,
            confirmation.priority,
            &reserved,
        )?;
        index.stage(&reservation, legacy_reserved).map(Some)
    }

    /// Replan an invalid reservation that has never had a signed packet staged.
    /// Keep the original payment identity, recipient, amount, and fee ceiling.
    /// Publish the returned revision under the wallet lock before proving.
    pub fn replan_unattempted_sip_batch(
        &self,
        index: &SipBatchIndex,
        id: Hash,
        legacy_reserved: Option<&[DigestBytes]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        let saved = index
            .reservation(&id)
            .ok_or("eng2 payment reservation is missing")?;
        if index.attempts().any(|((batch, _), _)| batch == id)
            || index.retired_attempts().any(|((batch, _), _)| batch == id)
        {
            return Err("eng2 payment with a staged packet requires reconciliation".into());
        }
        self.check_sip_preparation(
            self.context().config().network,
            self.tip_snapshot().selector,
        )?;
        let legacy_reserved = legacy_reserved.ok_or("eng2 pending payment has unknown inputs")?;
        let reserved = index
            .reservations()
            .filter(|other| other.id != id)
            .flat_map(|other| other.parts.iter())
            .flat_map(|part| part.inputs.iter().flatten())
            .chain(legacy_reserved)
            .copied()
            .collect::<Vec<_>>();
        if saved.parts.iter().all(|part| {
            self.validate_sip_part(saved.priority, part, &reserved, None)
                .is_ok()
        }) {
            return Ok(None);
        }
        let replacement = self.sip_batch_reservation(
            id,
            saved.recipient(),
            saved.amount_atoms,
            saved.fee_ceiling_atoms,
            saved.priority,
            &reserved,
        )?;
        index
            .encode_replacement(Some(&replacement), None, None, &index.final_absences)
            .map(Some)
    }

    /// Refresh invalid unsigned parts while preserving all original packets.
    /// Persist and authenticate the new revision before starting a proof.
    pub fn replan_sip_batch(
        &self,
        index: &SipBatchIndex,
        id: Hash,
        legacy_reserved: Option<&[DigestBytes]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if index
            .attempts()
            .chain(index.retired_attempts())
            .any(|((batch, _), _)| batch == id)
        {
            self.replan_signed_sip_batch_remainder(index, id, legacy_reserved)
        } else {
            self.replan_unattempted_sip_batch(index, id, legacy_reserved)
        }
    }

    /// Replan against a fresh authenticated reservation snapshot. The durable
    /// local index must still agree with the existing operation's inputs.
    /// Persist the candidate index and exact CAS draft together while retaining
    /// the previous index, and verify the committed read before activating it.
    pub fn replan_coordinated_sip_batch(
        &self,
        index: &SipBatchIndex,
        id: Hash,
        signer: &ConsolidationSigner,
        current: &ReservationSnapshot,
        local_consolidations: &[(Hash, [DigestBytes; 2])],
        legacy_reserved: Option<&[DigestBytes]>,
    ) -> Result<Option<CoordinatedSipBatchReplan>, String> {
        let authority = signer.authority();
        if authority.network != self.context().config().network
            || authority.genesis != self.context().genesis()
        {
            return Err("consolidation authority differs from the wallet chain".into());
        }
        let original = index
            .reservation(&id)
            .ok_or("eng2 payment reservation is missing")?;
        let original_inputs = original
            .parts
            .iter()
            .flat_map(|part| part.inputs.iter().flatten());
        let exclusions = current.foreground_replan_exclusions(
            signer,
            id,
            original_inputs.copied(),
            local_consolidations,
            legacy_reserved,
        )?;
        let Some(updated) = self.replan_sip_batch(index, id, Some(&exclusions))? else {
            return Ok(None);
        };
        let reopened = self.open_sip_batch_index(Some(&updated))?;
        let next = reopened
            .reservation(&id)
            .ok_or("eng2 replacement payment reservation is missing")?;
        let inputs = next
            .parts
            .iter()
            .flat_map(|part| part.inputs.iter().flatten())
            .copied()
            .collect();
        let reservation = current.stage_foreground_update(signer, id, inputs)?;
        Ok(Some(CoordinatedSipBatchReplan {
            index: updated,
            reservation,
        }))
    }

    /// Replan only unsigned parts of a payment that already has staged packets.
    /// The positions and terms of all staged and retired packets remain fixed.
    /// Publish the returned revision under the wallet lock before proving.
    fn replan_signed_sip_batch_remainder(
        &self,
        index: &SipBatchIndex,
        id: Hash,
        legacy_reserved: Option<&[DigestBytes]>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        let saved = index
            .reservation(&id)
            .ok_or("eng2 payment reservation is missing")?;
        let signed = |part| {
            index.attempts.contains_key(&(id, part as u32))
                || index.retired.contains_key(&(id, part as u32))
        };
        let Some(last_signed) = (0..saved.parts.len()).rfind(|&part| signed(part)) else {
            return Err("eng2 partial replan requires a staged packet".into());
        };
        if saved.parts.iter().enumerate().all(|(part, _)| signed(part)) {
            return Ok(None);
        }
        self.check_sip_preparation(
            self.context().config().network,
            self.tip_snapshot().selector,
        )?;
        let legacy_reserved = legacy_reserved.ok_or("eng2 pending payment has unknown inputs")?;
        let reserved = index
            .reservations()
            .flat_map(|other| {
                other
                    .parts
                    .iter()
                    .enumerate()
                    .filter(|(part, _)| other.id != id || signed(*part))
            })
            .flat_map(|(_, part)| part.inputs.iter().flatten())
            .chain(legacy_reserved)
            .copied()
            .collect::<Vec<_>>();
        let mut amount = 0u128;
        let mut signed_fees = 0u128;
        let mut needs_replan = false;
        for (part, terms) in saved.parts.iter().enumerate() {
            if signed(part) {
                signed_fees += u128::from(terms.fee_atoms);
            } else {
                amount += u128::from(terms.amount_atoms);
                needs_replan |= self
                    .validate_sip_part(saved.priority, terms, &reserved, None)
                    .is_err();
            }
        }
        if !needs_replan {
            return Ok(None);
        }

        let next = self.sip_payment_plan(Some(amount), saved.priority, &reserved)?;
        let unsigned_fees: u128 = next.iter().map(|part| u128::from(part.fee_atoms)).sum();
        if signed_fees + unsigned_fees > saved.fee_ceiling_atoms {
            return Err("eng2 remainder differs from the confirmed fee ceiling".into());
        }
        let unsigned_slots = (0..last_signed).filter(|&part| !signed(part)).count();
        if next.len() < unsigned_slots {
            return Err("eng2 remainder cannot preserve the staged part positions".into());
        }
        let mut next = next.into_iter();
        let mut parts = Vec::new();
        for (part, terms) in saved.parts.iter().enumerate().take(last_signed + 1) {
            if signed(part) {
                parts.push(terms.clone());
            } else {
                parts.push(next.next().expect("checked unsigned slots"));
            }
        }
        parts.extend(next);
        let replacement = SipBatchReservation {
            id,
            scope: saved.scope,
            anchor: saved.anchor,
            recipient: saved.recipient.clone(),
            amount_atoms: saved.amount_atoms,
            fee_ceiling_atoms: saved.fee_ceiling_atoms,
            priority: saved.priority,
            parts,
        };
        replacement.validate()?;
        index
            .encode_replacement(Some(&replacement), None, None, &index.final_absences)
            .map(Some)
    }

    /// Select at most one unsigned part from the confirmed reservations, at
    /// the current verified receipt tip. `gateway_slots` is the submission
    /// allowance remaining after other payment types. The host may count
    /// authenticated inclusions and final absences as reconciled. Both keep
    /// their input reservations here. The host must persist the original
    /// packet before submission.
    pub fn next_sip_batch_submission(
        &self,
        index: &SipBatchIndex,
        gateway_slots: usize,
        legacy_reserved: &[DigestBytes],
        reconciled: impl FnMut(Hash) -> bool,
    ) -> Result<Option<(Hash, u32)>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        if !index.has_submission_slot(gateway_slots, reconciled) {
            return Ok(None);
        }
        if index.reservations.is_empty() {
            return Ok(None);
        }
        self.check_sip_preparation(
            self.context().config().network,
            self.tip_snapshot().selector,
        )?;
        let mut ordered = index.reservations.values().collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|reservation| (reservation.anchor.height, reservation.id));
        for reservation in ordered {
            for (part_number, part) in reservation.parts.iter().enumerate() {
                // The bounded journal cannot encode more than u32::MAX parts.
                let part_number = part_number as u32;
                if index.attempt(&reservation.id, part_number).is_none()
                    && self
                        .validate_sip_part(reservation.priority, part, legacy_reserved, None)
                        .is_ok()
                {
                    return Ok(Some((reservation.id, part_number)));
                }
            }
        }
        Ok(None)
    }

    /// Select a previously attempted part only after its original statement
    /// is ruled out on the current verified view. Use the same capacity limit
    /// as for unsigned parts. A paused checkpoint is represented by no floor.
    pub fn next_sip_batch_replacement(
        &self,
        index: &SipBatchIndex,
        gateway_slots: usize,
        floor: VerifiedCheckpoint,
        legacy_reserved: &[DigestBytes],
        reconciled: impl FnMut(Hash) -> bool,
        mut verified_absent: impl FnMut(Hash) -> bool,
    ) -> Result<Option<(Hash, u32)>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        if !index.has_submission_slot(gateway_slots, reconciled) {
            return Ok(None);
        }
        Ok(index.attempts().find_map(|(part, _)| {
            self.check_sip_batch_replacement(
                index,
                part,
                Some(floor),
                legacy_reserved,
                &mut verified_absent,
            )
            .ok()
            .map(|_| part)
        }))
    }

    /// Prove the exact part of a previously committed local reservation.
    /// A successful proof is bound to the current index revision. If another
    /// writer advances it, reconcile before accepting this result.
    #[cfg(not(siworld_native_node))]
    pub fn prove_sip_batch_part(
        &mut self,
        index: &SipBatchIndex,
        batch_id: Hash,
        part: u32,
        legacy_reserved: &[DigestBytes],
    ) -> Result<SipBatchPacket, String> {
        if index.scope != self.sip_batch_scope() || index.attempt(&batch_id, part).is_some() {
            return Err("eng2 payment part has another scope or a prior attempt".into());
        }
        self.prove_reserved_sip_part(index, batch_id, part, legacy_reserved)
    }

    /// Prove an exact replacement for a detached attempt. The journal supports
    /// one replacement per part. The caller must
    /// supply fresh, complete authenticated receipt coverage and must withhold
    /// the floor while finality is paused. Keep the original packet on disk.
    #[cfg(not(siworld_native_node))]
    pub fn prove_sip_batch_replacement(
        &mut self,
        index: &SipBatchIndex,
        part: (Hash, u32),
        floor: Option<VerifiedCheckpoint>,
        legacy_reserved: &[DigestBytes],
        verified_absent: impl FnOnce(Hash) -> bool,
    ) -> Result<SipBatchReplacement, String> {
        let original = self
            .check_sip_batch_replacement(index, part, floor, legacy_reserved, verified_absent)?
            .statement_id;
        Ok(SipBatchReplacement {
            packet: self.prove_reserved_sip_part(index, part.0, part.1, legacy_reserved)?,
            original,
        })
    }

    /// Revalidate the original statement and exact authorization before
    /// building a new index revision. The host must compare the revision
    /// under its wallet lock and atomically publish the index after the new
    /// packet is durable. Keep both packets for receipt reconciliation.
    pub fn stage_sip_batch_replacement(
        &self,
        index: &SipBatchIndex,
        replacement: SipBatchReplacement,
        attempted_at: u64,
        floor: Option<VerifiedCheckpoint>,
        legacy_reserved: &[DigestBytes],
        verified_absent: impl FnOnce(Hash) -> bool,
    ) -> Result<SipBatchDetachedAttempt, String> {
        let packet = replacement.packet;
        index.check_attempt_packet(&packet, attempted_at)?;
        let original = self.check_sip_batch_replacement(
            index,
            (packet.batch_id, packet.part),
            floor,
            legacy_reserved,
            verified_absent,
        )?;
        if original.statement_id != replacement.original
            || attempted_at <= original.attempted_at
            || packet.anchor != self.tip_snapshot().selector
        {
            return Err("eng2 replacement view or original attempt changed after proving".into());
        }
        index.stage_detached(packet, attempted_at, Some(original))
    }

    fn check_sip_batch_replacement<'a>(
        &self,
        index: &'a SipBatchIndex,
        (batch, part): (Hash, u32),
        floor: Option<VerifiedCheckpoint>,
        legacy_reserved: &[DigestBytes],
        verified_absent: impl FnOnce(Hash) -> bool,
    ) -> Result<&'a SipBatchAttempt, String> {
        if index.scope != self.sip_batch_scope() || index.retired.contains_key(&(batch, part)) {
            return Err("eng2 payment replacement has another scope or a retired attempt".into());
        }
        let original = index
            .attempt(&batch, part)
            .filter(|entry| entry.packet_reference().is_some())
            .ok_or("eng2 payment replacement requires an original detached attempt")?;
        let saved = index
            .final_absence_checkpoint(original.statement_id)
            .ok_or("eng2 payment replacement has no persisted final absence")?;
        let floor = floor.ok_or("eng2 payment replacement requires active checkpoint finality")?;
        if !verified_absent(original.statement_id)
            || !self.checkpoint_covers_inclusion(floor, saved)
            || !self.checkpoint_rules_out_payment_anchor(floor, original.anchor)
        {
            return Err("eng2 original payment still requires receipt reconciliation".into());
        }
        let reservation = index
            .reservation(&batch)
            .ok_or("eng2 payment reservation is missing")?;
        let plan = reservation
            .parts
            .get(part as usize)
            .ok_or("eng2 payment part is missing")?;
        self.check_sip_preparation(
            self.context().config().network,
            self.tip_snapshot().selector,
        )?;
        self.validate_sip_part(reservation.priority, plan, legacy_reserved, None)?;
        Ok(original)
    }

    #[cfg(not(siworld_native_node))]
    fn prove_reserved_sip_part(
        &mut self,
        index: &SipBatchIndex,
        batch_id: Hash,
        part: u32,
        legacy_reserved: &[DigestBytes],
    ) -> Result<SipBatchPacket, String> {
        let reservation = index
            .reservation(&batch_id)
            .ok_or("eng2 payment reservation is missing")?;
        let plan = reservation
            .parts
            .get(part as usize)
            .ok_or("eng2 payment part is missing")?;
        let reserved_elsewhere = index
            .reserved_inputs()
            .filter(|input| !plan.inputs.iter().flatten().any(|own| own == *input))
            .chain(legacy_reserved)
            .copied()
            .collect::<Vec<_>>();
        let network = self.context().config().network;
        let anchor = self.tip_snapshot().selector;
        drop(Zeroizing::new(self.prepare_sip_part(
            network,
            anchor,
            &reservation.recipient,
            reservation.priority,
            plan,
            &reserved_elsewhere,
        )?));
        let opening = Zeroizing::new(
            *self
                .prepared
                .as_ref()
                .ok_or("eng2 payment was not prepared")?
                .payment_opening()
                .expose_encapsulation_coins(),
        );
        let packet = Zeroizing::new(self.prove_sip_for_genesis()?);
        let (statement_id, anchor) = batch_packet_identity(&network, &packet, plan.fee_atoms)?;
        Ok(SipBatchPacket {
            scope: index.scope,
            revision: index.revision,
            authorization: *blake3::hash(&reservation.local_record()?).as_bytes(),
            batch_id,
            part,
            statement_id,
            anchor,
            packet,
            opening,
        })
    }

    /// Verify bytes read from private packet storage against their committed
    /// index entry. Only the original signed packet can satisfy the reference.
    pub fn check_sip_batch_detached_packet(
        &self,
        index: &SipBatchIndex,
        batch_id: Hash,
        part: u32,
        packet: &[u8],
    ) -> Result<(), String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch index belongs to another wallet".into());
        }
        let attempt = index
            .attempt(&batch_id, part)
            .ok_or("eng2 payment attempt is missing")?;
        if packet.len() > MAX_ENVELOPE_BYTES + SIDECAR_BYTES
            || attempt.packet_reference() != Some(*blake3::hash(packet).as_bytes())
        {
            return Err("eng2 payment packet differs from its reference".into());
        }
        let fee = index
            .reservation(&batch_id)
            .and_then(|row| row.parts.get(part as usize))
            .ok_or("eng2 payment attempt has no reserved part")?
            .fee_atoms;
        let (statement, anchor) =
            batch_packet_identity(&self.context().config().network, packet, fee)?;
        if statement != attempt.statement_id || anchor != attempt.anchor {
            return Err("eng2 payment packet identity differs from its reference".into());
        }
        Ok(())
    }

    /// Record the checkpoint confirming non-inclusion of the original packets.
    /// The host supplies receipt-verified absence on the current chain and
    /// must skip this update while checkpoint finality is paused. Publish the
    /// replacement with the usual wallet lock and revision check. All original
    /// attempts and input reservations stay in the new revision.
    pub fn stage_sip_batch_final_absences(
        &self,
        index: &SipBatchIndex,
        floor: VerifiedCheckpoint,
        mut verified_absent: impl FnMut(Hash) -> bool,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        if index.scope != self.sip_batch_scope() || !self.preserves_checkpoint(floor) {
            return Err("eng2 batch finality context differs from the verified wallet view".into());
        }
        let mut updated = None;
        for attempt in index.attempts.values() {
            if index
                .final_absence_checkpoint(attempt.statement_id)
                .is_none()
                && verified_absent(attempt.statement_id)
                && self.checkpoint_rules_out_payment_anchor(floor, attempt.anchor)
            {
                updated
                    .get_or_insert_with(|| index.final_absences.clone())
                    .insert(attempt.statement_id, floor.anchor());
            }
        }
        updated
            .map(|observations| index.encode_replacement(None, None, None, &observations))
            .transpose()
    }

    /// Revalidate persisted observations before using them for admission.
    /// The caller must withhold the result while checkpoint finality is paused.
    pub fn current_sip_batch_final_absences(
        &self,
        index: &SipBatchIndex,
        floor: VerifiedCheckpoint,
        mut verified_absent: impl FnMut(Hash) -> bool,
    ) -> Result<BTreeSet<Hash>, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 batch finality context differs from the verified wallet view".into());
        }
        let mut confirmed = BTreeSet::new();
        for attempt in index.attempts.values().chain(index.retired.values()) {
            let id = attempt.statement_id;
            if self.sip_batch_absence_finalized(index, floor, attempt) && verified_absent(id) {
                confirmed.insert(id);
            }
        }
        Ok(confirmed)
    }

    fn sip_batch_absence_finalized(
        &self,
        index: &SipBatchIndex,
        floor: VerifiedCheckpoint,
        attempt: &SipBatchAttempt,
    ) -> bool {
        index
            .final_absence_checkpoint(attempt.statement_id)
            .is_some_and(|saved| {
                self.checkpoint_covers_inclusion(floor, saved)
                    && self.checkpoint_rules_out_payment_anchor(floor, attempt.anchor)
            })
    }

    /// Require current receipt coverage of every part under the preserved
    /// checkpoint. The host supplies statement results from the verified scan
    /// and must withhold the checkpoint while finality is paused.
    pub fn finalize_sip_batch<'a>(
        &self,
        index: &'a SipBatchIndex,
        id: Hash,
        floor: VerifiedCheckpoint,
        mut verified_inclusion: impl FnMut(Hash) -> Option<Snapshot>,
        mut verified_absence: impl FnMut(Hash) -> bool,
    ) -> Result<Option<SipBatchFinalization<'a>>, String> {
        if index.scope != self.sip_batch_scope() || !self.preserves_checkpoint(floor) {
            return Err("eng2 batch finality context differs from the verified wallet view".into());
        }
        let reservation = index
            .reservation(&id)
            .ok_or("eng2 payment reservation is missing")?;
        let network = self.context().config().network;
        let mut inclusions = Vec::with_capacity(reservation.parts.len());
        for position in 0..reservation.parts.len() {
            let Some(attempt) = index.attempt(&id, position as u32) else {
                return Ok(None);
            };
            let Some(inclusion) = verified_inclusion(attempt.statement_id) else {
                return Ok(None);
            };
            let anchor = PaymentAnchor {
                network,
                snapshot: attempt.anchor,
            };
            if inclusion.height <= attempt.anchor.height
                || anchor
                    .last_possible_inclusion()
                    .is_none_or(|last| inclusion.height > last)
                || (attempt.anchor.height == 0
                    && attempt.anchor.block_id != self.context().genesis())
                || (attempt.anchor.height > 0
                    && !self
                        .payment_inclusion_valid(attempt.anchor.height, attempt.anchor.block_id))
                || !self.checkpoint_covers_inclusion(floor, inclusion)
                || self.sip_batch_absence_finalized(index, floor, attempt)
            {
                return Ok(None);
            }
            inclusions.push((attempt.statement_id, inclusion));
        }
        for (_, attempt) in index.retired.range((id, 0)..=(id, u32::MAX)) {
            if !self.sip_batch_absence_finalized(index, floor, attempt)
                || !verified_absence(attempt.statement_id)
                || verified_inclusion(attempt.statement_id).is_some()
            {
                return Ok(None);
            }
        }
        Ok(Some(SipBatchFinalization {
            reservation,
            network,
            genesis: self.context().genesis(),
            checkpoint: floor.anchor(),
            inclusions,
        }))
    }

    /// Inspect whether an existing original packet can still be considered for
    /// retry. The caller must also establish receipt coverage, reconcile any
    /// inclusion and enforce the retry interval before sending.
    pub fn sip_batch_original_status(
        &self,
        index: &SipBatchIndex,
        batch_id: Hash,
        part: u32,
    ) -> Result<SipBatchOriginal, String> {
        self.inspect_sip_batch_original(index, batch_id, part)
            .map(|(status, _)| status)
    }

    /// Expected change from persisted, currently admissible attempts that a
    /// verified receipt scan found absent. This is a display-only estimate.
    pub fn sip_batch_pending_change(
        &self,
        index: &SipBatchIndex,
        mut verified_absent: impl FnMut(Hash) -> bool,
    ) -> Result<u128, String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 payment attempt belongs to another wallet".into());
        }
        let mut pending = 0u128;
        for ((batch, position), attempt) in index.attempts() {
            if !verified_absent(attempt.statement_id) {
                continue;
            }
            let (status, inputs) = self.inspect_sip_batch_original(index, batch, position)?;
            if status != SipBatchOriginal::Current {
                continue;
            }
            let plan = index
                .reservation(&batch)
                .and_then(|row| row.parts.get(position as usize))
                .ok_or("eng2 payment attempt has no reserved part")?;
            let cost = u128::from(plan.amount_atoms) + u128::from(plan.fee_atoms);
            let change = inputs
                .checked_sub(cost)
                .ok_or("eng2 payment change exceeds its inputs")?;
            pending = pending
                .checked_add(change)
                .ok_or("eng2 payment change overflow")?;
        }
        Ok(pending)
    }

    fn inspect_sip_batch_original(
        &self,
        index: &SipBatchIndex,
        batch_id: Hash,
        part: u32,
    ) -> Result<(SipBatchOriginal, u128), String> {
        if index.scope != self.sip_batch_scope() {
            return Err("eng2 payment attempt belongs to another wallet".into());
        }
        let attempt = index
            .attempt(&batch_id, part)
            .ok_or("eng2 payment attempt is missing")?;
        let age = self.height().checked_sub(attempt.anchor.height);
        if age.is_some_and(|age| age >= crate::state::SNAPSHOT_WINDOW as u64) {
            return Ok((SipBatchOriginal::AnchorExpired, 0));
        }
        if self
            .check_payment_anchor(self.context().config().network, attempt.anchor)
            .is_err()
        {
            return Ok((SipBatchOriginal::AnchorUnavailable, 0));
        }
        let plan = index
            .reservation(&batch_id)
            .and_then(|row| row.parts.get(part as usize))
            .ok_or("eng2 payment attempt has no reserved part")?;
        let input_atoms = plan.inputs.iter().flatten().try_fold(0u128, |sum, input| {
            let row = self
                .wallet()
                .receipts()
                .iter()
                .find(|row| &row.commitment == input && !row.spent)?;
            Some(sum + u128::from(row.note().value))
        });
        Ok(
            input_atoms.map_or((SipBatchOriginal::InputUnavailable, 0), |amount| {
                (SipBatchOriginal::Current, amount)
            }),
        )
    }

    /// Restore a locally authenticated reservation for reconciliation. The
    /// stored anchor may be stale. Each unsigned part still needs fresh checks
    /// before proving, and the full reservation must survive a reorg.
    pub fn open_sip_batch_reservation(&self, record: &[u8]) -> Result<SipBatchReservation, String> {
        if record.len() > MAX_SIP_BATCH_INDEX_BYTES {
            return Err("eng2 payment reservation exceeds its storage bound".into());
        }
        let (decoded, trailing) = postcard::take_from_bytes::<EncodedReservation>(record)
            .map_err(|_| "eng2 payment reservation decoding failed")?;
        let (
            magic,
            id,
            scope,
            height,
            block_id,
            owner,
            key,
            amount_atoms,
            fee_ceiling_atoms,
            priority,
            inputs,
        ) = decoded;
        if magic != RECORD_MAGIC || scope != self.sip_batch_scope() || !trailing.is_empty() {
            return Err("eng2 payment reservation format or wallet scope differs".into());
        }
        let owner = decode_digest(
            owner
                .try_into()
                .map_err(|_| "invalid batch recipient owner")?,
        )
        .map_err(|_| "invalid batch recipient owner")?;
        let recipient = PaymentAddress::new(
            owner,
            key.try_into().map_err(|_| "invalid batch recipient key")?,
        )
        .map_err(|_| "invalid batch recipient key")?;
        let parts = inputs
            .into_iter()
            .map(|(amount_atoms, fee_atoms, first, second)| {
                let first = first.try_into().map_err(|_| "invalid batch input width")?;
                let second = second
                    .map(|bytes| bytes.try_into().map_err(|_| "invalid batch input width"))
                    .transpose()?;
                Ok::<_, &'static str>(SipPaymentPart {
                    amount_atoms,
                    fee_atoms,
                    inputs: [Some(first), second],
                })
            })
            .collect::<Result<_, _>>()?;
        let reservation = SipBatchReservation {
            id,
            scope,
            anchor: Snapshot { height, block_id },
            recipient,
            amount_atoms,
            fee_ceiling_atoms,
            priority,
            parts,
        };
        reservation.validate()?;
        Ok(reservation)
    }

    /// Read plaintext only after authenticating it in the host wallet store.
    /// `None` denotes an absent record in that store.
    pub fn open_sip_batch_index(&self, record: Option<&[u8]>) -> Result<SipBatchIndex, String> {
        let scope = self.sip_batch_scope();
        let mut reservations = BTreeMap::new();
        let mut attempts = BTreeMap::new();
        let Some(record) = record else {
            return Ok(SipBatchIndex {
                scope,
                revision: 0,
                reservations,
                attempts,
                retired: BTreeMap::new(),
                final_absences: BTreeMap::new(),
            });
        };
        if record.len() > MAX_SIP_BATCH_INDEX_BYTES {
            return Err("eng2 batch index exceeds its storage bound".into());
        }
        let decode_error = |_| "eng2 batch index decoding failed";
        let mut history = Vec::new();
        let (saved_scope, revision, rows, pending, references, floors, trailing) = if record
            .starts_with(&REPLACEMENT_INDEX_MAGIC)
        {
            let ((_, scope, revision, rows, references, floors, retired), trailing) =
                postcard::take_from_bytes::<EncodedReplacementIndex>(record)
                    .map_err(decode_error)?;
            if retired.is_empty() {
                return Err("eng2 replacement index has no retired attempt".into());
            }
            history = retired;
            (
                scope,
                revision,
                rows,
                Vec::new(),
                references,
                floors,
                trailing,
            )
        } else if record.starts_with(&FINAL_ABSENCE_INDEX_MAGIC) {
            let ((_, scope, revision, rows, pending, references, floors), trailing) =
                postcard::take_from_bytes::<EncodedFinalAbsenceIndex>(record)
                    .map_err(decode_error)?;
            if floors.is_empty() || !pending.is_empty() && !references.is_empty() {
                return Err(
                    "eng2 batch finality record has invalid attempt or observation rows".into(),
                );
            }
            (scope, revision, rows, pending, references, floors, trailing)
        } else if record.starts_with(&DETACHED_INDEX_MAGIC) {
            let ((_, scope, revision, rows, references), trailing) =
                postcard::take_from_bytes::<EncodedDetachedIndex>(record).map_err(decode_error)?;
            (
                scope,
                revision,
                rows,
                Vec::new(),
                references,
                Vec::new(),
                trailing,
            )
        } else if record.starts_with(&ATTEMPT_INDEX_MAGIC) {
            let ((_, scope, revision, rows, pending), trailing) =
                postcard::take_from_bytes::<EncodedAttemptIndex>(record).map_err(decode_error)?;
            (
                scope,
                revision,
                rows,
                pending,
                Vec::new(),
                Vec::new(),
                trailing,
            )
        } else {
            let ((magic, scope, revision, rows), trailing) =
                postcard::take_from_bytes::<EncodedIndex>(record).map_err(decode_error)?;
            if magic != INDEX_MAGIC {
                return Err("eng2 batch index format differs".into());
            }
            (
                scope,
                revision,
                rows,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                trailing,
            )
        };
        if saved_scope != scope || revision == 0 || !trailing.is_empty() {
            return Err("eng2 batch index scope or revision differs".into());
        }
        let mut inputs = BTreeSet::new();
        for row in rows {
            let reservation = self.open_sip_batch_reservation(row)?;
            for input in reservation
                .parts
                .iter()
                .flat_map(|part| part.inputs.iter().flatten())
            {
                if !inputs.insert(*input) {
                    return Err("eng2 batch index contains conflicting inputs".into());
                }
            }
            if reservations.insert(reservation.id, reservation).is_some() {
                return Err("eng2 batch index contains a repeated payment ID".into());
            }
        }
        let network = self.context().config().network;
        let mut original_heights = BTreeMap::new();
        for (id, part, statement_id, attempted_at, packet) in pending {
            let plan = reservations
                .get(&id)
                .and_then(|row| row.parts.get(part as usize))
                .ok_or("eng2 payment attempt has no reserved part")?;
            let (expected, anchor) = batch_packet_identity(&network, packet, plan.fee_atoms)?;
            if attempted_at == 0
                || statement_id != expected
                || original_heights
                    .insert(statement_id, anchor.height)
                    .is_some()
            {
                return Err("eng2 payment attempt has an invalid time or statement ID".into());
            }
            let entry = SipBatchAttempt {
                statement_id,
                anchor,
                attempted_at,
                packet: AttemptPacket::Inline(Zeroizing::new(packet.to_vec())),
            };
            if attempts.insert((id, part), entry).is_some() {
                return Err("eng2 batch index contains a repeated part attempt".into());
            }
        }
        let mut packet_hashes = BTreeSet::new();
        let mut retired = BTreeMap::new();
        for ((id, part, statement_id, attempted_at, height, block_id, packet_hash), historical) in
            references
                .into_iter()
                .map(|row| (row, false))
                .chain(history.into_iter().map(|row| (row, true)))
        {
            if reservations
                .get(&id)
                .and_then(|row| row.parts.get(part as usize))
                .is_none()
                || attempted_at == 0
                || height == 0
                || original_heights.insert(statement_id, height).is_some()
                || !packet_hashes.insert(packet_hash)
            {
                return Err("eng2 batch index contains an invalid packet reference".into());
            }
            let entry = SipBatchAttempt {
                statement_id,
                anchor: Snapshot { height, block_id },
                attempted_at,
                packet: AttemptPacket::Detached(packet_hash),
            };
            let entries = if historical {
                &mut retired
            } else {
                &mut attempts
            };
            if entries.insert((id, part), entry).is_some() {
                return Err("eng2 batch index contains a repeated part attempt".into());
            }
        }
        let mut final_absences = BTreeMap::new();
        for (statement, height, block_id) in floors {
            if height == 0
                || block_id == [0; 32]
                || original_heights
                    .get(&statement)
                    .is_none_or(|anchor| height < *anchor)
                || final_absences
                    .insert(statement, Snapshot { height, block_id })
                    .is_some()
            {
                return Err("eng2 batch finality record has an invalid observation".into());
            }
        }
        for (part, entry) in &retired {
            if !final_absences.contains_key(&entry.statement_id)
                || attempts
                    .get(part)
                    .is_none_or(|current| current.attempted_at <= entry.attempted_at)
            {
                return Err("eng2 retired payment has no replacement or final observation".into());
            }
        }
        Ok(SipBatchIndex {
            scope,
            revision,
            reservations,
            attempts,
            retired,
            final_absences,
        })
    }
}

pub(crate) fn batch_packet_identity(
    network: &Hash,
    packet: &[u8],
    fee_atoms: u64,
) -> Result<(Hash, Snapshot), String> {
    let (statement, anchor, fee) = batch_packet_terms(network, packet)?;
    if fee != fee_atoms {
        return Err("eng2 batch packet fee differs from the reserved fee".into());
    }
    Ok((statement, anchor))
}

pub(crate) fn batch_packet_terms(
    network: &Hash,
    packet: &[u8],
) -> Result<(Hash, Snapshot, u64), String> {
    let envelope_end = packet
        .len()
        .checked_sub(SIDECAR_BYTES)
        .ok_or("eng2 batch packet size")?;
    let (record, _) = borrowed_envelope(&packet[..envelope_end], network)?;
    let sidecar = Sidecar::decode(&packet[envelope_end..])?;
    sidecar.check_opening(&record, network)?;
    Ok((sidecar.transaction_id, record.snapshot, sidecar.fee))
}
