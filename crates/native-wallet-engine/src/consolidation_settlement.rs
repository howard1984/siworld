//! Receipt-based settlement for admitted wallet payments.

use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    consolidation_auth::{
        ConsolidationAuthority, ConsolidationChallenge, ConsolidationPrincipal,
        ConsolidationRequest, ConsolidationSignatures, MAX_RESERVATION_ENVELOPE_BYTES,
        MIN_RESERVATION_ENVELOPE_BYTES, consolidation_reservation_digest,
        decode_consolidation_auth, decode_consolidation_hex, decode_consolidation_hex_into,
        verify_consolidation_request,
    },
    consolidation_budget::{ConsolidationFee, CoordinatedConsolidationFee},
    consolidation_reservations::{CommittedConsolidationRelease, ReservationVersion},
    eng2_history::ReceiptBlock,
    eng2_light::{Eng2LightState, PaymentAnchor, VerifiedCheckpoint},
    sip_batch::batch_packet_terms,
    wire::{Hash, MAX_ENVELOPE_BYTES, SIDECAR_BYTES, Snapshot, TX_PREFIX_BYTES},
};

/// Terms read from the bytes bound to a consolidation admission request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationPacket {
    pub statement_id: Hash,
    pub anchor: Snapshot,
    pub fee_atoms: u64,
}

impl ConsolidationPacket {
    /// Match the requested digest and verify the sidecar opening before using
    /// the fee or statement ID for accounting. The node still validates the
    /// proof and transaction eligibility when the original packet is submitted.
    pub fn inspect(network: &Hash, packet: &[u8], requested_digest: Hash) -> Result<Self, String> {
        if !(TX_PREFIX_BYTES + SIDECAR_BYTES..=MAX_ENVELOPE_BYTES + SIDECAR_BYTES)
            .contains(&packet.len())
        {
            return Err("consolidation packet size".into());
        }
        if Hash::from(Sha256::digest(packet)) != requested_digest {
            return Err("consolidation packet digest differs from admission".into());
        }
        let (statement_id, anchor, fee_atoms) = batch_packet_terms(network, packet)?;
        Ok(Self {
            statement_id,
            anchor,
            fee_atoms,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsolidationSettlement {
    Pending,
    /// A matching receipt on a suffix without verified work or checkpoint coverage.
    Provisional(Snapshot),
    Included {
        block: Snapshot,
        checkpoint_covered: bool,
    },
    FinalAbsent(Snapshot),
}

impl ConsolidationSettlement {
    pub fn allows_reservation_release(self) -> bool {
        matches!(
            self,
            Self::Included {
                checkpoint_covered: true,
                ..
            } | Self::FinalAbsent(_)
        )
    }
}

/// The original admission and release state selected under the wallet's write transaction.
#[derive(Clone, Copy)]
pub struct ConsolidationAdmissionRecord<'a> {
    pub wallet: Hash,
    pub origin_device: Hash,
    pub operation: Hash,
    pub packet: &'a [u8],
    pub packet_digest: Hash,
    pub fee_atoms: u64,
    pub released: bool,
}

/// A signed release mutation. The issued challenge must come from the server's
/// ledger for this principal and be consumed atomically with any accepted write.
#[derive(Clone, Copy)]
pub struct ConsolidationReleaseMutation<'a> {
    pub principal: ConsolidationPrincipal,
    pub issued: ConsolidationChallenge,
    pub request: ConsolidationRequest,
    pub signatures: &'a ConsolidationSignatures,
    pub envelope: &'a [u8],
}

/// Body limit for the encrypted snapshot encoded as hexadecimal and its signed fields.
pub const MAX_CONSOLIDATION_RELEASE_MUTATION_BYTES: usize =
    2 * MAX_RESERVATION_ENVELOPE_BYTES + 1024;

/// An authenticated inbound release, before canonical chain and storage checks.
pub struct ConsolidationReleaseRequest {
    principal: ConsolidationPrincipal,
    issued: ConsolidationChallenge,
    request: ConsolidationRequest,
    signatures: ConsolidationSignatures,
    envelope: Vec<u8>,
}

impl ConsolidationReleaseRequest {
    /// Resolve the exact server-issued, unconsumed challenge and verify the
    /// release fields before decoding the replacement ciphertext. The writer
    /// must recheck the challenge in the transaction that commits the release.
    pub fn decode_signed(
        bytes: &[u8],
        authority: ConsolidationAuthority,
        now: u64,
        lookup_challenge: impl FnOnce(ConsolidationPrincipal, Hash) -> Option<ConsolidationChallenge>,
    ) -> Result<Self, &'static str> {
        const INVALID: &str = "invalid consolidation release mutation body";
        if bytes.len() > MAX_CONSOLIDATION_RELEASE_MUTATION_BYTES {
            return Err(INVALID);
        }
        let wire: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let fields = wire
            .as_object()
            .filter(|fields| fields.len() == 9)
            .ok_or(INVALID)?;
        let field = |key: &str| fields.get(key).and_then(Value::as_str).ok_or(INVALID);
        let revision_field = field("revision")?;
        let revision: u64 = revision_field.parse().map_err(|_| INVALID)?;
        let encrypted = field("envelope")?;
        if revision.to_string() != revision_field
            || !(2 * MIN_RESERVATION_ENVELOPE_BYTES..=2 * MAX_RESERVATION_ENVELOPE_BYTES)
                .contains(&encrypted.len())
            || encrypted.len() % 2 != 0
        {
            return Err(INVALID);
        }
        let (principal, nonce, signatures) = decode_consolidation_auth(fields)?;
        let reservation_digest = decode_consolidation_hex(field("reservation_digest")?)?;
        let request = ConsolidationRequest::ReleaseSettledReservation {
            revision,
            operation: decode_consolidation_hex(field("operation")?)?,
            packet_digest: decode_consolidation_hex(field("packet_digest")?)?,
            reservation_digest,
        };
        let issued = lookup_challenge(principal, nonce)
            .filter(|challenge| challenge.nonce == nonce)
            .ok_or("consolidation release challenge is unavailable")?;
        verify_consolidation_request(authority, principal, issued, request, &signatures, now)?;
        let mut envelope = vec![0; encrypted.len() / 2];
        decode_consolidation_hex_into(encrypted, &mut envelope)?;
        if consolidation_reservation_digest(&envelope) != reservation_digest {
            return Err("consolidation release reservation envelope differs");
        }
        Ok(Self {
            principal,
            issued,
            request,
            signatures,
            envelope,
        })
    }

    pub fn mutation(&self) -> ConsolidationReleaseMutation<'_> {
        ConsolidationReleaseMutation {
            principal: self.principal,
            issued: self.issued,
            request: self.request,
            signatures: &self.signatures,
            envelope: &self.envelope,
        }
    }
}

/// Facts reread with the authority's write transaction held. The chain tip
/// and checkpoint must come from the same canonical view, with no checkpoint
/// while finality is paused. Only an unconsumed challenge can be returned.
#[derive(Clone, Copy)]
pub struct ConsolidationReleaseCommitState<'a> {
    pub current: ReservationVersion,
    pub admitted: ConsolidationAdmissionRecord<'a>,
    pub issued: Option<(ConsolidationPrincipal, ConsolidationChallenge)>,
    pub tip: Snapshot,
    pub floor: Option<VerifiedCheckpoint>,
}

/// A release proof that still needs the writer's compare-and-swap checks.
pub struct PreparedConsolidationRelease<'a> {
    row: CommittedConsolidationRelease,
    envelope: &'a [u8],
    previous: ReservationVersion,
    principal: ConsolidationPrincipal,
    issued: ConsolidationChallenge,
    tip: Snapshot,
    floor: VerifiedCheckpoint,
    fee_atoms: u64,
    settled_fee: CoordinatedConsolidationFee,
}

/// Values that must be written together with the consumption of the challenge.
/// Use the admission's original device even if another device requests release.
pub struct CheckedConsolidationRelease<'a> {
    pub release: CommittedConsolidationRelease,
    pub envelope: &'a [u8],
    pub settled_fee: CoordinatedConsolidationFee,
}

impl<'a> PreparedConsolidationRelease<'a> {
    /// Recheck the proof against the live state before writing. The caller
    /// must hold the transaction through replacing the snapshot, inserting the
    /// release, settling the fee by statement ID and consuming the challenge.
    /// If any write fails, roll back.
    pub fn check_commit(
        self,
        live: ConsolidationReleaseCommitState<'_>,
        now: u64,
    ) -> Result<CheckedConsolidationRelease<'a>, &'static str> {
        let Some((principal, issued)) = live.issued else {
            return Err("consolidation release challenge is no longer available");
        };
        if principal != self.principal
            || issued.authority != self.issued.authority
            || issued.nonce != self.issued.nonce
            || issued.expires_at != self.issued.expires_at
            || now >= issued.expires_at
        {
            return Err("consolidation release challenge changed or expired");
        }
        if live.current != self.previous {
            return Err("consolidation release reservation version changed");
        }
        if live.admitted.released
            || live.admitted.wallet != self.row.wallet
            || live.admitted.origin_device != self.settled_fee.origin_device
            || live.admitted.operation != self.row.operation
            || live.admitted.packet_digest != self.row.packet_digest
            || live.admitted.fee_atoms != self.fee_atoms
            || Hash::from(Sha256::digest(live.admitted.packet)) != self.row.packet_digest
        {
            return Err("consolidation release admission changed");
        }
        if live.tip != self.tip || live.floor != Some(self.floor) {
            return Err("consolidation release canonical view changed");
        }
        Ok(CheckedConsolidationRelease {
            release: self.row,
            envelope: self.envelope,
            settled_fee: self.settled_fee,
        })
    }
}

/// An original packet and its SHA-256 digest from the authority's admission log.
#[derive(Clone, Copy)]
pub struct AdmittedForegroundPacket<'a> {
    pub bytes: &'a [u8],
    pub digest: Hash,
}

/// A slot from the original admission and its complete recorded packet history.
#[derive(Clone, Copy)]
pub struct ForegroundPaymentSlot<'a> {
    pub position: usize,
    pub current: AdmittedForegroundPacket<'a>,
    pub retired: &'a [AdmittedForegroundPacket<'a>],
}

impl Eng2LightState {
    /// Inspect the original packet against the fee and SHA-256 stored at admission.
    /// Use the authority's independently selected canonical chain and withhold
    /// settlement while checkpoint finality is paused. Inclusion without checkpoint
    /// coverage is reversible and requires rechecking after a reorganization.
    pub fn consolidation_settlement(
        &self,
        packet: &[u8],
        admitted_digest: Hash,
        admitted_fee: u64,
        floor: Option<VerifiedCheckpoint>,
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<(Hash, ConsolidationSettlement), String> {
        let network = self.context().config().network;
        let terms = ConsolidationPacket::inspect(&network, packet, admitted_digest)?;
        if terms.fee_atoms != admitted_fee {
            return Err("eng2 batch packet fee differs from the reserved fee".into());
        }
        Ok((
            terms.statement_id,
            self.packet_settlement(terms, floor, receipt_at)?,
        ))
    }

    /// Return the canonical checkpoint that permits release of an admitted
    /// consolidation. Read the packet, digest and fee from the authority's
    /// admission ledger, and supply no checkpoint while finality is paused.
    /// Recheck both the checkpoint and the admission alongside the revision CAS.
    pub fn consolidation_release_checkpoint(
        &self,
        packet: &[u8],
        admitted_digest: Hash,
        admitted_fee: u64,
        floor: Option<VerifiedCheckpoint>,
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Option<Snapshot>, String> {
        let Some(floor) = floor else {
            return Ok(None);
        };
        let (_, settlement) = self.consolidation_settlement(
            packet,
            admitted_digest,
            admitted_fee,
            Some(floor),
            receipt_at,
        )?;
        Ok(settlement
            .allows_reservation_release()
            .then(|| floor.anchor()))
    }

    /// Classify a terminal admission for the fee ledger using the verified
    /// inclusion block's timestamp. A provably absent packet consumes no fee.
    pub fn consolidation_release_fee(
        &self,
        admitted: ConsolidationAdmissionRecord<'_>,
        floor: VerifiedCheckpoint,
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Option<CoordinatedConsolidationFee>, String> {
        if admitted.released || admitted.origin_device == [0; 32] {
            return Err("consolidation release admission lacks an active origin device".into());
        }
        let (statement_id, settlement) = self.consolidation_settlement(
            admitted.packet,
            admitted.packet_digest,
            admitted.fee_atoms,
            Some(floor),
            receipt_at,
        )?;
        let fee = match settlement {
            ConsolidationSettlement::Included {
                block,
                checkpoint_covered: true,
            } => {
                let at = self
                    .header(block.height)
                    .ok_or("missing authenticated consolidation inclusion header")?
                    .timestamp;
                ConsolidationFee::Included {
                    atoms: admitted.fee_atoms,
                    at,
                }
            }
            ConsolidationSettlement::FinalAbsent(_) => ConsolidationFee::FinalAbsent,
            _ => return Ok(None),
        };
        Ok(Some(CoordinatedConsolidationFee {
            statement_id,
            origin_device: admitted.origin_device,
            fee,
        }))
    }

    /// Verify a release against the authority's current reservation version,
    /// independently selected chain and original admission. The writer must
    /// recheck the inputs before committing the replacement and release row.
    pub fn confirm_consolidation_release<'a>(
        &self,
        authority: (ConsolidationAuthority, u64),
        current: ReservationVersion,
        admitted: ConsolidationAdmissionRecord<'_>,
        mutation: ConsolidationReleaseMutation<'a>,
        floor: Option<VerifiedCheckpoint>,
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Option<PreparedConsolidationRelease<'a>>, String> {
        let (authority, now) = authority;
        if authority.network != self.context().config().network
            || authority.genesis != self.context().genesis()
        {
            return Err("consolidation release authority belongs to another chain".into());
        }
        verify_consolidation_request(
            authority,
            mutation.principal,
            mutation.issued,
            mutation.request,
            mutation.signatures,
            now,
        )?;
        let ConsolidationRequest::ReleaseSettledReservation {
            revision,
            operation,
            packet_digest,
            reservation_digest,
        } = mutation.request
        else {
            return Err("unexpected consolidation release operation".into());
        };
        if revision != current.revision || current.digest == [0; 32] {
            return Err("consolidation release reservation revision has changed".into());
        }
        if admitted.released
            || admitted.wallet != mutation.principal.wallet
            || admitted.operation != operation
            || admitted.packet_digest != packet_digest
        {
            return Err("consolidation release does not match a live admission".into());
        }
        if !(MIN_RESERVATION_ENVELOPE_BYTES..=MAX_RESERVATION_ENVELOPE_BYTES)
            .contains(&mutation.envelope.len())
            || consolidation_reservation_digest(mutation.envelope) != reservation_digest
        {
            return Err("consolidation release reservation envelope differs".into());
        }
        let Some(floor) = floor else {
            return Ok(None);
        };
        let settled_fee = self.consolidation_release_fee(admitted, floor, receipt_at)?;
        Ok(settled_fee.map(|settled_fee| PreparedConsolidationRelease {
            row: CommittedConsolidationRelease {
                wallet: admitted.wallet,
                operation,
                packet_digest,
                version: ReservationVersion {
                    revision: revision + 1,
                    digest: reservation_digest,
                },
                checkpoint: floor.anchor(),
            },
            envelope: mutation.envelope,
            previous: current,
            principal: mutation.principal,
            issued: mutation.issued,
            tip: Snapshot {
                height: self.height(),
                block_id: self.tip(),
            },
            floor,
            fee_atoms: admitted.fee_atoms,
            settled_fee,
        }))
    }

    /// Determine release eligibility from the authority's own admission and
    /// canonical receipt history. Load the slot count and every packet revision
    /// from the committed ledger, and withhold the checkpoint if finality is
    /// paused. The writer must recheck this checkpoint and ledger at commit.
    pub fn foreground_release_checkpoint(
        &self,
        admitted_slots: usize,
        slots: &[ForegroundPaymentSlot<'_>],
        floor: Option<VerifiedCheckpoint>,
        mut receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Option<Snapshot>, String> {
        if admitted_slots == 0 || admitted_slots != slots.len() {
            return Ok(None);
        }
        let Some(floor) = floor else {
            return Ok(None);
        };
        if !self.preserves_checkpoint(floor) {
            return Err("foreground checkpoint differs from the verified chain".into());
        }
        let mut statements = BTreeSet::new();
        let network = self.context().config().network;
        for (position, slot) in slots.iter().enumerate() {
            if slot.position != position {
                return Err("invalid foreground payment slot order".into());
            }
            let current =
                ConsolidationPacket::inspect(&network, slot.current.bytes, slot.current.digest)?;
            if !statements.insert(current.statement_id) {
                return Err("duplicate foreground payment statement".into());
            }
            let anchor = current.anchor;
            let on_chain = if anchor.height == 0 {
                anchor.block_id == self.context().genesis()
            } else {
                self.payment_inclusion_valid(anchor.height, anchor.block_id)
            };
            if !on_chain
                || !matches!(
                    self.packet_settlement(current, Some(floor), &mut receipt_at)?,
                    ConsolidationSettlement::Included {
                        checkpoint_covered: true,
                        ..
                    }
                )
            {
                return Ok(None);
            }
            for packet in slot.retired {
                let retired = ConsolidationPacket::inspect(&network, packet.bytes, packet.digest)?;
                if !statements.insert(retired.statement_id) {
                    return Err("duplicate foreground payment statement".into());
                }
                if !matches!(
                    self.packet_settlement(retired, Some(floor), &mut receipt_at)?,
                    ConsolidationSettlement::FinalAbsent(_)
                ) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(floor.anchor()))
    }

    pub(crate) fn packet_settlement(
        &self,
        terms: ConsolidationPacket,
        floor: Option<VerifiedCheckpoint>,
        mut receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<ConsolidationSettlement, String> {
        let network = self.context().config().network;
        let statement = terms.statement_id;
        let anchor = terms.anchor;
        if floor.is_some_and(|floor| !self.preserves_checkpoint(floor)) {
            return Err("consolidation checkpoint differs from the verified chain".into());
        }
        let last = PaymentAnchor {
            network,
            snapshot: anchor,
        }
        .last_possible_inclusion()
        .ok_or("consolidation inclusion window overflow")?;
        let first = anchor.height + 1;
        let decisive =
            floor.filter(|floor| self.checkpoint_rules_out_payment_anchor(*floor, anchor));
        let scan_end = decisive
            .map_or(self.height(), |floor| floor.anchor().height)
            .min(last);
        for height in first..=scan_end {
            let Some(bytes) = receipt_at(height)? else {
                return Ok(ConsolidationSettlement::Pending);
            };
            let header = self
                .header(height)
                .ok_or("consolidation receipt header is missing")?;
            let raw = header
                .encode()
                .map_err(|_| "consolidation receipt header is invalid")?;
            let receipt = ReceiptBlock::decode(self.context(), &raw, &bytes)?;
            if receipt
                .transactions()
                .iter()
                .any(|record| record.statement_id(&network) == statement)
            {
                let block = Snapshot {
                    height,
                    block_id: header
                        .id()
                        .map_err(|_| "consolidation receipt header identity is invalid")?,
                };
                let covered =
                    floor.is_some_and(|floor| self.checkpoint_covers_inclusion(floor, block));
                let status = if covered || self.header_pow_verified() {
                    ConsolidationSettlement::Included {
                        block,
                        checkpoint_covered: covered,
                    }
                } else {
                    ConsolidationSettlement::Provisional(block)
                };
                return Ok(status);
            }
        }
        Ok(decisive.map_or(ConsolidationSettlement::Pending, |floor| {
            ConsolidationSettlement::FinalAbsent(floor.anchor())
        }))
    }
}
