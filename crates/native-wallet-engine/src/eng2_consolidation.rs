//! Packet and reservation binding for coordinated wallet consolidation.

use super::Eng2LightState;
use crate::{
    consolidation_auth::{
        ConsolidationChallenge, ConsolidationPrincipal, ConsolidationRequest, ConsolidationSigner,
        MAX_RESERVATION_ENVELOPE_BYTES, consolidation_reservation_digest,
    },
    consolidation_budget::{ConsolidationAdmission, ConsolidationFeePolicy},
    consolidation_lease::AuthenticatedConsolidationLease,
    consolidation_reservations::{
        ConsolidationReleaseReadRequest, ConsolidationReleaseReply, ReservationKind,
        ReservationReadRequest, ReservationSnapshot, ReservationVersion,
    },
    consolidation_settlement::{ConsolidationPacket, ConsolidationSettlement},
    eng2_light::VerifiedCheckpoint,
    local::hex,
    sip_spend::SipPaymentPart,
    wire::{DigestBytes, Hash, MAX_ENVELOPE_BYTES, SIDECAR_BYTES, Snapshot},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const SUBMISSION_MAGIC: [u8; 8] = *b"SWCONSB1";
pub const MAX_CONSOLIDATION_SUBMISSION_BYTES: usize =
    MAX_RESERVATION_ENVELOPE_BYTES + MAX_ENVELOPE_BYTES + SIDECAR_BYTES + 512;

/// Inputs observed by the wallet's background coordinator under its payment lock.
/// The expected tip comes from the current authenticated service head.
#[derive(Clone, Copy)]
pub struct ConsolidationPlanning<'a> {
    pub expected_tip: Snapshot,
    pub foreground_active: bool,
    pub policy: ConsolidationFeePolicy,
    pub local_reserved: &'a [DigestBytes],
}

pub struct ConsolidationDraft {
    network: Hash,
    principal: ConsolidationPrincipal,
    operation: Hash,
    base: ReservationVersion,
    generation: u64,
    preparation_challenge: Hash,
    terms: ConsolidationPacket,
    reservation: Vec<u8>,
    inputs: [DigestBytes; 2],
}

impl ConsolidationDraft {
    pub fn reservation_envelope(&self) -> &[u8] {
        &self.reservation
    }

    /// Bind the proven bytes to the prepared statement and sealed reservations.
    /// Sign only after rechecking the live lease and persisting the original
    /// bytes and envelope. The authority still checks the revision and fee.
    pub fn admission(
        &self,
        signer: &ConsolidationSigner,
        lease: &AuthenticatedConsolidationLease,
        current: &ReservationSnapshot,
        now: u64,
        policy: ConsolidationFeePolicy,
        packet: &[u8],
    ) -> Result<ConsolidationRequest, String> {
        let (generation, usage) = lease.proof_allowance(signer, current, now)?;
        if signer.principal() != self.principal
            || current.coordinated_version(signer)? != self.base
            || generation != self.generation
        {
            return Err("consolidation authorization differs from its preparation".into());
        }
        if lease.challenge_nonce() == self.preparation_challenge {
            return Err("consolidation admission requires a fresh lease read".into());
        }
        if usage.next(policy, self.terms.fee_atoms) != ConsolidationAdmission::Available {
            return Err("consolidation fee is outside the current device budget".into());
        }
        let packet_digest = Sha256::digest(packet).into();
        if ConsolidationPacket::inspect(&self.network, packet, packet_digest)? != self.terms {
            return Err("consolidation packet differs from its prepared statement".into());
        }
        Ok(ConsolidationRequest::Admit {
            generation,
            revision: self.base.revision,
            operation: self.operation,
            packet_digest,
            reservation_digest: consolidation_reservation_digest(&self.reservation),
        })
    }

    /// Build the exact record that must be persisted before signing admission.
    pub fn submission<'a>(
        &'a self,
        signer: &ConsolidationSigner,
        lease: &AuthenticatedConsolidationLease,
        current: &ReservationSnapshot,
        recorded_at: u64,
        policy: ConsolidationFeePolicy,
        packet: &'a [u8],
    ) -> Result<ConsolidationSubmission<'a>, String> {
        let ConsolidationRequest::Admit {
            packet_digest,
            reservation_digest,
            ..
        } = self.admission(signer, lease, current, recorded_at, policy, packet)?
        else {
            return Err("expected consolidation admission".into());
        };
        Ok(ConsolidationSubmission(
            SubmissionHeader {
                magic: SUBMISSION_MAGIC,
                wallet: self.principal.wallet,
                device: self.principal.device,
                generation: self.generation,
                recorded_at,
                base_revision: self.base.revision,
                base_digest: self.base.digest,
                operation: self.operation,
                statement_id: self.terms.statement_id,
                packet_digest,
                reservation_digest,
            },
            packet,
            &self.reservation,
            self.inputs,
        ))
    }
}

struct SubmissionHeader {
    magic: [u8; 8],
    wallet: Hash,
    device: Hash,
    generation: u64,
    recorded_at: u64,
    base_revision: u64,
    base_digest: Hash,
    operation: Hash,
    statement_id: Hash,
    packet_digest: Hash,
    reservation_digest: Hash,
}

type SubmissionFields = ([u8; 8], [u64; 3], [Hash; 7]);

impl SubmissionHeader {
    fn fields(&self) -> SubmissionFields {
        (
            self.magic,
            [self.generation, self.recorded_at, self.base_revision],
            [
                self.wallet,
                self.device,
                self.base_digest,
                self.operation,
                self.statement_id,
                self.packet_digest,
                self.reservation_digest,
            ],
        )
    }

    fn from_fields(
        (magic, [generation, recorded_at, base_revision], identities): SubmissionFields,
    ) -> Self {
        let [
            wallet,
            device,
            base_digest,
            operation,
            statement_id,
            packet_digest,
            reservation_digest,
        ] = identities;
        Self {
            magic,
            generation,
            recorded_at,
            base_revision,
            wallet,
            device,
            base_digest,
            operation,
            statement_id,
            packet_digest,
            reservation_digest,
        }
    }
}

/// The replacement envelope for an exact and terminal consolidation admission.
pub struct ConsolidationReleaseDraft {
    principal: ConsolidationPrincipal,
    revision: u64,
    operation: Hash,
    packet_digest: Hash,
    reservation_digest: Hash,
    envelope: Vec<u8>,
}

impl ConsolidationReleaseDraft {
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    pub fn request(&self) -> ConsolidationRequest {
        ConsolidationRequest::ReleaseSettledReservation {
            revision: self.revision,
            operation: self.operation,
            packet_digest: self.packet_digest,
            reservation_digest: self.reservation_digest,
        }
    }

    /// Sign against a fresh challenge. The authority independently verifies
    /// finality, then compares and replaces the current reservation revision.
    pub fn signed_request(
        &self,
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
        now: u64,
    ) -> Result<Value, &'static str> {
        if signer.principal() != self.principal || now >= challenge.expires_at {
            return Err("stale or unrelated consolidation release authorization");
        }
        let signature = signer.sign(challenge, self.request())?;
        Ok(json!({
            "wallet": hex(&self.principal.wallet),
            "device": hex(&self.principal.device),
            "challenge": hex(&challenge.nonce),
            "revision": self.revision.to_string(),
            "operation": hex(&self.operation),
            "packet_digest": hex(&self.packet_digest),
            "reservation_digest": hex(&self.reservation_digest),
            "envelope": hex(&self.envelope),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }
}

/// The original proof and encrypted reservation update for a single admission.
/// Store the encoded record in the wallet's authenticated private storage.
pub struct ConsolidationSubmission<'a>(SubmissionHeader, &'a [u8], &'a [u8], [DigestBytes; 2]);

impl<'a> ConsolidationSubmission<'a> {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        postcard::to_allocvec(&(self.0.fields(), self.1, self.2))
            .map(Zeroizing::new)
            .map_err(|_| "consolidation submission encoding rejected".into())
    }

    pub fn open(signer: &ConsolidationSigner, record: &'a [u8]) -> Result<Self, String> {
        let invalid = "invalid consolidation submission record";
        if record.len() > MAX_CONSOLIDATION_SUBMISSION_BYTES {
            return Err(invalid.into());
        }
        let ((fields, packet, envelope), trailing) =
            postcard::take_from_bytes::<(SubmissionFields, &[u8], &[u8])>(record)
                .map_err(|_| invalid)?;
        let header = SubmissionHeader::from_fields(fields);
        let principal = signer.principal();
        if !trailing.is_empty()
            || header.magic != SUBMISSION_MAGIC
            || header.wallet != principal.wallet
            || header.device != principal.device
            || header.generation == 0
            || header.base_revision == 0
            || header.operation == [0; 32]
            || consolidation_reservation_digest(envelope) != header.reservation_digest
        {
            return Err(invalid.into());
        }
        let committed = header.base_revision.checked_add(1).ok_or(invalid)?;
        let (snapshot, _) = ReservationSnapshot::open(signer, committed, envelope, None)?;
        let reservation = snapshot
            .entries()
            .iter()
            .find(|entry| {
                entry.operation == header.operation && entry.kind == ReservationKind::Consolidation
            })
            .ok_or(invalid)?;
        let inputs = reservation
            .inputs
            .as_slice()
            .try_into()
            .map_err(|_| invalid)?;
        let terms = ConsolidationPacket::inspect(
            &signer.authority().network,
            packet,
            header.packet_digest,
        )?;
        if terms.statement_id != header.statement_id {
            return Err(invalid.into());
        }
        Ok(Self(header, packet, envelope, inputs))
    }

    pub fn base_version(&self) -> ReservationVersion {
        ReservationVersion {
            revision: self.0.base_revision,
            digest: self.0.base_digest,
        }
    }

    pub fn operation(&self) -> Hash {
        self.0.operation
    }

    pub fn statement_id(&self) -> Hash {
        self.0.statement_id
    }

    pub fn recorded_at(&self) -> u64 {
        self.0.recorded_at
    }

    /// This request retains the original lease generation and revision.
    pub fn admission(&self) -> ConsolidationRequest {
        ConsolidationRequest::Admit {
            generation: self.0.generation,
            revision: self.0.base_revision,
            operation: self.0.operation,
            packet_digest: self.0.packet_digest,
            reservation_digest: self.0.reservation_digest,
        }
    }

    /// Sign an admission from the exact outbox record with a fresh authority
    /// challenge. The response is only a transport hint and needs signed readback.
    pub fn signed_admission_request(
        &self,
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
        now: u64,
    ) -> Result<Value, &'static str> {
        let principal = signer.principal();
        if principal.wallet != self.0.wallet || principal.device != self.0.device {
            return Err("consolidation submission belongs to another wallet or device");
        }
        if challenge.expires_at <= now {
            return Err("consolidation admission challenge has expired");
        }
        let signature = signer.sign(challenge, self.admission())?;
        Ok(json!({
            "wallet": hex(&principal.wallet),
            "device": hex(&principal.device),
            "challenge": hex(&challenge.nonce),
            "operation": hex(&self.0.operation),
            "generation": self.0.generation.to_string(),
            "revision": self.0.base_revision.to_string(),
            "packet_digest": hex(&self.0.packet_digest),
            "reservation_digest": hex(&self.0.reservation_digest),
            "packet": hex(self.packet()),
            "envelope": hex(self.reservation_envelope()),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    pub fn packet(&self) -> &'a [u8] {
        self.1
    }

    pub fn reservation_envelope(&self) -> &'a [u8] {
        self.2
    }

    pub fn reserved_inputs(&self) -> &[DigestBytes; 2] {
        &self.3
    }

    /// Stage a release only when the canonical wallet chain proves the
    /// original packet terminal and the current revision protects its exact pair.
    /// A missing entry requires signed reconciliation, never another mutation.
    pub fn stage_release(
        &self,
        signer: &ConsolidationSigner,
        current: &ReservationSnapshot,
        chain: (&Eng2LightState, Option<VerifiedCheckpoint>),
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<Option<ConsolidationReleaseDraft>, String> {
        let principal = signer.principal();
        let authority = signer.authority();
        let (wallet, floor) = chain;
        let network = wallet.context().config().network;
        if principal.wallet != self.0.wallet
            || principal.device != self.0.device
            || authority.network != network
            || authority.genesis != wallet.context().genesis()
        {
            return Err("consolidation release belongs to another wallet, device or chain".into());
        }
        let version = current.coordinated_version(signer)?;
        let admission_revision = self
            .0
            .base_revision
            .checked_add(1)
            .ok_or("invalid consolidation admission revision")?;
        if version.revision < admission_revision
            || !current.confirms_consolidation(signer, self.operation(), *self.reserved_inputs())?
        {
            return Ok(None);
        }
        if version.revision == admission_revision && version.digest != self.0.reservation_digest {
            return Err(
                "consolidation release differs from the committed admission revision".into(),
            );
        }
        let Some(floor) = floor else {
            return Ok(None);
        };
        let settlement = self.checkpoint_settlement((wallet, floor), receipt_at)?;
        if !settlement.allows_reservation_release() {
            return Ok(None);
        }
        let next = current
            .after_consolidation_settlement(self.operation(), settlement)?
            .ok_or("consolidation reservation disappeared during release preparation")?;
        let envelope = next.seal_next(signer, version.revision)?;
        Ok(Some(ConsolidationReleaseDraft {
            principal,
            revision: version.revision,
            operation: self.operation(),
            packet_digest: self.0.packet_digest,
            reservation_digest: consolidation_reservation_digest(&envelope),
            envelope,
        }))
    }

    /// Classify the saved packet against authenticated canonical receipts.
    pub fn checkpoint_settlement(
        &self,
        chain: (&Eng2LightState, VerifiedCheckpoint),
        receipt_at: impl FnMut(u64) -> Result<Option<Vec<u8>>, String>,
    ) -> Result<ConsolidationSettlement, String> {
        let (wallet, floor) = chain;
        let network = wallet.context().config().network;
        let terms = ConsolidationPacket::inspect(&network, self.packet(), self.0.packet_digest)?;
        wallet.packet_settlement(terms, Some(floor), receipt_at)
    }

    pub fn release_read(
        &self,
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
    ) -> Result<ConsolidationReleaseReadRequest, &'static str> {
        let principal = signer.principal();
        if principal.wallet != self.0.wallet || principal.device != self.0.device {
            return Err("consolidation submission belongs to another wallet or device");
        }
        Ok(ConsolidationReleaseReadRequest {
            read: ReservationReadRequest::new(signer, challenge)?,
            operation: self.0.operation,
            packet_digest: self.0.packet_digest,
        })
    }

    /// Confirm the exact original packet was released and that the trusted
    /// local checkpoint still covers the committed chain evidence.
    pub fn verify_released(
        &self,
        signer: &ConsolidationSigner,
        read: ConsolidationReleaseReadRequest,
        reply: &ConsolidationReleaseReply,
        now: u64,
        reservations: &ReservationSnapshot,
        chain: (&Eng2LightState, VerifiedCheckpoint),
    ) -> Result<(), &'static str> {
        if read.read.principal.wallet != self.0.wallet
            || read.read.principal.device != self.0.device
            || read.operation != self.0.operation
            || read.packet_digest != self.0.packet_digest
        {
            return Err("release receipt differs from the original consolidation submission");
        }
        let revision = self
            .0
            .base_revision
            .checked_add(1)
            .ok_or("invalid admission revision")?;
        let checkpoint = read.verify_committed(
            signer,
            reply.committed,
            &reply.signature,
            now,
            revision,
            reservations,
        )?;
        let (wallet, floor) = chain;
        let authority = signer.authority();
        if wallet.context().config().network != authority.network
            || wallet.context().genesis() != authority.genesis
            || !wallet.checkpoint_covers_inclusion(floor, checkpoint)
        {
            return Err(
                "consolidation release checkpoint differs from the wallet's verified chain",
            );
        }
        Ok(())
    }

    /// A recovered packet may be retried only while its original chain anchor
    /// and inputs are usable at the current verified wallet head.
    pub fn retryable_at(&self, wallet: &Eng2LightState, signer: &ConsolidationSigner) -> bool {
        let network = wallet.context().config().network;
        let authority = signer.authority();
        let principal = signer.principal();
        if wallet.height() == 0
            || authority.network != network
            || authority.genesis != wallet.context().genesis()
            || principal.wallet != self.0.wallet
            || principal.device != self.0.device
        {
            return false;
        }
        let Ok(terms) = ConsolidationPacket::inspect(&network, self.packet(), self.0.packet_digest)
        else {
            return false;
        };
        wallet.check_payment_anchor(network, terms.anchor).is_ok()
            && self.reserved_inputs().iter().all(|input| {
                wallet.wallet().receipts().iter().any(|row| {
                    &row.commitment == input
                        && Eng2LightState::spendable_sip_atoms(row, wallet.height()).is_some()
                })
            })
    }
}

impl Eng2LightState {
    /// Select a wave without spending. Re-read the lease and exact reservations
    /// before preparing each part. The authority makes the final fee and slot
    /// decision atomically when accepting the original packet.
    pub fn coordinated_consolidation_plan(
        &self,
        now: u64,
        signer: &ConsolidationSigner,
        current: &ReservationSnapshot,
        lease: &AuthenticatedConsolidationLease,
        planning: ConsolidationPlanning<'_>,
    ) -> Result<Vec<SipPaymentPart>, String> {
        if planning.foreground_active || planning.policy == ConsolidationFeePolicy::Disabled {
            return Ok(Vec::new());
        }
        self.check_sip_preparation(self.context().config().network, planning.expected_tip)?;
        let authority = signer.authority();
        if authority.network != self.context().config().network
            || authority.genesis != self.context().genesis()
        {
            return Err("consolidation authority differs from the wallet chain".into());
        }
        let (_, usage) = lease.proof_allowance(signer, current, now)?;
        let reserved = current
            .reserved_inputs()
            .chain(planning.local_reserved)
            .copied()
            .collect::<Vec<_>>();
        self.sip_consolidation_plan(
            now,
            usage.remaining_fee_budget(planning.policy),
            usage.in_flight,
            &reserved,
        )
    }

    /// Prepare a new pair from an authenticated, durably accepted read.
    /// The caller holds the payment lock and supplies the current planning inputs.
    /// The returned envelope preserves exclusions for every other operation.
    pub fn prepare_coordinated_consolidation(
        &mut self,
        now: u64,
        operation: Hash,
        part: &SipPaymentPart,
        planning: ConsolidationPlanning<'_>,
        current: &ReservationSnapshot,
        signer: &ConsolidationSigner,
        lease: &AuthenticatedConsolidationLease,
    ) -> Result<ConsolidationDraft, String> {
        let authority = signer.authority();
        let network = self.context().config().network;
        if authority.network != network || authority.genesis != self.context().genesis() {
            return Err("consolidation authority differs from the wallet chain".into());
        }
        if planning.foreground_active {
            return Err("consolidation is paused for a foreground payment".into());
        }
        self.check_sip_preparation(network, planning.expected_tip)?;
        let (generation, usage) = lease.proof_allowance(signer, current, now)?;
        if usage.next(planning.policy, part.fee_atoms) != ConsolidationAdmission::Available {
            return Err("consolidation fee is outside the current device budget".into());
        }
        let version = current.coordinated_version(signer)?;
        let [Some(first), Some(second)] = part.inputs else {
            return Err("consolidation requires two inputs".into());
        };
        let mut inputs = [first, second];
        inputs.sort_unstable();
        let next = current.with_consolidation(operation, inputs)?;
        let reservation = next.seal_next(signer, version.revision)?;
        let reserved = current
            .reserved_inputs()
            .chain(planning.local_reserved)
            .copied()
            .collect::<Vec<_>>();
        let anchor = self.tip_snapshot().selector;
        // Do not expose the payment opening outside the wallet engine.
        let _details = zeroize::Zeroizing::new(
            self.prepare_sip_consolidation(network, anchor, now, part, &reserved)?,
        );
        let statement_id = self
            .prepared
            .as_ref()
            .ok_or("consolidation preparation lost its payment")?
            .record()
            .statement_id(&network);
        Ok(ConsolidationDraft {
            network,
            principal: signer.principal(),
            operation,
            base: version,
            generation,
            preparation_challenge: lease.challenge_nonce(),
            terms: ConsolidationPacket {
                statement_id,
                anchor,
                fee_atoms: part.fee_atoms,
            },
            reservation,
            inputs,
        })
    }
}
