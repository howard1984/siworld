//! Cross-device input exclusions shared by foreground payments and consolidation.

use crate::{
    SipBatchFinalization,
    consolidation_auth::{
        ConsolidationAuthority, ConsolidationChallenge, ConsolidationPrincipal,
        ConsolidationRequest, ConsolidationSignatures, ConsolidationSigner, ForegroundRelease,
        MAX_RESERVATION_ENVELOPE_BYTES, MAX_RESERVATION_PAYLOAD_BYTES, check_challenge,
        consolidation_reservation_digest, decode_consolidation_auth, decode_consolidation_hex,
        request_message, verify_consolidation_request, verify_signature,
    },
    consolidation_settlement::ConsolidationSettlement,
    local::hex,
    wire::{DigestBytes, Hash, Snapshot},
};
use ed25519_dalek::{Signer, SigningKey};
use native::codec::decode_digest;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SWSRPL01";
const INPUT_BYTES: usize = size_of::<DigestBytes>();
const ENTRY_HEADER_BYTES: usize = size_of::<Hash>() + 1 + size_of::<u32>();
const INVALID: &str = "invalid consolidation reservation snapshot";
const FOREGROUND_MAGIC: &[u8; 8] = b"SWFGRES1";
const FOREGROUND_RELEASE_MAGIC: &[u8; 8] = b"SWFGREL1";
pub const MAX_FOREGROUND_RESERVATION_BYTES: usize = MAX_RESERVATION_ENVELOPE_BYTES + 256;
type EncodedForeground<'a> = ([u8; 8], [Hash; 4], u64, &'a [u8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationKind {
    Foreground,
    Consolidation,
}

/// An outstanding operation's inputs, without an amount, recipient or packet.
/// Keep an exclusion until the corresponding wallet journal can release it.
#[derive(Clone, PartialEq, Eq)]
pub struct InputReservation {
    pub operation: Hash,
    pub kind: ReservationKind,
    pub inputs: Vec<DigestBytes>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationVersion {
    pub revision: u64,
    pub digest: Hash,
}

/// The client creates a fresh nonce for each authenticated reservation read.
#[derive(Clone, Copy)]
pub struct ReservationReadRequest {
    pub challenge: ConsolidationChallenge,
    pub principal: ConsolidationPrincipal,
    pub read_nonce: Hash,
}

impl ReservationReadRequest {
    pub fn new(
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
    ) -> Result<Self, &'static str> {
        check_challenge(signer.authority(), challenge)?;
        let mut read_nonce = [0; 32];
        getrandom::fill(&mut read_nonce).map_err(|_| "secure randomness unavailable")?;
        if read_nonce == [0; 32] {
            return Err("missing consolidation read nonce");
        }
        Ok(Self {
            challenge,
            principal: signer.principal(),
            read_nonce,
        })
    }

    pub fn operation(self) -> ConsolidationRequest {
        ConsolidationRequest::ReadCurrent {
            read_nonce: self.read_nonce,
        }
    }

    pub fn operation_with_foreground(self) -> ConsolidationRequest {
        ConsolidationRequest::ReadCurrentWithForeground {
            read_nonce: self.read_nonce,
        }
    }

    /// Stage revision one after verifying a signed absence against the current
    /// durable marker. Call under the wallet lock after reconciling legacy work.
    /// Only a subsequent signed read may authorize spending.
    pub fn stage_initialization(
        self,
        signer: &ConsolidationSigner,
        absence_signature: &[u8; 64],
        challenge: ConsolidationChallenge,
        now: u64,
        durable: Option<ReservationVersion>,
    ) -> Result<ReservationInitialization, &'static str> {
        ReservationRead::Uninitialized.stage_initialization(
            self,
            signer,
            absence_signature,
            challenge,
            now,
            durable,
        )
    }
}

pub struct ReservationInitialization {
    pub envelope: Vec<u8>,
    pub operation: ConsolidationRequest,
    pub signatures: ConsolidationSignatures,
}

/// State from one authority read transaction. Absence permits initialization
/// by compare-and-set, but cannot authorize a standalone spend.
#[derive(Clone, Copy)]
pub enum ReservationRead<'a> {
    Uninitialized,
    UninitializedWithForeground,
    Initialized {
        version: ReservationVersion,
        envelope: &'a [u8],
        protected_consolidations: &'a [Hash],
    },
    /// A coordinated read with independently tracked foreground admissions.
    InitializedWithForeground {
        version: ReservationVersion,
        envelope: &'a [u8],
        protected_consolidations: &'a [Hash],
        protected_foreground: &'a [Hash],
    },
}

pub enum AuthenticatedReservationRead {
    /// Eligible only for compare-and-set initialization.
    Uninitialized,
    Initialized {
        snapshot: ReservationSnapshot,
        version: ReservationVersion,
    },
}

impl ReservationRead<'_> {
    /// Stage revision one after authenticating absence in its original read format.
    pub fn stage_initialization(
        self,
        request: ReservationReadRequest,
        signer: &ConsolidationSigner,
        absence_signature: &[u8; 64],
        challenge: ConsolidationChallenge,
        now: u64,
        durable: Option<ReservationVersion>,
    ) -> Result<ReservationInitialization, &'static str> {
        if !matches!(
            self,
            Self::Uninitialized | Self::UninitializedWithForeground
        ) {
            return Err("initialization requires signed reservation absence");
        }
        self.open(request, signer, absence_signature, now, durable)?;
        check_challenge(signer.authority(), challenge)?;
        if challenge.nonce == request.challenge.nonce || now >= challenge.expires_at {
            return Err("initialization requires a fresh consolidation challenge");
        }
        let envelope = ReservationSnapshot::new(Vec::new())?.seal_next(signer, 0)?;
        let operation = ConsolidationRequest::Initialize {
            reservation_digest: consolidation_reservation_digest(&envelope),
        };
        let signatures = signer.sign(challenge, operation)?;
        Ok(ReservationInitialization {
            envelope,
            operation,
            signatures,
        })
    }

    /// Authenticate state from the same authority transaction that consumes
    /// the issued challenge. The authority identity is its pinned public key.
    pub fn sign(
        self,
        request: ReservationReadRequest,
        client: &ConsolidationSignatures,
        server: (ConsolidationAuthority, &SigningKey),
        now: u64,
    ) -> Result<[u8; 64], &'static str> {
        let (authority, key) = server;
        if key.verifying_key().to_bytes() != authority.identity {
            return Err("wrong consolidation authority read signing key");
        }
        verify_consolidation_request(
            authority,
            request.principal,
            request.challenge,
            self.authorization_operation(request),
            client,
            now,
        )?;
        Ok(key.sign(&self.transcript(request)?).to_bytes())
    }

    /// Verify a response to the caller's current request. Persist initialized
    /// state before dispatch. Uninitialized state may only trigger initialization.
    pub fn open(
        self,
        request: ReservationReadRequest,
        signer: &ConsolidationSigner,
        signature: &[u8; 64],
        now: u64,
        durable: Option<ReservationVersion>,
    ) -> Result<AuthenticatedReservationRead, &'static str> {
        let authority = signer.authority();
        check_challenge(authority, request.challenge)?;
        if request.principal != signer.principal()
            || request.read_nonce == [0; 32]
            || now >= request.challenge.expires_at
        {
            return Err("stale or unrelated consolidation read response");
        }
        verify_signature(authority.identity, &self.transcript(request)?, signature)?;
        let (version, envelope, protected_consolidations, protected_foreground) = match self {
            Self::Uninitialized | Self::UninitializedWithForeground if durable.is_none() => {
                return Ok(AuthenticatedReservationRead::Uninitialized);
            }
            Self::Uninitialized | Self::UninitializedWithForeground => {
                return Err("consolidation authority lost initialized state");
            }
            Self::Initialized {
                version,
                envelope,
                protected_consolidations,
            } => (version, envelope, protected_consolidations, None),
            Self::InitializedWithForeground {
                version,
                envelope,
                protected_consolidations,
                protected_foreground,
            } => (
                version,
                envelope,
                protected_consolidations,
                Some(protected_foreground),
            ),
        };
        let (snapshot, version) = ReservationSnapshot::open_coordinated(
            signer,
            version,
            envelope,
            protected_consolidations,
            durable,
        )?;
        if let Some(protected) = protected_foreground
            && !snapshot
                .entries
                .iter()
                .filter(|entry| entry.kind == ReservationKind::Foreground)
                .map(|entry| &entry.operation)
                .eq(protected)
        {
            return Err("foreground reservations differ from protected operations");
        }
        Ok(AuthenticatedReservationRead::Initialized { snapshot, version })
    }

    fn transcript(self, request: ReservationReadRequest) -> Result<Hash, &'static str> {
        let mut hash = blake3::Hasher::new_derive_key("siworld SIP reservation read response v1");
        hash.update(&request_message(
            request.principal,
            request.challenge,
            self.authorization_operation(request),
        ));
        let (version, envelope, consolidations, foreground) = match self {
            Self::Uninitialized | Self::UninitializedWithForeground => {
                hash.update(&[if matches!(self, Self::Uninitialized) {
                    0
                } else {
                    3
                }]);
                return Ok(*hash.finalize().as_bytes());
            }
            Self::Initialized {
                version,
                envelope,
                protected_consolidations,
            } => (version, envelope, protected_consolidations, None),
            Self::InitializedWithForeground {
                version,
                envelope,
                protected_consolidations,
                protected_foreground,
            } => (
                version,
                envelope,
                protected_consolidations,
                Some(protected_foreground),
            ),
        };
        const MAX_CONSOLIDATIONS: usize =
            MAX_RESERVATION_PAYLOAD_BYTES / (ENTRY_HEADER_BYTES + 2 * INPUT_BYTES);
        const MAX_FOREGROUND: usize =
            MAX_RESERVATION_PAYLOAD_BYTES / (ENTRY_HEADER_BYTES + INPUT_BYTES);
        if version.revision == 0
            || envelope.is_empty()
            || envelope.len() > MAX_RESERVATION_ENVELOPE_BYTES
            || !Self::valid_protected(consolidations, MAX_CONSOLIDATIONS)
            || foreground
                .is_some_and(|operations| !Self::valid_protected(operations, MAX_FOREGROUND))
            || consolidation_reservation_digest(envelope) != version.digest
        {
            return Err("invalid consolidation read metadata");
        }
        hash.update(&[if foreground.is_some() { 2 } else { 1 }])
            .update(&version.revision.to_be_bytes())
            .update(&version.digest);
        for operations in std::iter::once(consolidations).chain(foreground) {
            hash.update(&(operations.len() as u32).to_be_bytes());
            for operation in operations {
                hash.update(operation);
            }
        }
        Ok(*hash.finalize().as_bytes())
    }

    fn authorization_operation(self, request: ReservationReadRequest) -> ConsolidationRequest {
        if matches!(
            self,
            Self::UninitializedWithForeground | Self::InitializedWithForeground { .. }
        ) {
            request.operation_with_foreground()
        } else {
            request.operation()
        }
    }

    fn valid_protected(operations: &[Hash], maximum: usize) -> bool {
        operations.len() <= maximum
            && operations.first() != Some(&[0; 32])
            && operations.windows(2).all(|pair| pair[0] < pair[1])
    }
}

/// A canonical snapshot of all outstanding input reservations for one wallet.
pub struct ReservationSnapshot {
    entries: Vec<InputReservation>,
    coordinated: Option<(ConsolidationPrincipal, ReservationVersion)>,
}

/// A new foreground exclusion staged against one authenticated revision.
/// Persist the local payment intent and reconcile this exact update before
/// proving or submitting any part of that intent.
pub struct ForegroundReservationDraft {
    principal: ConsolidationPrincipal,
    base: ReservationVersion,
    entry: InputReservation,
    envelope: Vec<u8>,
    digest: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForegroundReservationStatus {
    RetryOriginal,
    Committed,
    Conflict,
}

impl ForegroundReservationDraft {
    /// Seal this encoding in the local authenticated payment store before
    /// signing or transmitting the exact revision update.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let record: EncodedForeground<'_> = (
            *FOREGROUND_MAGIC,
            [
                self.principal.wallet,
                self.principal.device,
                self.base.digest,
                self.entry.operation,
            ],
            self.base.revision,
            &self.envelope,
        );
        postcard::to_allocvec(&record)
            .map(Zeroizing::new)
            .map_err(|_| "foreground reservation encoding rejected")
    }

    /// Reopen only alongside the authenticated local intent and its current
    /// complete input plan. A plan change needs a separate reconciliation.
    pub fn open(
        signer: &ConsolidationSigner,
        record: &[u8],
        operation: Hash,
        planned_inputs: &[DigestBytes],
    ) -> Result<Self, &'static str> {
        let invalid = "invalid foreground reservation record";
        if record.len() > MAX_FOREGROUND_RESERVATION_BYTES {
            return Err(invalid);
        }
        let ((magic, [wallet, device, base_digest, saved_operation], revision, envelope), trailing) =
            postcard::take_from_bytes::<EncodedForeground<'_>>(record).map_err(|_| invalid)?;
        let principal = signer.principal();
        if &magic != FOREGROUND_MAGIC
            || !trailing.is_empty()
            || wallet != principal.wallet
            || device != principal.device
            || operation != saved_operation
            || revision == 0
        {
            return Err(invalid);
        }
        let version = revision.checked_add(1).ok_or(invalid)?;
        let (snapshot, authenticated) = ReservationSnapshot::open(signer, version, envelope, None)?;
        let entry = snapshot
            .entry(&operation)
            .filter(|entry| entry.kind == ReservationKind::Foreground)
            .ok_or(invalid)?;
        if planned_inputs.len() != entry.inputs.len() {
            return Err("foreground reservation differs from the local payment plan");
        }
        let mut canonical_inputs = planned_inputs.to_vec();
        canonical_inputs.sort_unstable();
        if canonical_inputs != entry.inputs {
            return Err("foreground reservation differs from the local payment plan");
        }
        Ok(Self {
            principal,
            base: ReservationVersion {
                revision,
                digest: base_digest,
            },
            entry: entry.clone(),
            envelope: envelope.to_vec(),
            digest: authenticated.digest,
        })
    }

    pub fn base_version(&self) -> ReservationVersion {
        self.base
    }

    pub fn request(&self) -> ConsolidationRequest {
        ConsolidationRequest::UpdateForeground {
            revision: self.base.revision,
            operation: self.entry.operation,
            reservation_digest: self.digest,
        }
    }

    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    /// Wallet-private inputs covered by this exact staged reservation.
    pub fn inputs(&self) -> &[DigestBytes] {
        &self.entry.inputs
    }

    /// Check an authenticated read after CAS or after a lost response. An
    /// unchanged revision cannot authorize proving. Later revisions must
    /// preserve this exact operation and inputs.
    pub fn verify_committed(
        &self,
        signer: &ConsolidationSigner,
        read: &ReservationSnapshot,
    ) -> Result<(), &'static str> {
        if self.reconcile(signer, read)? != ForegroundReservationStatus::Committed {
            return Err("foreground reservation is not committed as staged");
        }
        Ok(())
    }

    /// Compare the original request with a fresh authenticated read. Only the
    /// exact base revision allows a retry. A conflict requires reconciliation.
    pub fn reconcile(
        &self,
        signer: &ConsolidationSigner,
        read: &ReservationSnapshot,
    ) -> Result<ForegroundReservationStatus, &'static str> {
        if self.principal != signer.principal() {
            return Err("foreground reservation belongs to another device");
        }
        let version = read.coordinated_version(signer)?;
        if version == self.base {
            return Ok(ForegroundReservationStatus::RetryOriginal);
        }
        if version.revision <= self.base.revision {
            return Err("foreground reservation read precedes or conflicts with its base");
        }
        let first_revision = self.base.revision + 1;
        if (version.revision > first_revision || version.digest == self.digest)
            && read.entry(&self.entry.operation) == Some(&self.entry)
        {
            return Ok(ForegroundReservationStatus::Committed);
        }
        Ok(ForegroundReservationStatus::Conflict)
    }

    /// A superseded CAS can no longer commit. Retire its unsigned replacement
    /// only if the same authenticated read still protects the previous plan.
    /// The caller must also confirm that the previous local index is active.
    pub fn can_discard_replacement(
        &self,
        previous: &Self,
        signer: &ConsolidationSigner,
        read: &ReservationSnapshot,
    ) -> Result<bool, &'static str> {
        if self.principal != previous.principal
            || self.entry.operation != previous.entry.operation
            || previous.base.revision >= self.base.revision
        {
            return Err("foreground replacement does not follow the previous reservation");
        }
        Ok(
            self.reconcile(signer, read)? == ForegroundReservationStatus::Conflict
                && previous.reconcile(signer, read)? == ForegroundReservationStatus::Committed,
        )
    }
}

/// A candidate release. Save this record in the authenticated wallet store
/// before submitting it. Local confirmation also needs the authority's receipt.
pub struct ForegroundReleaseDraft {
    principal: ConsolidationPrincipal,
    release: ForegroundRelease,
    envelope: Vec<u8>,
}

impl ForegroundReleaseDraft {
    pub fn request(&self) -> ConsolidationRequest {
        ConsolidationRequest::ReleaseForeground(self.release)
    }

    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let record: EncodedForeground<'_> = (
            *FOREGROUND_RELEASE_MAGIC,
            [
                self.principal.wallet,
                self.principal.device,
                self.release.base_digest,
                self.release.operation,
            ],
            self.release.revision,
            &self.envelope,
        );
        postcard::to_allocvec(&record)
            .map(Zeroizing::new)
            .map_err(|_| "foreground release encoding rejected")
    }

    /// Reopen from the authenticated store alongside the paid operation.
    pub fn open(
        signer: &ConsolidationSigner,
        record: &[u8],
        operation: Hash,
    ) -> Result<Self, &'static str> {
        let invalid = "invalid foreground release record";
        if record.len() > MAX_FOREGROUND_RESERVATION_BYTES {
            return Err(invalid);
        }
        let (
            (magic, [wallet, device, base_digest, stored_operation], revision, envelope),
            trailing,
        ) = postcard::take_from_bytes::<EncodedForeground<'_>>(record).map_err(|_| invalid)?;
        let principal = signer.principal();
        if &magic != FOREGROUND_RELEASE_MAGIC
            || !trailing.is_empty()
            || wallet != principal.wallet
            || device != principal.device
            || operation != stored_operation
            || operation == [0; 32]
            || base_digest == [0; 32]
            || revision == 0
        {
            return Err(invalid);
        }
        let (next, version) = ReservationSnapshot::open(
            signer,
            revision.checked_add(1).ok_or(invalid)?,
            envelope,
            None,
        )?;
        if next.entry(&operation).is_some() {
            return Err(invalid);
        }
        Ok(Self {
            principal,
            release: ForegroundRelease {
                revision,
                base_digest,
                operation,
                reservation_digest: version.digest,
            },
            envelope: envelope.to_vec(),
        })
    }

    /// Check whether the authenticated base still matches the saved mutation.
    /// Revalidate finality before retrying against that base.
    pub fn can_retry(
        &self,
        signer: &ConsolidationSigner,
        snapshot: &ReservationSnapshot,
    ) -> Result<bool, &'static str> {
        if signer.principal() != self.principal {
            return Err("foreground release belongs to another device");
        }
        let version = snapshot.coordinated_version(signer)?;
        Ok(version.revision == self.release.revision && version.digest == self.release.base_digest)
    }

    pub fn read_request(
        &self,
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
    ) -> Result<ForegroundReleaseReadRequest, &'static str> {
        if signer.principal() != self.principal {
            return Err("foreground release belongs to another device");
        }
        check_challenge(signer.authority(), challenge)?;
        let mut read_nonce = [0; 32];
        getrandom::fill(&mut read_nonce).map_err(|_| "secure randomness unavailable")?;
        if read_nonce == [0; 32] {
            return Err("missing foreground release read nonce");
        }
        Ok(ForegroundReleaseReadRequest {
            principal: self.principal,
            challenge,
            release: self.release,
            read_nonce,
        })
    }

    /// Require the exact release receipt and a current authenticated snapshot.
    /// The caller persists both results before updating its local payment state.
    pub fn verify_committed(
        &self,
        signer: &ConsolidationSigner,
        request: ForegroundReleaseReadRequest,
        signature: &[u8; 64],
        now: u64,
        snapshot: &ReservationSnapshot,
    ) -> Result<(), &'static str> {
        let authority = signer.authority();
        check_challenge(authority, request.challenge)?;
        if signer.principal() != self.principal
            || request.principal != self.principal
            || request.release != self.release
            || request.read_nonce == [0; 32]
            || now >= request.challenge.expires_at
        {
            return Err("stale or unrelated foreground release receipt");
        }
        verify_signature(authority.identity, &request.receipt_message(), signature)?;
        let version = snapshot.coordinated_version(signer)?;
        if version.revision <= self.release.revision
            || (version.revision == self.release.revision + 1
                && version.digest != self.release.reservation_digest)
            || snapshot.entry(&self.release.operation).is_some()
        {
            return Err("foreground release differs from the current reservation snapshot");
        }
        Ok(())
    }
}

/// A separate read-only challenge for recovering a committed release.
#[derive(Clone, Copy)]
pub struct ForegroundReleaseReadRequest {
    pub principal: ConsolidationPrincipal,
    pub challenge: ConsolidationChallenge,
    pub release: ForegroundRelease,
    pub read_nonce: Hash,
}

impl ForegroundReleaseReadRequest {
    pub fn operation(self) -> ConsolidationRequest {
        ConsolidationRequest::ReadForegroundRelease {
            release: self.release,
            read_nonce: self.read_nonce,
        }
    }

    /// The authority supplies the exact committed row for this principal.
    /// Load that row and consume this challenge in the same read transaction.
    pub fn sign_committed(
        self,
        client: &ConsolidationSignatures,
        server: (ConsolidationAuthority, &SigningKey),
        now: u64,
        committed: (ConsolidationPrincipal, ForegroundRelease),
    ) -> Result<[u8; 64], &'static str> {
        let (authority, key) = server;
        if key.verifying_key().to_bytes() != authority.identity
            || committed != (self.principal, self.release)
        {
            return Err("foreground release was not committed as requested");
        }
        verify_consolidation_request(
            authority,
            self.principal,
            self.challenge,
            self.operation(),
            client,
            now,
        )?;
        Ok(key.sign(&self.receipt_message()).to_bytes())
    }

    fn receipt_message(self) -> Hash {
        blake3::derive_key(
            "siworld SIP foreground release receipt v1",
            &request_message(self.principal, self.challenge, self.operation()),
        )
    }
}

/// A release row written in the same authority transaction as the new snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedConsolidationRelease {
    pub wallet: Hash,
    pub operation: Hash,
    pub packet_digest: Hash,
    pub version: ReservationVersion,
    pub checkpoint: Snapshot,
}

/// The bounded reply for the shared desktop and browser read endpoint.
pub const MAX_CONSOLIDATION_RELEASE_REPLY_BYTES: usize = 1024;
/// The maximum request body for that endpoint.
pub const MAX_CONSOLIDATION_RELEASE_READ_BYTES: usize = 1024;

pub struct ConsolidationReleaseReply {
    pub committed: CommittedConsolidationRelease,
    pub signature: [u8; 64],
}

impl ConsolidationReleaseReply {
    pub fn encode(&self) -> Value {
        let committed = self.committed;
        json!({
            "wallet": hex(&committed.wallet),
            "operation": hex(&committed.operation),
            "packet_digest": hex(&committed.packet_digest),
            "revision": committed.version.revision.to_string(),
            "reservation_digest": hex(&committed.version.digest),
            "checkpoint_height": committed.checkpoint.height.to_string(),
            "checkpoint_block": hex(&committed.checkpoint.block_id),
            "signature": hex(&self.signature),
        })
    }

    /// Parse exact decimal counters and fixed lower-case hexadecimal fields.
    /// Authenticate the parsed reply against the original submission before use.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        const INVALID_REPLY: &str = "invalid consolidation release reply";
        if bytes.len() > MAX_CONSOLIDATION_RELEASE_REPLY_BYTES {
            return Err(INVALID_REPLY);
        }
        let reply: Value = serde_json::from_slice(bytes).map_err(|_| INVALID_REPLY)?;
        let fields = reply
            .as_object()
            .filter(|value| value.len() == 8)
            .ok_or(INVALID_REPLY)?;
        let field = |key: &str| fields.get(key).and_then(Value::as_str).ok_or(INVALID_REPLY);
        let number = |key: &str| {
            let text = field(key)?;
            let value: u64 = text.parse().map_err(|_| INVALID_REPLY)?;
            (value.to_string() == text)
                .then_some(value)
                .ok_or(INVALID_REPLY)
        };
        Ok(Self {
            committed: CommittedConsolidationRelease {
                wallet: decode_consolidation_hex(field("wallet")?)?,
                operation: decode_consolidation_hex(field("operation")?)?,
                packet_digest: decode_consolidation_hex(field("packet_digest")?)?,
                version: ReservationVersion {
                    revision: number("revision")?,
                    digest: decode_consolidation_hex(field("reservation_digest")?)?,
                },
                checkpoint: Snapshot {
                    height: number("checkpoint_height")?,
                    block_id: decode_consolidation_hex(field("checkpoint_block")?)?,
                },
            },
            signature: decode_consolidation_hex(field("signature")?)?,
        })
    }
}

#[derive(Clone, Copy)]
pub struct ConsolidationReleaseReadRequest {
    pub read: ReservationReadRequest,
    pub operation: Hash,
    pub packet_digest: Hash,
}

impl ConsolidationReleaseReadRequest {
    pub fn operation(self) -> ConsolidationRequest {
        ConsolidationRequest::ReadConsolidationRelease {
            operation: self.operation,
            packet_digest: self.packet_digest,
            read_nonce: self.read.read_nonce,
        }
    }

    pub fn signed_request(self, signer: &ConsolidationSigner) -> Result<Value, &'static str> {
        if self.read.principal != signer.principal() {
            return Err("consolidation release read belongs to another device");
        }
        let signature = signer.sign(self.read.challenge, self.operation())?;
        Ok(json!({
            "wallet": hex(&self.read.principal.wallet),
            "device": hex(&self.read.principal.device),
            "challenge": hex(&self.read.challenge.nonce),
            "read_nonce": hex(&self.read.read_nonce),
            "operation": hex(&self.operation),
            "packet_digest": hex(&self.packet_digest),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    /// Decode a release read from an untrusted client and authenticate both
    /// signatures before the handler queries a release row. The lookup must
    /// resolve an unconsumed server challenge for the exact wallet and device
    /// inside the handler's transaction. The handler consumes the challenge
    /// with the read before returning a signed response.
    pub fn decode_signed(
        bytes: &[u8],
        authority: ConsolidationAuthority,
        now: u64,
        lookup_challenge: impl FnOnce(ConsolidationPrincipal, Hash) -> Option<ConsolidationChallenge>,
    ) -> Result<(Self, ConsolidationSignatures), &'static str> {
        const INVALID: &str = "invalid consolidation release read";
        if bytes.len() > MAX_CONSOLIDATION_RELEASE_READ_BYTES {
            return Err(INVALID);
        }
        let wire: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let fields = wire
            .as_object()
            .filter(|fields| fields.len() == 7)
            .ok_or(INVALID)?;
        let field = |key: &str| fields.get(key).and_then(Value::as_str).ok_or(INVALID);
        let (principal, nonce, signatures) = decode_consolidation_auth(fields)?;
        let operation = decode_consolidation_hex(field("operation")?)?;
        let packet_digest = decode_consolidation_hex(field("packet_digest")?)?;
        let read_nonce = decode_consolidation_hex(field("read_nonce")?)?;
        let challenge = lookup_challenge(principal, nonce)
            .filter(|challenge| challenge.nonce == nonce)
            .ok_or("consolidation release read challenge is unavailable")?;
        let request = Self {
            read: ReservationReadRequest {
                challenge,
                principal,
                read_nonce,
            },
            operation,
            packet_digest,
        };
        verify_consolidation_request(
            authority,
            principal,
            challenge,
            request.operation(),
            &signatures,
            now,
        )?;
        Ok((request, signatures))
    }

    /// Read the committed row and consume the challenge in the same authority
    /// transaction. The wallet may be requesting a release made by another device.
    pub fn sign_committed(
        self,
        client: &ConsolidationSignatures,
        server: (ConsolidationAuthority, &SigningKey),
        now: u64,
        committed: CommittedConsolidationRelease,
    ) -> Result<[u8; 64], &'static str> {
        let (authority, key) = server;
        if key.verifying_key().to_bytes() != authority.identity {
            return Err("wrong consolidation release receipt signing key");
        }
        verify_consolidation_request(
            authority,
            self.read.principal,
            self.read.challenge,
            self.operation(),
            client,
            now,
        )?;
        Ok(key.sign(&self.receipt_message(committed)?).to_bytes())
    }

    /// Verify the committed release against the original admission revision and
    /// a current authenticated reservation snapshot. The caller also verifies
    /// the returned checkpoint on the wallet's current chain before retiring inputs.
    pub fn verify_committed(
        self,
        signer: &ConsolidationSigner,
        committed: CommittedConsolidationRelease,
        signature: &[u8; 64],
        now: u64,
        admitted_revision: u64,
        snapshot: &ReservationSnapshot,
    ) -> Result<Snapshot, &'static str> {
        let authority = signer.authority();
        check_challenge(authority, self.read.challenge)?;
        if self.read.principal != signer.principal() || now >= self.read.challenge.expires_at {
            return Err("stale or unrelated consolidation release receipt");
        }
        verify_signature(
            authority.identity,
            &self.receipt_message(committed)?,
            signature,
        )?;
        let current = snapshot.coordinated_version(signer)?;
        if admitted_revision == 0
            || committed.version.revision <= admitted_revision
            || current.revision < committed.version.revision
            || (current.revision == committed.version.revision && current != committed.version)
            || snapshot.entry(&committed.operation).is_some()
        {
            return Err("consolidation release differs from the current reservation snapshot");
        }
        Ok(committed.checkpoint)
    }

    fn receipt_message(
        self,
        committed: CommittedConsolidationRelease,
    ) -> Result<Hash, &'static str> {
        if self.read.read_nonce == [0; 32]
            || self.operation == [0; 32]
            || self.packet_digest == [0; 32]
            || committed.wallet != self.read.principal.wallet
            || committed.operation != self.operation
            || committed.packet_digest != self.packet_digest
            || committed.version.revision == 0
            || committed.version.digest == [0; 32]
            || committed.checkpoint.height == 0
            || committed.checkpoint.block_id == [0; 32]
        {
            return Err("invalid consolidation release receipt");
        }
        let mut hasher =
            blake3::Hasher::new_derive_key("siworld SIP consolidation release receipt v1");
        hasher
            .update(&request_message(
                self.read.principal,
                self.read.challenge,
                self.operation(),
            ))
            .update(&committed.version.revision.to_be_bytes())
            .update(&committed.version.digest)
            .update(&committed.checkpoint.height.to_be_bytes())
            .update(&committed.checkpoint.block_id);
        Ok(*hasher.finalize().as_bytes())
    }
}

impl ReservationSnapshot {
    pub fn new(mut entries: Vec<InputReservation>) -> Result<Self, &'static str> {
        entries.sort_unstable_by_key(|entry| entry.operation);
        for entry in &mut entries {
            entry.inputs.sort_unstable();
        }
        let snapshot = Self {
            entries,
            coordinated: None,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn entries(&self) -> &[InputReservation] {
        &self.entries
    }

    pub fn reserved_inputs(&self) -> impl Iterator<Item = &DigestBytes> {
        self.entries.iter().flat_map(|entry| entry.inputs.iter())
    }

    /// An absent operation still needs reconciliation before new work.
    /// A protected operation continues to exclude its exact original pair.
    pub fn confirms_consolidation(
        &self,
        signer: &ConsolidationSigner,
        operation: Hash,
        mut inputs: [DigestBytes; 2],
    ) -> Result<bool, &'static str> {
        self.coordinated_version(signer)?;
        let Some(entry) = self.entry(&operation) else {
            return Ok(false);
        };
        inputs.sort_unstable();
        if entry.kind != ReservationKind::Consolidation || entry.inputs != inputs {
            return Err("local consolidation inputs differ from the committed reservation");
        }
        Ok(true)
    }

    /// Union authenticated remote reservations, locally pending
    /// consolidations and the local payment journal. Keep locally uncertain
    /// inputs even when the pending operation is absent from the remote read.
    pub fn foreground_exclusions(
        &self,
        signer: &ConsolidationSigner,
        pending: &[(Hash, [DigestBytes; 2])],
        local: Option<&[DigestBytes]>,
    ) -> Result<Vec<DigestBytes>, &'static str> {
        self.coordinated_version(signer)?;
        self.collect_foreground_exclusions(None, pending, local)
    }

    pub(crate) fn foreground_replan_exclusions(
        &self,
        signer: &ConsolidationSigner,
        operation: Hash,
        original_inputs: impl Iterator<Item = DigestBytes>,
        pending: &[(Hash, [DigestBytes; 2])],
        local: Option<&[DigestBytes]>,
    ) -> Result<Vec<DigestBytes>, &'static str> {
        self.coordinated_version(signer)?;
        let mut original: Vec<_> = original_inputs.collect();
        original.sort_unstable();
        let current = self
            .entry(&operation)
            .filter(|entry| entry.kind == ReservationKind::Foreground)
            .ok_or("committed foreground reservation is missing")?;
        if current.inputs != original {
            return Err("committed foreground reservation differs from the local payment plan");
        }
        let exclusions = self.collect_foreground_exclusions(Some(operation), pending, local)?;
        if original
            .iter()
            .any(|input| exclusions.binary_search(input).is_ok())
        {
            return Err("committed foreground reservation conflicts with local pending work");
        }
        Ok(exclusions)
    }

    fn collect_foreground_exclusions(
        &self,
        exclude_operation: Option<Hash>,
        pending: &[(Hash, [DigestBytes; 2])],
        local: Option<&[DigestBytes]>,
    ) -> Result<Vec<DigestBytes>, &'static str> {
        let local = local.ok_or("local payment inputs must be reconciled before spending")?;
        let mut inputs = self
            .entries
            .iter()
            .filter(|entry| Some(entry.operation) != exclude_operation)
            .flat_map(|entry| entry.inputs.iter().copied())
            .collect::<BTreeSet<_>>();
        for input in local {
            validate_input(input)?;
            inputs.insert(*input);
        }
        let mut pending_ids = BTreeSet::new();
        for (operation, pair) in pending {
            if *operation == [0; 32] || !pending_ids.insert(operation) || pair[0] == pair[1] {
                return Err(INVALID);
            }
            if let Some(remote) = self.entry(operation)
                && (remote.kind != ReservationKind::Consolidation
                    || !remote.inputs.iter().all(|input| pair.contains(input)))
            {
                return Err("local consolidation inputs differ from the committed reservation");
            }
            for input in pair {
                validate_input(input)?;
                inputs.insert(*input);
            }
        }
        Ok(inputs.into_iter().collect())
    }

    /// Stage only a fresh foreground operation. Replacing or releasing an
    /// existing operation requires reconciliation of its durable journal.
    pub fn stage_foreground_addition(
        &self,
        signer: &ConsolidationSigner,
        operation: Hash,
        selected: &[DigestBytes],
        pending: &[(Hash, [DigestBytes; 2])],
        local: Option<&[DigestBytes]>,
    ) -> Result<ForegroundReservationDraft, &'static str> {
        let exclusions = self.foreground_exclusions(signer, pending, local)?;
        if self.entry(&operation).is_some() || pending.iter().any(|(id, _)| *id == operation) {
            return Err("foreground operation is already reserved");
        }
        if selected
            .iter()
            .any(|input| exclusions.binary_search(input).is_ok())
        {
            return Err("foreground input is already reserved");
        }
        self.stage_foreground_update(signer, operation, selected.to_vec())
    }

    /// Called only after the payment engine has reconciled the existing plan
    /// and generated a replacement retaining all signed parts.
    pub(crate) fn stage_foreground_update(
        &self,
        signer: &ConsolidationSigner,
        operation: Hash,
        mut inputs: Vec<DigestBytes>,
    ) -> Result<ForegroundReservationDraft, &'static str> {
        let base = self.coordinated_version(signer)?;
        inputs.sort_unstable();
        let entry = InputReservation {
            operation,
            kind: ReservationKind::Foreground,
            inputs,
        };
        let next = self.with_foreground_reservation(entry.clone())?;
        let envelope = next.seal_next(signer, base.revision)?;
        Ok(ForegroundReservationDraft {
            principal: signer.principal(),
            base,
            entry,
            digest: consolidation_reservation_digest(&envelope),
            envelope,
        })
    }

    fn entry(&self, operation: &Hash) -> Option<&InputReservation> {
        self.entries
            .binary_search_by_key(operation, |entry| entry.operation)
            .ok()
            .map(|index| &self.entries[index])
    }

    pub fn coordinated_version(
        &self,
        signer: &ConsolidationSigner,
    ) -> Result<ReservationVersion, &'static str> {
        let principal = signer.principal();
        self.coordinated
            .filter(|(owner, _)| *owner == principal)
            .map(|(_, version)| version)
            .ok_or("consolidation requires the signer's authenticated reservation read")
    }

    /// Add a fresh consolidation without replacing any outstanding operation.
    pub(crate) fn with_consolidation(
        &self,
        operation: Hash,
        inputs: [DigestBytes; 2],
    ) -> Result<Self, &'static str> {
        let index = self
            .entries
            .binary_search_by_key(&operation, |entry| entry.operation)
            .err()
            .ok_or("consolidation operation is already reserved")?;
        let mut entries = self.entries.clone();
        entries.insert(
            index,
            InputReservation {
                operation,
                kind: ReservationKind::Consolidation,
                inputs: inputs.into(),
            },
        );
        Self::new(entries)
    }

    /// Update one foreground operation while preserving all other exclusions.
    /// The transaction journal must authorize changes to any existing inputs.
    pub fn with_foreground_reservation(
        &self,
        reservation: InputReservation,
    ) -> Result<Self, &'static str> {
        if reservation.kind != ReservationKind::Foreground {
            return Err("expected a foreground reservation");
        }
        let mut entries = self.entries.clone();
        match entries.binary_search_by_key(&reservation.operation, |entry| entry.operation) {
            Ok(index) if entries[index].kind == ReservationKind::Foreground => {
                entries[index] = reservation;
            }
            Ok(_) => return Err("foreground cannot replace a consolidation reservation"),
            Err(index) => entries.insert(index, reservation),
        }
        Self::new(entries)
    }

    /// Prepare the exclusion snapshot for an independently authorized
    /// release. Keep the local paid journal and all other exclusions intact.
    /// An absent row alone cannot attest that this release was committed.
    pub fn after_foreground_finalization(
        &self,
        signer: &ConsolidationSigner,
        admission: &ForegroundReservationDraft,
        finalized: &SipBatchFinalization<'_>,
    ) -> Result<Self, &'static str> {
        let authority = signer.authority();
        let id = finalized.id();
        let mut inputs = finalized
            .reservation
            .parts()
            .iter()
            .flat_map(|part| part.inputs.iter().flatten().copied())
            .collect::<Vec<_>>();
        inputs.sort_unstable();
        if finalized.network != authority.network
            || finalized.genesis != authority.genesis
            || admission.entry.operation != id
            || admission.inputs() != inputs
        {
            return Err("finalized payment differs from its foreground admission");
        }
        admission.verify_committed(signer, self)?;
        let index = self
            .entries
            .binary_search_by_key(&id, |entry| entry.operation)
            .map_err(|_| "finalized payment reservation is missing")?;
        let mut entries = self.entries.clone();
        entries.remove(index);
        Self::new(entries)
    }

    /// Prepare a CAS request after local finalization of a fully paid batch.
    pub fn stage_foreground_release(
        &self,
        signer: &ConsolidationSigner,
        admission: &ForegroundReservationDraft,
        finalized: &SipBatchFinalization<'_>,
    ) -> Result<ForegroundReleaseDraft, &'static str> {
        let base = self.coordinated_version(signer)?;
        let next = self.after_foreground_finalization(signer, admission, finalized)?;
        let envelope = next.seal_next(signer, base.revision)?;
        let release = ForegroundRelease {
            revision: base.revision,
            base_digest: base.digest,
            operation: finalized.id(),
            reservation_digest: consolidation_reservation_digest(&envelope),
        };
        Ok(ForegroundReleaseDraft {
            principal: signer.principal(),
            release,
            envelope,
        })
    }

    /// Stage removal on an authenticated snapshot. The authority must also
    /// verify the original admission and terminal chain evidence before CAS.
    pub fn after_consolidation_settlement(
        &self,
        operation: Hash,
        settlement: ConsolidationSettlement,
    ) -> Result<Option<Self>, &'static str> {
        if !settlement.allows_reservation_release() {
            return Err("consolidation reservation still requires chain finality");
        }
        let Ok(index) = self
            .entries
            .binary_search_by_key(&operation, |entry| entry.operation)
        else {
            return Ok(None);
        };
        if self.entries[index].kind != ReservationKind::Consolidation {
            return Err("settlement cannot remove a foreground reservation");
        }
        let mut entries = self.entries.clone();
        entries.remove(index);
        Ok(Some(Self {
            entries,
            coordinated: None,
        }))
    }

    /// Seal this snapshot for the next committed revision after a successful CAS.
    pub fn seal_next(
        &self,
        signer: &ConsolidationSigner,
        expected_revision: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let revision = expected_revision
            .checked_add(1)
            .ok_or("consolidation reservation revision exhausted")?;
        signer.seal_reservations(revision, &self.encode())
    }

    /// Open the authority's authenticated readback. Persist the returned
    /// version before using the exclusions and pass it to the next read.
    pub fn open(
        signer: &ConsolidationSigner,
        revision: u64,
        envelope: &[u8],
        durable: Option<ReservationVersion>,
    ) -> Result<(Self, ReservationVersion), &'static str> {
        if revision == 0 || durable.is_some_and(|saved| revision < saved.revision) {
            return Err("stale consolidation reservation snapshot");
        }
        let payload = signer.open_reservations(revision, envelope)?;
        let digest = consolidation_reservation_digest(envelope);
        if durable.is_some_and(|saved| revision == saved.revision && digest != saved.digest) {
            return Err("conflicting consolidation reservation snapshot");
        }
        Ok((
            Self::decode(&payload)?,
            ReservationVersion { revision, digest },
        ))
    }

    /// Accept only a complete, authenticated coordination read. The server
    /// returns the version, envelope and ascending protected consolidation IDs
    /// from one database read. Include reversible and finalized operations until
    /// their reservation release is committed, independently of admission slots.
    /// Persist the returned version before applying the snapshot to spend paths.
    pub fn open_coordinated(
        signer: &ConsolidationSigner,
        committed: ReservationVersion,
        envelope: &[u8],
        protected_consolidations: &[Hash],
        durable: Option<ReservationVersion>,
    ) -> Result<(Self, ReservationVersion), &'static str> {
        let (mut snapshot, version) = Self::open(signer, committed.revision, envelope, durable)?;
        if version != committed {
            return Err("consolidation reservation digest differs from authority readback");
        }
        let recorded = snapshot
            .entries
            .iter()
            .filter(|entry| entry.kind == ReservationKind::Consolidation)
            .map(|entry| &entry.operation);
        if !recorded.eq(protected_consolidations) {
            return Err("consolidation reservations differ from protected operations");
        }
        snapshot.coordinated = Some((signer.principal(), version));
        Ok((snapshot, version))
    }

    fn validate(&self) -> Result<(), &'static str> {
        let mut inputs = BTreeSet::new();
        let mut bytes_remaining = MAX_RESERVATION_PAYLOAD_BYTES - MAGIC.len();
        let mut last_operation = [0; 32];
        for entry in &self.entries {
            bytes_remaining = bytes_remaining
                .checked_sub(ENTRY_HEADER_BYTES)
                .and_then(|left| left.checked_sub(entry.inputs.len().checked_mul(INPUT_BYTES)?))
                .ok_or(INVALID)?;
            if entry.operation <= last_operation
                || entry.inputs.is_empty()
                || !entry.inputs.is_sorted()
            {
                return Err(INVALID);
            }
            last_operation = entry.operation;
            if entry.kind == ReservationKind::Consolidation && entry.inputs.len() != 2 {
                return Err(INVALID);
            }
            for input in &entry.inputs {
                validate_input(input)?;
                if !inputs.insert(input) {
                    return Err(INVALID);
                }
            }
        }
        Ok(())
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let size = MAGIC.len()
            + self
                .entries
                .iter()
                .map(|entry| ENTRY_HEADER_BYTES + entry.inputs.len() * INPUT_BYTES)
                .sum::<usize>();
        let mut payload = Zeroizing::new(Vec::with_capacity(size));
        payload.extend_from_slice(MAGIC);
        for entry in &self.entries {
            payload.extend_from_slice(&entry.operation);
            payload.push(match entry.kind {
                ReservationKind::Foreground => 0,
                ReservationKind::Consolidation => 1,
            });
            // The validated total byte bound ensures the count fits u32.
            payload.extend_from_slice(&(entry.inputs.len() as u32).to_be_bytes());
            for input in &entry.inputs {
                payload.extend_from_slice(input);
            }
        }
        payload
    }

    fn decode(payload: &[u8]) -> Result<Self, &'static str> {
        let mut rest = payload.strip_prefix(MAGIC).ok_or(INVALID)?;
        let mut entries = Vec::new();
        while !rest.is_empty() {
            let (operation, entry) = rest.split_first_chunk().ok_or(INVALID)?;
            let (kind, after_kind) = entry.split_first().ok_or(INVALID)?;
            let (count, encoded_inputs) = after_kind.split_first_chunk().ok_or(INVALID)?;
            let kind = match kind {
                0 => ReservationKind::Foreground,
                1 => ReservationKind::Consolidation,
                _ => return Err(INVALID),
            };
            let byte_count = (u32::from_be_bytes(*count) as usize)
                .checked_mul(INPUT_BYTES)
                .ok_or(INVALID)?;
            let (inputs, next) = encoded_inputs.split_at_checked(byte_count).ok_or(INVALID)?;
            entries.push(InputReservation {
                operation: *operation,
                kind,
                inputs: inputs.as_chunks::<INPUT_BYTES>().0.to_vec(),
            });
            rest = next;
        }
        let snapshot = Self {
            entries,
            coordinated: None,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}

fn validate_input(input: &DigestBytes) -> Result<(), &'static str> {
    if *input == [0; INPUT_BYTES] || decode_digest(input).is_err() {
        return Err(INVALID);
    }
    Ok(())
}
