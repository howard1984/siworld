//! Authentication for requests to a wallet consolidation authority.

use crate::{
    consolidation_budget::{ConsolidationFeePolicy, DeviceConsolidationPolicy},
    consolidation_reservations::ReservationReadRequest,
    local::hex,
    wire::Hash,
};
use chacha20poly1305::{
    Key, Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const RESERVATION_MAGIC: &[u8; 8] = b"SWSRSV01";
const RESERVATION_NONCE_BYTES: usize = 24;
const RESERVATION_TAG_BYTES: usize = 16;
const RESERVATION_HEADER_BYTES: usize = RESERVATION_MAGIC.len() + RESERVATION_NONCE_BYTES;
pub const MAX_RESERVATION_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MIN_RESERVATION_ENVELOPE_BYTES: usize = RESERVATION_HEADER_BYTES + RESERVATION_TAG_BYTES;
pub const MAX_RESERVATION_ENVELOPE_BYTES: usize =
    MIN_RESERVATION_ENVELOPE_BYTES + MAX_RESERVATION_PAYLOAD_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationAuthority {
    pub network: Hash,
    pub genesis: Hash,
    /// Identity pinned by the client for the single coordination authority.
    pub identity: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationPrincipal {
    pub wallet: Hash,
    pub device: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationChallenge {
    pub authority: ConsolidationAuthority,
    pub nonce: Hash,
    pub expires_at: u64,
}

/// An exact foreground release compared against a committed snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForegroundRelease {
    pub revision: u64,
    pub base_digest: Hash,
    pub operation: Hash,
    pub reservation_digest: Hash,
}

impl ForegroundRelease {
    fn valid(self) -> bool {
        (1..u64::MAX).contains(&self.revision)
            && self.base_digest != [0; 32]
            && self.operation != [0; 32]
            && self.reservation_digest != [0; 32]
    }

    fn hash_into(self, hasher: &mut blake3::Hasher) -> &mut blake3::Hasher {
        hasher
            .update(&self.revision.to_be_bytes())
            .update(&self.base_digest)
            .update(&self.operation)
            .update(&self.reservation_digest)
    }
}

#[derive(Clone, Copy)]
pub enum ConsolidationRequest {
    Acquire,
    Renew {
        generation: u64,
    },
    Release {
        generation: u64,
    },
    Admit {
        generation: u64,
        revision: u64,
        operation: Hash,
        packet_digest: Hash,
        reservation_digest: Hash,
    },
    UpdateForeground {
        revision: u64,
        operation: Hash,
        reservation_digest: Hash,
    },
    /// Fetch the current lease and committed reservation revision.
    Read,
    /// Read the reservation state with a fresh client nonce for response binding.
    ReadCurrent {
        read_nonce: Hash,
    },
    /// Read the snapshot with independently tracked foreground operations.
    ReadCurrentWithForeground {
        read_nonce: Hash,
    },
    /// Read the active holder and the reservation version from one transaction.
    ReadLease {
        read_nonce: Hash,
    },
    /// Populate revision 1 when the wallet has no committed snapshot.
    Initialize {
        reservation_digest: Hash,
    },
    /// Remove a terminal consolidation exclusion from the next revision.
    /// The authority must independently confirm terminal settlement first.
    ReleaseSettledReservation {
        revision: u64,
        operation: Hash,
        packet_digest: Hash,
        reservation_digest: Hash,
    },
    /// Release a fully paid foreground operation after independent settlement verification.
    ReleaseForeground(ForegroundRelease),
    /// Request a fresh attestation of the exact committed foreground release.
    ReadForegroundRelease {
        release: ForegroundRelease,
        read_nonce: Hash,
    },
    /// Read the committed release of an exact consolidation, regardless of which device released it.
    ReadConsolidationRelease {
        operation: Hash,
        packet_digest: Hash,
        read_nonce: Hash,
    },
    /// Compare against the authenticated device's fee policy revision.
    SetFeePolicy {
        revision: u64,
        policy: ConsolidationFeePolicy,
    },
    /// Read the policy for the authenticated device and bind the reply to this read.
    ReadFeePolicy {
        read_nonce: Hash,
    },
}

pub struct ConsolidationSignatures {
    pub wallet: [u8; 64],
    pub device: [u8; 64],
}

pub const MAX_CONSOLIDATION_FEE_POLICY_REQUEST_BYTES: usize = 1024;
pub const MAX_CONSOLIDATION_FEE_POLICY_REPLY_BYTES: usize = 512;

/// A verified policy change that still needs the authority's write transaction.
pub struct PreparedConsolidationPolicyChange {
    principal: ConsolidationPrincipal,
    challenge: ConsolidationChallenge,
    revision: u64,
    policy: ConsolidationFeePolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeePolicyRequest {
    wallet: String,
    device: String,
    challenge: String,
    revision: String,
    mode: String,
    limit_atoms: Option<String>,
    signatures: [String; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeePolicyReply {
    revision: String,
    mode: String,
    limit_atoms: Option<String>,
    signature: String,
}

fn decode_fee_policy(
    revision: &str,
    mode: &str,
    limit_atoms: Option<&str>,
) -> Result<DeviceConsolidationPolicy, &'static str> {
    const INVALID: &str = "invalid consolidation fee policy fields";
    let parse_decimal = |text: &str| {
        let value: u64 = text.parse().map_err(|_| INVALID)?;
        (value.to_string() == text).then_some(value).ok_or(INVALID)
    };
    let revision = parse_decimal(revision)?;
    let fee = match (mode, limit_atoms) {
        ("disabled", None) => ConsolidationFeePolicy::Disabled,
        ("uncapped", None) => ConsolidationFeePolicy::Uncapped,
        ("capped", Some(atoms)) => ConsolidationFeePolicy::Capped(parse_decimal(atoms)?),
        _ => return Err(INVALID),
    };
    Ok(DeviceConsolidationPolicy { revision, fee })
}

fn encode_fee_policy(fee: ConsolidationFeePolicy) -> (&'static str, Option<String>) {
    match fee {
        ConsolidationFeePolicy::Disabled => ("disabled", None),
        ConsolidationFeePolicy::Capped(atoms) => ("capped", Some(atoms.to_string())),
        ConsolidationFeePolicy::Uncapped => ("uncapped", None),
    }
}

impl PreparedConsolidationPolicyChange {
    pub fn decode_signed(
        bytes: &[u8],
        authority: ConsolidationAuthority,
        now: u64,
        lookup: impl FnOnce(ConsolidationPrincipal, Hash) -> Option<ConsolidationChallenge>,
    ) -> Result<Self, &'static str> {
        const INVALID: &str = "invalid consolidation fee policy request";
        if bytes.len() > MAX_CONSOLIDATION_FEE_POLICY_REQUEST_BYTES {
            return Err(INVALID);
        }
        let body: FeePolicyRequest = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let DeviceConsolidationPolicy {
            revision,
            fee: policy,
        } = decode_fee_policy(&body.revision, &body.mode, body.limit_atoms.as_deref())?;
        let principal = ConsolidationPrincipal {
            wallet: decode_consolidation_hex(&body.wallet)?,
            device: decode_consolidation_hex(&body.device)?,
        };
        let nonce = decode_consolidation_hex(&body.challenge)?;
        let challenge = lookup(principal, nonce)
            .filter(|issued| issued.nonce == nonce)
            .ok_or("consolidation fee policy challenge is unavailable")?;
        let signatures = ConsolidationSignatures {
            wallet: decode_consolidation_hex(&body.signatures[0])?,
            device: decode_consolidation_hex(&body.signatures[1])?,
        };
        verify_consolidation_request(
            authority,
            principal,
            challenge,
            ConsolidationRequest::SetFeePolicy { revision, policy },
            &signatures,
            now,
        )?;
        Ok(Self {
            principal,
            challenge,
            revision,
            policy,
        })
    }

    pub fn principal(&self) -> ConsolidationPrincipal {
        self.principal
    }

    /// Compare the exact issued challenge and current device row under one
    /// write transaction. Change only this policy row and consume the challenge.
    pub fn check_commit(
        self,
        principal: ConsolidationPrincipal,
        current: Option<DeviceConsolidationPolicy>,
        issued: Option<ConsolidationChallenge>,
        now: u64,
    ) -> Result<DeviceConsolidationPolicy, &'static str> {
        if principal != self.principal
            || issued != Some(self.challenge)
            || now >= self.challenge.expires_at
        {
            return Err("consolidation fee policy challenge changed or expired");
        }
        if current.unwrap_or_default().revision != self.revision {
            return Err("consolidation fee policy revision changed");
        }
        Ok(DeviceConsolidationPolicy {
            revision: self.revision + 1,
            fee: self.policy,
        })
    }
}

/// A read is tied to the requesting wallet, device, authority and both nonces.
pub struct ConsolidationFeePolicyRead(ReservationReadRequest);

/// A server-side read whose wallet and device signatures have been verified.
pub struct VerifiedConsolidationFeePolicyRead(ConsolidationFeePolicyRead);

impl ConsolidationFeePolicyRead {
    pub fn new(
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
    ) -> Result<Self, &'static str> {
        Ok(Self(ReservationReadRequest::new(signer, challenge)?))
    }

    pub fn principal(&self) -> ConsolidationPrincipal {
        self.0.principal
    }

    fn operation(&self) -> ConsolidationRequest {
        ConsolidationRequest::ReadFeePolicy {
            read_nonce: self.0.read_nonce,
        }
    }

    pub fn signed_request(&self, signer: &ConsolidationSigner) -> Result<Value, &'static str> {
        if signer.principal() != self.principal() {
            return Err("consolidation fee policy read belongs to another device");
        }
        let signature = signer.sign(self.0.challenge, self.operation())?;
        Ok(json!({
            "wallet": hex(&self.0.principal.wallet),
            "device": hex(&self.0.principal.device),
            "challenge": hex(&self.0.challenge.nonce),
            "read_nonce": hex(&self.0.read_nonce),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    pub fn decode_signed(
        bytes: &[u8],
        authority: ConsolidationAuthority,
        now: u64,
        lookup: impl FnOnce(ConsolidationPrincipal, Hash) -> Option<ConsolidationChallenge>,
    ) -> Result<VerifiedConsolidationFeePolicyRead, &'static str> {
        const INVALID: &str = "invalid consolidation fee policy read";
        if bytes.len() > MAX_CONSOLIDATION_FEE_POLICY_REQUEST_BYTES {
            return Err(INVALID);
        }
        let body: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let fields = body
            .as_object()
            .filter(|fields| fields.len() == 5)
            .ok_or(INVALID)?;
        let (principal, nonce, signatures) = decode_consolidation_auth(fields)?;
        let challenge = lookup(principal, nonce)
            .filter(|issued| issued.nonce == nonce)
            .ok_or("consolidation fee policy read challenge is unavailable")?;
        let read_nonce = decode_consolidation_hex(
            fields
                .get("read_nonce")
                .and_then(Value::as_str)
                .ok_or(INVALID)?,
        )?;
        let read = Self(ReservationReadRequest {
            challenge,
            principal,
            read_nonce,
        });
        verify_consolidation_request(
            authority,
            principal,
            challenge,
            read.operation(),
            &signatures,
            now,
        )?;
        Ok(VerifiedConsolidationFeePolicyRead(read))
    }

    /// Check the signed read before applying or displaying any device policy.
    /// Pass the newest durable value to reject stale or conflicting revisions.
    pub fn open_reply(
        &self,
        signer: &ConsolidationSigner,
        bytes: &[u8],
        now: u64,
        durable: Option<DeviceConsolidationPolicy>,
    ) -> Result<DeviceConsolidationPolicy, &'static str> {
        const INVALID: &str = "invalid consolidation fee policy reply";
        check_challenge(signer.authority(), self.0.challenge)?;
        if self.principal() != signer.principal()
            || now >= self.0.challenge.expires_at
            || bytes.len() > MAX_CONSOLIDATION_FEE_POLICY_REPLY_BYTES
        {
            return Err(INVALID);
        }
        let signed: FeePolicyReply = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let policy = decode_fee_policy(
            &signed.revision,
            &signed.mode,
            signed.limit_atoms.as_deref(),
        )?;
        verify_signature(
            signer.authority().identity,
            &self.transcript(policy)?,
            &decode_consolidation_hex(&signed.signature)?,
        )?;
        if durable.is_some_and(|seen| {
            policy.revision < seen.revision || (policy.revision == seen.revision && policy != seen)
        }) {
            return Err("consolidation fee policy revision regressed or conflicts");
        }
        Ok(policy)
    }

    fn transcript(&self, policy: DeviceConsolidationPolicy) -> Result<Hash, &'static str> {
        if policy.revision == 0 && policy != DeviceConsolidationPolicy::default() {
            return Err("invalid default consolidation fee policy");
        }
        check_request(self.operation())?;
        let mut hash =
            blake3::Hasher::new_derive_key("siworld SIP consolidation fee policy response v1");
        hash.update(&request_message(
            self.principal(),
            self.0.challenge,
            self.operation(),
        ))
        .update(&policy.revision.to_be_bytes());
        hash_fee_policy(&mut hash, policy.fee);
        Ok(*hash.finalize().as_bytes())
    }
}

impl VerifiedConsolidationFeePolicyRead {
    pub fn principal(&self) -> ConsolidationPrincipal {
        self.0.principal()
    }

    /// Load this device's row and recheck the issued challenge under the same
    /// transaction. Consume it before returning the signed response to the client.
    pub fn sign_reply(
        self,
        policy: Option<DeviceConsolidationPolicy>,
        issued: Option<ConsolidationChallenge>,
        key: &SigningKey,
        now: u64,
    ) -> Result<Value, &'static str> {
        let read = self.0;
        if issued != Some(read.0.challenge)
            || key.verifying_key().to_bytes() != read.0.challenge.authority.identity
            || now >= read.0.challenge.expires_at
        {
            return Err("consolidation fee policy signing scope or challenge expired");
        }
        let policy = policy.unwrap_or_default();
        let signature = key.sign(&read.transcript(policy)?).to_bytes();
        let (mode, limit_atoms) = encode_fee_policy(policy.fee);
        Ok(json!({
            "revision": policy.revision.to_string(),
            "mode": mode,
            "limit_atoms": limit_atoms,
            "signature": hex(&signature),
        }))
    }
}

pub(crate) fn decode_consolidation_auth(
    fields: &Map<String, Value>,
) -> Result<(ConsolidationPrincipal, Hash, ConsolidationSignatures), &'static str> {
    const INVALID: &str = "invalid consolidation request authentication";
    let field = |key: &str| fields.get(key).and_then(Value::as_str).ok_or(INVALID);
    let principal = ConsolidationPrincipal {
        wallet: decode_consolidation_hex(field("wallet")?)?,
        device: decode_consolidation_hex(field("device")?)?,
    };
    let signatures = fields
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or(INVALID)?;
    let [wallet, device] = signatures.as_slice() else {
        return Err(INVALID);
    };
    Ok((
        principal,
        decode_consolidation_hex(field("challenge")?)?,
        ConsolidationSignatures {
            wallet: decode_consolidation_hex(wallet.as_str().ok_or(INVALID)?)?,
            device: decode_consolidation_hex(device.as_str().ok_or(INVALID)?)?,
        },
    ))
}

pub(crate) fn decode_consolidation_hex<const N: usize>(
    text: &str,
) -> Result<[u8; N], &'static str> {
    let mut output = [0; N];
    decode_consolidation_hex_into(text, &mut output)?;
    Ok(output)
}

pub(crate) fn decode_consolidation_hex_into(
    text: &str,
    output: &mut [u8],
) -> Result<(), &'static str> {
    const INVALID: &str = "invalid consolidation request hexadecimal field";
    fn digit(byte: u8) -> Result<u8, &'static str> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(INVALID),
        }
    }
    if output.len().checked_mul(2) != Some(text.len()) {
        return Err(INVALID);
    }
    for (byte, pair) in output.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Ok(())
}

/// Wallet ownership and device possession use separate keys. Neither key is
/// used for wallet payments. Keep the device seed in the device's private store.
pub struct ConsolidationSigner {
    authority: ConsolidationAuthority,
    wallet: SigningKey,
    device: SigningKey,
    reservation_key: Zeroizing<[u8; 32]>,
}

impl ConsolidationSigner {
    pub(crate) fn authority(&self) -> ConsolidationAuthority {
        self.authority
    }

    /// The public network and genesis digests bound to this signer.
    pub fn chain_binding(&self) -> (Hash, Hash) {
        (self.authority.network, self.authority.genesis)
    }

    /// Use the wallet-wide seed so every account of the wallet shares one
    /// lease, one reservation revision and the same in-flight limit.
    pub fn new(
        wallet_seed: &[u8; 32],
        device_seed: &[u8; 32],
        authority: ConsolidationAuthority,
    ) -> Self {
        let mut wallet_material = Zeroizing::new(blake3::Hasher::new_derive_key(
            "siworld SIP consolidation wallet authorization v1",
        ));
        wallet_material.update(wallet_seed);
        bind_authority(&mut wallet_material, authority);
        let wallet = derive_signer(&wallet_material);

        let mut reservation_material = Zeroizing::new(blake3::Hasher::new_derive_key(
            "siworld SIP consolidation reservation encryption v1",
        ));
        reservation_material
            .update(wallet_seed)
            .update(wallet.verifying_key().as_bytes());
        bind_authority(&mut reservation_material, authority);
        let mut reservation_key = Zeroizing::new([0; 32]);
        reservation_material
            .finalize_xof()
            .fill(reservation_key.as_mut());

        let mut device_material = Zeroizing::new(blake3::Hasher::new_derive_key(
            "siworld SIP consolidation device authorization v1",
        ));
        device_material
            .update(device_seed)
            .update(wallet.verifying_key().as_bytes());
        bind_authority(&mut device_material, authority);
        let device = derive_signer(&device_material);
        Self {
            authority,
            wallet,
            device,
            reservation_key,
        }
    }

    pub fn principal(&self) -> ConsolidationPrincipal {
        ConsolidationPrincipal {
            wallet: self.wallet.verifying_key().to_bytes(),
            device: self.device.verifying_key().to_bytes(),
        }
    }

    /// The caller supplies its operation and should obtain the challenge from
    /// the pinned authority over the authenticated transport.
    pub fn sign(
        &self,
        challenge: ConsolidationChallenge,
        request: ConsolidationRequest,
    ) -> Result<ConsolidationSignatures, &'static str> {
        check_challenge(self.authority, challenge)?;
        check_request(request)?;
        let message = request_message(self.principal(), challenge, request);
        Ok(ConsolidationSignatures {
            wallet: self.wallet.sign(&message).to_bytes(),
            device: self.device.sign(&message).to_bytes(),
        })
    }

    /// Encode a device fee-policy update for the pinned wallet authority.
    pub fn sign_fee_policy_change(
        &self,
        challenge: ConsolidationChallenge,
        revision: u64,
        policy: ConsolidationFeePolicy,
    ) -> Result<Value, &'static str> {
        let signature = self.sign(
            challenge,
            ConsolidationRequest::SetFeePolicy { revision, policy },
        )?;
        let principal = self.principal();
        let (mode, limit_atoms) = encode_fee_policy(policy);
        Ok(json!({
            "wallet": hex(&principal.wallet),
            "device": hex(&principal.device),
            "challenge": hex(&challenge.nonce),
            "revision": revision.to_string(),
            "mode": mode,
            "limit_atoms": limit_atoms,
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    /// Encrypt the reservation snapshot for its committed revision. When a
    /// request compares against revision r, seal its replacement for r + 1.
    /// All devices of one wallet can open the snapshot after acquiring it.
    pub fn seal_reservations(
        &self,
        revision: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if payload.len() > MAX_RESERVATION_PAYLOAD_BYTES {
            return Err("consolidation reservation payload exceeds its storage bound");
        }
        let mut nonce = [0; RESERVATION_NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| "secure randomness unavailable")?;
        let mut ciphertext = Zeroizing::new(payload.to_vec());
        let tag = self
            .reservation_cipher()
            .encrypt_inout_detached(
                (&nonce).into(),
                &self.reservation_aad(revision),
                ciphertext.as_mut_slice().into(),
            )
            .map_err(|_| "consolidation reservation encryption failed")?;
        let mut envelope =
            Vec::with_capacity(RESERVATION_HEADER_BYTES + payload.len() + RESERVATION_TAG_BYTES);
        envelope.extend_from_slice(RESERVATION_MAGIC);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        envelope.extend_from_slice(&tag);
        Ok(envelope)
    }

    /// The revision must come from the authenticated coordination state and
    /// be checked against the caller's durable revision before use.
    pub fn open_reservations(
        &self,
        revision: u64,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if !(RESERVATION_HEADER_BYTES + RESERVATION_TAG_BYTES..=MAX_RESERVATION_ENVELOPE_BYTES)
            .contains(&envelope.len())
            || !envelope.starts_with(RESERVATION_MAGIC)
        {
            return Err("invalid consolidation reservation envelope");
        }
        let tag_start = envelope.len() - RESERVATION_TAG_BYTES;
        let nonce =
            <&XNonce>::try_from(&envelope[RESERVATION_MAGIC.len()..RESERVATION_HEADER_BYTES])
                .map_err(|_| "invalid consolidation reservation nonce")?;
        let tag = <&Tag>::try_from(&envelope[tag_start..])
            .map_err(|_| "invalid consolidation reservation tag")?;
        let mut payload = Zeroizing::new(envelope[RESERVATION_HEADER_BYTES..tag_start].to_vec());
        self.reservation_cipher()
            .decrypt_inout_detached(
                nonce,
                &self.reservation_aad(revision),
                payload.as_mut_slice().into(),
                tag,
            )
            .map_err(|_| "consolidation reservation authentication failed")?;
        Ok(payload)
    }

    fn reservation_cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(<&Key>::from(&*self.reservation_key))
    }

    fn reservation_aad(&self, revision: u64) -> Vec<u8> {
        [
            RESERVATION_MAGIC.as_slice(),
            &self.authority.network,
            &self.authority.genesis,
            &self.authority.identity,
            self.wallet.verifying_key().as_bytes(),
            &revision.to_be_bytes(),
        ]
        .concat()
    }
}

/// The digest signed by authorization requests and recomputed by the authority.
pub fn consolidation_reservation_digest(envelope: &[u8]) -> Hash {
    Sha256::digest(envelope).into()
}

/// Verify the signatures against the authority's own issued challenge and clock.
/// The caller must check that the nonce was issued to this principal and consume
/// it atomically with the authorized operation. Verification alone is replayable.
pub fn verify_consolidation_request(
    authority: ConsolidationAuthority,
    principal: ConsolidationPrincipal,
    challenge: ConsolidationChallenge,
    request: ConsolidationRequest,
    signatures: &ConsolidationSignatures,
    now: u64,
) -> Result<(), &'static str> {
    check_challenge(authority, challenge)?;
    check_request(request)?;
    if now >= challenge.expires_at {
        return Err("expired consolidation challenge");
    }
    if principal.wallet == principal.device {
        return Err("consolidation device and wallet keys must differ");
    }
    let message = request_message(principal, challenge, request);
    verify_signature(principal.wallet, &message, &signatures.wallet)?;
    verify_signature(principal.device, &message, &signatures.device)
}

fn bind_authority(hasher: &mut blake3::Hasher, authority: ConsolidationAuthority) {
    hasher
        .update(&authority.network)
        .update(&authority.genesis)
        .update(&authority.identity);
}

fn derive_signer(material: &blake3::Hasher) -> SigningKey {
    let mut signing_seed = Zeroizing::new([0u8; 32]);
    material.finalize_xof().fill(signing_seed.as_mut());
    SigningKey::from_bytes(&signing_seed)
}

pub(crate) fn check_challenge(
    authority: ConsolidationAuthority,
    challenge: ConsolidationChallenge,
) -> Result<(), &'static str> {
    if challenge.authority != authority || challenge.nonce == [0; 32] {
        return Err("invalid consolidation challenge scope");
    }
    Ok(())
}

fn check_request(request: ConsolidationRequest) -> Result<(), &'static str> {
    match request {
        ConsolidationRequest::ReadCurrent { read_nonce }
        | ConsolidationRequest::ReadCurrentWithForeground { read_nonce }
        | ConsolidationRequest::ReadFeePolicy { read_nonce }
        | ConsolidationRequest::ReadLease { read_nonce }
            if read_nonce == [0; 32] =>
        {
            return Err("missing consolidation read nonce");
        }
        ConsolidationRequest::ReleaseSettledReservation {
            revision,
            operation,
            packet_digest,
            reservation_digest,
        } if !(1..u64::MAX).contains(&revision)
            || operation == [0; 32]
            || packet_digest == [0; 32]
            || reservation_digest == [0; 32] =>
        {
            return Err("invalid consolidation release mutation");
        }
        ConsolidationRequest::ReleaseForeground(release) if !release.valid() => {
            return Err("invalid foreground release mutation");
        }
        ConsolidationRequest::ReadForegroundRelease {
            release,
            read_nonce,
        } if !release.valid() || read_nonce == [0; 32] => {
            return Err("invalid foreground release receipt request");
        }
        ConsolidationRequest::ReadConsolidationRelease {
            operation,
            packet_digest,
            read_nonce,
        } if operation == [0; 32] || packet_digest == [0; 32] || read_nonce == [0; 32] => {
            return Err("invalid consolidation release receipt request");
        }
        ConsolidationRequest::SetFeePolicy {
            revision: u64::MAX, ..
        } => {
            return Err("consolidation fee policy revision is exhausted");
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn request_message(
    principal: ConsolidationPrincipal,
    challenge: ConsolidationChallenge,
    request: ConsolidationRequest,
) -> Hash {
    let mut hasher = blake3::Hasher::new_derive_key("siworld SIP consolidation request v1");
    bind_authority(&mut hasher, challenge.authority);
    hasher
        .update(&principal.wallet)
        .update(&principal.device)
        .update(&challenge.nonce)
        .update(&challenge.expires_at.to_be_bytes());
    match request {
        ConsolidationRequest::Acquire => hasher.update(&[0]),
        ConsolidationRequest::Renew { generation } => {
            hasher.update(&[1]).update(&generation.to_be_bytes())
        }
        ConsolidationRequest::Release { generation } => {
            hasher.update(&[2]).update(&generation.to_be_bytes())
        }
        ConsolidationRequest::Admit {
            generation,
            revision,
            operation,
            packet_digest,
            reservation_digest,
        } => hasher
            .update(&[3])
            .update(&generation.to_be_bytes())
            .update(&revision.to_be_bytes())
            .update(&operation)
            .update(&packet_digest)
            .update(&reservation_digest),
        ConsolidationRequest::UpdateForeground {
            revision,
            operation,
            reservation_digest,
        } => hasher
            .update(&[4])
            .update(&revision.to_be_bytes())
            .update(&operation)
            .update(&reservation_digest),
        ConsolidationRequest::Read => hasher.update(&[5]),
        ConsolidationRequest::Initialize { reservation_digest } => {
            hasher.update(&[6]).update(&reservation_digest)
        }
        ConsolidationRequest::ReleaseSettledReservation {
            revision,
            operation,
            packet_digest,
            reservation_digest,
        } => hasher
            .update(&[7])
            .update(&revision.to_be_bytes())
            .update(&operation)
            .update(&packet_digest)
            .update(&reservation_digest),
        ConsolidationRequest::SetFeePolicy { revision, policy } => {
            hash_fee_policy(hasher.update(&[8]).update(&revision.to_be_bytes()), policy)
        }
        ConsolidationRequest::ReadCurrent { read_nonce } => hasher.update(&[9]).update(&read_nonce),
        ConsolidationRequest::ReleaseForeground(release) => release.hash_into(hasher.update(&[10])),
        ConsolidationRequest::ReadForegroundRelease {
            release,
            read_nonce,
        } => release.hash_into(hasher.update(&[11])).update(&read_nonce),
        ConsolidationRequest::ReadCurrentWithForeground { read_nonce } => {
            hasher.update(&[12]).update(&read_nonce)
        }
        ConsolidationRequest::ReadLease { read_nonce } => hasher.update(&[13]).update(&read_nonce),
        ConsolidationRequest::ReadConsolidationRelease {
            operation,
            packet_digest,
            read_nonce,
        } => hasher
            .update(&[14])
            .update(&operation)
            .update(&packet_digest)
            .update(&read_nonce),
        ConsolidationRequest::ReadFeePolicy { read_nonce } => {
            hasher.update(&[15]).update(&read_nonce)
        }
    };
    *hasher.finalize().as_bytes()
}

fn hash_fee_policy(
    hash: &mut blake3::Hasher,
    policy: ConsolidationFeePolicy,
) -> &mut blake3::Hasher {
    match policy {
        ConsolidationFeePolicy::Disabled => hash.update(&[0]),
        ConsolidationFeePolicy::Capped(atoms) => hash.update(&[1]).update(&atoms.to_be_bytes()),
        ConsolidationFeePolicy::Uncapped => hash.update(&[2]),
    }
}

pub(crate) fn verify_signature(
    key: Hash,
    message: &Hash,
    signature: &[u8; 64],
) -> Result<(), &'static str> {
    let key =
        VerifyingKey::from_bytes(&key).map_err(|_| "invalid consolidation authorization key")?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| "invalid consolidation authorization signature")
}
