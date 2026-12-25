//! Authenticate the active consolidation device before scheduling wallet work.

use crate::{
    consolidation_auth::{
        ConsolidationChallenge, ConsolidationRequest, ConsolidationSignatures, ConsolidationSigner,
        check_challenge, request_message, verify_consolidation_request, verify_signature,
    },
    consolidation_budget::{
        ConsolidationUsage, CoordinatedConsolidationFee, MAX_CONSOLIDATIONS_IN_FLIGHT,
    },
    consolidation_reservations::{
        ReservationKind, ReservationReadRequest, ReservationSnapshot, ReservationVersion,
    },
    local::hex,
    wire::Hash,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{fmt::Display, str::FromStr};

pub const MAX_CONSOLIDATION_LEASE_REPLY_BYTES: usize = 1536;

/// The result of reading the holder, active queue and reservation in the same
/// authority transaction. An expired or released lease has no active holder.
#[derive(Clone, Copy)]
pub struct ConsolidationLeaseView {
    pub reservation: ReservationVersion,
    pub active: Option<ActiveConsolidationLease>,
    pub usage: ConsolidationUsage,
}

#[derive(Clone, Copy)]
pub struct ActiveConsolidationLease {
    pub device: Hash,
    pub generation: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy)]
pub enum ConsolidationLeaseChange {
    Acquire,
    Renew,
    Release,
}

pub struct ConsolidationLeaseRead(ReservationReadRequest);

impl ConsolidationLeaseRead {
    pub fn new(
        signer: &ConsolidationSigner,
        challenge: ConsolidationChallenge,
    ) -> Result<Self, &'static str> {
        Ok(Self(ReservationReadRequest::new(signer, challenge)?))
    }

    /// Reconstruct the client transcript using the stored challenge and
    /// principal. The authority consumes the challenge in its read transaction.
    pub fn from_request(request: ReservationReadRequest) -> Self {
        Self(request)
    }

    pub fn request(&self) -> ReservationReadRequest {
        self.0
    }

    pub fn operation(&self) -> ConsolidationRequest {
        ConsolidationRequest::ReadLease {
            read_nonce: self.0.read_nonce,
        }
    }

    /// Encode this challenge's signed HTTP request for either wallet client.
    pub fn signed_request(&self, signer: &ConsolidationSigner) -> Result<Value, &'static str> {
        let request = self.request();
        if request.principal != signer.principal() {
            return Err("consolidation lease read belongs to another device");
        }
        let signature = signer.sign(request.challenge, self.operation())?;
        Ok(json!({
            "wallet": hex(&request.principal.wallet),
            "device": hex(&request.principal.device),
            "challenge": hex(&request.challenge.nonce),
            "read_nonce": hex(&request.read_nonce),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    /// Verify the bounded HTTP reply with the wallet's pinned authority.
    /// Decimal strings carry counters exactly through browser JSON.
    pub fn open_reply(
        &self,
        signer: &ConsolidationSigner,
        reply: &Value,
        now: u64,
    ) -> Result<AuthenticatedConsolidationLease, &'static str> {
        let reply = object(reply, 5)?;
        let active = match reply.get("active") {
            Some(Value::Null) => None,
            Some(value) => {
                let lease = object(value, 3)?;
                Some(ActiveConsolidationLease {
                    device: digest(lease.get("device"))?,
                    generation: number(lease.get("generation"))?,
                    expires_at: number(lease.get("expires_at"))?,
                })
            }
            None => return Err("missing consolidation lease holder"),
        };
        let usage = object(
            reply
                .get("usage")
                .ok_or("missing consolidation lease usage")?,
            4,
        )?;
        let view = ConsolidationLeaseView {
            reservation: ReservationVersion {
                revision: number(reply.get("revision"))?,
                digest: digest(reply.get("digest"))?,
            },
            active,
            usage: ConsolidationUsage {
                in_flight: number::<u32>(usage.get("in_flight"))? as usize,
                reserved_atoms: number(usage.get("reserved_atoms"))?,
                window_spent_atoms: number(usage.get("window_spent_atoms"))?,
                total_spent_atoms: number(usage.get("total_spent_atoms"))?,
            },
        };
        view.open(self, signer, &digest(reply.get("signature"))?, now)
    }
}

fn object(value: &Value, fields: usize) -> Result<&serde_json::Map<String, Value>, &'static str> {
    value
        .as_object()
        .filter(|object| object.len() == fields)
        .ok_or("invalid consolidation lease response shape")
}

fn number<T: Display + FromStr>(value: Option<&Value>) -> Result<T, &'static str> {
    let value = value
        .and_then(Value::as_str)
        .ok_or("missing consolidation lease counter")?;
    if value.len() > 39 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid consolidation lease counter");
    }
    let parsed: T = value
        .parse()
        .map_err(|_| "invalid consolidation lease counter")?;
    if parsed.to_string() != value {
        return Err("noncanonical consolidation lease counter");
    }
    Ok(parsed)
}

fn digest<const N: usize>(value: Option<&Value>) -> Result<[u8; N], &'static str> {
    let text = value
        .and_then(Value::as_str)
        .ok_or("missing consolidation lease bytes")?;
    if text.len() != 2 * N
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid consolidation lease bytes");
    }
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid consolidation lease bytes")?;
    }
    Ok(out)
}

pub struct AuthenticatedConsolidationLease {
    view: ConsolidationLeaseView,
    request: ReservationReadRequest,
}

impl ConsolidationLeaseView {
    /// Encode a signed view with exact decimal counters for both clients.
    pub fn wire_reply(&self, signature: &[u8; 64]) -> Value {
        let active = self.active.map(|lease| {
            json!({
                "device": hex(&lease.device),
                "generation": lease.generation.to_string(),
                "expires_at": lease.expires_at.to_string(),
            })
        });
        json!({
            "revision": self.reservation.revision.to_string(),
            "digest": hex(&self.reservation.digest),
            "active": active,
            "usage": {
                "in_flight": self.usage.in_flight.to_string(),
                "reserved_atoms": self.usage.reserved_atoms.to_string(),
                "window_spent_atoms": self.usage.window_spent_atoms.to_string(),
                "total_spent_atoms": self.usage.total_spent_atoms.to_string(),
            },
            "signature": hex(signature),
        })
    }

    /// Fold persisted rows for the requesting device. Read these rows, the
    /// lease and reservation version in the same authority transaction.
    pub fn from_journal(
        read: &ConsolidationLeaseRead,
        reservation: ReservationVersion,
        active: Option<ActiveConsolidationLease>,
        now: u64,
        entries: impl IntoIterator<Item = CoordinatedConsolidationFee>,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            reservation,
            active: active.filter(|lease| now < lease.expires_at),
            usage: ConsolidationUsage::from_coordinated_journal(
                now,
                read.request().principal.device,
                entries,
            )?,
        })
    }

    pub fn sign(
        self,
        read: &ConsolidationLeaseRead,
        client: &ConsolidationSignatures,
        key: &SigningKey,
        now: u64,
    ) -> Result<[u8; 64], &'static str> {
        let request = read.request();
        let authority = request.challenge.authority;
        if key.verifying_key().to_bytes() != authority.identity {
            return Err("wrong consolidation lease signing key");
        }
        verify_consolidation_request(
            authority,
            request.principal,
            request.challenge,
            read.operation(),
            client,
            now,
        )?;
        Ok(key.sign(&self.transcript(read)?).to_bytes())
    }

    pub fn open(
        self,
        read: &ConsolidationLeaseRead,
        signer: &ConsolidationSigner,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<AuthenticatedConsolidationLease, &'static str> {
        let request = read.request();
        let authority = signer.authority();
        check_challenge(authority, request.challenge)?;
        if request.principal != signer.principal()
            || request.read_nonce == [0; 32]
            || now >= request.challenge.expires_at
        {
            return Err("stale or unrelated consolidation lease response");
        }
        verify_signature(authority.identity, &self.transcript(read)?, signature)?;
        Ok(AuthenticatedConsolidationLease {
            view: self,
            request,
        })
    }

    fn transcript(self, read: &ConsolidationLeaseRead) -> Result<Hash, &'static str> {
        let in_flight = u32::try_from(self.usage.in_flight)
            .map_err(|_| "consolidation in-flight count exceeds the wire range")?;
        if self.reservation.revision == 0
            || self.reservation.digest == [0; 32]
            || self.usage.window_spent_atoms > self.usage.total_spent_atoms
            || (in_flight == 0 && self.usage.reserved_atoms != 0)
            || self.active.is_some_and(|lease| {
                lease.device == [0; 32] || lease.generation == 0 || lease.expires_at == 0
            })
        {
            return Err("invalid consolidation lease state");
        }
        let request = read.request();
        let mut hash =
            blake3::Hasher::new_derive_key("siworld SIP consolidation lease and usage response v1");
        hash.update(&request_message(
            request.principal,
            request.challenge,
            read.operation(),
        ))
        .update(&self.reservation.revision.to_be_bytes())
        .update(&self.reservation.digest)
        .update(&in_flight.to_be_bytes())
        .update(&self.usage.reserved_atoms.to_be_bytes())
        .update(&self.usage.window_spent_atoms.to_be_bytes())
        .update(&self.usage.total_spent_atoms.to_be_bytes());
        match self.active {
            Some(lease) => {
                hash.update(&[1])
                    .update(&lease.device)
                    .update(&lease.generation.to_be_bytes())
                    .update(&lease.expires_at.to_be_bytes());
            }
            None => {
                hash.update(&[0]);
            }
        }
        Ok(*hash.finalize().as_bytes())
    }
}

impl AuthenticatedConsolidationLease {
    pub(crate) fn challenge_nonce(&self) -> Hash {
        self.request.challenge.nonce
    }

    /// Display the active coordination device while this read is current.
    pub fn active_device(&self, now: u64) -> Option<Hash> {
        self.active(now).map(|lease| lease.device)
    }

    /// A status observation expires with its signed read or reported holder.
    pub fn status_valid_until(&self) -> u64 {
        let challenge_expiry = self.request.challenge.expires_at;
        self.view.active.map_or(challenge_expiry, |lease| {
            challenge_expiry.min(lease.expires_at)
        })
    }

    /// Current wallet slots and this device's fee usage, including while
    /// another device is active or the wallet has no active lease.
    pub fn current_usage(&self, now: u64) -> Option<ConsolidationUsage> {
        (now < self.request.challenge.expires_at).then_some(self.view.usage)
    }

    pub fn verify_reservations(
        &self,
        signer: &ConsolidationSigner,
        snapshot: &ReservationSnapshot,
        now: u64,
    ) -> Result<(), &'static str> {
        if now >= self.request.challenge.expires_at
            || self.request.principal != signer.principal()
            || self.request.challenge.authority != signer.authority()
            || snapshot.coordinated_version(signer)? != self.view.reservation
        {
            return Err("consolidation lease and reservations differ");
        }
        Ok(())
    }

    /// Sign a lease change after a strict reservation read. A lease change
    /// response never authorizes proof generation. Read both states again.
    pub fn sign_change(
        &self,
        change: ConsolidationLeaseChange,
        signer: &ConsolidationSigner,
        snapshot: &ReservationSnapshot,
        challenge: ConsolidationChallenge,
        now: u64,
    ) -> Result<Value, &'static str> {
        self.verify_reservations(signer, snapshot, now)?;
        check_challenge(signer.authority(), challenge)?;
        if now >= challenge.expires_at || challenge.nonce == self.challenge_nonce() {
            return Err("consolidation lease change requires a fresh challenge");
        }
        let principal = signer.principal();
        let (operation, action, generation) = match change {
            ConsolidationLeaseChange::Acquire => {
                if self.view.active.is_some() {
                    return Err("consolidation authority has not confirmed an inactive lease");
                }
                if self.view.usage.in_flight != 0
                    || snapshot
                        .entries()
                        .iter()
                        .any(|entry| entry.kind == ReservationKind::Consolidation)
                {
                    return Err("consolidation handoff requires canonical reconciliation");
                }
                (ConsolidationRequest::Acquire, "acquire", None)
            }
            ConsolidationLeaseChange::Renew | ConsolidationLeaseChange::Release => {
                let lease = self.active(now).ok_or("no current consolidation lease")?;
                if lease.device != principal.device {
                    return Err("consolidation lease belongs to another device");
                }
                let generation = lease.generation;
                match change {
                    ConsolidationLeaseChange::Renew => (
                        ConsolidationRequest::Renew { generation },
                        "renew",
                        Some(generation),
                    ),
                    _ => (
                        ConsolidationRequest::Release { generation },
                        "release",
                        Some(generation),
                    ),
                }
            }
        };
        let signature = signer.sign(challenge, operation)?;
        Ok(json!({
            "wallet": hex(&principal.wallet),
            "device": hex(&principal.device),
            "challenge": hex(&challenge.nonce),
            "action": action,
            "generation": generation.map(|value| value.to_string()),
            "signatures": [hex(&signature.wallet), hex(&signature.device)],
        }))
    }

    /// Permit a new proof only with this device's current lease and a matching
    /// authenticated reservation. Admission must still recheck both atomically.
    pub fn proof_allowance(
        &self,
        signer: &ConsolidationSigner,
        snapshot: &ReservationSnapshot,
        now: u64,
    ) -> Result<(u64, ConsolidationUsage), &'static str> {
        let lease = self.active(now).ok_or("no current consolidation lease")?;
        if lease.device != self.request.principal.device {
            return Err("consolidation lease belongs to another device");
        }
        self.verify_reservations(signer, snapshot, now)?;
        if self.view.usage.in_flight >= MAX_CONSOLIDATIONS_IN_FLIGHT {
            return Err("consolidation has no available submission slot");
        }
        Ok((lease.generation, self.view.usage))
    }

    fn active(&self, now: u64) -> Option<ActiveConsolidationLease> {
        self.view
            .active
            .filter(|lease| now < lease.expires_at && now < self.request.challenge.expires_at)
    }
}
