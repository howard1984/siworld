//! Canonical directory v3 envelopes independent of HTTP, storage, and consensus.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use siworld_recipient_directory::{Chain, FULL_LEN, encode_short, parse_short};
use std::collections::{BTreeMap, BTreeSet};

pub type Id = [u8; 32];

const FORMAL_NETWORK: Id =
    *b"\xd3\x8a\x66\x5e\x47\x51\xc7\xcb\x61\x53\xad\x56\xdf\x86\x42\x63\x03\x12\x15\x24\xed\xca\x51\x58\xb8\xd6\x0b\x4f\xc5\x3b\x63\x8f";
const FORMAL_GENESIS: Id =
    *b"\x38\xa0\xaf\x36\x23\x07\x54\xd4\xb5\x80\x2e\x17\x43\xda\x29\xe4\xfe\x8c\xdd\xec\x4d\xc2\x52\xc0\xc4\xcb\x23\x07\xd7\x4c\x80\x68";
const FORMAL_ANCHOR: Id =
    *b"\x63\x95\x2e\x3c\x39\x07\x06\x17\xb0\x6f\x72\xd2\x34\x3a\xf3\x6d\xa6\xe2\x64\xcf\xa0\x09\x72\x7c\x60\x55\x08\xbb\x7c\x96\xae\xab";

const REGISTRATION: &[u8; 8] = b"SWDREG03";
const RECORD: &[u8; 8] = b"SWDREC03";
const PAGE: &[u8; 8] = b"SWDPAG03";
const EVIDENCE: &[u8; 8] = b"SWDEQV03";

const RECORD_DOMAIN: &[u8] = b"siworld directory record v3\0";
const PAGE_DOMAIN: &[u8] = b"siworld directory page v3\0";

const REGISTRATION_HEADER_BYTES: usize = 120 + FULL_LEN;
const RECORD_HEADER_BYTES: usize = 124;
const PAGE_HEADER_BYTES: usize = 226;
const SIGNATURE_BYTES: usize = 64;
pub const POW_DIFFICULTY_BITS: u32 = 23;
pub const MAX_WORK_TRIALS: u32 = 65_536;
pub const MAX_REGISTRATION_BYTES: usize = REGISTRATION_HEADER_BYTES;
pub const MAX_RECORD_BYTES: usize = RECORD_HEADER_BYTES + MAX_REGISTRATION_BYTES + SIGNATURE_BYTES;
pub const MAX_PAGE_BYTES: usize = 524_288;
pub const MAX_EVIDENCE_BYTES: usize = 16 + 2 * MAX_RECORD_BYTES;
pub const MAX_PAGE_RECORDS: usize = 128;
/// The longest list that readers accept. The service that signs new records
/// keeps its own, lower limit until enough readers accept more.
pub const CAPACITY: u64 = 100_000;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    WrongChain,
    Anchor,
    TimeWindow,
    Fingerprint,
    ServerSignature,
    InvalidWorkProof,
    Sequence,
    DuplicateFingerprint(Id),
    Equivocation(Vec<u8>),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Encoding => "DIRECTORY_INVALID_ENCODING",
            Self::WrongChain => "DIRECTORY_WRONG_CHAIN",
            Self::Anchor => "DIRECTORY_UNTRUSTED_ANCHOR",
            Self::TimeWindow => "DIRECTORY_REGISTRATION_EXPIRED",
            Self::Fingerprint => "DIRECTORY_FINGERPRINT_MISMATCH",
            Self::ServerSignature => "DIRECTORY_INVALID_SERVER_SIGNATURE",
            Self::InvalidWorkProof => "DIRECTORY_INVALID_WORK_PROOF",
            Self::Sequence => "DIRECTORY_SEQUENCE_MISMATCH",
            Self::DuplicateFingerprint(_) => "DIRECTORY_DUPLICATE_FINGERPRINT",
            Self::Equivocation(_) => "DIRECTORY_EQUIVOCATION",
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (value, remaining) = self.0.split_at_checked(count).ok_or(Error::Encoding)?;
        self.0 = remaining;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn magic(&mut self, expected: &[u8; 8]) -> Result<(), Error> {
        if self.take(8)? != expected {
            return Err(Error::Encoding);
        }
        Ok(())
    }

    fn blob(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let count = self.u32()? as usize;
        if count == 0 || count > maximum {
            return Err(Error::Encoding);
        }
        self.take(count)
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn signed_message(domain: &[u8], body: &[u8]) -> Vec<u8> {
    [domain, body].concat()
}

fn matches_time(created: u64, accepted: u64) -> bool {
    created.saturating_sub(accepted) <= 60 && accepted.saturating_sub(created) <= 600
}

/// A parsed request. This type establishes format only.
#[derive(Clone, Copy, Debug)]
pub struct Registration<'a> {
    network: Id,
    genesis: Id,
    created: u64,
    full_address: &'a str,
    work_nonce: u64,
    bytes: &'a [u8],
}

impl<'a> Registration<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() != REGISTRATION_HEADER_BYTES {
            return Err(Error::Encoding);
        }
        let mut cursor = Cursor(bytes);
        cursor.magic(REGISTRATION)?;
        let network = cursor.array()?;
        let genesis = cursor.array()?;
        let created = cursor.u64()?;
        let nonce: Id = cursor.array()?;
        if nonce == [0; 32] {
            return Err(Error::Encoding);
        }
        let full_address =
            std::str::from_utf8(cursor.take(FULL_LEN)?).map_err(|_| Error::Encoding)?;
        if !full_address.starts_with("sivf1")
            || !full_address
                .as_bytes()
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(Error::Encoding);
        }
        let work_nonce = cursor.u64()?;
        cursor.finish()?;
        Ok(Self {
            network,
            genesis,
            created,
            full_address,
            work_nonce,
            bytes,
        })
    }

    pub fn full_address(&self) -> &'a str {
        self.full_address
    }

    pub fn work_nonce(&self) -> u64 {
        self.work_nonce
    }

    pub fn new_bytes(
        chain: Chain,
        full_address: &str,
        created: u64,
        nonce: Id,
    ) -> Result<Vec<u8>, Error> {
        chain
            .fingerprint_full(full_address)
            .map_err(|_| Error::Fingerprint)?;
        if nonce == [0; 32] {
            return Err(Error::Encoding);
        }
        let mut bytes = Vec::with_capacity(MAX_REGISTRATION_BYTES);
        bytes.extend_from_slice(REGISTRATION);
        bytes.extend_from_slice(&chain.network());
        bytes.extend_from_slice(&chain.genesis());
        bytes.extend_from_slice(&created.to_le_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(full_address.as_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        Ok(bytes)
    }

    pub fn find_work(&self, first: u64, trials: u32) -> Option<u64> {
        if trials > MAX_WORK_TRIALS {
            return None;
        }
        let mut prefix = Sha256::new();
        prefix.update(&self.bytes[..MAX_REGISTRATION_BYTES - 8]);
        for offset in 0..u64::from(trials) {
            let nonce = first.checked_add(offset)?;
            let mut state = prefix.clone();
            state.update(nonce.to_le_bytes());
            if has_leading_zero_bits(&state.finalize().into(), POW_DIFFICULTY_BITS) {
                return Some(nonce);
            }
        }
        None
    }

    pub fn work_digest(&self) -> [u8; 32] {
        Sha256::digest(self.bytes).into()
    }

    pub fn has_valid_work(&self) -> bool {
        has_leading_zero_bits(&self.work_digest(), POW_DIFFICULTY_BITS)
    }
}

/// A validated registration independent of the writer clock.
pub struct ValidatedRegistration<'a> {
    request: Registration<'a>,
    fingerprint: Id,
}

impl<'a> ValidatedRegistration<'a> {
    pub fn fingerprint(&self) -> Id {
        self.fingerprint
    }

    pub fn full_address(&self) -> &'a str {
        self.request.full_address()
    }
}

pub struct Verifier {
    chain: Chain,
    anchor: VerifyingKey,
    anchor_id: Id,
}

impl Verifier {
    pub fn new(chain: Chain, anchor: Id) -> Result<Self, Error> {
        let formal_network = chain.network() == FORMAL_NETWORK;
        let formal_genesis = chain.genesis() == FORMAL_GENESIS;
        if formal_network != formal_genesis {
            return Err(Error::WrongChain);
        }
        if formal_network && anchor != FORMAL_ANCHOR {
            return Err(Error::Anchor);
        }
        let key = VerifyingKey::from_bytes(&anchor).map_err(|_| Error::Anchor)?;
        if key.is_weak() {
            return Err(Error::Anchor);
        }
        Ok(Self {
            chain,
            anchor: key,
            anchor_id: digest(&anchor),
        })
    }

    fn check_chain(&self, network: Id, genesis: Id) -> Result<(), Error> {
        if network != self.chain.network() || genesis != self.chain.genesis() {
            return Err(Error::WrongChain);
        }
        Ok(())
    }

    fn check_anchor(&self, id: Id) -> Result<(), Error> {
        if id != self.anchor_id {
            return Err(Error::Anchor);
        }
        Ok(())
    }

    fn verify_signature(&self, bytes: &[u8], domain: &[u8]) -> Result<(), Error> {
        let (body, signature) = bytes.split_at(bytes.len() - SIGNATURE_BYTES);
        let signature = Signature::from_slice(signature).map_err(|_| Error::Encoding)?;
        self.anchor
            .verify_strict(&signed_message(domain, body), &signature)
            .map_err(|_| Error::ServerSignature)
    }

    fn fingerprint(&self, request: &Registration<'_>, accepted: u64) -> Result<Id, Error> {
        if !matches_time(request.created, accepted) {
            return Err(Error::TimeWindow);
        }
        self.chain
            .fingerprint_full(request.full_address)
            .map_err(|_| Error::Fingerprint)
    }

    /// Verify a new registration against the writer's current time.
    pub fn verify_registration(&self, request: &Registration<'_>, now: u64) -> Result<Id, Error> {
        self.check_chain(request.network, request.genesis)?;
        if !request.has_valid_work() {
            return Err(Error::InvalidWorkProof);
        }
        self.fingerprint(request, now)
    }

    /// Check the immutable fields once before a transaction looks for duplicates.
    pub fn validate_registration<'a>(
        &self,
        request: Registration<'a>,
    ) -> Result<ValidatedRegistration<'a>, Error> {
        let fingerprint = self.verify_registration(&request, request.created)?;
        Ok(ValidatedRegistration {
            request,
            fingerprint,
        })
    }

    pub fn verify_record<'a>(&self, bytes: &'a [u8]) -> Result<VerifiedRecord<'a>, Error> {
        if bytes.len() != MAX_RECORD_BYTES {
            return Err(Error::Encoding);
        }
        let mut cursor = Cursor(bytes);
        cursor.magic(RECORD)?;
        self.check_anchor(cursor.array()?)?;
        let sequence = cursor.u64()?;
        let accepted = cursor.u64()?;
        let previous = cursor.array()?;
        let fingerprint = cursor.array()?;
        if !(1..=CAPACITY).contains(&sequence) || (previous == [0; 32]) != (sequence == 1) {
            return Err(Error::Sequence);
        }
        let request = Registration::decode(cursor.blob(MAX_REGISTRATION_BYTES)?)?;
        cursor.take(SIGNATURE_BYTES)?;
        cursor.finish()?;
        self.verify_signature(bytes, RECORD_DOMAIN)?;
        if self.verify_registration(&request, accepted)? != fingerprint {
            return Err(Error::Fingerprint);
        }
        Ok(VerifiedRecord {
            bytes,
            sequence,
            previous,
            fingerprint,
            id: digest(bytes),
            request,
        })
    }

    /// Verify a signed lookup record and its exact canonical si1p spelling.
    pub fn verify_lookup<'a>(
        &self,
        short: &str,
        bytes: &'a [u8],
    ) -> Result<VerifiedRecord<'a>, Error> {
        let expected = canonical_short_fingerprint(short)?;
        let record = self.verify_record(bytes)?;
        if record.fingerprint() != expected {
            return Err(Error::Fingerprint);
        }
        Ok(record)
    }

    pub fn verify_page<'a>(&self, bytes: &'a [u8]) -> Result<VerifiedPage<'a>, Error> {
        self.verify_page_inner(bytes, None)
    }

    /// Verify a response to an exact range request. Check the signed envelope
    /// before reporting any authenticated conflicts from the response.
    pub fn verify_requested_page<'a>(
        &self,
        bytes: &'a [u8],
        head: Position,
        after: Position,
        limit: u16,
    ) -> Result<VerifiedPage<'a>, Error> {
        self.verify_page_inner(bytes, Some((head, after, usize::from(limit))))
    }

    fn verify_page_inner<'a>(
        &self,
        bytes: &'a [u8],
        expected: Option<(Position, Position, usize)>,
    ) -> Result<VerifiedPage<'a>, Error> {
        if !(PAGE_HEADER_BYTES + SIGNATURE_BYTES..=MAX_PAGE_BYTES).contains(&bytes.len()) {
            return Err(Error::Encoding);
        }
        let mut cursor = Cursor(bytes);
        cursor.magic(PAGE)?;
        let network = cursor.array()?;
        let genesis = cursor.array()?;
        self.check_chain(network, genesis)?;
        self.check_anchor(cursor.array()?)?;
        let head = Position::new(cursor.u64()?);
        let after = Position::new(cursor.u64()?);
        let through = Position::new(cursor.u64()?);
        let head = head.with_id(cursor.array()?)?;
        let after = after.with_id(cursor.array()?)?;
        let through = through.with_id(cursor.array()?)?;
        let count = usize::from(cursor.u16()?);
        if head.sequence > CAPACITY
            || through.sequence > head.sequence
            || through.sequence.checked_sub(after.sequence) != Some(count as u64)
            || count > MAX_PAGE_RECORDS
            || (count == 0 && (after != through || through != head))
            || (through.sequence == head.sequence && through != head)
        {
            return Err(Error::Sequence);
        }
        self.verify_signature(bytes, PAGE_DOMAIN)?;
        if expected.is_some_and(|(wanted_head, wanted_after, limit)| {
            head != wanted_head
                || after != wanted_after
                || !(1..=MAX_PAGE_RECORDS).contains(&limit)
                || count > limit
        }) {
            return Err(Error::Sequence);
        }
        let mut records = Vec::with_capacity(count);
        let mut sequences = BTreeMap::new();
        for index in 0..count {
            let record = self.verify_record(cursor.blob(MAX_RECORD_BYTES)?)?;
            if let Some(seen) = sequences.insert(record.sequence, index) {
                if let Some(proof) = equivocation(&records[seen], &record) {
                    return Err(Error::Equivocation(proof));
                }
                return Err(Error::Sequence);
            }
            records.push(record);
        }
        let mut previous = after.id;
        for (index, record) in records.iter().enumerate() {
            if record.sequence != after.sequence + 1 + index as u64 || record.previous != previous {
                return Err(Error::Sequence);
            }
            previous = record.id;
        }
        if previous != through.id {
            return Err(Error::Sequence);
        }
        cursor.take(SIGNATURE_BYTES)?;
        cursor.finish()?;
        let mut fingerprints = BTreeSet::new();
        for record in &records {
            if !fingerprints.insert(record.fingerprint) {
                return Err(Error::DuplicateFingerprint(record.fingerprint));
            }
        }
        Ok(VerifiedPage {
            head,
            after,
            through,
            records,
        })
    }

    pub fn sign_record(
        &self,
        key: &SigningKey,
        request: &Registration<'_>,
        accepted: u64,
        previous: Position,
    ) -> Result<Vec<u8>, Error> {
        let validated = self.validate_registration(*request)?;
        self.sign_validated_record(key, &validated, accepted, previous)
    }

    pub fn sign_validated_record(
        &self,
        key: &SigningKey,
        validated: &ValidatedRegistration<'_>,
        accepted: u64,
        previous: Position,
    ) -> Result<Vec<u8>, Error> {
        self.check_anchor(digest(&key.verifying_key().to_bytes()))?;
        let request = &validated.request;
        self.check_chain(request.network, request.genesis)?;
        if !matches_time(request.created, accepted) {
            return Err(Error::TimeWindow);
        }
        let sequence = previous.sequence.checked_add(1).ok_or(Error::Sequence)?;
        if sequence > CAPACITY || (previous.sequence == 0) != (previous.id == [0; 32]) {
            return Err(Error::Sequence);
        }
        let mut bytes = Vec::with_capacity(MAX_RECORD_BYTES);
        bytes.extend_from_slice(RECORD);
        bytes.extend_from_slice(&self.anchor_id);
        bytes.extend_from_slice(&sequence.to_le_bytes());
        bytes.extend_from_slice(&accepted.to_le_bytes());
        bytes.extend_from_slice(&previous.id);
        bytes.extend_from_slice(&validated.fingerprint);
        bytes.extend_from_slice(&(request.bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(request.bytes);
        append_signature(key, RECORD_DOMAIN, &mut bytes);
        Ok(bytes)
    }

    pub fn sign_page(
        &self,
        key: &SigningKey,
        head: Position,
        after: Position,
        records: &[Vec<u8>],
    ) -> Result<Vec<u8>, Error> {
        self.check_anchor(digest(&key.verifying_key().to_bytes()))?;
        if records.len() > MAX_PAGE_RECORDS || after.sequence > CAPACITY {
            return Err(Error::Sequence);
        }
        let through = Position {
            sequence: after.sequence + records.len() as u64,
            id: records.last().map_or(after.id, |record| digest(record)),
        };
        let mut bytes = Vec::with_capacity(PAGE_HEADER_BYTES + SIGNATURE_BYTES);
        bytes.extend_from_slice(PAGE);
        bytes.extend_from_slice(&self.chain.network());
        bytes.extend_from_slice(&self.chain.genesis());
        bytes.extend_from_slice(&self.anchor_id);
        for position in [head, after, through] {
            bytes.extend_from_slice(&position.sequence.to_le_bytes());
        }
        for position in [head, after, through] {
            bytes.extend_from_slice(&position.id);
        }
        bytes.extend_from_slice(&(records.len() as u16).to_le_bytes());
        for record in records {
            if record.len() != MAX_RECORD_BYTES {
                return Err(Error::Encoding);
            }
            bytes.extend_from_slice(&(record.len() as u32).to_le_bytes());
            bytes.extend_from_slice(record);
        }
        append_signature(key, PAGE_DOMAIN, &mut bytes);
        Ok(bytes)
    }

    pub fn verify_evidence<'a>(&self, bytes: &'a [u8]) -> Result<[VerifiedRecord<'a>; 2], Error> {
        if bytes.len() > MAX_EVIDENCE_BYTES {
            return Err(Error::Encoding);
        }
        let mut cursor = Cursor(bytes);
        cursor.magic(EVIDENCE)?;
        let first = self.verify_record(cursor.blob(MAX_RECORD_BYTES)?)?;
        let second = self.verify_record(cursor.blob(MAX_RECORD_BYTES)?)?;
        cursor.finish()?;
        if first.id >= second.id || !collides(&first, &second) {
            return Err(Error::Sequence);
        }
        Ok([first, second])
    }
}

pub fn canonical_short_fingerprint(short: &str) -> Result<Id, Error> {
    let id = parse_short(short).map_err(|_| Error::Fingerprint)?;
    if encode_short(&id) != short {
        return Err(Error::Fingerprint);
    }
    Ok(id)
}

pub fn record_id(bytes: &[u8]) -> Id {
    digest(bytes)
}

fn append_signature(key: &SigningKey, domain: &[u8], bytes: &mut Vec<u8>) {
    let signature = key.sign(&signed_message(domain, bytes)).to_bytes();
    bytes.extend_from_slice(&signature);
}

fn has_leading_zero_bits(bytes: &[u8; 32], bits: u32) -> bool {
    let full = (bits / 8) as usize;
    let rem = (bits % 8) as u8;
    bytes[..full].iter().all(|byte| *byte == 0) && (rem == 0 || bytes[full] >> (8 - rem) == 0)
}

#[derive(Debug)]
pub struct VerifiedRecord<'a> {
    bytes: &'a [u8],
    sequence: u64,
    previous: Id,
    fingerprint: Id,
    id: Id,
    request: Registration<'a>,
}

impl<'a> VerifiedRecord<'a> {
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn fingerprint(&self) -> Id {
        self.fingerprint
    }
    pub fn previous_id(&self) -> Id {
        self.previous
    }
    pub fn full_address(&self) -> &'a str {
        self.request.full_address
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub sequence: u64,
    pub id: Id,
}

impl Position {
    pub const EMPTY: Self = Self {
        sequence: 0,
        id: [0; 32],
    };
    fn new(sequence: u64) -> Self {
        Self {
            sequence,
            id: [0; 32],
        }
    }

    fn with_id(self, id: Id) -> Result<Self, Error> {
        if (self.sequence == 0) != (id == [0; 32]) {
            return Err(Error::Sequence);
        }
        Ok(Self {
            sequence: self.sequence,
            id,
        })
    }
}

#[derive(Debug)]
pub struct VerifiedPage<'a> {
    pub head: Position,
    pub after: Position,
    pub through: Position,
    pub records: Vec<VerifiedRecord<'a>>,
}

fn collides(first: &VerifiedRecord<'_>, second: &VerifiedRecord<'_>) -> bool {
    first.bytes[8..40] == second.bytes[8..40]
        && first.request.network == second.request.network
        && first.request.genesis == second.request.genesis
        && first.id != second.id
        && first.sequence == second.sequence
}

/// Derive canonical evidence only from two authenticated records in one log.
pub fn equivocation(first: &VerifiedRecord<'_>, second: &VerifiedRecord<'_>) -> Option<Vec<u8>> {
    if !collides(first, second) {
        return None;
    }
    let (first, second) = if first.id < second.id {
        (first, second)
    } else {
        (second, first)
    };
    let mut bytes = Vec::with_capacity(16 + first.bytes.len() + second.bytes.len());
    bytes.extend_from_slice(EVIDENCE);
    for record in [first, second] {
        bytes.extend_from_slice(&(record.bytes.len() as u32).to_le_bytes());
        bytes.extend_from_slice(record.bytes);
    }
    Some(bytes)
}

#[cfg(target_arch = "wasm32")]
mod wasm;

#[cfg(test)]
mod tests;

const BATCH: &[u8; 8] = b"SWDBAT03";
const BATCH_REPLY: &[u8; 8] = b"SWDBAR03";
pub const MAX_BATCH_BYTES: usize = 10 + MAX_PAGE_RECORDS * (4 + MAX_REGISTRATION_BYTES);
pub const MAX_BATCH_REPLY_BYTES: usize = 10 + MAX_PAGE_RECORDS * (4 + MAX_RECORD_BYTES);

fn decode_batch<'a>(
    bytes: &'a [u8],
    magic: &[u8; 8],
    width: usize,
) -> Result<Vec<&'a [u8]>, Error> {
    if bytes.len() > 10 + MAX_PAGE_RECORDS * (4 + width) {
        return Err(Error::Encoding);
    }
    let mut cursor = Cursor(bytes);
    cursor.magic(magic)?;
    let count = usize::from(cursor.u16()?);
    if !(1..=MAX_PAGE_RECORDS).contains(&count) {
        return Err(Error::Encoding);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = cursor.blob(width)?;
        if bytes.len() != width {
            return Err(Error::Encoding);
        }
        items.push(bytes);
    }
    cursor.finish()?;
    Ok(items)
}

fn encode_batch(magic: &[u8; 8], items: &[Vec<u8>], width: usize) -> Result<Vec<u8>, Error> {
    if !(1..=MAX_PAGE_RECORDS).contains(&items.len())
        || items.iter().any(|bytes| bytes.len() != width)
    {
        return Err(Error::Encoding);
    }
    let mut bytes = Vec::with_capacity(10 + items.len() * (4 + width));
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for item in items {
        bytes.extend_from_slice(&(item.len() as u32).to_le_bytes());
        bytes.extend_from_slice(item);
    }
    Ok(bytes)
}

pub fn decode_registrations(bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
    decode_batch(bytes, BATCH, MAX_REGISTRATION_BYTES)
}

pub fn encode_registrations(items: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    encode_batch(BATCH, items, MAX_REGISTRATION_BYTES)
}

pub fn decode_publications(bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
    decode_batch(bytes, BATCH_REPLY, MAX_RECORD_BYTES)
}

pub fn encode_publications(items: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    encode_batch(BATCH_REPLY, items, MAX_RECORD_BYTES)
}
