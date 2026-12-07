//! Node-local discovery records with independent capacity for unprobed peers.

use crate::{
    identity::endpoint::{RECORD_BYTES, SignedEndpoint},
    p2p::Binding,
    wire::Hash,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
};

const VERIFIED_LIMIT: usize = 1_000;
const PENDING_LIMIT: usize = 5_000;
const HEADER_BYTES: usize = 40;
const MAGIC: &[u8; 4] = b"SWB1";

#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
pub(super) mod followup;

pub(super) fn network_group(address: SocketAddr) -> [u8; 5] {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            [4, first, second, 0, 0]
        }
        IpAddr::V6(ip) => {
            let [first, second, third, fourth, ..] = ip.octets();
            [6, first, second, third, fourth]
        }
    }
}

#[derive(Clone, Copy)]
struct TableLimit {
    total: usize,
    buckets: usize,
    per_bucket: usize,
    per_group: usize,
}

const VERIFIED: TableLimit = TableLimit {
    total: VERIFIED_LIMIT,
    buckets: 64,
    per_bucket: 16,
    per_group: 8,
};
const PENDING: TableLimit = TableLimit {
    total: PENDING_LIMIT,
    buckets: 128,
    per_bucket: 40,
    per_group: 24,
};

struct Table {
    records: BTreeMap<Hash, SignedEndpoint>,
    groups: BTreeMap<[u8; 5], usize>,
    buckets: Vec<usize>,
    key: Hash,
    limits: TableLimit,
}

impl Table {
    fn new(key: Hash, limits: TableLimit) -> Self {
        Self {
            records: BTreeMap::new(),
            groups: BTreeMap::new(),
            buckets: vec![0; limits.buckets],
            key,
            limits,
        }
    }

    fn bucket(&self, group: [u8; 5]) -> usize {
        let digest = blake3::keyed_hash(&self.key, &group);
        usize::from(digest.as_bytes()[0]) % self.limits.buckets
    }

    fn remove(&mut self, peer: &Hash) {
        if let Some(record) = self.records.remove(peer) {
            let group = network_group(record.address());
            let bucket = self.bucket(group);
            self.buckets[bucket] -= 1;
            if let Some(count) = self.groups.get_mut(&group) {
                *count -= 1;
                if *count == 0 {
                    self.groups.remove(&group);
                }
            }
        }
    }

    fn insert(&mut self, record: SignedEndpoint) -> bool {
        let id = record.descriptor().fingerprint();
        let group = network_group(record.address());
        let bucket = self.bucket(group);
        let previous = self.records.get(&id);
        let old_group = previous.map(|entry| network_group(entry.address()));
        if previous.is_some_and(|entry| entry.timestamp() >= record.timestamp())
            || (previous.is_none() && self.records.len() >= self.limits.total)
            || (self.groups.get(&group).copied().unwrap_or(0) >= self.limits.per_group
                && old_group != Some(group))
            || (self.buckets[bucket] >= self.limits.per_bucket
                && old_group.is_none_or(|old| self.bucket(old) != bucket))
        {
            return false;
        }
        self.remove(&id);
        *self.groups.entry(group).or_default() += 1;
        self.buckets[bucket] += 1;
        self.records.insert(id, record);
        true
    }

    fn prune(&mut self, now: u64) {
        let expired: Vec<_> = self
            .records
            .iter()
            .filter_map(|(id, record)| (!record.current_at(now)).then_some(*id))
            .collect();
        for id in expired {
            self.remove(&id);
        }
    }

    fn sample(
        &self,
        nonce: &Hash,
        excluded: &BTreeSet<Hash>,
        maximum: usize,
    ) -> Vec<SignedEndpoint> {
        let mut candidates: Vec<_> = self
            .records
            .iter()
            .filter(|(id, _)| !excluded.contains(*id))
            .collect();
        candidates
            .sort_by_cached_key(|(id, _)| *blake3::keyed_hash(nonce, id.as_slice()).as_bytes());
        candidates
            .into_iter()
            .take(maximum)
            .map(|(_, record)| record.clone())
            .collect()
    }
}

pub(super) struct AddressBook {
    key: Hash,
    verified: Table,
    pending: Table,
}

impl AddressBook {
    pub(super) fn new() -> Result<Self, String> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| "mesh address book entropy unavailable")?;
        Ok(Self::with_key(key))
    }

    fn with_key(key: Hash) -> Self {
        Self {
            key,
            verified: Table::new(*blake3::keyed_hash(&key, b"verified").as_bytes(), VERIFIED),
            pending: Table::new(*blake3::keyed_hash(&key, b"pending").as_bytes(), PENDING),
        }
    }

    pub(super) fn counts(&self) -> (usize, usize) {
        (self.verified.records.len(), self.pending.records.len())
    }

    pub(super) fn learn(&mut self, record: SignedEndpoint) -> bool {
        let id = record.descriptor().fingerprint();
        if self
            .verified
            .records
            .get(&id)
            .is_some_and(|entry| entry.timestamp() >= record.timestamp())
        {
            return false;
        }
        self.pending.insert(record)
    }

    pub(super) fn confirmed(&mut self, record: SignedEndpoint) -> bool {
        let id = record.descriptor().fingerprint();
        if self.pending.records.get(&id).is_none_or(|pending| {
            pending.timestamp() != record.timestamp() || pending.address() != record.address()
        }) {
            return false;
        }
        if self.verified.insert(record) {
            self.pending.remove(&id);
            return true;
        }
        false
    }

    pub(super) fn prune(&mut self, now: u64) {
        self.verified.prune(now);
        self.pending.prune(now);
    }

    pub(super) fn verified(
        &self,
        nonce: &Hash,
        excluded: &BTreeSet<Hash>,
        maximum: usize,
    ) -> Vec<SignedEndpoint> {
        self.verified.sample(nonce, excluded, maximum)
    }

    pub(super) fn verified_record(&self, peer: &Hash) -> Option<&SignedEndpoint> {
        self.verified.records.get(peer)
    }

    pub(super) fn probe(&self, nonce: &Hash, excluded: &BTreeSet<Hash>) -> Option<SignedEndpoint> {
        self.pending.sample(nonce, excluded, 1).pop()
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        let (verified, pending) = self.counts();
        let mut bytes = Vec::with_capacity(HEADER_BYTES + (verified + pending) * RECORD_BYTES + 32);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.key);
        bytes.extend_from_slice(&(verified as u16).to_le_bytes());
        bytes.extend_from_slice(&(pending as u16).to_le_bytes());
        for record in self
            .verified
            .records
            .values()
            .chain(self.pending.records.values())
        {
            bytes.extend_from_slice(
                &record
                    .encode()
                    .map_err(|_| "mesh address record encoding failed")?,
            );
        }
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        Ok(bytes)
    }

    fn decode(
        bytes: &[u8],
        binding: &Binding,
        now: u64,
        allowed: impl Fn(SocketAddr) -> bool,
    ) -> Option<Self> {
        if bytes.len() < HEADER_BYTES + 32 || &bytes[..4] != MAGIC {
            return None;
        }
        let checked = bytes.len() - 32;
        if blake3::hash(&bytes[..checked]).as_bytes() != &bytes[checked..] {
            return None;
        }
        let verified = usize::from(u16::from_le_bytes(bytes[36..38].try_into().ok()?));
        let pending = usize::from(u16::from_le_bytes(bytes[38..40].try_into().ok()?));
        if verified > VERIFIED_LIMIT
            || pending > PENDING_LIMIT
            || checked != HEADER_BYTES + (verified + pending) * RECORD_BYTES
        {
            return None;
        }
        let mut book = Self::with_key(bytes[4..36].try_into().ok()?);
        for (index, bytes) in bytes[HEADER_BYTES..checked]
            .chunks_exact(RECORD_BYTES)
            .enumerate()
        {
            // The snapshot is private and checked above. Authenticate each record
            // independently, then discard expired records without clearing fresh ones.
            let timestamp = u64::from_le_bytes(bytes[22..30].try_into().ok()?);
            let record = SignedEndpoint::decode(bytes, binding, timestamp).ok()?;
            if !record.current_at(now) || !allowed(record.address()) {
                continue;
            }
            let table = if index < verified {
                &mut book.verified
            } else {
                &mut book.pending
            };
            if !table.insert(record) {
                return None;
            }
        }
        Some(book)
    }

    pub(super) fn load(
        path: &Path,
        binding: &Binding,
        now: u64,
        allowed: impl Fn(SocketAddr) -> bool,
    ) -> Result<Self, String> {
        const MAXIMUM: usize = HEADER_BYTES + (VERIFIED_LIMIT + PENDING_LIMIT) * RECORD_BYTES + 32;
        if let Ok(mut file) = crate::local::regular_read(path, true, MAXIMUM) {
            let mut bytes = Vec::new();
            if file.read_to_end(&mut bytes).is_ok()
                && let Some(book) = Self::decode(&bytes, binding, now, allowed)
            {
                return Ok(book);
            }
        }
        Self::new()
    }

    pub(super) fn save(&self, path: &Path) -> Result<(), String> {
        crate::service::atomic_bytes(path, &self.encode()?)
    }
}
