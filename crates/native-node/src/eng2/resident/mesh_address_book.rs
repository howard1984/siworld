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
    time::{Duration, Instant},
};

const VERIFIED_LIMIT: usize = 1_000;
const PENDING_LIMIT: usize = 5_000;
const HEADER_BYTES: usize = 40;
const LEGACY_MAGIC: &[u8; 4] = b"SWB1";
const MAGIC: &[u8; 4] = b"SWB2";
const SOURCE_LIMIT: usize = 128;
const PROBE_RETRY: Duration = Duration::from_secs(5 * 60);
const MAXIMUM_SNAPSHOT_BYTES: usize =
    HEADER_BYTES + (VERIFIED_LIMIT + PENDING_LIMIT) * (RECORD_BYTES + 5) + 32;
type NetworkGroup = [u8; 5];
const UNKNOWN_SOURCE: NetworkGroup = [0; 5];

#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
pub(super) mod followup;

pub(super) fn network_group(address: SocketAddr) -> NetworkGroup {
    ip_group(address.ip())
}

fn ip_group(address: IpAddr) -> NetworkGroup {
    match address.to_canonical() {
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

struct Entry {
    record: SignedEndpoint,
    source: Option<NetworkGroup>,
    last_probe: Option<Instant>,
}

struct Table {
    records: BTreeMap<Hash, Entry>,
    groups: BTreeMap<NetworkGroup, usize>,
    sources: BTreeMap<NetworkGroup, usize>,
    buckets: Vec<usize>,
    key: Hash,
    limits: TableLimit,
}

impl Table {
    fn new(key: Hash, limits: TableLimit) -> Self {
        Self {
            records: BTreeMap::new(),
            groups: BTreeMap::new(),
            sources: BTreeMap::new(),
            buckets: vec![0; limits.buckets],
            key,
            limits,
        }
    }

    fn bucket(&self, group: NetworkGroup, source: Option<NetworkGroup>) -> usize {
        let mut key = [0; 10];
        key[..5].copy_from_slice(&group);
        let input = if let Some(source) = source {
            key[5..].copy_from_slice(&source);
            &key[..]
        } else {
            &key[..5]
        };
        let digest = blake3::keyed_hash(&self.key, input);
        usize::from(digest.as_bytes()[0]) % self.limits.buckets
    }

    fn decrement(counts: &mut BTreeMap<NetworkGroup, usize>, key: NetworkGroup) {
        if let Some(count) = counts.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&key);
            }
        }
    }

    fn remove(&mut self, peer: &Hash) {
        if let Some(entry) = self.records.remove(peer) {
            let group = network_group(entry.record.address());
            let bucket = self.bucket(group, entry.source);
            self.buckets[bucket] -= 1;
            Self::decrement(&mut self.groups, group);
            if let Some(source) = entry.source {
                Self::decrement(&mut self.sources, source);
            }
        }
    }

    fn insert(&mut self, record: SignedEndpoint, advertised_by: Option<NetworkGroup>) -> bool {
        let id = record.descriptor().fingerprint();
        let group = network_group(record.address());
        let previous = self.records.get(&id);
        let old_group = previous.map(|entry| network_group(entry.record.address()));
        let old_source = previous.and_then(|entry| entry.source);
        // Preserve the first observed source when another referral refreshes
        // this identity. A remote timestamp cannot move records between quotas.
        let source = old_source.or(advertised_by);
        let bucket = self.bucket(group, source);
        if previous.is_some_and(|entry| entry.record.timestamp() >= record.timestamp())
            || (previous.is_none() && self.records.len() >= self.limits.total)
            || (self.groups.get(&group).copied().unwrap_or(0) >= self.limits.per_group
                && old_group != Some(group))
            || (self.buckets[bucket] >= self.limits.per_bucket
                && old_group.is_none_or(|old| self.bucket(old, old_source) != bucket))
            || source.is_some_and(|source| {
                old_source != Some(source)
                    && self.sources.get(&source).copied().unwrap_or(0) >= SOURCE_LIMIT
            })
        {
            return false;
        }
        let last_probe = previous.and_then(|entry| entry.last_probe);
        self.remove(&id);
        *self.groups.entry(group).or_default() += 1;
        if let Some(source) = source {
            *self.sources.entry(source).or_default() += 1;
        }
        self.buckets[bucket] += 1;
        self.records.insert(
            id,
            Entry {
                record,
                source,
                last_probe,
            },
        );
        true
    }

    fn prune(&mut self, now: u64) {
        let expired: Vec<_> = self
            .records
            .iter()
            .filter_map(|(id, record)| (!record.record.current_at(now)).then_some(*id))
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
            .map(|(_, entry)| entry.record.clone())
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

    #[cfg(test)]
    pub(super) fn learn(&mut self, record: SignedEndpoint) -> bool {
        self.learn_with_group(record, None)
    }

    pub(super) fn learn_from(&mut self, record: SignedEndpoint, source: IpAddr) -> bool {
        self.learn_with_group(record, Some(ip_group(source)))
    }

    fn learn_with_group(&mut self, record: SignedEndpoint, source: Option<NetworkGroup>) -> bool {
        let id = record.descriptor().fingerprint();
        if self
            .verified
            .records
            .get(&id)
            .is_some_and(|entry| entry.record.timestamp() >= record.timestamp())
        {
            return false;
        }
        self.pending.insert(record, source)
    }

    pub(super) fn confirmed(&mut self, record: SignedEndpoint) -> bool {
        let id = record.descriptor().fingerprint();
        if self.pending.records.get(&id).is_none_or(|pending| {
            pending.record.timestamp() != record.timestamp()
                || pending.record.address() != record.address()
        }) {
            return false;
        }
        if self.verified.insert(record, None) {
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
        self.verified.records.get(peer).map(|entry| &entry.record)
    }

    pub(super) fn referrals(
        &self,
        nonce: &Hash,
        excluded: &BTreeSet<Hash>,
        maximum: usize,
        now: u64,
    ) -> Vec<SignedEndpoint> {
        if maximum == 0 {
            return Vec::new();
        }
        let mut excluded = excluded.clone();
        excluded.extend(self.verified.records.keys());
        excluded.extend(
            self.pending
                .records
                .iter()
                .filter_map(|(id, entry)| (!entry.record.current_at(now)).then_some(*id)),
        );
        self.pending.sample(nonce, &excluded, maximum)
    }

    pub(super) fn probe(
        &mut self,
        nonce: &Hash,
        excluded: &BTreeSet<Hash>,
        now: Instant,
    ) -> Option<SignedEndpoint> {
        let (_, entry) = self
            .pending
            .records
            .iter_mut()
            .filter(|(id, entry)| {
                !excluded.contains(*id)
                    && entry
                        .last_probe
                        .is_none_or(|last| now.saturating_duration_since(last) >= PROBE_RETRY)
            })
            .min_by_key(|(id, entry)| {
                (
                    entry.last_probe,
                    *blake3::keyed_hash(nonce, id.as_slice()).as_bytes(),
                )
            })?;
        entry.last_probe = Some(now);
        Some(entry.record.clone())
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        let (verified, pending) = self.counts();
        let mut bytes =
            Vec::with_capacity(HEADER_BYTES + (verified + pending) * (RECORD_BYTES + 5) + 32);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.key);
        bytes.extend_from_slice(&(verified as u16).to_le_bytes());
        bytes.extend_from_slice(&(pending as u16).to_le_bytes());
        for entry in self
            .verified
            .records
            .values()
            .chain(self.pending.records.values())
        {
            bytes.extend_from_slice(&entry.source.unwrap_or(UNKNOWN_SOURCE));
            bytes.extend_from_slice(
                &entry
                    .record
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
        if bytes.len() < HEADER_BYTES + 32 {
            return None;
        }
        let source_bytes = match &bytes[..4] {
            magic if magic == MAGIC => 5,
            magic if magic == LEGACY_MAGIC => 0,
            _ => return None,
        };
        let record_bytes = RECORD_BYTES + source_bytes;
        let checked = bytes.len() - 32;
        if blake3::hash(&bytes[..checked]).as_bytes() != &bytes[checked..] {
            return None;
        }
        let verified = usize::from(u16::from_le_bytes(bytes[36..38].try_into().ok()?));
        let pending = usize::from(u16::from_le_bytes(bytes[38..40].try_into().ok()?));
        if verified > VERIFIED_LIMIT
            || pending > PENDING_LIMIT
            || checked != HEADER_BYTES + (verified + pending) * record_bytes
        {
            return None;
        }
        let mut book = Self::with_key(bytes[4..36].try_into().ok()?);
        for (index, bytes) in bytes[HEADER_BYTES..checked]
            .chunks_exact(record_bytes)
            .enumerate()
        {
            // The snapshot is private and checked above. Authenticate each record
            // independently, then discard expired records without clearing fresh ones.
            let (source, bytes) = bytes.split_at(source_bytes);
            let source = match source {
                [] => None,
                [0, 0, 0, 0, 0] => None,
                [4, _, _, 0, 0] | [6, _, _, _, _] if index >= verified => {
                    Some(source.try_into().ok()?)
                }
                _ => return None,
            };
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
            if !table.insert(record, source) {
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
        if let Ok(file) = crate::local::regular_read(path, true, MAXIMUM_SNAPSHOT_BYTES) {
            let mut bytes = Vec::new();
            if file
                .take(MAXIMUM_SNAPSHOT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .is_ok()
                && bytes.len() <= MAXIMUM_SNAPSHOT_BYTES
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
