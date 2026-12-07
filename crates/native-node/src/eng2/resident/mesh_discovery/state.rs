//! Local discovery scheduling and promotion after an authenticated callback.

use super::{
    super::config, AddressBook, Routes, nonce, probe, receive_offer, request, respond, sample,
    unix_now,
};
use crate::{
    eng2::{
        connector::{Connector, MeshRoute},
        mesh_policy,
        transport::Peer,
    },
    identity::{Descriptor, NativeIdentity, PeerPin, endpoint::SignedEndpoint},
    p2p,
    wire::Hash,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const PROBE_INTERVAL: Duration = Duration::from_secs(60);
const SEED_INTERVAL: Duration = Duration::from_secs(60);
const NEIGHBOR_INTERVAL: Duration = Duration::from_secs(60);
const SAVE_INTERVAL: Duration = Duration::from_secs(5);
const CONFIRMATION_FRESHNESS: Duration = Duration::from_secs(5 * 60);
const MAX_RECENT_OFFERS: usize = 1024;
const MAX_ANCHORS: usize = 2;

pub(in crate::eng2::resident) enum Query {
    Introduction {
        address: SocketAddr,
        expected: p2p::ExpectedPeer,
    },
    Neighbor(SignedEndpoint),
    Probe(SignedEndpoint),
}

#[derive(Clone)]
struct Seed {
    published_address: SocketAddr,
    address: SocketAddr,
    expected: p2p::ExpectedPeer,
    retry_at: Instant,
    last_reply: Option<Instant>,
}

struct State {
    addresses: AddressBook,
    seeds: BTreeMap<Hash, Seed>,
    active_seeds: BTreeSet<Hash>,
    policy_sequence: u64,
    list_batch: usize,
    list_interval: Duration,
    offer: Option<SignedEndpoint>,
    mapped_endpoint: Option<(SocketAddr, Instant)>,
    confirmed_at: Option<Instant>,
    recent_offers: BTreeMap<Hash, Instant>,
    anchors: Vec<Hash>,
    next_neighbor: Instant,
    next_probe: Instant,
    next_save: Instant,
    dirty: bool,
    persisted: bool,
}

pub(in crate::eng2::resident) struct Discovery {
    path: PathBuf,
    anchor_path: PathBuf,
    identity: Arc<NativeIdentity>,
    binding: p2p::Binding,
    local: Hash,
    advertise: Option<SocketAddr>,
    routes: Routes,
    built_in: BTreeMap<Hash, Seed>,
    state: Mutex<State>,
}

impl Discovery {
    pub(in crate::eng2::resident) fn open(
        directory: &Path,
        identity: Arc<NativeIdentity>,
        config: &config::Configuration,
    ) -> Result<Self, String> {
        let descriptor = identity
            .descriptor()
            .map_err(|_| "mesh local identity unavailable")?;
        let binding = descriptor.binding();
        let path = directory.join("mesh-addresses.bin");
        let anchor_path = directory.join("mesh-anchors.bin");
        let anchors = Self::load_anchors(&anchor_path);
        let now = Instant::now();
        let routes = config.mesh_routes.clone();
        let addresses = AddressBook::load(&path, &binding, unix_now()?, |address| {
            routes.dial(address).is_some()
        })?;
        let seeds: BTreeMap<_, _> = config
            .peers
            .iter()
            .filter(|peer| peer.mesh_seed)
            .map(|peer| {
                (
                    peer.expected.fingerprint(),
                    Seed {
                        published_address: routes.published_pin(peer.endpoint),
                        address: peer.endpoint,
                        expected: peer.expected.clone(),
                        retry_at: now,
                        last_reply: None,
                    },
                )
            })
            .collect();
        Ok(Self {
            path,
            anchor_path,
            identity,
            binding,
            local: descriptor.fingerprint(),
            advertise: config.mesh_advertise,
            routes,
            built_in: seeds.clone(),
            state: Mutex::new(State {
                addresses,
                active_seeds: seeds.keys().copied().collect(),
                seeds,
                policy_sequence: 0,
                list_batch: usize::from(mesh_policy::Limits::default().list_batch),
                list_interval: Duration::from_secs(u64::from(
                    mesh_policy::Limits::default().list_interval_seconds,
                )),
                offer: None,
                mapped_endpoint: None,
                confirmed_at: None,
                recent_offers: BTreeMap::new(),
                anchors,
                next_neighbor: now,
                next_probe: now,
                next_save: now,
                dirty: true,
                persisted: false,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, String> {
        self.state
            .lock()
            .map_err(|_| "mesh discovery state unavailable".into())
    }

    pub(in crate::eng2::resident) fn maintenance(&self, now: Instant) -> Result<(), String> {
        let mut state = self.lock()?;
        if now < state.next_save {
            return Ok(());
        }
        let old = state.addresses.counts();
        state.addresses.prune(unix_now()?);
        state.dirty |= state.addresses.counts() != old;
        state.next_save = now + SAVE_INTERVAL;
        if state.dirty {
            state.persisted = state.addresses.save(&self.path).is_ok();
            state.dirty = !state.persisted;
        }
        Ok(())
    }

    pub(in crate::eng2::resident) fn recent_seeds(
        &self,
        now: Instant,
    ) -> Result<BTreeSet<(SocketAddr, Hash)>, String> {
        let state = self.lock()?;
        let recent: BTreeSet<_> = state
            .seeds
            .iter()
            .filter_map(|(identity, seed)| {
                seed.last_reply
                    .filter(|time| now.saturating_duration_since(*time) <= CONFIRMATION_FRESHNESS)
                    .map(|_| (seed.published_address, *identity))
            })
            .collect();
        let active: BTreeSet<_> = recent
            .iter()
            .filter(|(_, id)| state.active_seeds.contains(id))
            .copied()
            .collect();
        Ok(if active.is_empty() { recent } else { active })
    }

    pub(in crate::eng2::resident) fn apply_policy(
        &self,
        sequence: u64,
        selected: Option<&[(SocketAddr, Descriptor)]>,
        limits: &mesh_policy::Limits,
        now: Instant,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        if state.policy_sequence == sequence {
            return Ok(());
        }
        let mut seeds = self.built_in.clone();
        let mut active: BTreeSet<_> = seeds.keys().copied().collect();
        if let Some(selected) = selected {
            active.clear();
            for (address, descriptor) in selected {
                let id = descriptor.fingerprint();
                if id == self.local {
                    continue;
                }
                let Some(destination) = self.routes.dial(*address) else {
                    // Rehearsal endpoints remain confined to their configured
                    // loopback routes, including those supplied by policy.
                    continue;
                };
                let pin = PeerPin::from_trusted_descriptor(descriptor, &self.binding)
                    .map_err(|_| "signed bootstrap descriptor rejected")?;
                let expected = p2p::ExpectedPeer::from_pinned_descriptor(
                    self.binding,
                    descriptor.clone(),
                    pin,
                )
                .map_err(|_| "signed bootstrap expected identity unavailable")?;
                active.insert(id);
                seeds.insert(
                    id,
                    Seed {
                        published_address: *address,
                        address: destination,
                        expected,
                        retry_at: now,
                        last_reply: None,
                    },
                );
            }
        }
        for (id, seed) in &mut seeds {
            if let Some(existing) = state
                .seeds
                .get(id)
                .filter(|old| old.address == seed.address)
            {
                seed.last_reply = existing.last_reply;
                seed.retry_at = existing.retry_at;
            } else {
                seed.retry_at = now;
            }
        }
        state.active_seeds = active;
        state.seeds = seeds;
        state.policy_sequence = sequence;
        state.list_batch = usize::from(limits.list_batch);
        state.list_interval = Duration::from_secs(u64::from(limits.list_interval_seconds));
        Ok(())
    }

    pub(in crate::eng2::resident) fn session_seeds(
        &self,
    ) -> Result<Vec<(bool, config::Destination)>, String> {
        let state = self.lock()?;
        let mut destinations: Vec<_> = state
            .seeds
            .iter()
            .map(|(identity, seed)| {
                let active = state.active_seeds.contains(identity);
                (
                    active,
                    config::Destination {
                        endpoint: seed.address,
                        dial: true,
                        checkpoint_reference: false,
                        expected: seed.expected.clone(),
                        mesh_seed: true,
                    },
                )
            })
            .collect();
        destinations.sort_by_key(|(active, _)| !active);
        Ok(destinations)
    }

    pub(in crate::eng2::resident) fn retry_seeds(&self, now: Instant) -> Result<(), String> {
        for seed in self.lock()?.seeds.values_mut() {
            seed.retry_at = now;
        }
        Ok(())
    }

    pub(in crate::eng2::resident) fn next_query(
        &self,
        now: Instant,
        connected: &BTreeSet<Hash>,
    ) -> Result<Option<Query>, String> {
        let mut state = self.lock()?;
        let due_seed = state
            .seeds
            .iter()
            .filter(|(_, destination)| now >= destination.retry_at)
            .min_by_key(|(id, destination)| {
                (!state.active_seeds.contains(*id), destination.retry_at)
            })
            .map(|(id, _)| *id);
        if let Some(seed) = due_seed.and_then(|id| state.seeds.get_mut(&id)) {
            seed.retry_at = now + SEED_INTERVAL;
            return Ok(Some(Query::Introduction {
                address: seed.address,
                expected: seed.expected.clone(),
            }));
        }
        if now >= state.next_neighbor {
            state.next_neighbor = now + NEIGHBOR_INTERVAL;
            let draw = nonce()?;
            let candidate = connected
                .iter()
                .filter_map(|id| {
                    state
                        .addresses
                        .verified_record(id)
                        .map(|record| (id, record))
                })
                .min_by_key(|(id, _)| *blake3::keyed_hash(&draw, id.as_slice()).as_bytes())
                .map(|(_, record)| record.clone());
            if let Some(candidate) = candidate {
                return Ok(Some(Query::Neighbor(candidate)));
            }
        }
        if now < state.next_probe || state.addresses.counts().1 == 0 {
            return Ok(None);
        }
        let candidate = state
            .addresses
            .probe(&nonce()?, &BTreeSet::from([self.local]));
        if candidate.is_some() {
            state.next_probe = now + PROBE_INTERVAL;
        }
        Ok(candidate.map(Query::Probe))
    }

    pub(in crate::eng2::resident) fn candidates(
        &self,
        excluded: &BTreeSet<Hash>,
        maximum: usize,
    ) -> Result<Vec<SignedEndpoint>, String> {
        let state = self.lock()?;
        let mut excluded = excluded.clone();
        let mut candidates = Vec::new();
        for peer in &state.anchors {
            if candidates.len() == maximum {
                break;
            }
            if let Some(record) = state.addresses.verified_record(peer)
                && excluded.insert(*peer)
            {
                candidates.push(record.clone());
            }
        }
        candidates.extend(state.addresses.verified(
            &nonce()?,
            &excluded,
            maximum - candidates.len(),
        ));
        Ok(candidates)
    }

    fn load_anchors(path: &Path) -> Vec<Hash> {
        let mut bytes = Vec::new();
        if let Ok(mut file) = crate::local::regular_read(path, true, MAX_ANCHORS * 32)
            && file.read_to_end(&mut bytes).is_ok()
            && bytes.len() % 32 == 0
        {
            return bytes
                .chunks_exact(32)
                .filter_map(|chunk| chunk.try_into().ok())
                .collect();
        }
        Vec::new()
    }

    pub(in crate::eng2::resident) fn save_anchors(
        &self,
        candidates: &[Hash],
    ) -> Result<(), String> {
        use super::super::mesh_address_book::network_group;

        let state = self.lock()?;
        let mut groups = BTreeSet::new();
        let anchors = candidates
            .iter()
            .filter_map(|peer| {
                let record = state.addresses.verified_record(peer)?;
                groups
                    .insert(network_group(record.address()))
                    .then_some(*peer)
            })
            .take(MAX_ANCHORS)
            .flatten()
            .collect::<Vec<_>>();
        state.addresses.save(&self.path)?;
        crate::service::atomic_bytes(&self.anchor_path, &anchors)
    }

    pub(in crate::eng2::resident) fn dial(
        &self,
        record: &SignedEndpoint,
    ) -> Result<SocketAddr, String> {
        self.routes
            .dial(record.address())
            .ok_or_else(|| "mesh dial address rejected".into())
    }

    pub(in crate::eng2::resident) fn set_mapped_endpoint(
        &self,
        mapping: Option<(SocketAddr, Instant)>,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        if state.mapped_endpoint.map(|(address, _)| address) != mapping.map(|(address, _)| address)
        {
            state.offer = None;
            state.confirmed_at = None;
            state.next_neighbor = Instant::now();
            let next = state.next_neighbor;
            for seed in state.seeds.values_mut() {
                seed.retry_at = next;
            }
        }
        state.mapped_endpoint = mapping;
        Ok(())
    }

    fn self_offer(&self) -> Result<Option<SignedEndpoint>, String> {
        let mut state = self.lock()?;
        let mapped = state
            .mapped_endpoint
            .filter(|(_, until)| Instant::now() < *until);
        let Some(address) = self.advertise.or(mapped.map(|(address, _)| address)) else {
            return Ok(None);
        };
        let now = unix_now()?;
        if state
            .offer
            .as_ref()
            .is_none_or(|record| now.saturating_sub(record.timestamp()) >= 3600)
        {
            state.offer = Some(
                SignedEndpoint::issue(&self.identity, address, now)
                    .map_err(|_| "mesh local endpoint signing failed")?,
            );
        }
        Ok(state.offer.clone())
    }

    pub(in crate::eng2::resident) fn query(
        &self,
        query: Query,
        connector: &Connector,
        role: p2p::Role,
        cancel: p2p::Cancellation,
    ) -> Result<(), String> {
        match query {
            Query::Introduction { address, expected } => {
                let seed = expected.fingerprint();
                let mut peer = connector
                    .introduce(address, expected, role, cancel)
                    .map_err(|_| "mesh introduction unavailable")?;
                if peer.role() != p2p::Role::Bootstrap {
                    return Err("mesh introduction endpoint lacks the bootstrap role".into());
                }
                self.learn_from(&mut peer, Some((seed, address)))?;
            }
            Query::Neighbor(record) => {
                let mut peer = connector
                    .connect_mesh(
                        &record,
                        self.dial(&record)?,
                        MeshRoute::Introduction,
                        role,
                        cancel,
                    )
                    .map_err(|_| "mesh neighbor introduction unavailable")?;
                self.learn_from(&mut peer, None)?;
            }
            Query::Probe(record) => {
                let mut peer = connector
                    .connect_mesh(&record, self.dial(&record)?, MeshRoute::Probe, role, cancel)
                    .map_err(|_| "mesh probe authentication unavailable")?;
                probe(&mut peer).map_err(|_| "mesh probe response rejected")?;
                let mut state = self.lock()?;
                state.dirty |= state.addresses.confirmed(record);
            }
        }
        Ok(())
    }

    fn learn_from(
        &self,
        peer: &mut Peer<p2p::NativeTlsChannel>,
        seed: Option<(Hash, SocketAddr)>,
    ) -> Result<(), String> {
        let offer = self.self_offer()?;
        let maximum = self.lock()?.list_batch;
        let (confirmed, records) =
            request(peer, offer.as_ref(), &self.binding, maximum, |address| {
                self.routes.dial(address).is_some()
            })
            .map_err(|_| "mesh introduction response rejected")?;
        let mut state = self.lock()?;
        let now = Instant::now();
        if let Some((id, address)) = seed
            && let Some(seed) = state.seeds.get_mut(&id)
            && seed.address == address
        {
            seed.last_reply = Some(now);
        }
        if confirmed
            && offer
                .as_ref()
                .zip(state.offer.as_ref())
                .is_some_and(|(sent, current)| {
                    sent.address() == current.address() && sent.timestamp() == current.timestamp()
                })
        {
            state.confirmed_at = Some(now);
        }
        for record in records {
            if record.descriptor().fingerprint() != self.local {
                state.dirty |= state.addresses.learn(record);
            }
        }
        Ok(())
    }

    pub(in crate::eng2::resident) fn introduce(
        &self,
        mut peer: Peer<p2p::NativeTlsChannel>,
        source: IpAddr,
        connector: &Connector,
        role: p2p::Role,
        cancel: p2p::Cancellation,
    ) -> Result<(), String> {
        let deadline = p2p::Deadline::new(super::INTRODUCTION_TIMEOUT);
        let offer = receive_offer(&mut peer, &self.binding, &deadline)
            .map_err(|_| "mesh introduction offer rejected")?;
        let requester = peer.peer();
        {
            let mut state = self.lock()?;
            let now = Instant::now();
            let interval = state.list_interval;
            state
                .recent_offers
                .retain(|_, time| now.saturating_duration_since(*time) < interval);
            if state.recent_offers.len() >= MAX_RECENT_OFFERS
                || state.recent_offers.contains_key(&requester)
            {
                drop(state);
                return respond(&mut peer, false, &[], &deadline)
                    .map_err(|_| "mesh introduction response unavailable".into());
            }
            state.recent_offers.insert(requester, now);
        }
        let mut confirmed = false;
        if let Some(record) = offer {
            // An introduction must not cause this node to dial an address
            // belonging to a third party. Public addresses are literal.
            if let Some(address) = self.routes.callback(record.address(), source)
                && let Ok(mut callback) =
                    connector.connect_mesh(&record, address, MeshRoute::Probe, role, cancel)
                && probe(&mut callback).is_ok()
            {
                let mut state = self.lock()?;
                state.dirty |= state.addresses.learn(record.clone());
                confirmed = true;
                state.dirty |= state.addresses.confirmed(record);
            }
        }
        let records = {
            let state = self.lock()?;
            sample(&state.addresses, requester, state.list_batch)?
        };
        respond(&mut peer, confirmed, &records, &deadline)
            .map_err(|_| "mesh introduction response unavailable".into())
    }

    pub(in crate::eng2::resident) fn status(
        &self,
        now: Instant,
    ) -> Result<serde_json::Value, String> {
        let state = self.lock()?;
        let (verified, pending) = state.addresses.counts();
        let recent = |time: Instant| now.saturating_duration_since(time) <= CONFIRMATION_FRESHNESS;
        let sources = state
            .seeds
            .values()
            .filter(|seed| seed.last_reply.is_some_and(recent))
            .count();
        Ok(serde_json::json!({
            "verified_addresses": verified,
            "pending_addresses": pending,
            "introduction_sources": sources,
            "single_introduction_source": sources == 1,
            "reachable": state.confirmed_at.is_some_and(recent)
                && (self.advertise.is_some() || state.mapped_endpoint.is_some_and(|(_, until)| now < until)),
            "address_book_persisted": state.persisted,
        }))
    }
}
