//! Local discovery scheduling and promotion after an authenticated callback.

use super::{
    super::config, AddressBook, INTRODUCTION_TIMEOUT, REFERRAL_TIMEOUT, Routes,
    negotiate_referrals, nonce, probe, receive_offer, request, respond, sample, unix_now,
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
const LEGACY_REFERRAL_COOLDOWN: Duration = Duration::from_secs(5 * 60);
const MAX_ANCHORS: usize = 2;

pub(in crate::eng2::resident) enum Query {
    Introduction {
        address: SocketAddr,
        published_address: SocketAddr,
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
    mapped_endpoint: Option<(
        SocketAddr,
        Instant,
        super::super::mesh_port_mapping::Protocol,
    )>,
    mapping_failure: Option<&'static str>,
    mapping_generation: u64,
    confirmed_at: Option<Instant>,
    recent_offers: BTreeMap<Hash, Instant>,
    legacy_referrals: BTreeMap<Hash, Instant>,
    anchors: Vec<Hash>,
    next_neighbor: Instant,
    next_probe: Instant,
    probe_turn: bool,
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
    mapping_configured: bool,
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
            mapping_configured: config.mesh_port_mapping,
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
                mapping_failure: None,
                mapping_generation: 0,
                confirmed_at: None,
                recent_offers: BTreeMap::new(),
                legacy_referrals: BTreeMap::new(),
                anchors,
                next_neighbor: now,
                next_probe: now,
                probe_turn: false,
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
        if state.probe_turn
            && let Some(probe) = state.schedule_probe(now, self.local)?
        {
            return Ok(Some(probe));
        }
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
            let query = Query::Introduction {
                address: seed.address,
                published_address: seed.published_address,
                expected: seed.expected.clone(),
            };
            state.probe_turn = true;
            return Ok(Some(query));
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
                state.probe_turn = true;
                return Ok(Some(Query::Neighbor(candidate)));
            }
        }
        state.schedule_probe(now, self.local)
    }

    pub(in crate::eng2::resident) fn pending_bootstrap_probe_wait(
        &self,
        now: Instant,
    ) -> Result<Option<Duration>, String> {
        let state = self.lock()?;
        Ok(state
            .next_probe
            .checked_duration_since(now)
            .filter(|wait| !wait.is_zero() && state.addresses.counts().1 != 0))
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
        mapping: Option<(
            SocketAddr,
            Instant,
            super::super::mesh_port_mapping::Protocol,
        )>,
        failure: Option<&'static str>,
    ) -> Result<(), String> {
        let mut state = self.lock()?;
        let now = Instant::now();
        if state
            .mapped_endpoint
            .map(|(address, _, protocol)| (address, protocol))
            != mapping.map(|(address, _, protocol)| (address, protocol))
            || state
                .mapped_endpoint
                .is_some_and(|(_, until, _)| now >= until)
        {
            state.mapping_generation = state.mapping_generation.wrapping_add(1);
            state.offer = None;
            state.confirmed_at = None;
            state.next_neighbor = now;
            let next = state.next_neighbor;
            for seed in state.seeds.values_mut() {
                seed.retry_at = next;
            }
        }
        state.mapped_endpoint = mapping;
        state.mapping_failure = failure;
        Ok(())
    }

    pub(in crate::eng2::resident) fn set_mapping_failure(
        &self,
        reason: Option<&'static str>,
    ) -> Result<(), String> {
        self.lock()?.mapping_failure = reason;
        Ok(())
    }

    pub(in crate::eng2::resident) fn mapping_active(&self) -> bool {
        self.lock().is_ok_and(|state| {
            state.mapped_endpoint.is_some_and(|(address, until, _)| {
                Instant::now() < until && self.routes.accepts_local(address)
            })
        })
    }

    fn self_offer(&self) -> Result<(Option<SignedEndpoint>, u64), String> {
        let mut state = self.lock()?;
        let mapped = state.mapped_endpoint.filter(|(address, until, _)| {
            Instant::now() < *until && self.routes.accepts_local(*address)
        });
        let Some(address) = self.advertise.or(mapped.map(|(address, _, _)| address)) else {
            return Ok((None, state.mapping_generation));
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
        Ok((state.offer.clone(), state.mapping_generation))
    }

    pub(in crate::eng2::resident) fn query(
        &self,
        query: Query,
        connector: &Connector,
        role: p2p::Role,
        cancel: p2p::Cancellation,
    ) -> Result<(), String> {
        self.query_with_options(query, connector, role, cancel, false)
    }

    pub(in crate::eng2::resident) fn query_with_options(
        &self,
        query: Query,
        connector: &Connector,
        role: p2p::Role,
        cancel: p2p::Cancellation,
        hole_punching: bool,
    ) -> Result<(), String> {
        match query {
            Query::Introduction {
                address,
                published_address,
                expected,
            } => {
                let seed = expected.fingerprint();
                self.exchange_referrals(
                    || {
                        let peer = connector
                            .introduce(address, expected.clone(), role, cancel.clone())
                            .map_err(|_| "mesh introduction unavailable")?;
                        if peer.role() != p2p::Role::Bootstrap {
                            return Err("mesh introduction endpoint lacks the bootstrap role");
                        }
                        Ok(peer)
                    },
                    published_address.ip(),
                    Some((seed, address)),
                    cancel.clone(),
                )?;
            }
            Query::Neighbor(record) => {
                let address = self.dial(&record)?;
                self.exchange_referrals(
                    || {
                        connector
                            .connect_mesh(
                                &record,
                                address,
                                MeshRoute::Introduction,
                                role,
                                cancel.clone(),
                            )
                            .map_err(|_| "mesh neighbor introduction unavailable")
                    },
                    record.address().ip(),
                    None,
                    cancel.clone(),
                )?;
            }
            Query::Probe(record) => {
                let mut peer = connector
                    .connect_mesh(&record, self.dial(&record)?, MeshRoute::Probe, role, cancel)
                    .map_err(|_| "mesh probe authentication unavailable")?;
                if hole_punching {
                    super::super::mesh_optional::punch(&mut peer)
                        .map_err(|_| "mesh hole-punch probe rejected")?;
                } else {
                    probe(&mut peer).map_err(|_| "mesh probe response rejected")?;
                }
                let mut state = self.lock()?;
                state.dirty |= state.addresses.confirmed(record);
            }
        }
        Ok(())
    }

    fn exchange_referrals(
        &self,
        open: impl Fn() -> Result<Peer<p2p::NativeTlsChannel>, &'static str>,
        source: IpAddr,
        seed: Option<(Hash, SocketAddr)>,
        cancel: p2p::Cancellation,
    ) -> Result<(), String> {
        let deadline = p2p::Deadline::cancellable(INTRODUCTION_TIMEOUT, cancel.clone());
        let mut peer = open()?;
        let identity = peer.peer();
        let now = Instant::now();
        if self
            .lock()?
            .legacy_referrals
            .get(&identity)
            .is_some_and(|until| now < *until)
        {
            return self.learn_from(&mut peer, source, seed, &deadline);
        }
        let probe_deadline = p2p::Deadline::from_started(
            now,
            REFERRAL_TIMEOUT.min(deadline.expires_at().saturating_duration_since(now)),
            cancel,
        );
        match negotiate_referrals(&mut peer, &probe_deadline) {
            Ok(()) => self.learn_from(&mut peer, source, seed, &deadline),
            Err(p2p::Error::Unavailable) => {
                // An old listener closes on the optional probe. Retry the
                // exchange on a fresh stream with the same authentication.
                drop(peer);
                deadline
                    .check()
                    .map_err(|_| "mesh introduction timed out")?;
                let mut peer = open()?;
                self.learn_from(&mut peer, source, seed, &deadline)?;
                let mut state = self.lock()?;
                let now = Instant::now();
                state.legacy_referrals.retain(|_, until| now < *until);
                if state.legacy_referrals.len() < MAX_RECENT_OFFERS {
                    state
                        .legacy_referrals
                        .insert(identity, now + LEGACY_REFERRAL_COOLDOWN);
                }
                Ok(())
            }
            Err(p2p::Error::InvalidProtocol) => Err("mesh referral acknowledgment rejected".into()),
            Err(_) => Err("mesh referral negotiation unavailable".into()),
        }
    }

    fn learn_from(
        &self,
        peer: &mut Peer<p2p::NativeTlsChannel>,
        source: IpAddr,
        seed: Option<(Hash, SocketAddr)>,
        deadline: &p2p::Deadline,
    ) -> Result<(), String> {
        let (offer, generation) = self.self_offer()?;
        let maximum = self.lock()?.list_batch;
        let (confirmed, records) = request(
            peer,
            offer.as_ref(),
            &self.binding,
            maximum,
            |address| self.routes.dial(address).is_some(),
            deadline,
        )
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
            && generation == state.mapping_generation
            && offer
                .as_ref()
                .zip(state.offer.as_ref())
                .is_some_and(|(sent, current)| {
                    sent.address() == current.address() && sent.timestamp() == current.timestamp()
                })
            && (self.advertise.is_some()
                || state
                    .mapped_endpoint
                    .is_some_and(|(_, until, _)| now < until))
        {
            state.confirmed_at = Some(now);
        }
        for record in records {
            if record.descriptor().fingerprint() != self.local {
                state.dirty |= state.addresses.learn_from(record, source);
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
        let deadline = p2p::Deadline::cancellable(INTRODUCTION_TIMEOUT, cancel.clone());
        let (offer, include_new) = receive_offer(&mut peer, &self.binding, &deadline)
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
                state.dirty |= state.addresses.learn_from(record.clone(), source);
                confirmed = true;
                state.dirty |= state.addresses.confirmed(record);
            }
        }
        let records = {
            let state = self.lock()?;
            let seeds = state.seeds.keys().copied().collect();
            sample(
                &state.addresses,
                requester,
                &seeds,
                state.list_batch,
                include_new,
            )?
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
        let active_mapping = state.mapped_endpoint.filter(|(_, until, _)| now < *until);
        let recent = |time: Instant| now.saturating_duration_since(time) <= CONFIRMATION_FRESHNESS;
        let sources = state
            .seeds
            .values()
            .filter(|seed| seed.last_reply.is_some_and(recent))
            .count();
        let mapped_reachable = active_mapping
            .is_some_and(|(address, _, _)| self.routes.accepts_local(address))
            && state.confirmed_at.is_some_and(recent);
        let mapping_failure = if state.mapped_endpoint.is_some() && active_mapping.is_none() {
            Some("lease_expired")
        } else {
            state.mapping_failure.or_else(|| {
                (active_mapping.is_some() && !mapped_reachable).then_some("callback_unverified")
            })
        };
        Ok(serde_json::json!({
            "verified_addresses": verified,
            "pending_addresses": pending,
            "introduction_sources": sources,
            "single_introduction_source": sources == 1,
            "reachable": mapped_reachable || (self.advertise.is_some() && state.confirmed_at.is_some_and(recent)),
            "advertisement_enabled": self.advertise.is_some() || self.mapping_configured,
            "port_mapping_enabled": self.mapping_configured,
            "port_mapping_lease": active_mapping.is_some(),
            "port_mapping_reachable": mapped_reachable,
            "port_mapping_failure_code": mapping_failure,
            "port_mapping_protocol": active_mapping.map(|(_, _, protocol)| protocol.name()),
            "port_mapping_external_port": active_mapping.map(|(address, _, _)| address.port()),
            "address_book_persisted": state.persisted,
        }))
    }
}

impl State {
    fn schedule_probe(&mut self, now: Instant, local: Hash) -> Result<Option<Query>, String> {
        if now < self.next_probe || self.addresses.counts().1 == 0 {
            return Ok(None);
        }
        let Some(record) = self
            .addresses
            .probe(&nonce()?, &BTreeSet::from([local]), now)
        else {
            return Ok(None);
        };
        self.next_probe = now + PROBE_INTERVAL;
        self.probe_turn = false;
        Ok(Some(Query::Probe(record)))
    }
}
