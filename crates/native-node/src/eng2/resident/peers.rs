//! Bounded fixed-destination connection lifecycle. Endpoint values never enter status.

use super::super::{
    connector::{Connector, MESH_RENEWAL_VERSION, MeshRoute, RouteAdmission},
    network,
    transport::Peer,
};
use super::*;
use super::{
    mesh_address_book::network_group,
    mesh_discovery::{self, Discovery, Query},
};
use crate::identity::endpoint::SignedEndpoint;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread::JoinHandle,
};

mod lanes;
mod renewal;
use lanes::lane_session;
pub(super) const MAX_WORKERS: usize = 8;
const MAX_TOTAL_WORKERS: usize = 3 * MAX_WORKERS;
const MAX_PENDING_INBOUND: usize = 8;
const MAX_OUTBOUND_PER_GROUP: usize = 2;
const CHECKPOINT_STALL_BLOCKS: u64 = 48;
const ISOLATION_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const ISOLATION_NEIGHBORS: usize = 2;
const BEHIND_ROTATION_INTERVAL: Duration = Duration::from_secs(20 * 60);
const BEHIND_ROTATION_PROTECTED: usize = 4;
use super::super::transport::lanes::Lane;
const WORKER_BYTES: usize = 2 * 1024 * 1024 + 65536;
const ROUND_BLOCKS: u16 = 8;
const ROUND_RECORDS: usize = 8;

struct Isolation {
    head: Option<(u64, Hash)>,
    last_progress: Instant,
    active: bool,
    episodes: u64,
}

impl Isolation {
    fn new(now: Instant) -> Self {
        Self {
            head: None,
            last_progress: now,
            active: false,
            episodes: 0,
        }
    }

    fn observe(&mut self, now: Instant, head: (u64, Hash), finalized: Option<u64>) -> bool {
        if self.head != Some(head) {
            self.head = Some(head);
            self.last_progress = now;
        }
        let active = checkpoint_stalled(head.0, finalized)
            || now.saturating_duration_since(self.last_progress) >= ISOLATION_TIMEOUT;
        let triggered = active && !self.active;
        self.active = active;
        if triggered {
            self.episodes = self.episodes.saturating_add(1);
        }
        triggered
    }
}

pub(super) fn checkpoint_stalled(height: u64, finalized: Option<u64>) -> bool {
    height.saturating_sub(finalized.unwrap_or(0)) > CHECKPOINT_STALL_BLOCKS
}
#[derive(Clone, Copy, Default)]
struct PhaseSpan {
    start: Option<Instant>,
    end: Option<Instant>,
    // 0 not entered, 1 in progress, 2 returned Ok, 3 returned Err.
    outcome: u8,
}
#[derive(Clone, Copy, Default)]
struct RoundRecord {
    sequence: u64,
    checked_head: Option<(u64, Hash)>,
    accepted: u16,
    phases: [PhaseSpan; 3],
}
impl RoundRecord {
    fn json(self, connection: u64, origin: Instant) -> Value {
        use super::super::accept_observation::monotonic_ns;
        json!({"connection":connection,"sequence":self.sequence,
            "checked_head":head_json(self.checked_head),"accepted":self.accepted,
            "phases":self.phases.map(|phase|json!([
                monotonic_ns(phase.start,origin),monotonic_ns(phase.end,origin),phase.outcome]))})
    }
}
#[derive(Clone, Copy, Default)]
struct ConnectionDiagnostic {
    ordinal: u64,
    initiator: bool,
    exit_code: Option<&'static str>,
    sequence: u64,
    cursor: usize,
    overwritten: u64,
    unavailable: bool,
    rounds: [Option<RoundRecord>; ROUND_RECORDS],
    latest_fetch: Option<super::super::accept_observation::FetchTiming>,
    overwritten_fetches: u64,
}
impl ConnectionDiagnostic {
    fn begin(&mut self) {
        let Some(sequence) = self.sequence.checked_add(1) else {
            self.unavailable = true;
            return;
        };
        self.sequence = sequence;
        if self.rounds[self.cursor].is_some() {
            self.overwritten = self.overwritten.saturating_add(1);
        }
        let mut round = RoundRecord {
            sequence,
            ..Default::default()
        };
        round.phases[0].start = Some(Instant::now());
        round.phases[0].outcome = 1;
        self.rounds[self.cursor] = Some(round);
        self.cursor = (self.cursor + 1) % ROUND_RECORDS;
    }
    fn current(&mut self) -> Option<&mut RoundRecord> {
        if self.unavailable {
            return None;
        }
        self.rounds[(self.cursor + ROUND_RECORDS - 1) % ROUND_RECORDS].as_mut()
    }
}
#[derive(Clone, Copy)]
struct ConnectionObservation {
    diagnostic: ConnectionDiagnostic,
    last_round: Option<Instant>,
    caught_up: bool,
    completed_head: Option<(u64, Hash)>,
    checkpoint_head: Option<(u64, Hash)>,
}
#[derive(Clone, Copy)]
struct WorkerExitDiagnostic {
    code: &'static str,
    outbound: bool,
    lane: u8,
    retry_until: Option<Instant>,
    failures: u32,
}
pub(super) struct NetworkObservation {
    at: Instant,
    invalidations: u64,
    disconnections: u64,
    last_disconnect: Option<ConnectionDiagnostic>,
    worker_exits: u64,
    last_worker_exit: Option<WorkerExitDiagnostic>,
    connections: [Option<ConnectionObservation>; MAX_WORKERS],
    mesh_session_counts: Option<[usize; 3]>,
    planned_renewals: u64,
    last_planned_renewal: Option<(u64, Instant)>,
    discovery: Option<Value>,
}
fn head_json(head: Option<(u64, Hash)>) -> Value {
    head.map(|(height, id)| json!({"height":height,"id":crate::local::hex(&id)}))
        .unwrap_or(Value::Null)
}
impl NetworkObservation {
    pub(super) fn json(self, origin: Instant) -> Value {
        use super::super::accept_observation::monotonic_ns;
        let mut rounds = Vec::with_capacity(MAX_WORKERS * ROUND_RECORDS);
        let connections: Vec<_> = self.connections.into_iter().flatten().map(|item| {
            let d = item.diagnostic;
            rounds.extend((0..ROUND_RECORDS).filter_map(|i|d.rounds[(d.cursor+i)%ROUND_RECORDS])
                .map(|round|round.json(d.ordinal,origin)));
            json!({"ordinal":d.ordinal,"initiator":d.initiator,"overwritten_rounds":d.overwritten,
                "unavailable":d.unavailable,"caught_up":item.caught_up,
                "completed_head":head_json(item.completed_head),"checkpoint_head":head_json(item.checkpoint_head),
                "last_complete":monotonic_ns(item.last_round,origin),
                "latest_fetch":d.latest_fetch.map(|fetch|fetch.json(origin)),
                "overwritten_fetches":d.overwritten_fetches})
        }).collect();
        let mut observation = json!({"scope":"sampled_snapshot","exact_readiness_transitions":false,
            "observed_monotonic_ns":monotonic_ns(Some(self.at),origin),"freshness_ns":"30000000000",
            "invalidations":self.invalidations,"disconnections":self.disconnections,
            "planned_renewals":self.planned_renewals,
            "last_planned_renewal":self.last_planned_renewal.map(|(ordinal, at)|json!({
                "ordinal":ordinal,"at_monotonic_ns":monotonic_ns(Some(at),origin)})),
            "closed_history_complete":false,"connections":connections,"rounds":rounds,
            "worker_exits":self.worker_exits,"last_worker_exit":self.last_worker_exit.map(|exit|json!({
                "code":exit.code,"outbound":exit.outbound,"lane":exit.lane,"failures":exit.failures,
                "retry_until_monotonic_ns":monotonic_ns(exit.retry_until,origin)})),
            "last_disconnect":self.last_disconnect.map(|d|json!({"ordinal":d.ordinal,
                "initiator":d.initiator,"code":d.exit_code,
                "last_round":d.rounds[(d.cursor+ROUND_RECORDS-1)%ROUND_RECORDS].map(|r|r.json(d.ordinal,origin)),
                "latest_fetch":d.latest_fetch.map(|fetch|fetch.json(origin))}))});
        if let Some([inbound, outbound, reserved]) = self.mesh_session_counts {
            observation["mesh_sessions"] = json!({
                "inbound": inbound,
                "outbound": outbound,
                "reserved": reserved,
                "omitted_from_sample": (inbound + outbound + reserved).saturating_sub(MAX_WORKERS),
            });
        }
        if let Some(discovery) = self.discovery {
            observation["mesh_discovery"] = discovery;
        }
        observation
    }
}
const _: () = assert!(std::mem::size_of::<RoundRecord>() <= 256);
pub(super) const fn diagnostic_storage_bytes() -> usize {
    MAX_WORKERS * (std::mem::size_of::<ConnectionDiagnostic>() + std::mem::size_of::<u64>())
        + std::mem::size_of::<Option<ConnectionDiagnostic>>()
        + 5 * std::mem::size_of::<u64>()
        + std::mem::size_of::<Option<(u64, Instant)>>()
        + std::mem::size_of::<Option<WorkerExitDiagnostic>>()
}

struct Connection {
    diagnostic: ConnectionDiagnostic,
    last_round: Option<Instant>,
    caught_up: bool,
    checkpoint_head: Option<(u64, Hash)>,
    completed_head: Option<(u64, Hash)>,
    behind_since: Option<Instant>,
    mesh: bool,
    seed: bool,
    inbound: Option<InboundPeer>,
    renewable: bool,
    staged: Option<renewal::Candidate>,
}

struct InboundPeer {
    group: [u8; 5],
    cancel: p2p::Cancellation,
    last_block: Option<Instant>,
    control_round: Option<Duration>,
}

fn inbound_victim(status: &StatusInner) -> Option<&InboundPeer> {
    let mut candidates: Vec<_> = status
        .connections
        .values()
        .filter_map(|connection| {
            connection
                .inbound
                .as_ref()
                .map(|peer| (connection.diagnostic.ordinal, peer))
        })
        .collect();
    // Keep a single eviction in flight until its connection has closed.
    if candidates
        .iter()
        .any(|(_, peer)| peer.cancel.is_cancelled())
    {
        return None;
    }
    let mut groups = BTreeMap::new();
    for (_, peer) in &candidates {
        *groups.entry(peer.group).or_insert(0usize) += 1;
    }
    candidates.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    let mut protected = BTreeSet::new();
    protected.extend(
        candidates
            .iter()
            .take(candidates.len() / 2)
            .map(|(ordinal, _)| *ordinal),
    );

    let mut diverse = candidates.clone();
    diverse.sort_unstable_by_key(|(ordinal, peer)| (groups[&peer.group], *ordinal));
    let mut seen = BTreeSet::new();
    protected.extend(
        diverse
            .iter()
            .filter(|(_, peer)| seen.insert(peer.group))
            .take(4)
            .map(|(ordinal, _)| *ordinal),
    );

    let mut contributors: Vec<_> = candidates
        .iter()
        .filter_map(|(ordinal, peer)| {
            peer.last_block
                .map(|time| (std::cmp::Reverse(time), *ordinal))
        })
        .collect();
    contributors.sort_unstable();
    protected.extend(contributors.into_iter().take(4).map(|(_, ordinal)| ordinal));

    let mut quick: Vec<_> = candidates
        .iter()
        .filter_map(|(ordinal, peer)| peer.control_round.map(|time| (time, *ordinal)))
        .collect();
    quick.sort_unstable();
    protected.extend(quick.into_iter().take(8).map(|(_, ordinal)| ordinal));

    candidates
        .into_iter()
        .filter(|(ordinal, _)| !protected.contains(ordinal))
        .max_by_key(|(ordinal, peer)| (groups[&peer.group], *ordinal))
        .map(|(_, peer)| peer)
}

#[derive(Clone, Copy)]
enum SessionClass {
    Inbound = 0,
    Outbound = 1,
    Reserved = 2,
}
#[derive(Default)]
struct StatusInner {
    connections: BTreeMap<Hash, Connection>,
    lane_supported: BTreeSet<Hash>,
    lanes: BTreeSet<(Hash, u8)>,
    rounds: u64,
    next_connection: u64,
    invalidations: u64,
    disconnections: u64,
    planned_renewals: u64,
    last_planned_renewal: Option<(u64, Instant)>,
    last_disconnect: Option<ConnectionDiagnostic>,
    worker_exits: u64,
    last_worker_exit: Option<WorkerExitDiagnostic>,
    discovery: Option<Value>,
    isolation_active: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerReadiness {
    Ready,
    NoConnectedPeers,
    NoCompletedPeerRound,
    PeerRoundStale,
    PeerRoundHeadMismatch,
    PeerRoundHeadUnavailable,
    PeerCatchupInProgress,
}
impl PeerReadiness {
    pub(super) fn is_ready(self) -> bool {
        self == Self::Ready
    }
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NoConnectedPeers => "no_connected_peers",
            Self::NoCompletedPeerRound => "no_completed_peer_round",
            Self::PeerRoundStale => "peer_round_stale",
            Self::PeerRoundHeadMismatch => "peer_round_head_mismatch",
            Self::PeerRoundHeadUnavailable => "peer_round_head_unavailable",
            Self::PeerCatchupInProgress => "peer_catchup_in_progress",
        }
    }
    fn classify(status: &StatusInner, head: (u64, Hash), now: Instant) -> Self {
        if status.connections.is_empty() {
            return Self::NoConnectedPeers;
        }
        if status
            .connections
            .values()
            .all(|connection| connection.last_round.is_none())
        {
            return Self::NoCompletedPeerRound;
        }
        let fresh = |connection: &&Connection| {
            connection
                .last_round
                .is_some_and(|last| now.saturating_duration_since(last) <= READY_FRESHNESS)
        };
        if status
            .connections
            .values()
            .filter(fresh)
            .any(|connection| connection.caught_up && connection.completed_head == Some(head))
        {
            return Self::Ready;
        }
        if !status
            .connections
            .values()
            .any(|connection| fresh(&connection))
        {
            return Self::PeerRoundStale;
        }
        // Report the most complete fresh evidence. A new wrong-head round
        // cannot refresh a stale matching-head round from a different peer.
        if status
            .connections
            .values()
            .filter(fresh)
            .any(|connection| connection.caught_up && connection.completed_head.is_some())
        {
            return Self::PeerRoundHeadMismatch;
        }
        if status
            .connections
            .values()
            .filter(fresh)
            .any(|connection| connection.caught_up)
        {
            return Self::PeerRoundHeadUnavailable;
        }
        Self::PeerCatchupInProgress
    }
}
#[derive(Default)]
pub(crate) struct NetworkStatus {
    inner: Mutex<StatusInner>,
    lane_identities: BTreeSet<Hash>,
    mesh_limits: Option<config::MeshLimits>,
    mesh_checkpoints: mesh_checkpoints::Relay,
    mesh_uploads: Arc<super::super::transport::mesh_upload::Uploads>,
    mesh_policy: Mutex<Option<super::super::mesh_policy::PersistentSchedule>>,
    mesh_guard: super::mesh_peer_guard::Guard,
    #[cfg(test)]
    checkpoint_references: BTreeSet<Hash>,
}
pub(super) struct Snapshot {
    pub connections: usize,
    pub header_lanes: usize,
    pub body_lanes: usize,
    #[cfg(test)]
    pub ready: bool,
    pub last_round_age_ms: Option<String>,
    pub rounds: u64,
}
pub(crate) struct Connected {
    status: Arc<NetworkStatus>,
    peer: Hash,
    ordinal: u64,
    exit_code: Option<&'static str>,
}
impl Drop for Connected {
    fn drop(&mut self) {
        if let Ok(mut status) = self.status.inner.lock()
            && let Some(mut connection) = status.connections.remove(&self.peer)
        {
            status.lane_supported.remove(&self.peer);
            connection.diagnostic.exit_code = self.exit_code;
            status.last_disconnect = Some(connection.diagnostic);
            status.disconnections = status.disconnections.saturating_add(1);
        }
    }
}
#[cfg(test)]
pub(crate) struct CheckpointReady<'a> {
    _guard: std::sync::MutexGuard<'a, StatusInner>,
}
impl NetworkStatus {
    pub(super) fn body_sources(&self) -> Result<BTreeSet<Hash>, String> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| "peer status lock poisoned")?
            .lanes
            .iter()
            .filter(|(_, lane)| *lane == Lane::Bodies as u8)
            .map(|(peer, _)| *peer)
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn expire_checkpoint_round_for_test(&self, peer: Hash) {
        self.inner
            .lock()
            .unwrap()
            .connections
            .get_mut(&peer)
            .unwrap()
            .last_round = Some(Instant::now() - Duration::from_secs(31));
    }
    /// Only independently pinned configuration identities can establish or block
    /// checkpoint readiness. Open miner ingress supplies no reference evidence.
    #[cfg(test)]
    pub(crate) fn new(checkpoint_references: impl IntoIterator<Item = Hash>) -> Self {
        Self::with_pinned_peers(checkpoint_references.into_iter().map(|peer| (peer, true)))
    }
    /// Lane identity pins do not themselves confer checkpoint reference status.
    pub(crate) fn with_pinned_peers(peers: impl IntoIterator<Item = (Hash, bool)>) -> Self {
        let mut lane_identities = BTreeSet::new();
        #[cfg(test)]
        let mut checkpoint_references = BTreeSet::new();
        for (peer, _checkpoint_reference) in peers {
            lane_identities.insert(peer);
            #[cfg(test)]
            if _checkpoint_reference {
                checkpoint_references.insert(peer);
            }
        }
        Self {
            inner: Mutex::default(),
            lane_identities,
            mesh_limits: None,
            mesh_checkpoints: mesh_checkpoints::Relay::default(),
            mesh_uploads: Arc::default(),
            mesh_policy: Mutex::default(),
            mesh_guard: super::mesh_peer_guard::Guard::default(),
            #[cfg(test)]
            checkpoint_references,
        }
    }
    pub(super) fn with_mesh_limits(mut self, limits: Option<config::MeshLimits>) -> Self {
        self.mesh_limits = limits;
        self
    }

    fn policy(
        &self,
    ) -> Result<
        std::sync::MutexGuard<'_, Option<super::super::mesh_policy::PersistentSchedule>>,
        String,
    > {
        self.mesh_policy
            .lock()
            .map_err(|_| "mesh network policy unavailable".into())
    }

    fn policy_limits(&self) -> Result<super::super::mesh_policy::Limits, String> {
        Ok(self
            .policy()?
            .as_ref()
            .and_then(|schedule| schedule.active())
            .map(|policy| policy.limits().clone())
            .unwrap_or_default())
    }

    fn minimum_mesh_protocol(&self) -> Result<u16, String> {
        Ok(self
            .policy()?
            .as_ref()
            .and_then(|schedule| schedule.active())
            .map_or(1, |policy| policy.limits().minimum_protocol))
    }

    fn permits_mesh_protocol(&self, version: Option<u16>) -> Result<bool, String> {
        match version {
            Some(version) => Ok(version >= self.minimum_mesh_protocol()?),
            None => Ok(true),
        }
    }

    pub(super) fn invalid_mesh_data(&self, peer: Hash, now: Instant) {
        if let Ok(limits) = self.policy_limits() {
            self.mesh_guard.invalid(
                peer,
                now,
                Duration::from_secs(u64::from(limits.invalid_data_ban_minutes) * 60),
            );
        }
    }

    fn mesh_capacity(&self, configured: config::MeshLimits) -> Result<(usize, usize), String> {
        let schedule = self.policy()?;
        Ok(schedule.as_ref().and_then(|policy| policy.active()).map_or(
            (configured.inbound, config::MeshLimits::OUTBOUND),
            |policy| {
                (
                    usize::from(policy.limits().inbound),
                    usize::from(policy.limits().outbound),
                )
            },
        ))
    }

    fn session_class(&self, peer: &Hash, initiator: bool, seed: bool) -> SessionClass {
        if seed || self.lane_identities.contains(peer) {
            SessionClass::Reserved
        } else if initiator {
            SessionClass::Outbound
        } else {
            SessionClass::Inbound
        }
    }

    fn session_counts(&self, status: &StatusInner) -> [usize; 3] {
        let mut counts = [0; 3];
        for (peer, connection) in &status.connections {
            counts[self.session_class(peer, connection.diagnostic.initiator, connection.seed)
                as usize] += 1;
        }
        counts
    }

    fn admit_lane(&self, peer: Hash, lane: Lane) -> Result<Option<u64>, String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let Some(connection) = status.connections.get(&peer) else {
            return Ok(None);
        };
        if (!connection.mesh && !self.lane_identities.contains(&peer))
            || status.lanes.len()
                >= 2 * self.mesh_limits.map_or(MAX_WORKERS, |limits| {
                    self.lane_identities.len() + limits.inbound.max(512) + 16 + ISOLATION_NEIGHBORS
                })
            || status.lanes.contains(&(peer, lane as u8))
        {
            return Ok(None);
        }
        let ordinal = status
            .next_connection
            .checked_add(1)
            .ok_or("lane connection ordinal exhausted")?;
        status.lanes.insert((peer, lane as u8));
        status.next_connection = ordinal;
        Ok(Some(ordinal))
    }

    fn has_session(&self, peer: Hash) -> Result<bool, String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        Ok(status.connections.contains_key(&peer))
    }
    #[cfg(test)]
    pub(crate) fn connected(self: &Arc<Self>, peer: Hash) -> Result<Connected, String> {
        self.admit_session(peer, false, false)
    }

    #[cfg(test)]
    fn admit_session(
        self: &Arc<Self>,
        peer: Hash,
        initiator: bool,
        mesh: bool,
    ) -> Result<Connected, String> {
        self.admit_session_from(peer, initiator, mesh, false, None)
    }

    fn admit_session_from(
        self: &Arc<Self>,
        peer: Hash,
        initiator: bool,
        mesh: bool,
        seed: bool,
        inbound: Option<InboundPeer>,
    ) -> Result<Connected, String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let full = match self.mesh_limits {
            None => status.connections.len() >= MAX_WORKERS,
            Some(limits) => {
                let class = self.session_class(&peer, initiator, seed);
                let maximum = match class {
                    SessionClass::Inbound => self.mesh_capacity(limits)?.0,
                    SessionClass::Outbound => {
                        self.mesh_capacity(limits)?.1
                            + ISOLATION_NEIGHBORS * usize::from(status.isolation_active)
                    }
                    SessionClass::Reserved => self.lane_identities.len() + 2,
                };
                self.session_counts(&status)[class as usize] >= maximum
            }
        };
        if status.connections.contains_key(&peer) {
            return Err("duplicate or excessive established session".into());
        }
        if full {
            if inbound.is_some()
                && let Some(victim) = inbound_victim(&status)
            {
                // Its live worker owns the slot until it observes cancellation.
                victim.cancel.cancel();
            }
            return Err("duplicate or excessive established session".into());
        }
        let ordinal = status.next_connection.checked_add(1).unwrap_or(0);
        status.next_connection = status.next_connection.saturating_add(1);
        status.connections.insert(
            peer,
            Connection {
                diagnostic: ConnectionDiagnostic {
                    ordinal,
                    initiator,
                    unavailable: ordinal == 0,
                    ..Default::default()
                },
                last_round: None,
                caught_up: false,
                checkpoint_head: None,
                completed_head: None,
                behind_since: None,
                mesh,
                seed,
                inbound,
                renewable: false,
                staged: None,
            },
        );
        Ok(Connected {
            status: self.clone(),
            peer,
            ordinal,
            exit_code: None,
        })
    }
    pub(crate) fn begin_round(&self, peer: Hash) -> Result<(), String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let entry = status
            .connections
            .get_mut(&peer)
            .ok_or("established session disappeared")?;
        entry.checkpoint_head = None;
        entry.diagnostic.begin();
        Ok(())
    }
    fn observe_phase(
        &self,
        peer: Hash,
        phase: usize,
        ok: bool,
        checked: Option<(u16, Option<(u64, Hash)>)>,
        fetch: Option<(Option<super::super::accept_observation::FetchTiming>, u64)>,
    ) {
        let Ok(mut status) = self.inner.lock() else {
            return;
        };
        let Some(entry) = status.connections.get_mut(&peer) else {
            return;
        };
        if let Some((fetch, overwritten)) = fetch {
            entry.diagnostic.latest_fetch = fetch.or(entry.diagnostic.latest_fetch);
            entry.diagnostic.overwritten_fetches = overwritten;
        }
        let Some(round) = entry.diagnostic.current() else {
            return;
        };
        let Some(span) = round.phases.get_mut(phase) else {
            return;
        };
        let now = Instant::now();
        span.end = Some(now);
        span.outcome = if ok { 2 } else { 3 };
        if let Some((accepted, head)) = checked {
            round.accepted = accepted;
            round.checked_head = head;
            if let Some(peer) = &mut entry.inbound {
                if accepted > 0 {
                    peer.last_block = Some(now);
                } else if head.is_some() {
                    peer.control_round = span.start.map(|started| now - started);
                }
            }
        }
        if ok && phase < 2 {
            round.phases[phase + 1].start = Some(now);
            round.phases[phase + 1].outcome = 1;
        }
    }
    fn note_verified_prefix(&self, peer: Hash, behind: bool, now: Instant) -> Result<(), String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        if let Some(entry) = status.connections.get_mut(&peer) {
            entry.behind_since = behind.then(|| entry.behind_since.unwrap_or(now));
        }
        Ok(())
    }

    fn outbound_behind(&self, now: Instant) -> Result<Vec<Hash>, String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let mut outgoing: Vec<_> = status
            .connections
            .iter()
            .filter(|(peer, entry)| {
                entry.mesh
                    && matches!(
                        self.session_class(peer, entry.diagnostic.initiator, entry.seed),
                        SessionClass::Outbound
                    )
            })
            .collect();
        outgoing.sort_unstable_by_key(|(_, entry)| entry.diagnostic.ordinal);
        Ok(outgoing
            .into_iter()
            .skip(BEHIND_ROTATION_PROTECTED)
            .filter_map(|(peer, entry)| {
                entry
                    .behind_since
                    .filter(|since| {
                        now.saturating_duration_since(*since) >= BEHIND_ROTATION_INTERVAL
                            && entry.last_round.is_some_and(|last| {
                                now.saturating_duration_since(last) <= READY_FRESHNESS
                            })
                    })
                    .map(|_| *peer)
            })
            .collect())
    }

    pub(super) fn note_block_source(&self, source: Hash) {
        if let Ok(mut status) = self.inner.lock()
            && let Some(peer) = status
                .connections
                .get_mut(&source)
                .and_then(|connection| connection.inbound.as_mut())
        {
            peer.last_block = Some(Instant::now());
        }
    }
    pub(super) fn observed_readiness_at(
        &self,
        head: (u64, Hash),
    ) -> Result<(PeerReadiness, NetworkObservation), String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let at = Instant::now();
        let mut entries = status.connections.values();
        let connections = std::array::from_fn(|_| {
            entries.next().map(|entry| ConnectionObservation {
                diagnostic: entry.diagnostic,
                last_round: entry.last_round,
                caught_up: entry.caught_up,
                completed_head: entry.completed_head,
                checkpoint_head: entry.checkpoint_head,
            })
        });
        Ok((
            PeerReadiness::classify(&status, head, at),
            NetworkObservation {
                at,
                invalidations: status.invalidations,
                disconnections: status.disconnections,
                planned_renewals: status.planned_renewals,
                last_planned_renewal: status.last_planned_renewal,
                last_disconnect: status.last_disconnect,
                worker_exits: status.worker_exits,
                last_worker_exit: status.last_worker_exit,
                connections,
                mesh_session_counts: self.mesh_limits.map(|_| self.session_counts(&status)),
                discovery: status.discovery.clone(),
            },
        ))
    }
    /// Evidence comes from the block pull's owner critical section, carried
    /// unchanged through completion of the checkpoint and transaction phases.
    pub(crate) fn round(
        &self,
        peer: Hash,
        accepted: u16,
        checked_head: Option<(u64, Hash)>,
    ) -> Result<(), String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let entry = status
            .connections
            .get_mut(&peer)
            .ok_or("established session disappeared")?;
        entry.last_round = Some(Instant::now());
        entry.caught_up = accepted < ROUND_BLOCKS;
        entry.checkpoint_head = if entry.caught_up { checked_head } else { None };
        entry.completed_head = entry.checkpoint_head;
        status.rounds = status
            .rounds
            .checked_add(1)
            .ok_or("connection round counter exhausted")?;
        Ok(())
    }
    /// This guard cannot be created from a caller's asserted readiness boolean.
    /// Hold it through proposal creation or signing; disconnect and round-start
    /// updates cannot race between this check and the protected operation.
    #[cfg(test)]
    pub(crate) fn checkpoint_ready(
        &self,
        head: (u64, Hash),
    ) -> Result<CheckpointReady<'_>, String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let mut references = guard
            .connections
            .iter()
            .filter(|(peer, _)| self.checkpoint_references.contains(*peer))
            .map(|(_, connection)| connection)
            .peekable();
        if references.peek().is_none()
            || !references.all(|connection| {
                connection.checkpoint_head == Some(head)
                    && connection.caught_up
                    && connection
                        .last_round
                        .is_some_and(|last| last.elapsed() <= READY_FRESHNESS)
            })
        {
            return Err(
                "checkpoint signer is waiting for a current authenticated peer round".into(),
            );
        }
        Ok(CheckpointReady { _guard: guard })
    }
    /// A completed round for another tip cannot authorize work on this one.
    pub(super) fn ready_at(&self, head: (u64, Hash)) -> Result<bool, String> {
        Ok(self.readiness_at(head)?.is_ready())
    }
    /// Classification and the original readiness predicate use the same lock
    /// and monotonic instant. Codes confer no synchronization authority.
    pub(super) fn readiness_at(&self, head: (u64, Hash)) -> Result<PeerReadiness, String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        Ok(PeerReadiness::classify(&status, head, Instant::now()))
    }
    pub(super) fn invalidate_head_evidence(&self) -> Result<(), String> {
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        status.invalidations = status.invalidations.saturating_add(1);
        for connection in status.connections.values_mut() {
            connection.completed_head = None;
            connection.checkpoint_head = None;
            connection.caught_up = false;
        }
        Ok(())
    }
    pub(super) fn snapshot(&self) -> Result<Snapshot, String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        Ok(Snapshot {
            connections: status.connections.len(),
            header_lanes: status
                .lanes
                .iter()
                .filter(|(_, lane)| *lane == Lane::Headers as u8)
                .count(),
            body_lanes: status
                .lanes
                .iter()
                .filter(|(_, lane)| *lane == Lane::Bodies as u8)
                .count(),
            #[cfg(test)]
            ready: status.connections.values().any(|c| {
                c.caught_up && c.last_round.is_some_and(|t| t.elapsed() <= READY_FRESHNESS)
            }),
            last_round_age_ms: status
                .connections
                .values()
                .filter_map(|c| c.last_round)
                .max()
                .map(|t| t.elapsed().as_millis().to_string()),
            rounds: status.rounds,
        })
    }
}
enum Job {
    Dial(SocketAddr, Hash, Option<Lane>),
    DialSeed(SocketAddr, p2p::ExpectedPeer, Option<Lane>),
    DialMesh(SignedEndpoint, Option<Lane>, bool),
    Discover(Query),
    Accept(TcpStream, Instant, Option<p2p::Reservation>, RouteAdmission),
}
struct Worker {
    handle: JoinHandle<Result<(), String>>,
    outbound: Option<(Hash, u8)>,
    authenticated: Arc<AtomicBool>,
    discover: bool,
    mesh_primary: Option<SignedEndpoint>,
    seed: Option<(Hash, SocketAddr)>,
    isolation_extra: bool,
    retire: Option<Arc<AtomicBool>>,
}
struct AdmissionWorker {
    handle: Option<JoinHandle<Result<(), String>>>,
    cancel: p2p::Cancellation,
}
impl AdmissionWorker {
    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }
    fn join(mut self) -> Result<(), String> {
        self.handle
            .take()
            .expect("retained body admission worker")
            .join()
            .map_err(|_| "body admission worker panicked")?
    }
}
impl Drop for AdmissionWorker {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.cancel.cancel();
            let _ = handle.join();
        }
    }
}
struct Backoff {
    failures: u32,
    until: Instant,
}
impl Backoff {
    fn after_exit(previous: Option<&Self>, authenticated: bool, now: Instant, jitter: u32) -> Self {
        let failures = if authenticated {
            0
        } else {
            previous.map_or(1, |b| b.failures.saturating_add(1))
        };
        // Keep jitter even at the ceiling so a group of peers does not retry
        // in lockstep after a shared outage.
        let base_ms = (1_000 << failures.saturating_sub(1).min(6)).min(48_000);
        let delay_ms = base_ms + u64::from(jitter) % (base_ms / 4 + 1);
        Self {
            failures,
            until: now + Duration::from_millis(delay_ms),
        }
    }
    fn ready(&self, now: Instant) -> bool {
        now >= self.until
    }
}
fn session(
    mut peer: Peer<p2p::NativeTlsChannel>,
    initiator: bool,
    shared: &Arc<Shared>,
    lane: Option<Lane>,
    inbound: Option<(p2p::Reservation, SocketAddr, p2p::Cancellation)>,
    retire: Option<&AtomicBool>,
    discovery: Option<&Discovery>,
    seed: bool,
    mut dialer: Option<renewal::Dialer>,
) -> Result<(), String> {
    let fingerprint = peer.peer();
    peer.bind_mesh_uploads(shared.network.mesh_uploads.clone(), shared.cancel.clone());
    if initiator {
        if let Some(lane) = lane {
            return lane_session(peer, None, lane, shared);
        }
    } else {
        let initial = peer
            .receive_request()
            .map_err(|_| "initial authenticated request rejected")?;
        if let super::super::transport::Request::Header { height } = initial.1
            && let Some(lane) = Lane::from_height(height)
        {
            drop(inbound);
            return lane_session(peer, Some(initial.0), lane, shared);
        }
        peer.retain_initial_request(initial)
            .map_err(|_| "initial request ownership rejected")?;
    }
    let mesh = peer.is_mesh_session();
    let candidate = inbound
        .as_ref()
        .filter(|_| mesh && !shared.network.lane_identities.contains(&fingerprint))
        .map(|(_, address, cancel)| InboundPeer {
            group: network_group(*address),
            cancel: cancel.clone(),
            last_block: None,
            control_round: None,
        });
    let mut connected =
        shared
            .network
            .admit_session_from(fingerprint, initiator, mesh, seed, candidate)?;
    drop(inbound);
    let renewable = peer
        .mesh_protocol()
        .is_some_and(|version| version >= MESH_RENEWAL_VERSION);
    if renewable {
        let mut status = shared
            .network
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        status
            .connections
            .get_mut(&fingerprint)
            .ok_or("established session disappeared")?
            .renewable = true;
    }
    let result: Result<(), String> = (|| {
        let lanes = mesh || shared.network.lane_identities.contains(&fingerprint);
        if lanes {
            peer.allow_inbound_lanes();
        }
        #[cfg(all(test, unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
        {
            peer.main_fetch_trace_run = shared.block_events.main_fetch_trace_run();
        }
        peer.observe_connection(connected.ordinal);
        let mut sequence = network::Sequence::default();
        let mut checkpoint_cursor = 0;
        let mut policy_round = 0u8;
        if initiator
            && lanes
            && peer
                .probe_lanes(sequence.next().map_err(|_| "peer sequence exhausted")?)
                .map_err(|_| "optional lane probe failed")?
        {
            shared
                .network
                .inner
                .lock()
                .map_err(|_| "connection registry lock poisoned")?
                .lane_supported
                .insert(fingerprint);
        }
        while !shared.cancel.is_cancelled()
            && retire.is_none_or(|retire| !retire.load(Ordering::Acquire))
            && (!mesh
                || shared
                    .network
                    .mesh_guard
                    .admits_peer(fingerprint, Instant::now()))
            && shared.network.permits_mesh_protocol(peer.mesh_protocol())?
        {
            if mesh {
                peer.begin_mesh_main_round(shared.network.policy_limits()?.receipt_ceiling_seconds);
            }
            let checkpoint_headers = shared
                .checkpoint_observer
                .lock()
                .map_err(|_| "checkpoint observer lock poisoned")?
                .retained_target();
            let mut round_started = initiator;
            let round = if initiator {
                shared.network.begin_round(fingerprint)?;
                network::initiate_with_checkpoint_headers(
                    &mut peer,
                    &shared.owner,
                    &mut sequence,
                    network::Limits {
                        blocks: ROUND_BLOCKS,
                    },
                    checkpoint_headers,
                )
            } else {
                network::respond_with_checkpoint_headers(
                    &mut peer,
                    &shared.owner,
                    &mut sequence,
                    network::Limits {
                        blocks: ROUND_BLOCKS,
                    },
                    || {
                        shared.network.begin_round(fingerprint)?;
                        round_started = true;
                        Ok(())
                    },
                    checkpoint_headers,
                )
            };
            if round_started {
                shared.network.observe_phase(
                    fingerprint,
                    0,
                    round.is_ok(),
                    round
                        .as_ref()
                        .ok()
                        .map(|round| (round.accepted, round.checked_head)),
                    Some(peer.take_fetch_observation()),
                );
            }
            let round = round.map_err(|error| match error {
                network::Error::RequestLimit => "peer_round_request_limit",
                network::Error::Protocol => "peer_round_protocol_rejected",
                network::Error::Transport(p2p::Error::InvalidBlockBody) => {
                    shared
                        .network
                        .invalid_mesh_data(fingerprint, Instant::now());
                    "peer_round_invalid_block_body"
                }
                network::Error::Transport(p2p::Error::ResourceExhausted) => {
                    "peer_round_transport_capacity"
                }
                network::Error::Transport(_) if !round_started => {
                    "peer_round_start_transport_unavailable"
                }
                network::Error::Transport(_) => "peer_round_transport_unavailable",
                network::Error::Owner(_) => "peer_round_owner_unavailable",
                network::Error::Discovery(_) => "peer_round_discovery_unavailable",
                _ => "peer_round_unavailable",
            })?;
            let checkpoint = checkpoint_phase(&mut peer, initiator, shared, &mut checkpoint_cursor);
            shared
                .network
                .observe_phase(fingerprint, 1, checkpoint.is_ok(), None, None);
            checkpoint?;
            if let Some(discovery) = discovery.filter(|_| mesh) {
                if policy_round == 0 {
                    policy_phase(&mut peer, initiator, shared, discovery)?;
                }
                policy_round = (policy_round + 1) % 16;
            }
            use super::super::transaction_exchange;
            let transactions = if initiator {
                transaction_exchange::initiate_observed(&mut peer, &shared.owner)
            } else {
                transaction_exchange::respond_observed(&mut peer, &shared.owner)
            };
            shared
                .network
                .observe_phase(fingerprint, 2, transactions.is_ok(), None, None);
            transactions.map_err(|error| match error {
                transaction_exchange::Failure::Owner => "transaction peer owner unavailable",
                transaction_exchange::Failure::OwnerWaitElapsed => "transaction owner wait elapsed",
                transaction_exchange::Failure::Protocol(p2p::Error::InvalidProtocol) => {
                    "transaction peer protocol rejected"
                }
                transaction_exchange::Failure::Protocol(p2p::Error::ResourceExhausted) => {
                    "transaction peer capacity unavailable"
                }
                transaction_exchange::Failure::Protocol(_) => {
                    "transaction peer transport unavailable"
                }
            })?;
            // Only a complete block → checkpoint → transaction round refreshes
            // networking. A certificate alone can never manufacture readiness.
            shared
                .network
                .round(fingerprint, round.accepted, round.checked_head)?;
            if initiator && mesh && !seed {
                shared.network.note_verified_prefix(
                    fingerprint,
                    round.peer_is_behind,
                    Instant::now(),
                )?;
            }
            if renewable {
                let candidate =
                    renewal::exchange(&mut peer, dialer.as_mut(), &shared.network, &shared.cancel)
                        .map_err(|_| "mesh renewal control phase failed")?;
                if let Some(candidate) = candidate {
                    renewal::install(candidate, &mut peer, &shared.network, &shared.cancel)?;
                }
            }
            if initiator {
                for _ in 0..10 {
                    if shared.cancel.is_cancelled() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        Ok(())
    })();
    connected.exit_code = Some(match &result {
        Ok(()) => "peer_worker_completed",
        Err(error) => worker_error_code(error),
    });
    result
}
// Keep diagnostics bounded and independent of endpoint and application data.
fn worker_error_code(error: &str) -> &'static str {
    match error {
        "peer_round_request_limit" => "peer_round_request_limit",
        "peer_round_protocol_rejected" => "peer_round_protocol_rejected",
        "peer_round_invalid_block_body" => "peer_round_invalid_block_body",
        "peer_round_transport_capacity" => "peer_round_transport_capacity",
        "peer_round_start_transport_unavailable" => "peer_round_start_transport_unavailable",
        "peer_round_transport_unavailable" => "peer_round_transport_unavailable",
        "peer_round_owner_unavailable" => "peer_round_owner_unavailable",
        "peer_round_discovery_unavailable" => "peer_round_discovery_unavailable",
        "peer authentication unavailable" => "peer_authentication_unavailable",
        "duplicate or excessive established session" => "peer_session_admission_rejected",
        "optional lane probe failed" => "peer_lane_probe_failed",
        "checkpoint control phase budget exhausted" => "peer_checkpoint_budget_exhausted",
        "checkpoint control phase deadline elapsed" => "peer_checkpoint_deadline_elapsed",
        "checkpoint peer transport unavailable" => "peer_checkpoint_transport_unavailable",
        "checkpoint peer phase rejected" => "peer_checkpoint_protocol_rejected",
        "checkpoint peer phase capacity exhausted" => "peer_checkpoint_transport_capacity",
        "mesh network policy exchange failed" => "peer_policy_exchange_failed",
        "transaction owner wait elapsed" => "peer_transaction_owner_wait_elapsed",
        "checkpoint owner wait elapsed" => "peer_checkpoint_owner_wait_elapsed",
        "policy owner wait elapsed" => "peer_policy_owner_wait_elapsed",
        "transaction peer owner unavailable" => "peer_transaction_owner_unavailable",
        "transaction peer protocol rejected" => "peer_transaction_protocol_rejected",
        "transaction peer capacity unavailable" => "peer_transaction_capacity_unavailable",
        "transaction peer transport unavailable" => "peer_transaction_transport_unavailable",
        "mesh renewal control phase failed" => "peer_renewal_control_failed",
        _ => "peer_worker_other_failure",
    }
}
fn policy_phase(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    initiator: bool,
    shared: &Shared,
    discovery: &Discovery,
) -> Result<(), String> {
    let (sequence, bytes) = {
        let schedule = shared.network.policy()?;
        match schedule.as_ref().and_then(|schedule| schedule.latest()) {
            Some(policy) => (
                policy.sequence(),
                policy
                    .encode()
                    .map_err(|_| "network policy encoding failed")?,
            ),
            None => (0, Vec::new()),
        }
    };
    let Some(candidate) = super::mesh_policy_exchange::exchange(peer, initiator, sequence, &bytes)
        .map_err(|_| "mesh network policy exchange failed")?
    else {
        return Ok(());
    };
    let reachable = discovery.recent_seeds(Instant::now())?;
    let owner = owner_before(
        shared,
        &p2p::Deadline::new(peer.owner_wait(p2p::CONTROL_TIMEOUT)),
        "policy owner wait elapsed",
    )?;
    let _ = accept_network_policy(
        shared,
        &owner,
        &candidate.bytes,
        Some(candidate.sequence),
        &reachable,
    );
    Ok(())
}

fn accept_network_policy(
    shared: &Shared,
    owner: &Driver,
    bytes: &[u8],
    advertised_sequence: Option<u64>,
    reachable: &BTreeSet<(SocketAddr, Hash)>,
) -> Result<(), super::super::mesh_policy::Error> {
    use super::super::mesh_policy::{Error, Verified};
    let state = owner.engine().state();
    let binding = owner.engine().genesis().peer_binding();
    let roster = state.governance().active_roster();
    let policy = Verified::decode(bytes, &binding, roster)?;
    if advertised_sequence.is_some_and(|sequence| sequence != policy.sequence()) {
        return Err(Error::Encoding);
    }
    let mut policy_state = shared.network.policy().map_err(|_| Error::Storage)?;
    let schedule = policy_state.as_mut().ok_or(Error::Storage)?;
    schedule.accept(policy, state.height(), reachable)
}

#[derive(Default)]
struct PolicyInbox {
    checked: Option<Hash>,
    status: Option<&'static str>,
}
impl PolicyInbox {
    fn check(
        &mut self,
        path: &Path,
        shared: &Shared,
        discovery: &Discovery,
        now: Instant,
    ) -> Result<(), String> {
        use super::super::mesh_policy::{Error, MAX_PACKET_BYTES};
        use std::io::Read;
        if !path.try_exists().unwrap_or(true) {
            self.checked = None;
            self.status = None;
            return Ok(());
        }
        let mut bytes = Vec::new();
        let read = crate::local::regular_read(path, true, MAX_PACKET_BYTES).and_then(|file| {
            file.take((MAX_PACKET_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| "network policy inbox read failed".into())
        });
        if read.is_err() || bytes.len() > MAX_PACKET_BYTES {
            self.status = Some("unavailable");
            return Ok(());
        }
        let identity = *blake3::hash(&bytes).as_bytes();
        if self.checked == Some(identity) {
            return Ok(());
        }
        let reachable = discovery.recent_seeds(now)?;
        let Ok(owner) = shared.owner.try_lock() else {
            return Ok(());
        };
        let result = accept_network_policy(shared, &owner, &bytes, None, &reachable);
        self.status = Some(match result {
            Ok(()) => "accepted",
            Err(Error::Replay) => "already_seen",
            Err(Error::Bootstrap) => "bootstrap_unconfirmed",
            Err(Error::Storage) => "unavailable",
            Err(Error::Binding | Error::Encoding | Error::Bounds | Error::Authorization) => {
                "rejected"
            }
        });
        if !matches!(result, Err(Error::Bootstrap | Error::Storage)) {
            self.checked = Some(identity);
        }
        Ok(())
    }
}
fn owner_before<'a>(
    shared: &'a Shared,
    deadline: &p2p::Deadline,
    timeout: &'static str,
) -> Result<std::sync::MutexGuard<'a, Driver>, String> {
    loop {
        deadline.check().map_err(|_| timeout)?;
        match shared.owner.try_lock() {
            Ok(owner) => {
                deadline.check().map_err(|_| timeout)?;
                return Ok(owner);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(_) => return Err("resident owner lock poisoned".into()),
        }
    }
}
fn checkpoint_phase(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    initiator: bool,
    shared: &Shared,
    mesh_cursor: &mut usize,
) -> Result<(), String> {
    use super::super::checkpoint_exchange;
    let deadline = p2p::Deadline::new(peer.owner_wait(checkpoint_exchange::PHASE_TIMEOUT));
    let maximum = super::super::checkpoint_wire::MAX_CHECKPOINT_PACKET_BYTES;
    let _phase = shared
        .budget
        .reserve(3 * (maximum + 4096))
        .map_err(|_| "checkpoint control phase budget exhausted")?;
    let _legacy_checkpoints = shared.legacy_checkpoint_peers.contains(&peer.peer());
    let (network, outgoing, checkpoint_fork_choice) = {
        let owner = owner_before(shared, &deadline, "checkpoint owner wait elapsed")?;
        let checkpoint_fork_choice = owner.engine().genesis().checkpoint_fork_choice();
        let publish = owner.activities_allowed()
            && (!checkpoint_fork_choice
                || !shared
                    .checkpoint_observer
                    .lock()
                    .map_err(|_| "checkpoint observer lock poisoned")?
                    .conflicted());
        #[cfg(unix)]
        let outgoing = if publish {
            shared.mailbox.outgoing(_legacy_checkpoints)?
        } else {
            Vec::new()
        };
        #[cfg(not(unix))]
        let outgoing = Vec::new();
        let network = owner.head()?.network;
        let outgoing = if publish && peer.is_mesh_session() {
            let roster = owner
                .engine()
                .state()
                .governance()
                .active_roster()
                .digest(network);
            shared
                .network
                .mesh_checkpoints
                .merge(outgoing, roster, mesh_cursor)?
        } else {
            outgoing
        };
        (network, outgoing, checkpoint_fork_choice)
    };
    let incoming = if initiator {
        checkpoint_exchange::initiate_before(peer, &outgoing, network, &deadline)
    } else {
        checkpoint_exchange::respond_before(peer, &outgoing, network, &deadline)
    }
    .map_err(|error| match error {
        p2p::Error::Unavailable => "checkpoint peer transport unavailable",
        p2p::Error::ResourceExhausted => "checkpoint peer phase capacity exhausted",
        _ => "checkpoint peer phase rejected",
    })?;
    for item in incoming {
        let outcome = {
            // Canonical owner → observer order also protects producer commit:
            // no block can commit between validating and latching a conflict.
            let owner = owner_before(shared, &deadline, "checkpoint owner wait elapsed")?;
            if !owner.activities_allowed() {
                continue;
            }
            let retained = owner.capture_checkpoint_headers()?;
            let mut observer = shared
                .checkpoint_observer
                .lock()
                .map_err(|_| "checkpoint observer lock poisoned")?;
            let was_conflicted = observer.conflicted();
            let outcome = observer.observe(
                owner.store(),
                unix_ms()? / 1000,
                &item.message,
                &|height, id| {
                    retained
                        .as_ref()
                        .map(|headers| headers.header(height, id))
                        .transpose()
                        .map(Option::flatten)
                        .map_err(|_| super::super::checkpoint_observer::Error::Unavailable)
                },
            );
            if !checkpoint_fork_choice && was_conflicted && !observer.conflicted() {
                // Recovery must await an actual newly completed block →
                // checkpoint → transaction round at this exact canonical head.
                shared.network.invalidate_head_evidence()?;
            }
            outcome
        };
        use super::super::checkpoint_observer::Error;
        let outcome = if peer.is_mesh_session() && outcome == Err(Error::Rejected) {
            // The local chain may lack the sender's authorization context.
            Err(Error::Unavailable)
        } else {
            outcome
        };
        if peer.is_mesh_session() {
            if outcome == Err(Error::InvalidSignature) {
                shared
                    .network
                    .invalid_mesh_data(peer.peer(), Instant::now());
            }
            shared
                .network
                .mesh_checkpoints
                .save(&item.message, &outcome, &shared.budget)?;
        }
        if checkpoint_mailbox_admission(outcome, checkpoint_fork_choice)? {
            #[cfg(unix)]
            if peer.is_mesh_session() {
                shared
                    .mailbox
                    .enqueue_mesh(item.message, item.reservation)?;
            } else {
                shared.mailbox.enqueue(item.message, item.reservation)?;
            }
        }
        deadline
            .check()
            .map_err(|_| "checkpoint control phase deadline elapsed")?;
    }
    deadline
        .check()
        .map_err(|_| "checkpoint control phase deadline elapsed".into())
}
/// Pending authority keeps normal bounded synchronization alive, without
/// supplying publication material or swallowing rejected packets/hard faults.
fn checkpoint_mailbox_admission(
    outcome: Result<
        super::super::checkpoint_observer::Outcome,
        super::super::checkpoint_observer::Error,
    >,
    checkpoint_fork_choice: bool,
) -> Result<bool, String> {
    use super::super::checkpoint_observer::{Error, Outcome};
    match outcome {
        Ok(
            Outcome::Historical | Outcome::PendingAuthorization | Outcome::ObsoleteAuthorization,
        )
        | Err(Error::Unavailable) => Ok(false),
        Ok(_) => Ok(true),
        Err(Error::Conflict | Error::EvidenceUnavailable) if checkpoint_fork_choice => Ok(false),
        Err(error) => Err(error.code().into()),
    }
}
#[derive(Debug)]
enum WorkerAdmission<T> {
    Deferred,
    Ready(T),
}

// Capacity pressure postpones new work while current owners release their
// reservations. Invariant failures still terminate the network owner.
fn admit_worker<T>(
    reservation: Result<(p2p::Reservation, p2p::ByteUsage), p2p::ReserveFailure>,
    start: impl FnOnce(p2p::Reservation) -> Result<T, String>,
) -> Result<WorkerAdmission<T>, String> {
    let charge = match reservation {
        Ok((charge, _)) => charge,
        Err(p2p::ReserveFailure::Exhausted(_)) => return Ok(WorkerAdmission::Deferred),
        Err(p2p::ReserveFailure::Overflow) => {
            return Err("peer worker byte budget overflow".into());
        }
        Err(p2p::ReserveFailure::Unavailable) => {
            return Err("peer worker byte budget unavailable".into());
        }
    };
    start(charge).map(WorkerAdmission::Ready)
}

fn spawn(
    job: Job,
    connector: Arc<Connector>,
    role: p2p::Role,
    shared: Arc<Shared>,
    reservation: p2p::Reservation,
    discovery: Option<Arc<Discovery>>,
) -> Result<Worker, String> {
    let outbound = match &job {
        Job::Dial(_, peer, lane) => Some((*peer, lane.map_or(0, |lane| lane as u8))),
        Job::DialSeed(_, expected, lane) => {
            Some((expected.fingerprint(), lane.map_or(0, |lane| lane as u8)))
        }
        Job::DialMesh(record, lane, _) => Some((
            record.descriptor().fingerprint(),
            lane.map_or(0, |lane| lane as u8),
        )),
        _ => None,
    };
    let discover = matches!(job, Job::Discover(_));
    let mesh_primary = match &job {
        Job::DialMesh(record, None, _) => Some(record.clone()),
        _ => None,
    };
    let seed = match &job {
        Job::DialSeed(address, expected, None) => Some((expected.fingerprint(), *address)),
        _ => None,
    };
    let authenticated = Arc::new(AtomicBool::new(false));
    let worker_authenticated = authenticated.clone();
    let isolation_extra = matches!(job, Job::DialMesh(_, None, true));
    let retire =
        (seed.is_some() || mesh_primary.is_some()).then(|| Arc::new(AtomicBool::new(false)));
    let worker_retire = retire.clone();
    let handle = std::thread::Builder::new()
        .name("eng2-peer-worker".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _charge = reservation;
            let source = match &job {
                Job::Dial(endpoint, _, _) | Job::DialSeed(endpoint, _, _) => Some(endpoint.ip()),
                Job::DialMesh(record, _, _) => Some(record.address().ip()),
                Job::Accept(socket, ..) => socket.peer_addr().ok().map(|address| address.ip()),
                Job::Discover(_) => None,
            };
            if discovery.is_some()
                && source
                    .is_some_and(|ip| !shared.network.mesh_guard.admits_address(ip, Instant::now()))
            {
                return Ok(());
            }
            let renewal_destination = match &job {
                Job::DialSeed(endpoint, expected, None) => Some(renewal::Destination {
                    endpoint: *endpoint,
                    expected: expected.clone(),
                }),
                Job::DialMesh(record, None, _) => Some(renewal::Destination {
                    endpoint: discovery
                        .as_ref()
                        .ok_or("mesh discovery is unavailable")?
                        .dial(record)?,
                    expected: p2p::ExpectedPeer::from_signed_endpoint(record),
                }),
                _ => None,
            };
            let (peer, initiator, lane, pending_inbound) =
                match job {
                    Job::Dial(endpoint, peer, lane) => (
                        connector.connect(endpoint, peer, role, shared.cancel.clone()),
                        true,
                        lane,
                        None,
                    ),
                    Job::DialSeed(endpoint, expected, lane) => (
                        connector.connect_seed(endpoint, expected, role, shared.cancel.clone()),
                        true,
                        lane,
                        None,
                    ),
                    Job::DialMesh(record, lane, _) => (
                        connector.connect_mesh(
                            &record,
                            discovery
                                .as_ref()
                                .ok_or("mesh discovery is unavailable")?
                                .dial(&record)?,
                            MeshRoute::Session,
                            role,
                            shared.cancel.clone(),
                        ),
                        true,
                        lane,
                        None,
                    ),
                    Job::Discover(query) => {
                        return discovery.ok_or("mesh discovery is unavailable")?.query(
                            query,
                            &connector,
                            role,
                            shared.cancel.clone(),
                        );
                    }
                    Job::Accept(socket, accepted, pending_inbound, admission) => {
                        let address = socket
                            .peer_addr()
                            .map_err(|_| "peer source address unavailable")?;
                        let cancel = shared.cancel.child();
                        let (mut peer, mesh) = connector
                            .accept_routed(socket, accepted, role, cancel.clone(), admission)
                            .map_err(|_| "peer authentication unavailable")?;
                        match mesh {
                            Some(MeshRoute::Probe) => {
                                return mesh_discovery::respond_probe(&mut peer)
                                    .map_err(|_| "mesh probe request failed".into());
                            }
                            Some(MeshRoute::Introduction) => {
                                return discovery
                                    .ok_or("mesh discovery is unavailable")?
                                    .introduce(peer, address.ip(), &connector, role, cancel);
                            }
                            Some(MeshRoute::Renewal) => {
                                if !shared.network.mesh_guard.verified(
                                    peer.peer(),
                                    address.ip(),
                                    Instant::now(),
                                ) {
                                    return Ok(());
                                }
                                return renewal::stage(peer, &shared.network, cancel);
                            }
                            _ => (
                                Ok(peer),
                                false,
                                None,
                                pending_inbound.map(|permit| (permit, address, cancel)),
                            ),
                        }
                    }
                };
            let peer = peer.map_err(|_| "peer authentication unavailable")?;
            if peer.is_mesh_session()
                && source.is_some_and(|ip| {
                    !shared
                        .network
                        .mesh_guard
                        .verified(peer.peer(), ip, Instant::now())
                })
            {
                return Ok(());
            }
            worker_authenticated.store(true, Ordering::Release);
            let dialer = renewal_destination.map(|destination| {
                renewal::Dialer::new(
                    destination,
                    connector,
                    role,
                    shared.cancel.clone(),
                    shared.budget.clone(),
                )
            });
            session(
                peer,
                initiator,
                &shared,
                lane,
                pending_inbound,
                worker_retire.as_deref(),
                discovery.as_deref(),
                seed.is_some(),
                dialer,
            )
        })
        .map_err(|_| "peer worker creation failed")?;
    Ok(Worker {
        handle,
        outbound,
        authenticated,
        discover,
        mesh_primary,
        seed,
        isolation_extra,
        retire,
    })
}
pub(super) fn run(
    directory: &Path,
    config: config::Configuration,
    genesis: Arc<Genesis>,
    identity: Arc<NativeIdentity>,
    shared: Arc<Shared>,
) -> Result<(), String> {
    let local = identity
        .descriptor()
        .map_err(|_| "local descriptor unavailable")?
        .fingerprint();
    let discovery = config
        .mesh_limits
        .map(|_| Discovery::open(directory, identity.clone(), &config).map(Arc::new))
        .transpose()?;
    if discovery.is_some() {
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "resident owner lock poisoned")?;
        let state = owner.engine().state();
        *shared.network.policy()? = Some(
            super::super::mesh_policy::PersistentSchedule::open(
                &directory.join("mesh-network-policy.json"),
                &genesis.peer_binding(),
                state.governance().active_roster(),
                state.height(),
            )
            .map_err(|_| "persisted mesh network policy rejected")?,
        );
    }
    let connector = Arc::new(
        Connector::new(
            genesis,
            identity,
            config.peers.iter().map(|p| p.expected.clone()).collect(),
            shared.budget.clone(),
            shared
                .owner
                .lock()
                .map_err(|_| "resident owner lock poisoned")?
                .engine()
                .body_policy(),
        )
        .map_err(|_| "resident connector configuration rejected")?,
    );
    connector.set_minimum_mesh_protocol(shared.network.minimum_mesh_protocol()?);
    let listener = config
        .listen
        .map(|address| {
            let socket =
                TcpListener::bind(address).map_err(|_| "explicit resident listener unavailable")?;
            socket
                .set_nonblocking(true)
                .map_err(|_| "resident listener mode unavailable")?;
            Ok::<_, String>(socket)
        })
        .transpose()?;
    let admission_charge = shared
        .budget
        .reserve(WORKER_BYTES)
        .map_err(|_| "body admission worker budget unavailable")?;
    let admission_shared = shared.clone();
    let admission = std::thread::Builder::new()
        .name("eng2-body-admission".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _charge = admission_charge;
            super::body_admission::run(admission_shared)
        })
        .map_err(|_| "body admission worker creation failed")?;
    let admission = AdmissionWorker {
        handle: Some(admission),
        cancel: shared.cancel.clone(),
    };
    let _port_mapping = config
        .mesh_port_mapping_gateway
        .zip(config.listen)
        .zip(discovery.clone())
        .map(|((gateway, listener), discovery)| {
            super::mesh_port_mapping::Worker::start(gateway, listener, discovery, &shared.cancel)
                .map_err(|_| "port mapping worker creation failed")
        })
        .transpose()?;
    let mut workers: Vec<Worker> = Vec::new();
    let max_workers = config.mesh_limits.map_or(MAX_TOTAL_WORKERS, |limits| {
        let inbound = limits.inbound.max(512);
        3 * (inbound + 16 + ISOLATION_NEIGHBORS + config.peers.len()) + MAX_PENDING_INBOUND + 1
    });
    let inbound_handshakes = config
        .mesh_limits
        .map(|_| p2p::Budget::new(MAX_PENDING_INBOUND));
    let mut backoff: BTreeMap<(Hash, u8), Backoff> = BTreeMap::new();
    let mut rotating_peer = None;
    let mut outbound_rotations = 0u64;
    let mut next_mesh_sample = Instant::now();
    let mut next_policy_inbox = next_mesh_sample;
    let policy_inbox_path = directory.join("mesh-network-policy-inbox.json");
    let mut policy_inbox = PolicyInbox::default();
    let mut isolation = Isolation::new(next_mesh_sample);
    let mut anchor_candidates = Vec::new();
    let mut seeds = Vec::new();
    let result = (|| {
        while !shared.cancel.is_cancelled() {
            if admission.is_finished() {
                return Err("body admission worker exited unexpectedly".into());
            }
            let mut index = 0;
            while index < workers.len() {
                if workers[index].handle.is_finished() {
                    let worker = workers.swap_remove(index);
                    let result = worker.handle.join();
                    let code = match &result {
                        Ok(Ok(())) => "peer_worker_completed",
                        Err(_) => "peer_worker_panicked",
                        Ok(Err(error)) => worker_error_code(error),
                    };
                    let mut diagnostic = WorkerExitDiagnostic {
                        code,
                        outbound: worker.outbound.is_some(),
                        lane: worker.outbound.map_or(0, |p| p.1),
                        retry_until: None,
                        failures: 0,
                    };
                    if let Some(peer) = worker.outbound {
                        let mut jitter = [0; 4];
                        let _ = getrandom::fill(&mut jitter);
                        let now = Instant::now();
                        let mut next = Backoff::after_exit(
                            backoff.get(&peer),
                            worker.authenticated.load(Ordering::Acquire),
                            now,
                            u32::from_ne_bytes(jitter),
                        );
                        if rotating_peer == Some(peer) {
                            rotating_peer = None;
                            next.until = now + Duration::from_secs(60);
                        }
                        diagnostic.retry_until = Some(next.until);
                        diagnostic.failures = next.failures;
                        backoff.insert(peer, next);
                    }
                    let mut status = shared
                        .network
                        .inner
                        .lock()
                        .map_err(|_| "connection registry lock poisoned")?;
                    status.worker_exits = status.worker_exits.saturating_add(1);
                    status.last_worker_exit = Some(diagnostic);
                } else {
                    index += 1;
                }
            }
            shared.headers.tick()?;
            let mesh_tick = Instant::now() >= next_mesh_sample;
            if mesh_tick && let Some(discovery) = &discovery {
                seeds = discovery.session_seeds()?;
            }
            let active_routes: BTreeSet<_> = seeds
                .iter()
                .filter(|(active, _)| *active)
                .map(|(_, seed)| (seed.expected.fingerprint(), seed.endpoint))
                .collect();
            let mut seed_in_use = workers.iter().any(|worker| worker.seed.is_some());
            let mut active_seed_in_use = workers.iter().any(|worker| {
                worker
                    .seed
                    .is_some_and(|seed| active_routes.contains(&seed))
            });
            let mut active_seed_connected = false;
            for worker in &workers {
                if let Some(route) = worker.seed
                    && active_routes.contains(&route)
                    && shared.network.has_session(route.0)?
                {
                    active_seed_connected = true;
                    break;
                }
            }
            for worker in &workers {
                if let Some((id, address)) = worker.seed
                    && !active_routes.contains(&(id, address))
                    && (active_seed_connected || active_routes.iter().any(|(peer, _)| *peer == id))
                    && let Some(retire) = &worker.retire
                {
                    retire.store(true, Ordering::Release);
                }
            }
            let fixed = || {
                config
                    .outbound_peers()
                    .filter(|destination| !destination.mesh_seed)
            };
            for (active, destination) in fixed()
                .map(|peer| (false, peer))
                .chain(seeds.iter().map(|(active, peer)| (*active, peer)))
            {
                if workers.len() >= max_workers {
                    break;
                }
                let peer = destination.expected.fingerprint();
                // One deterministic dialer for two listening service peers;
                // outbound-only miners always initiate their pinned route.
                if (destination.mesh_seed && (active_seed_in_use || !active && seed_in_use))
                    || (!destination.mesh_seed && listener.is_some() && local > peer)
                    || workers.iter().any(|w| w.outbound == Some((peer, 0)))
                    || backoff
                        .get(&(peer, 0))
                        .is_some_and(|b| !b.ready(Instant::now()))
                {
                    continue;
                }
                if shared
                    .network
                    .inner
                    .lock()
                    .map_err(|_| "connection registry lock poisoned")?
                    .connections
                    .contains_key(&peer)
                {
                    continue;
                }
                match admit_worker(shared.budget.reserve_observed(WORKER_BYTES), |charge| {
                    let job = if destination.mesh_seed {
                        Job::DialSeed(destination.endpoint, destination.expected.clone(), None)
                    } else {
                        Job::Dial(destination.endpoint, peer, None)
                    };
                    spawn(
                        job,
                        connector.clone(),
                        config.role,
                        shared.clone(),
                        charge,
                        discovery.clone(),
                    )
                })? {
                    WorkerAdmission::Ready(worker) => {
                        seed_in_use |= destination.mesh_seed;
                        active_seed_in_use |= destination.mesh_seed && active;
                        workers.push(worker);
                    }
                    WorkerAdmission::Deferred => break,
                }
            }
            for destination in fixed().chain(seeds.iter().map(|(_, seed)| seed)) {
                let peer = destination.expected.fingerprint();
                let supported = shared
                    .network
                    .inner
                    .lock()
                    .map_err(|_| "connection registry lock poisoned")?
                    .lane_supported
                    .contains(&peer);
                if !supported {
                    continue;
                }
                for lane in [Lane::Headers, Lane::Bodies] {
                    let key = (peer, lane as u8);
                    if workers.len() >= max_workers {
                        break;
                    }
                    if workers.iter().any(|w| w.outbound == Some(key))
                        || backoff.get(&key).is_some_and(|b| !b.ready(Instant::now()))
                    {
                        continue;
                    }
                    match admit_worker(shared.budget.reserve_observed(WORKER_BYTES), |charge| {
                        let job = if destination.mesh_seed {
                            Job::DialSeed(
                                destination.endpoint,
                                destination.expected.clone(),
                                Some(lane),
                            )
                        } else {
                            Job::Dial(destination.endpoint, peer, Some(lane))
                        };
                        spawn(
                            job,
                            connector.clone(),
                            config.role,
                            shared.clone(),
                            charge,
                            discovery.clone(),
                        )
                    })? {
                        WorkerAdmission::Ready(worker) => workers.push(worker),
                        WorkerAdmission::Deferred => break,
                    }
                }
            }
            if let Some(discovery) = &discovery {
                let now = Instant::now();
                if mesh_tick {
                    next_mesh_sample = now + Duration::from_secs(1);
                    discovery.maintenance(now)?;
                    if now >= next_policy_inbox {
                        next_policy_inbox = now + Duration::from_secs(15);
                        policy_inbox.check(&policy_inbox_path, &shared, discovery, now)?;
                    }
                    if let Ok(owner) = shared.owner.try_lock()
                        && let Ok(head) = owner.head()
                    {
                        let finalized = owner.store().finality_fence().map(|(height, _)| height);
                        if isolation.observe(now, (head.height, head.id), finalized) {
                            discovery.retry_seeds(now)?;
                        }
                        if let Some(schedule) = shared.network.policy()?.as_mut() {
                            let _ = schedule.advance(head.height);
                        }
                    }
                    let mut observation = discovery.status(now)?;
                    {
                        let schedule = shared.network.policy()?;
                        let active = schedule.as_ref().and_then(|schedule| schedule.active());
                        observation["policy_sequence"] =
                            json!(active.map_or(0, |policy| policy.sequence()));
                        observation["policy_upgrade_hint"] =
                            json!(active.map(|policy| policy.upgrade_hint()));
                        let minimum_protocol =
                            active.map_or(1, |policy| policy.limits().minimum_protocol);
                        observation["minimum_protocol"] = json!(minimum_protocol);
                        connector.set_minimum_mesh_protocol(minimum_protocol);
                        if let Some(policy) = active {
                            let limits = policy.limits();
                            discovery.apply_policy(
                                policy.sequence(),
                                policy.bootstraps(),
                                limits,
                                now,
                            )?;
                            shared
                                .network
                                .mesh_uploads
                                .configure(
                                    usize::from(limits.send_parallelism),
                                    Duration::from_secs(u64::from(limits.send_queue_seconds)),
                                )
                                .map_err(|_| "mesh upload policy unavailable")?;
                        }
                    }
                    let (inbound, outbound) = shared
                        .network
                        .mesh_capacity(config.mesh_limits.ok_or("mesh node limits unavailable")?)?;
                    observation["inbound_limit"] = json!(inbound);
                    observation["outbound_limit"] = json!(outbound);
                    observation["outbound_rotations"] = json!(outbound_rotations);
                    observation["isolation_active"] = json!(isolation.active);
                    observation["policy_inbox"] = json!(policy_inbox.status);
                    observation["isolation_events"] = json!(isolation.episodes);
                    observation["peer_guard"] = shared.network.mesh_guard.report(Instant::now());
                    {
                        let mut status = shared
                            .network
                            .inner
                            .lock()
                            .map_err(|_| "connection registry lock poisoned")?;
                        let mut candidates = status
                            .connections
                            .iter()
                            .filter(|(peer, session)| {
                                session.mesh
                                    && session.diagnostic.initiator
                                    && status.lanes.contains(&(**peer, Lane::Bodies as u8))
                            })
                            .map(|(peer, session)| (session.diagnostic.ordinal, *peer))
                            .collect::<Vec<_>>();
                        candidates.sort_unstable();
                        anchor_candidates = candidates.into_iter().map(|(_, peer)| peer).collect();
                        status.discovery = Some(observation);
                        status.isolation_active = isolation.active;
                    }
                    if !isolation.active {
                        for retire in workers
                            .iter()
                            .filter(|worker| worker.isolation_extra)
                            .filter_map(|worker| worker.retire.as_ref())
                        {
                            retire.store(true, Ordering::Release);
                        }
                    }
                    backoff.retain(|_, retry| {
                        now.saturating_duration_since(retry.until) < Duration::from_secs(3600)
                    });
                }
                if workers.len() < max_workers && !workers.iter().any(|worker| worker.discover) {
                    let connected = shared
                        .network
                        .inner
                        .lock()
                        .map_err(|_| "connection registry lock poisoned")?
                        .connections
                        .keys()
                        .copied()
                        .collect();
                    if let WorkerAdmission::Ready(Some(worker)) =
                        admit_worker(shared.budget.reserve_observed(WORKER_BYTES), |charge| {
                            discovery
                                .next_query(now, &connected)?
                                .map(|query| {
                                    spawn(
                                        Job::Discover(query),
                                        connector.clone(),
                                        config.role,
                                        shared.clone(),
                                        charge,
                                        Some(discovery.clone()),
                                    )
                                })
                                .transpose()
                        })?
                    {
                        workers.push(worker);
                    }
                }
                let mut groups = BTreeMap::new();
                let mut dynamic = 0;
                let mut excluded: BTreeSet<_> = shared
                    .network
                    .inner
                    .lock()
                    .map_err(|_| "connection registry lock poisoned")?
                    .connections
                    .keys()
                    .copied()
                    .collect();
                excluded.insert(local);
                excluded.extend(config.peers.iter().map(|peer| peer.expected.fingerprint()));
                excluded.extend(seeds.iter().map(|(_, seed)| seed.expected.fingerprint()));
                for worker in &workers {
                    if let Some(record) = &worker.mesh_primary {
                        let group = network_group(record.address());
                        *groups.entry(group).or_insert(0) += 1;
                        dynamic += 1;
                        if let Some((peer, _)) = worker.outbound {
                            excluded.insert(peer);
                        }
                    }
                }
                excluded.extend(backoff.iter().filter_map(|(&(peer, lane), retry)| {
                    (lane == 0 && !retry.ready(now)).then_some(peer)
                }));
                let (_, outbound) = shared
                    .network
                    .mesh_capacity(config.mesh_limits.expect("mesh discovery requires limits"))?;
                let target = outbound + ISOLATION_NEIGHBORS * usize::from(isolation.active);
                if mesh_tick && dynamic >= outbound && rotating_peer.is_none() {
                    for peer in shared.network.outbound_behind(now)? {
                        let Some(worker) = workers
                            .iter()
                            .find(|worker| worker.outbound == Some((peer, 0)))
                        else {
                            continue;
                        };
                        let (Some(record), Some(retire)) = (&worker.mesh_primary, &worker.retire)
                        else {
                            continue;
                        };
                        let old_group = network_group(record.address());
                        let replacement =
                            discovery.candidates(&excluded, 32)?.iter().any(|entry| {
                                let group = network_group(entry.address());
                                (group == old_group
                                    || groups.get(&group).copied().unwrap_or(0)
                                        < MAX_OUTBOUND_PER_GROUP)
                                    && shared
                                        .network
                                        .mesh_guard
                                        .admits_peer(entry.descriptor().fingerprint(), now)
                            });
                        if replacement {
                            retire.store(true, Ordering::Release);
                            rotating_peer = Some((peer, 0));
                            outbound_rotations = outbound_rotations.saturating_add(1);
                            break;
                        }
                    }
                }
                if mesh_tick && dynamic < target && workers.len() < max_workers - 1 {
                    for record in discovery.candidates(&excluded, 32)? {
                        let group = network_group(record.address());
                        let count = groups.entry(group).or_insert(0);
                        if *count >= MAX_OUTBOUND_PER_GROUP {
                            continue;
                        }
                        match admit_worker(
                            shared.budget.reserve_observed(WORKER_BYTES),
                            |charge| {
                                spawn(
                                    Job::DialMesh(record, None, dynamic >= outbound),
                                    connector.clone(),
                                    config.role,
                                    shared.clone(),
                                    charge,
                                    Some(discovery.clone()),
                                )
                            },
                        )? {
                            WorkerAdmission::Ready(worker) => workers.push(worker),
                            WorkerAdmission::Deferred => break,
                        }
                        *count += 1;
                        dynamic += 1;
                        if dynamic == target || workers.len() == max_workers - 1 {
                            break;
                        }
                    }
                }
                if mesh_tick {
                    let supported = {
                        let status = shared
                            .network
                            .inner
                            .lock()
                            .map_err(|_| "connection registry lock poisoned")?;
                        workers
                            .iter()
                            .filter_map(|worker| worker.mesh_primary.as_ref())
                            .filter(|record| {
                                status
                                    .lane_supported
                                    .contains(&record.descriptor().fingerprint())
                            })
                            .cloned()
                            .collect::<Vec<_>>()
                    };
                    for record in supported {
                        let peer = record.descriptor().fingerprint();
                        for lane in [Lane::Headers, Lane::Bodies] {
                            if workers.len() >= max_workers - 1 {
                                break;
                            }
                            let key = (peer, lane as u8);
                            if workers.iter().any(|worker| worker.outbound == Some(key))
                                || backoff.get(&key).is_some_and(|retry| !retry.ready(now))
                            {
                                continue;
                            }
                            match admit_worker(
                                shared.budget.reserve_observed(WORKER_BYTES),
                                |charge| {
                                    spawn(
                                        Job::DialMesh(record.clone(), Some(lane), false),
                                        connector.clone(),
                                        config.role,
                                        shared.clone(),
                                        charge,
                                        Some(discovery.clone()),
                                    )
                                },
                            )? {
                                WorkerAdmission::Ready(worker) => workers.push(worker),
                                WorkerAdmission::Deferred => break,
                            }
                        }
                    }
                }
            }
            for _ in 0..2 {
                if workers.len() >= max_workers - usize::from(discovery.is_some()) {
                    break;
                }
                let Some(listener) = &listener else {
                    break;
                };
                let pending_inbound = match &inbound_handshakes {
                    Some(budget) => match budget.reserve(1) {
                        Ok(reservation) => Some(reservation),
                        Err(_) => break,
                    },
                    None => None,
                };
                match admit_worker(shared.budget.reserve_observed(WORKER_BYTES), |charge| {
                    match listener.accept() {
                        Ok((socket, _)) => spawn(
                            Job::Accept(
                                socket,
                                Instant::now(),
                                pending_inbound,
                                config.route_admission(),
                            ),
                            connector.clone(),
                            config.role,
                            shared.clone(),
                            charge,
                            discovery.clone(),
                        )
                        .map(Some),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                        Err(_) => Err("resident listener accept failed".into()),
                    }
                })? {
                    WorkerAdmission::Ready(Some(worker)) => workers.push(worker),
                    WorkerAdmission::Ready(None) | WorkerAdmission::Deferred => break,
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    })();
    shared.cancel.cancel();
    for worker in workers {
        let _ = worker.handle.join();
    }
    let admission_result = admission.join();
    let drained = shared.bodies.clear();
    let result = result.and(admission_result).and(drained);
    if result.is_ok()
        && let Some(discovery) = discovery
    {
        discovery.save_anchors(&anchor_candidates)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_checkpoint_stall_triggers_isolation_once_and_recovers_after_finality_advances() {
        let now = Instant::now();
        let mut isolation = Isolation::new(now);
        assert!(!isolation.observe(now, (48, [1; 32]), None));
        assert!(isolation.observe(now, (49, [2; 32]), None));
        assert!(isolation.active);
        assert!(!isolation.observe(now, (50, [3; 32]), None));
        assert_eq!(isolation.episodes, 1);
        assert!(!isolation.observe(now, (50, [3; 32]), Some(12)));
        assert!(!isolation.active);
        assert!(!checkpoint_stalled(60, Some(12)));
        assert!(checkpoint_stalled(61, Some(12)));
    }

    #[test]
    fn established_mesh_sessions_keep_inbound_outbound_and_pinned_capacity_separate() {
        let pinned = [40; 32];
        let status = Arc::new(
            NetworkStatus::with_pinned_peers([(pinned, false)])
                .with_mesh_limits(Some(config::MeshLimits { inbound: 1 })),
        );
        let incoming = status.admit_session([1; 32], false, false).unwrap();
        assert!(status.admit_session([2; 32], false, false).is_err());
        let outgoing: Vec<_> = (3..11)
            .map(|id| status.admit_session([id; 32], true, true).unwrap())
            .collect();
        assert!(status.admit_session([11; 32], true, true).is_err());
        let service = status.admit_session(pinned, false, false).unwrap();
        assert!(status.admit_session(pinned, true, false).is_err());
        let (_, observation) = status.observed_readiness_at((0, [0; 32])).unwrap();
        let observation = observation.json(Instant::now());
        assert_eq!(
            observation["mesh_sessions"],
            json!({
                "inbound": 1, "outbound": 8, "reserved": 1, "omitted_from_sample": 2,
            })
        );
        drop(incoming);
        assert!(status.admit_session([2; 32], false, false).is_ok());
        assert_eq!(status.snapshot().unwrap().connections, outgoing.len() + 1);
        drop(service);
    }

    #[test]
    fn mesh_rotates_only_fresh_verified_lower_work_outbound_neighbors() {
        let pinned = [40; 32];
        let status = Arc::new(
            NetworkStatus::with_pinned_peers([(pinned, false)])
                .with_mesh_limits(Some(config::MeshLimits { inbound: 16 })),
        );
        let _pinned = status.admit_session(pinned, true, true).unwrap();
        let _inbound = status.admit_session([7; 32], false, true).unwrap();
        let _outbound: Vec<_> = (1..=6)
            .map(|id| status.admit_session([id; 32], true, true).unwrap())
            .collect();
        let now = Instant::now();
        let started = now - BEHIND_ROTATION_INTERVAL;
        for peer in (1..=7).map(|id| [id; 32]).chain([pinned]) {
            status.round(peer, 0, Some((12, [9; 32]))).unwrap();
            status.note_verified_prefix(peer, true, started).unwrap();
        }
        assert!(
            status
                .outbound_behind(now - Duration::from_secs(1))
                .unwrap()
                .is_empty()
        );
        assert_eq!(status.outbound_behind(now).unwrap(), vec![[5; 32], [6; 32]]);
        status.note_verified_prefix([5; 32], false, now).unwrap();
        status
            .inner
            .lock()
            .unwrap()
            .connections
            .get_mut(&[6; 32])
            .unwrap()
            .last_round = Some(now - READY_FRESHNESS - Duration::from_secs(1));
        assert!(status.outbound_behind(now).unwrap().is_empty());
    }

    #[test]
    fn full_mesh_listener_retires_only_the_newest_unprotected_crowded_peer() {
        let pinned = [40; 32];
        let status = Arc::new(
            NetworkStatus::with_pinned_peers([(pinned, false)])
                .with_mesh_limits(Some(config::MeshLimits { inbound: 16 })),
        );
        let parent = p2p::Cancellation::default();
        let connection = |id: u8| {
            let cancel = parent.child();
            let group = [4, 192, id.min(8), 0, 0];
            let inbound = InboundPeer {
                group,
                cancel: cancel.clone(),
                last_block: None,
                control_round: None,
            };
            (
                status.admit_session_from([id; 32], false, true, false, Some(inbound)),
                cancel,
            )
        };
        let retained: Vec<_> = (1..16)
            .map(|id| {
                let (slot, cancel) = connection(id);
                (slot.unwrap(), cancel)
            })
            .collect();
        let (last, last_cancel) = connection(16);
        let last = last.unwrap();
        let reserved = status.admit_session(pinned, false, false).unwrap();
        status.note_block_source([15; 32]);
        assert!(connection(17).0.is_err());
        assert!(last_cancel.is_cancelled());
        assert!(connection(18).0.is_err());
        assert!(retained.iter().all(|(_, cancel)| !cancel.is_cancelled()));
        assert!(!parent.is_cancelled());
        assert!(status.has_session(pinned).unwrap());
        drop(last);
        let (replacement, replacement_cancel) = connection(17);
        assert!(replacement.is_ok());
        parent.cancel();
        assert!(replacement_cancel.is_cancelled());
        drop(reserved);
    }

    #[test]
    fn closed_main_session_retains_its_own_exit_reason() {
        let status = Arc::new(NetworkStatus::with_pinned_peers([]));
        let mut connection = status.admit_session([7; 32], true, false).unwrap();
        let ordinal = connection.ordinal;
        status.begin_round([7; 32]).unwrap();
        status.observe_phase([7; 32], 1, false, None, None);
        let now = Instant::now();
        connection.exit_code = Some(worker_error_code(
            "checkpoint control phase deadline elapsed",
        ));
        drop(connection);

        let (_, sample) = status.observed_readiness_at((1, [1; 32])).unwrap();
        let report = sample.json(now);
        assert_eq!(report["disconnections"], 1);
        assert_eq!(report["last_disconnect"]["ordinal"], ordinal);
        assert_eq!(report["last_disconnect"]["initiator"], true);
        assert_eq!(
            report["last_disconnect"]["code"],
            "peer_checkpoint_deadline_elapsed"
        );
        assert!(report["last_worker_exit"].is_null());
        assert_eq!(
            worker_error_code("unclassified input"),
            "peer_worker_other_failure"
        );
    }

    #[test]
    fn outbound_reconnection_backoff_is_bounded_and_authentication_resets_it() {
        let mut at = Instant::now();
        let mut previous = None;
        for attempt in 1..=100u32 {
            let next = Backoff::after_exit(previous.as_ref(), false, at, 0);
            let expected = Duration::from_secs((1u64 << (attempt - 1).min(6)).min(48));
            assert_eq!(next.until.duration_since(at), expected);
            assert!(!next.ready(next.until - Duration::from_nanos(1)));
            assert!(next.ready(next.until));
            at = next.until;
            previous = Some(next);
        }
        let ceiling = Backoff::after_exit(previous.as_ref(), false, at, 12_000);
        assert_eq!(ceiling.until.duration_since(at), Duration::from_secs(60));
        let authenticated = Backoff::after_exit(previous.as_ref(), true, at, 250);
        assert_eq!(authenticated.failures, 0);
        assert_eq!(
            authenticated.until.duration_since(at),
            Duration::from_millis(1250)
        );
    }

    #[test]
    fn diagnostic_round_retention_does_not_refresh_readiness() {
        let status = Arc::new(NetworkStatus::default());
        let head = (9, [7; 32]);
        let connection = status.connected([1; 32]).unwrap();
        for _ in 0..12 {
            status.begin_round([1; 32]).unwrap();
            status.observe_phase([1; 32], 0, true, Some((0, Some(head))), None);
            status.observe_phase([1; 32], 1, false, None, None);
        }
        let (reason, observed) = status.observed_readiness_at(head).unwrap();
        assert_eq!(reason, PeerReadiness::NoCompletedPeerRound);
        let value = observed.json(Instant::now());
        assert_eq!(value["rounds"].as_array().unwrap().len(), 8);
        assert_eq!(value["connections"][0]["overwritten_rounds"], 4);
        assert_eq!(value["rounds"][7]["phases"][1][2], 3);
        drop(connection);
        let (reason, observed) = status.observed_readiness_at(head).unwrap();
        assert_eq!(reason, PeerReadiness::NoConnectedPeers);
        assert_eq!(observed.json(Instant::now())["disconnections"], 1);
    }

    #[test]
    fn diagnostic_snapshot_preserves_completed_head_and_counter_overflow() {
        let status = Arc::new(NetworkStatus::default());
        let _connection = status.connected([1; 32]).unwrap();
        let head = (9, [7; 32]);
        status.round([1; 32], 0, Some(head)).unwrap();
        status.begin_round([1; 32]).unwrap();
        assert_eq!(
            status.observed_readiness_at(head).unwrap().0,
            PeerReadiness::Ready
        );
        status
            .inner
            .lock()
            .unwrap()
            .connections
            .get_mut(&[1; 32])
            .unwrap()
            .diagnostic
            .sequence = u64::MAX;
        status.begin_round([1; 32]).unwrap();
        assert!(status.ready_at(head).unwrap());
        assert!(
            status
                .observed_readiness_at(head)
                .unwrap()
                .1
                .json(Instant::now())["connections"][0]["unavailable"]
                .as_bool()
                .unwrap()
        );
        assert!(diagnostic_storage_bytes() <= 24 * 1024);
    }

    #[test]
    fn diagnostic_full_snapshot_keeps_eight_rounds_per_connection() {
        let status = Arc::new(NetworkStatus::default());
        let origin = Instant::now();
        let mut connections = Vec::new();
        for ordinal in 1..=8u8 {
            let peer = [ordinal; 32];
            connections.push(status.connected(peer).unwrap());
            for _ in 0..12 {
                status.begin_round(peer).unwrap();
                status.observe_phase(peer, 0, true, Some((0, Some((u64::MAX, [255; 32])))), None);
                status.observe_phase(peer, 1, true, None, None);
                status.observe_phase(peer, 2, true, None, None);
            }
        }
        let (_, observed) = status.observed_readiness_at((u64::MAX, [255; 32])).unwrap();
        let mut value = observed.json(origin);
        assert_eq!(value["connections"].as_array().unwrap().len(), 8);
        assert_eq!(value["rounds"].as_array().unwrap().len(), 64);
        super::super::bound_observation(&mut value, "rounds", 24 * 1024);
        assert!(super::super::status_bytes(&value) <= 24 * 1024);
        assert_eq!(
            status.readiness_at((u64::MAX, [255; 32])).unwrap(),
            PeerReadiness::NoCompletedPeerRound
        );
    }
    #[test]
    fn readiness_reasons_follow_live_connections_not_the_lifetime_round_counter() {
        let status = Arc::new(NetworkStatus::default());
        let head = (50, [2; 32]);
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::NoConnectedPeers
        );
        let connection = status.connected([1; 32]).unwrap();
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::NoCompletedPeerRound
        );
        status.round([1; 32], ROUND_BLOCKS, Some(head)).unwrap();
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::PeerCatchupInProgress
        );
        status.round([1; 32], 0, None).unwrap();
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::PeerRoundHeadUnavailable
        );
        status.round([1; 32], 0, Some((49, [3; 32]))).unwrap();
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::PeerRoundHeadMismatch
        );
        status.round([1; 32], 0, Some(head)).unwrap();
        assert_eq!(status.readiness_at(head).unwrap(), PeerReadiness::Ready);
        assert!(status.ready_at(head).unwrap());
        status.invalidate_head_evidence().unwrap();
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::PeerCatchupInProgress
        );
        assert!(!status.ready_at(head).unwrap());
        drop(connection);
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::NoConnectedPeers
        );
        let _reconnected = status.connected([1; 32]).unwrap();
        assert!(status.snapshot().unwrap().rounds > 0);
        assert_eq!(
            status.readiness_at(head).unwrap(),
            PeerReadiness::NoCompletedPeerRound
        );
    }

    #[test]
    fn a_fresh_wrong_head_cannot_refresh_a_stale_matching_round_and_boundary_is_inclusive() {
        let status = Arc::new(NetworkStatus::default());
        let _first = status.connected([1; 32]).unwrap();
        let _second = status.connected([2; 32]).unwrap();
        let head = (50, [3; 32]);
        status.round([1; 32], 0, Some(head)).unwrap();
        status.round([2; 32], 0, Some((50, [4; 32]))).unwrap();
        let now = Instant::now();
        let mut inner = status.inner.lock().unwrap();
        inner.connections.get_mut(&[1; 32]).unwrap().last_round = Some(now - READY_FRESHNESS);
        inner.connections.get_mut(&[2; 32]).unwrap().last_round = Some(now);
        assert_eq!(
            PeerReadiness::classify(&inner, head, now),
            PeerReadiness::Ready
        );
        inner.connections.get_mut(&[1; 32]).unwrap().last_round =
            Some(now - READY_FRESHNESS - Duration::from_nanos(1));
        assert_eq!(
            PeerReadiness::classify(&inner, head, now),
            PeerReadiness::PeerRoundHeadMismatch
        );
        inner.connections.get_mut(&[2; 32]).unwrap().last_round =
            Some(now - READY_FRESHNESS - Duration::from_nanos(1));
        assert_eq!(
            PeerReadiness::classify(&inner, head, now),
            PeerReadiness::PeerRoundStale
        );
        inner.connections.get_mut(&[1; 32]).unwrap().last_round = Some(now);
        assert_eq!(
            PeerReadiness::classify(&inner, head, now),
            PeerReadiness::Ready
        );
    }

    #[test]
    fn pending_checkpoint_allows_round_completion_but_recovery_requires_new_head_evidence() {
        use super::super::super::checkpoint_observer::{Error, Outcome};
        let status = Arc::new(NetworkStatus::new([[1; 32]]));
        let _connection = status.connected([1; 32]).unwrap();
        let head = (50, [2; 32]);
        status.round([1; 32], 0, Some(head)).unwrap();
        assert!(status.ready_at(head).unwrap());
        assert!(!checkpoint_mailbox_admission(Ok(Outcome::PendingAuthorization), false).unwrap());
        // Actual rounds can still finish while the observer independently gates
        // mining/signing. A pending certificate creates no round by itself.
        status.round([1; 32], 0, Some(head)).unwrap();
        assert!(checkpoint_mailbox_admission(Ok(Outcome::CurrentCertificate(12)), false).unwrap());
        status.invalidate_head_evidence().unwrap();
        assert!(!status.ready_at(head).unwrap());
        assert!(status.checkpoint_ready(head).is_err());
        status.round([1; 32], 0, None).unwrap();
        assert!(!status.ready_at(head).unwrap());
        status.round([1; 32], 0, Some(head)).unwrap();
        assert!(status.ready_at(head).unwrap());
        assert!(status.checkpoint_ready(head).is_ok());
        for error in [Error::Rejected, Error::Conflict, Error::EvidenceUnavailable] {
            assert!(checkpoint_mailbox_admission(Err(error), false).is_err());
        }
    }
    #[test]
    fn checkpoint_conflict_does_not_interrupt_peer_round_for_bounded_fork_choice() {
        use super::super::super::checkpoint_observer::Error;
        for error in [Error::Conflict, Error::EvidenceUnavailable] {
            assert!(!checkpoint_mailbox_admission(Err(error), true).unwrap());
        }
        assert!(checkpoint_mailbox_admission(Err(Error::Rejected), true).is_err());
    }

    #[test]
    fn worker_admission_defers_capacity_without_starting_or_releasing_other_owners() {
        let budget = p2p::Budget::new(WORKER_BYTES + 9);
        let existing = budget.reserve(10).unwrap();
        let before = budget.available().unwrap();
        let called = std::cell::Cell::new(false);
        let result = admit_worker(budget.reserve_observed(WORKER_BYTES), |_| {
            called.set(true);
            Ok(())
        })
        .unwrap();
        assert!(matches!(result, WorkerAdmission::Deferred));
        assert!(!called.get());
        assert_eq!(budget.available().unwrap(), before);
        drop(existing);
        assert_eq!(budget.available().unwrap(), WORKER_BYTES + 9);
    }

    #[test]
    fn worker_admission_retries_after_release_and_retains_the_exact_worker_charge() {
        let budget = p2p::Budget::new(WORKER_BYTES);
        let pressure = budget.reserve(1).unwrap();
        assert!(matches!(
            admit_worker(budget.reserve_observed(WORKER_BYTES), Ok).unwrap(),
            WorkerAdmission::Deferred
        ));
        drop(pressure);
        let WorkerAdmission::Ready(charge) =
            admit_worker(budget.reserve_observed(WORKER_BYTES), Ok).unwrap()
        else {
            panic!("released capacity must admit a worker");
        };
        assert_eq!(budget.available().unwrap(), 0);
        drop(charge);
        assert_eq!(budget.available().unwrap(), WORKER_BYTES);
    }

    #[test]
    fn worker_admission_gates_accept_and_releases_an_empty_accept() {
        let budget = p2p::Budget::new(WORKER_BYTES);
        let pressure = budget.reserve(1).unwrap();
        let accepts = std::cell::Cell::new(0);
        let accept_empty = |_charge| {
            accepts.set(accepts.get() + 1);
            Ok::<Option<()>, String>(None)
        };
        assert!(matches!(
            admit_worker(budget.reserve_observed(WORKER_BYTES), accept_empty).unwrap(),
            WorkerAdmission::Deferred
        ));
        assert_eq!(accepts.get(), 0);
        drop(pressure);
        assert!(matches!(
            admit_worker(budget.reserve_observed(WORKER_BYTES), accept_empty).unwrap(),
            WorkerAdmission::Ready(None)
        ));
        assert_eq!(accepts.get(), 1);
        assert_eq!(budget.available().unwrap(), WORKER_BYTES);
    }

    #[test]
    fn worker_admission_start_failure_releases_only_its_reservation() {
        let budget = p2p::Budget::new(WORKER_BYTES + 17);
        let existing = budget.reserve(17).unwrap();
        let result = admit_worker(budget.reserve_observed(WORKER_BYTES), |_charge| {
            Err::<(), String>("peer worker creation failed".into())
        });
        assert_eq!(result.unwrap_err(), "peer worker creation failed");
        assert_eq!(budget.available().unwrap(), WORKER_BYTES);
        drop(existing);
        assert_eq!(budget.available().unwrap(), WORKER_BYTES + 17);
    }

    #[test]
    fn worker_admission_start_unwind_releases_its_reservation() {
        let budget = p2p::Budget::new(WORKER_BYTES);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = admit_worker(
                budget.reserve_observed(WORKER_BYTES),
                |_charge| -> Result<(), String> {
                    panic!("worker start unwind");
                },
            );
        }));
        assert!(result.is_err());
        assert_eq!(budget.available().unwrap(), WORKER_BYTES);
    }

    #[test]
    fn worker_admission_preserves_distinct_fatal_budget_failures() {
        for (failure, expected) in [
            (
                p2p::ReserveFailure::Overflow,
                "peer worker byte budget overflow",
            ),
            (
                p2p::ReserveFailure::Unavailable,
                "peer worker byte budget unavailable",
            ),
        ] {
            let called = std::cell::Cell::new(false);
            let result = admit_worker(Err(failure), |_| {
                called.set(true);
                Ok(())
            });
            assert_eq!(result.unwrap_err(), expected);
            assert!(!called.get());
        }
    }

    #[test]
    fn worker_admission_repeated_deferrals_do_not_accumulate_charges() {
        let budget = p2p::Budget::new(WORKER_BYTES);
        let pressure = budget.reserve(1).unwrap();
        let starts = std::cell::Cell::new(0);
        for _ in 0..32 {
            assert!(matches!(
                admit_worker(budget.reserve_observed(WORKER_BYTES), |_| {
                    starts.set(starts.get() + 1);
                    Ok(())
                })
                .unwrap(),
                WorkerAdmission::Deferred
            ));
            assert_eq!(budget.available().unwrap(), WORKER_BYTES - 1);
        }
        assert_eq!(starts.get(), 0);
        drop(pressure);
        assert_eq!(budget.available().unwrap(), WORKER_BYTES);
    }

    #[test]
    fn mining_readiness_requires_current_completed_head_and_switch_revalidation() {
        let status = Arc::new(NetworkStatus::default());
        let connection = status.connected([5; 32]).unwrap();
        let old = (5, [6; 32]);
        status.round([5; 32], 0, Some(old)).unwrap();
        assert!(status.ready_at(old).unwrap());
        assert!(!status.ready_at((6, [7; 32])).unwrap());
        status.begin_round([5; 32]).unwrap();
        assert!(status.ready_at(old).unwrap());
        status.invalidate_head_evidence().unwrap();
        assert!(!status.ready_at(old).unwrap());
        status.round([5; 32], 0, Some(old)).unwrap();
        drop(connection);
        assert!(!status.ready_at(old).unwrap());
    }
    #[test]
    fn pinned_lane_only_peer_does_not_establish_or_block_checkpoint_readiness() {
        let status = Arc::new(NetworkStatus::with_pinned_peers([
            ([1; 32], true),
            ([2; 32], false),
        ]));
        let head = (96, [3; 32]);
        let _miner = status.connected([2; 32]).unwrap();
        status.round([2; 32], 0, Some(head)).unwrap();
        assert!(status.checkpoint_ready(head).is_err());
        let _service = status.connected([1; 32]).unwrap();
        status.round([1; 32], 0, Some(head)).unwrap();
        status.round([2; 32], 0, Some((95, [4; 32]))).unwrap();
        assert!(status.checkpoint_ready(head).is_ok());
        status.expire_checkpoint_round_for_test([2; 32]);
        assert!(status.checkpoint_ready(head).is_ok());
        assert!(status.admit_lane([2; 32], Lane::Headers).unwrap().is_some());
        assert!(status.admit_lane([2; 32], Lane::Bodies).unwrap().is_some());
        assert_eq!(status.admit_lane([2; 32], Lane::Headers).unwrap(), None);
        status.expire_checkpoint_round_for_test([1; 32]);
        assert!(status.checkpoint_ready(head).is_err());
    }

    #[test]
    fn optional_lane_still_requires_independent_pin_and_active_ordinary_connection() {
        let status = Arc::new(NetworkStatus::with_pinned_peers([([1; 32], false)]));
        assert_eq!(status.admit_lane([1; 32], Lane::Headers).unwrap(), None);
        let _open_miner = status.connected([2; 32]).unwrap();
        assert_eq!(status.admit_lane([2; 32], Lane::Headers).unwrap(), None);
        let pinned = status.connected([1; 32]).unwrap();
        assert!(status.admit_lane([1; 32], Lane::Headers).unwrap().is_some());
        drop(pinned);
        assert_eq!(status.admit_lane([1; 32], Lane::Bodies).unwrap(), None);
    }

    #[test]
    fn checkpoint_ready_guard_pins_exact_head_and_expires_without_changing_mining_readiness() {
        let status = Arc::new(NetworkStatus::new([[1; 32]]));
        let _connection = status.connected([1; 32]).unwrap();
        let head = (96, [2; 32]);
        status.round([1; 32], 0, Some(head)).unwrap();
        {
            let _guard = status.checkpoint_ready(head).unwrap();
            assert!(matches!(
                status.inner.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
        }
        assert!(status.checkpoint_ready((97, [3; 32])).is_err());
        status.begin_round([1; 32]).unwrap();
        assert!(status.snapshot().unwrap().ready);
        assert!(status.checkpoint_ready(head).is_err());
        status.round([1; 32], 0, Some(head)).unwrap();
        status
            .inner
            .lock()
            .unwrap()
            .connections
            .get_mut(&[1; 32])
            .unwrap()
            .last_round = Some(Instant::now() - Duration::from_secs(31));
        assert!(status.checkpoint_ready(head).is_err());
        status.round([1; 32], 0, Some(head)).unwrap();
        assert!(status.checkpoint_ready(head).is_ok());
    }
    #[test]
    fn completed_round_readiness_expires_and_is_revoked_on_disconnect() {
        let status = Arc::new(NetworkStatus::default());
        let connection = status.connected([1; 32]).unwrap();
        assert!(!status.snapshot().unwrap().ready);
        status.round([1; 32], ROUND_BLOCKS, None).unwrap();
        assert!(!status.snapshot().unwrap().ready);
        status.round([1; 32], 0, Some((0, [0; 32]))).unwrap();
        assert!(status.snapshot().unwrap().ready);
        status
            .inner
            .lock()
            .unwrap()
            .connections
            .get_mut(&[1; 32])
            .unwrap()
            .last_round = Some(Instant::now() - Duration::from_secs(31));
        assert!(!status.snapshot().unwrap().ready);
        status.round([1; 32], 0, Some((0, [0; 32]))).unwrap();
        drop(connection);
        let snapshot = status.snapshot().unwrap();
        assert_eq!(snapshot.connections, 0);
        assert!(!snapshot.ready);
        assert_eq!(snapshot.rounds, 3);
    }
}
