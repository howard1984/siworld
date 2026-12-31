//! Explicit outbound signed bootstrap. Existing custody and trusted service pins
//! are loaded; this command creates no identity, listener or mining worker.
use super::*;
use crate::eng2::{
    bootstrap::{
        HEADER_BATCH_SIZE, Manifest, cache,
        client::{self, Candidate, Progress},
        session::ColdSession,
    },
    connector::Connector,
    import::{self, Installation},
    network,
    selection::header_cache::HeaderCache,
    transport::{Peer, RangeRequest, ReceivedChunk},
};
use crate::identity::endpoint::SignedEndpoint;
use siworld_core::pow::Work;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    iter::Peekable,
    path::PathBuf,
};

#[path = "bootstrap_diagnostic.rs"]
mod diagnostic;
use diagnostic::{Cursor, Failure, Offer};
#[path = "bootstrap_progress.rs"]
mod progress;
use super::history_files::{self, Files};
use progress::{Reporter, Target};

#[cfg(all(unix, feature = "linux-miner"))]
#[path = "bootstrap_legacy.rs"]
mod legacy;

struct Policy {
    floor: Work,
    headers: usize,
    payload: u64,
    rounds: u64,
    seconds: u64,
    resume: bool,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    files: Option<Files>,
}
fn decimal(value: &Value) -> Result<u64, String> {
    let text = value
        .as_str()
        .ok_or("bootstrap byte and work bounds require decimal strings")?;
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("canonical decimal bootstrap bound required".into());
    }
    text.parse()
        .map_err(|_| "bootstrap decimal bound overflow".into())
}
impl Policy {
    fn decode(value: &Value) -> Result<Self, String> {
        if value.as_object().map(|v| v.len()) != Some(6) || value["version"] != 1 {
            return Err("explicit versioned signed bootstrap policy required".into());
        }
        let text = value["work_floor"]
            .as_str()
            .ok_or("explicit nonzero work floor required")?;
        if text.is_empty()
            || text.len() > 155
            || text.starts_with('0')
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("canonical nonzero decimal work floor required".into());
        }
        let floor = Work::from_dec_str(text).map_err(|_| "signed bootstrap work floor overflow")?;
        let headers = value["max_headers"]
            .as_u64()
            .filter(|n| (96..=1_000_000).contains(n))
            .ok_or("signed bootstrap header cap rejected")? as usize;
        let payload = decimal(&value["max_payload_bytes"])?;
        let rounds = value["max_rounds"]
            .as_u64()
            .filter(|n| (1..=1_000_000).contains(n))
            .ok_or("signed bootstrap round cap rejected")?;
        let seconds = value["max_seconds"]
            .as_u64()
            .filter(|n| (1..=36_000).contains(n))
            .ok_or("signed bootstrap elapsed cap rejected")?;
        if payload == 0 || payload > 512 * 1024 * 1024 * 1024 || floor.is_zero() {
            return Err("signed bootstrap payload or work floor rejected".into());
        }
        // Resume is an explicit command choice, never inferred from a failed
        // prior install or by overwriting an existing candidate.
        Ok(Self {
            floor,
            headers,
            payload,
            rounds,
            seconds,
            resume: false,
            stop: None,
            files: None,
        })
    }
    #[cfg(all(unix, feature = "linux-miner"))]
    fn first_start(
        genesis: &Genesis,
        stop: Arc<std::sync::atomic::AtomicBool>,
        files: Option<Files>,
    ) -> Self {
        Self {
            floor: siworld_core::pow::block_work(&genesis.config().genesis_target),
            headers: 1_000_000,
            payload: 48 * 1024 * 1024 * 1024,
            rounds: 100_000,
            seconds: 10_800,
            resume: true,
            stop: Some(stop),
            files,
        }
    }
    fn load(path: &Path) -> Result<Self, String> {
        let mut bytes = Vec::new();
        crate::local::regular_read(path, true, 4096)?
            .read_to_end(&mut bytes)
            .map_err(|_| "signed bootstrap policy read failed")?;
        Self::decode(
            &serde_json::from_slice(&bytes).map_err(|_| "signed bootstrap policy malformed")?,
        )
    }
}

struct Operation {
    started: Instant,
    rounds: u64,
    maximum_rounds: u64,
    last_complete_round: u64,
    deadline: Instant,
    cancel: p2p::Cancellation,
    done: Option<std::sync::mpsc::Sender<()>>,
    timer: Option<std::thread::JoinHandle<()>>,
    connections: u64,
    maximum_connections: u64,
    body_scope: Option<p2p::BodyScope>,
}
impl Operation {
    fn new(policy: &Policy) -> Result<Self, String> {
        let cancel = p2p::Cancellation::default();
        let expiry = cancel.clone();
        let (done, receive) = std::sync::mpsc::channel();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(policy.seconds);
        let stop = policy.stop.clone();
        let timer = std::thread::Builder::new()
            .name("eng2-bootstrap-deadline".into())
            .spawn(move || {
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let stopping = stop
                        .as_ref()
                        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));
                    if remaining.is_zero() || stopping {
                        expiry.cancel();
                        break;
                    }
                    let wait = if stop.is_some() {
                        remaining.min(Duration::from_millis(100))
                    } else {
                        remaining
                    };
                    if receive.recv_timeout(wait) != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    {
                        break;
                    }
                }
            })
            .map_err(|_| "signed bootstrap deadline worker unavailable")?;
        Ok(Self {
            started,
            rounds: 0,
            maximum_rounds: policy.rounds,
            last_complete_round: 0,
            deadline,
            cancel,
            done: Some(done),
            timer: Some(timer),
            connections: 0,
            maximum_connections: policy.rounds.saturating_add(4).min(65_536),
            body_scope: None,
        })
    }
    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
    fn limit_failure(&self, stage: &'static str) -> Failure {
        let code = if self.remaining().is_zero() {
            "timeout"
        } else if self.cancel.is_cancelled() {
            "cancelled"
        } else {
            "limit"
        };
        Failure::new(stage, code, false).with_operation_budget()
    }
    fn time_available(&self) -> bool {
        !self.cancel.is_cancelled() && !self.remaining().is_zero()
    }

    fn check(&self) -> Result<(), String> {
        if !self.time_available() || self.rounds >= self.maximum_rounds {
            return Err("signed bootstrap operation budget exhausted; quarantine preserved".into());
        }
        Ok(())
    }
    fn round(&mut self) -> Result<(), String> {
        self.check()?;
        self.rounds += 1;
        Ok(())
    }
    fn connect(&mut self) -> Result<(), String> {
        self.check()?;
        if self.connections >= self.maximum_connections {
            return Err(
                "signed bootstrap connection budget exhausted; quarantine preserved".into(),
            );
        }
        self.connections += 1;
        Ok(())
    }
    fn child_operation(&self, deadline: Instant, rounds: u64, connections: u64) -> Option<Self> {
        self.check().ok()?;
        let started = Instant::now();
        let deadline = deadline.min(self.deadline);
        let rounds = rounds.min(self.maximum_rounds.saturating_sub(self.rounds));
        let connections =
            connections.min(self.maximum_connections.saturating_sub(self.connections));
        if started >= deadline || rounds == 0 || connections == 0 {
            return None;
        }
        let cancel = self.cancel.child();
        let expiry = cancel.clone();
        let (done, receive) = std::sync::mpsc::channel();
        let timer = std::thread::Builder::new()
            .name("eng2-bootstrap-source-deadline".into())
            .spawn(move || {
                if receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    expiry.cancel();
                }
            })
            .ok()?;
        Some(Self {
            started,
            rounds: 0,
            maximum_rounds: rounds,
            last_complete_round: 0,
            deadline,
            cancel,
            done: Some(done),
            timer: Some(timer),
            connections: 0,
            maximum_connections: connections,
            body_scope: None,
        })
    }

    fn ordinary_operation(&self) -> Option<Self> {
        // Leave part of the original wall-clock and operation budgets for
        // the pinned fallback. Time and work spent here are not refunded.
        self.child_operation(
            self.started + (self.deadline - self.started) * 2 / 3,
            self.maximum_rounds * 2 / 3,
            self.maximum_connections * 2 / 3,
        )
    }

    fn candidate_operation(&self, sources_left: u32) -> Option<Self> {
        let reserved_time = (self.deadline - self.started) / 3;
        let rounds = self
            .maximum_rounds
            .saturating_sub(self.rounds)
            .saturating_sub(self.maximum_rounds / 4);
        let connections = self
            .maximum_connections
            .saturating_sub(self.connections)
            .saturating_sub(self.maximum_connections / 4);
        let now = Instant::now();
        let acquisition_end = self.deadline - reserved_time;
        let available = acquisition_end.saturating_duration_since(now);
        let deadline = now
            + (available / sources_left)
                .max(TRANSPORT_RECOVERY_WINDOW)
                .min(available);
        self.child_operation(
            deadline,
            rounds.div_ceil(u64::from(sources_left)),
            connections.div_ceil(u64::from(sources_left)),
        )
    }

    fn object_operation(&self) -> Option<Self> {
        let admission_reserve = (self.deadline - self.started) / 10;
        self.child_operation(
            self.deadline - admission_reserve,
            self.maximum_rounds,
            self.maximum_connections,
        )
    }

    fn range_workers(&self, count: usize) -> Option<Vec<Self>> {
        if !(2..=ORDINARY_SOURCE_LIMIT).contains(&count) {
            return None;
        }
        let maximum_rounds =
            (self.maximum_rounds.saturating_sub(self.rounds) / count as u64).min(12);
        let maximum_connections =
            (self.maximum_connections.saturating_sub(self.connections) / count as u64).min(4);
        if maximum_rounds < 3 || maximum_connections == 0 || self.check().is_err() {
            return None;
        }
        Some(
            (0..count)
                .map(|_| Self {
                    started: self.started,
                    rounds: 0,
                    maximum_rounds,
                    last_complete_round: 0,
                    deadline: self.deadline,
                    cancel: self.cancel.clone(),
                    done: None,
                    timer: None,
                    connections: 0,
                    maximum_connections,
                    body_scope: None,
                })
                .collect(),
        )
    }

    fn account_child(&mut self, worker: &Self) {
        if worker.last_complete_round > 0 {
            self.last_complete_round = self.rounds + worker.last_complete_round;
        }
        self.rounds += worker.rounds;
        self.connections += worker.connections;
    }

    fn backoff(&self, failure: u32) -> Result<(), String> {
        self.wait(reconnect_delay(failure, false))
    }

    fn wait_for_source(&self, failure: Failure, minimum: Duration) -> Result<(), String> {
        let Some(retry_ms) = failure.retry_after_ms else {
            return self.wait(minimum);
        };
        let mut entropy = [0];
        let _ = getrandom::fill(&mut entropy);
        let delay = (retry_ms.clamp(250, 60_000) + u32::from(entropy[0])).min(60_000);
        self.wait(minimum.max(Duration::from_millis(u64::from(delay))))
    }

    fn wait(&self, delay: Duration) -> Result<(), String> {
        let now = Instant::now();
        let until = now + delay.min(self.deadline.saturating_duration_since(now));
        while Instant::now() < until {
            self.check()?;
            std::thread::sleep(Duration::from_millis(20));
        }
        self.check()
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(scope) = &self.body_scope {
            scope.close();
        }
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
        if let Some(timer) = self.timer.take() {
            let _ = timer.join();
        }
    }
}

const RETRIES: u32 = 4;
const RECOVERY_ATTEMPTS: u32 = 9;
const TRANSPORT_RECOVERY_WINDOW: Duration = Duration::from_secs(300);
const EXISTING_STORE_LAG_THRESHOLD: u64 = 96;
const ORDINARY_SOURCE_LIMIT: usize = 8;
const DISCOVERY_ATTEMPTS: usize = 6;
const REFERENCE_OFFER_TIME: Duration = Duration::from_secs(20);

fn reconnect_delay(retry: u32, last_exact_offer_source: bool) -> Duration {
    // Give the only remaining provider time to recover between authenticated
    // reconnects. Keep the shorter delay when another provider may be tried.
    let base_ms = if last_exact_offer_source { 1_000 } else { 100 };
    Duration::from_millis(base_ms * (1 << retry.min(4)))
}

fn checkpoint_migration_required(local_height: u64, advertised_height: u64) -> bool {
    advertised_height.saturating_sub(local_height) > EXISTING_STORE_LAG_THRESHOLD
}

/// Highest pinned tip seen by this process. A later attempt keeps this reference
/// when no pinned source answers in time.
static PINNED_TIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Lowest plausible network height from the genesis time and the target block
/// interval. It keeps a wide margin and is used only without a pinned tip.
fn schedule_reference(genesis_timestamp: u64, target_interval: u64, now: u64) -> Option<u64> {
    let expected = now
        .checked_sub(genesis_timestamp)?
        .checked_div(target_interval)?;
    Some(expected - expected / 4)
}

fn ordinary_reference(pinned: Option<u64>, remembered: u64, schedule: Option<u64>) -> Option<u64> {
    pinned
        .max((remembered > 0).then_some(remembered))
        .or(schedule)
}

/// Ordinary peers offer their own history, and one that stopped following the
/// network still has a valid signed checkpoint. Compare with the pinned sources.
fn ordinary_offer_is_behind(offered_height: u64, reference: Option<u64>) -> bool {
    reference.is_some_and(|reference| checkpoint_migration_required(offered_height, reference))
}

#[derive(Clone, Copy)]
struct MigrationBaseline {
    height: u64,
    work: Work,
    finalized: Option<(u64, Hash)>,
}

impl MigrationBaseline {
    fn from_store(store: &Store) -> Result<Self, String> {
        let state = store.engine().state();
        let finalized = store.finalized_checkpoint()?.map(|certificate| {
            let statement = certificate.statement;
            (statement.checkpoint_height, statement.checkpoint_block)
        });
        Ok(Self {
            height: state.height(),
            work: state.chain().cumulative_work,
            finalized,
        })
    }

    fn qualifies(self, candidate: &client::Prepared) -> bool {
        let headers = candidate.headers();
        checkpoint_migration_required(self.height, headers.height())
            && headers.cumulative_work() > self.work
            && self.finalized.is_none_or(|(height, id)| {
                candidate.checkpoint_height() >= height && headers.id(height).ok() == Some(id)
            })
    }
}

#[derive(Default)]
struct RecoveryWindow {
    started: Option<Instant>,
    sweeps: u32,
}

impl RecoveryWindow {
    fn interrupted(&mut self, now: Instant) {
        self.started.get_or_insert(now);
    }

    fn next_wait(&mut self, now: Instant) -> Option<Duration> {
        let remaining = TRANSPORT_RECOVERY_WINDOW.checked_sub(now - self.started?)?;
        if remaining.is_zero() {
            return None;
        }
        let wait = reconnect_delay(self.sweeps, true).min(remaining);
        self.sweeps += 1;
        Some(wait)
    }
}

#[derive(Clone, Copy)]
enum SourceRetry {
    Standard(u32),
    Recover,
}

impl SourceRetry {
    fn attempts(self) -> u32 {
        match self {
            Self::Standard(attempts) => attempts,
            Self::Recover => RECOVERY_ATTEMPTS,
        }
    }

    fn delay(self, failure: Failure, attempt: u32, native_miss: Option<u32>) -> Option<Duration> {
        if !failure.retryable || attempt + 1 >= self.attempts() {
            return None;
        }
        if let Some(miss) = native_miss {
            // Give one retry to the same source, then return to resume_source
            // so another authenticated source gets the next opportunity. A
            // source that has twice answered that this exact height is absent
            // must not consume the remaining recovery attempts.
            if miss >= 1 {
                return None;
            }
            return match self {
                Self::Standard(_) => None,
                Self::Recover => Some(Duration::from_secs(10)),
            };
        }
        match self {
            Self::Standard(_) => Some(reconnect_delay(attempt, false)),
            Self::Recover => match failure.code {
                "transport_eof"
                | "transport_reset"
                | "transport_broken_pipe"
                | "transport_unavailable"
                | "transport_rotation"
                | "timeout"
                | "remote_busy" => Some(Duration::from_secs(1 << attempt.min(4))),
                _ => None,
            },
        }
    }
}

#[derive(Default)]
struct Accounting {
    received: u64,
    sent: u64,
    sessions: u64,
    overflow: bool,
    #[cfg(test)]
    retired: Vec<(u64, u64)>,
}
struct Live {
    peer: Peer<p2p::NativeTlsChannel>,
    cold: ColdSession,
    initial: (u64, u64),
    retire_transport: bool,
}
struct Acquisition<'a> {
    connector: &'a Connector,
    destination: &'a config::Destination,
    genesis: &'a Genesis,
    accounting: Arc<Mutex<Accounting>>,
    manifest: Option<Vec<u8>>,
    offer: Option<Offer>,
    source: Option<usize>,
    live: Option<Live>,
    alternate_needs_lease: bool,
    last_source: bool,
    single_header: bool,
    rotation_bytes: u64,
    ordinary_sources: Option<&'a BTreeMap<Hash, SignedEndpoint>>,
}
impl<'a> Acquisition<'a> {
    fn new(
        connector: &'a Connector,
        destination: &'a config::Destination,
        genesis: &'a Genesis,
        accounting: Arc<Mutex<Accounting>>,
        manifest: Option<Vec<u8>>,
    ) -> Self {
        Self {
            connector,
            destination,
            genesis,
            accounting,
            manifest,
            offer: None,
            source: None,
            live: None,
            alternate_needs_lease: false,
            last_source: false,
            single_header: false,
            rotation_bytes: u64::MAX,
            ordinary_sources: None,
        }
    }
    fn with_ordinary_sources(mut self, ordinary: &'a BTreeMap<Hash, SignedEndpoint>) -> Self {
        self.ordinary_sources = Some(ordinary);
        self
    }

    fn for_source(mut self, index: usize) -> Self {
        self.source = Some(index);
        self
    }
    fn bind(&mut self, manifest: &Manifest) -> Result<(), Failure> {
        self.offer = Some(Offer::from(manifest));
        self.manifest = Some(
            manifest
                .encode()
                .map_err(|_| Failure::new("offer", "manifest_rejected", false))?,
        );
        Ok(())
    }

    fn resume_round<T>(
        &mut self,
        operation: &mut Operation,
        alternates: &mut Peekable<impl Iterator<Item = (usize, &'a config::Destination)> + Clone>,
        stage: &'static str,
        cursor: &Cell<Cursor>,
        mut acquire: impl FnMut(
            &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>,
        ) -> Result<T, network::Error>,
    ) -> Result<T, Failure> {
        self.resume_source(operation, alternates, |source, operation| {
            source.round_with_retry(
                operation,
                stage,
                cursor,
                SourceRetry::Standard(1),
                &mut acquire,
            )
        })
    }

    fn resume_source<T>(
        &mut self,
        operation: &mut Operation,
        alternates: &mut Peekable<impl Iterator<Item = (usize, &'a config::Destination)> + Clone>,
        mut attempt: impl FnMut(&mut Self, &mut Operation) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        // Keep the current route, including an authenticated range companion,
        // first. A source that failed on a previous cursor can serve this one.
        let routes: Vec<_> = std::iter::once((self.source, self.destination))
            .chain(alternates.clone().filter_map(|(index, destination)| {
                (Some(index) != self.source).then_some((Some(index), destination))
            }))
            .collect();
        let mut pending = routes;
        let mut recovery = RecoveryWindow::default();
        loop {
            let mut retry = Vec::new();
            let mut last_failure = None;
            for (position, (index, destination)) in pending.iter().copied().enumerate() {
                if self.source != index {
                    self.retire();
                    self.destination = destination;
                    self.source = index;
                    self.alternate_needs_lease = true;
                }
                self.last_source = position + 1 == pending.len();
                match attempt(self, operation) {
                    Err(failure) if failure.retryable => {
                        self.retire();
                        if failure.interrupted_transport() {
                            recovery.interrupted(Instant::now());
                            retry.push((index, destination));
                        }
                        last_failure = Some(failure);
                    }
                    result => return result,
                }
            }
            let failure = last_failure.expect("bootstrap always probes at least one source");
            let Some(delay) = recovery
                .next_wait(Instant::now())
                .filter(|_| !retry.is_empty())
            else {
                return Err(failure);
            };
            self.alternate_needs_lease = true;
            operation
                .wait(delay)
                .map_err(|_| operation.limit_failure(failure.stage))?;
            pending = retry;
        }
    }
    fn retire(&mut self) {
        if let Some(live) = self.live.take() {
            let (received, sent) = live.peer.encrypted_stream_bytes();
            // Counts cover actual encrypted I/O even when a later phase fails.
            // The partial stream is always dropped, never resumed or reused.
            if let Ok(mut counts) = self.accounting.lock() {
                match (
                    counts.received.checked_add(received),
                    counts.sent.checked_add(sent),
                    counts.sessions.checked_add(1),
                ) {
                    (Some(r), Some(s), Some(n)) => {
                        counts.received = r;
                        counts.sent = s;
                        counts.sessions = n;
                    }
                    _ => counts.overflow = true,
                }
                #[cfg(test)]
                counts.retired.push((received, sent));
            }
            drop(live);
        }
    }
    fn reusable(&self) -> bool {
        self.live.as_ref().is_some_and(|live| {
            let current = live.peer.encrypted_stream_bytes();
            !live.retire_transport
                && live.peer.ready_for_cycle()
                && current.0.saturating_sub(live.initial.0) < self.rotation_bytes
                && current.1.saturating_sub(live.initial.1) < self.rotation_bytes
        })
    }
    fn report(
        &self,
        operation: &Operation,
        failure: Failure,
        requested: Cursor,
        durable: Cursor,
        retries: u32,
    ) {
        diagnostic::report(
            self.source,
            self.offer.as_ref(),
            failure,
            operation,
            requested,
            durable,
            retries,
            None,
        );
    }

    fn ready(
        &mut self,
        operation: &mut Operation,
        cursor: Cursor,
        attempts: u32,
    ) -> Result<(), Failure> {
        if self.reusable() {
            return Ok(());
        }
        self.retire();
        for failure in 0..attempts {
            let mut cold = ColdSession::new(self.genesis)
                .map_err(|_| Failure::new("authenticate", "local_state_or_validation", false))?
                .with_cancellation(operation.cancel.clone());
            operation
                .connect()
                .map_err(|_| operation.limit_failure("authenticate"))?;
            let _ = p2p::PeerIoFailure::take();
            let ordinary = self
                .ordinary_sources
                .and_then(|sources| sources.get(&self.destination.expected.fingerprint()));
            let connection = if let Some(record) = ordinary {
                self.connector.connect_mesh(
                    record,
                    self.destination.endpoint,
                    crate::eng2::connector::MeshRoute::Session,
                    p2p::Role::Miner,
                    operation.cancel.clone(),
                )
            } else if self.destination.mesh_seed {
                self.connector.connect_seed(
                    self.destination.endpoint,
                    self.destination.expected.clone(),
                    p2p::Role::Miner,
                    operation.cancel.clone(),
                )
            } else {
                self.connector.connect(
                    self.destination.endpoint,
                    self.destination.expected.fingerprint(),
                    p2p::Role::Miner,
                    operation.cancel.clone(),
                )
            };
            let mut peer = match connection {
                Ok(peer) => peer,
                Err(error) => {
                    let cause = Failure::network("authenticate", error.into())
                        .with_connection_retries(failure);
                    if !cause.retryable || failure + 1 == attempts {
                        return Err(cause);
                    }
                    self.report(operation, cause, cursor, cursor, failure);
                    operation
                        .backoff(failure)
                        .map_err(|_| operation.limit_failure("authenticate"))?;
                    continue;
                }
            };
            if self.destination.mesh_seed && peer.role() != p2p::Role::Bootstrap {
                return Err(Failure::new("authenticate", "unexpected_role", false));
            }
            if ordinary.is_some() {
                if !matches!(peer.role(), p2p::Role::Miner | p2p::Role::Wallet) {
                    return Err(Failure::new("authenticate", "unexpected_role", false));
                }
                operation
                    .round()
                    .map_err(|_| operation.limit_failure("capabilities"))?;
                let selected = cold
                    .negotiate_ordinary_source(&mut peer)
                    .map_err(|error| Failure::network("capabilities", error))?;
                if !selected {
                    return Err(Failure::new("capabilities", "remote_unavailable", true));
                }
            }
            if !peer.ready_for_cycle() {
                return Err(Failure::new("authenticate", "limit", false));
            }
            #[cfg(feature = "eng2-rehearsal")]
            peer.bind_bootstrap_body_trace();
            self.live = Some(Live {
                initial: peer.encrypted_stream_bytes(),
                peer,
                cold,
                retire_transport: false,
            });
            // A reconnect must authenticate the same complete offer before
            // touching a persisted header or object cursor.
            if let Some(expected) = &self.manifest {
                operation
                    .round()
                    .map_err(|_| operation.limit_failure("exact_offer"))?;
                let selected_bundle = Manifest::decode(expected, self.genesis, limits())
                    .map_err(|_| Failure::new("exact_offer", "local_state_or_validation", false))?
                    .bundle();
                let live = self.live.as_mut().expect("authenticated session");
                let stage = Cell::new(crate::eng2::bootstrap::session::RoundStage::Pull);
                let _ = p2p::PeerIoFailure::take();
                let acquired = live.cold.round_observed(
                    &mut live.peer,
                    network::Limits::default(),
                    |pull| {
                        let mut received = pull.exact_manifest(Some(selected_bundle))?;
                        if received.is_none() && (self.alternate_needs_lease || self.last_source) {
                            // Current may create a lease after failover or a
                            // provider restart. Exact bytes still gate progress.
                            received = pull.exact_manifest(None)?;
                            if received
                                .as_ref()
                                .is_some_and(|item| item.bytes != *expected)
                            {
                                return Ok(false);
                            }
                        }
                        match received {
                            Some(received) if received.bytes == *expected => Ok(true),
                            Some(_) => Err(network::Error::Protocol),
                            None => Ok(false),
                        }
                    },
                    |phase| stage.set(phase),
                );
                match acquired {
                    Ok(completed) => {
                        operation.last_complete_round = operation.rounds;
                        if !completed.acquired {
                            return Err(Failure::new("exact_offer", "remote_unavailable", true)
                                .with_connection_retries(failure));
                        }
                        self.alternate_needs_lease = false;
                        if completed.retire_transport {
                            self.retire();
                            if failure + 1 == attempts {
                                return Err(Failure::new(
                                    "exact_offer",
                                    "transport_rotation",
                                    true,
                                )
                                .with_connection_retries(failure));
                            }
                            operation
                                .backoff(failure)
                                .map_err(|_| operation.limit_failure("exact_offer"))?;
                            continue;
                        }
                    }
                    Err(error) => {
                        let cause = Failure::round(stage.get(), "exact_offer", error)
                            .with_connection_retries(failure);
                        self.retire();
                        // A definite negative is a source miss. Give another
                        // pinned source a chance at the same immutable offer.
                        if !cause.retryable
                            || (cause.code == "remote_unavailable" && !self.last_source)
                            || (cause.retry_after_ms.is_some() && !self.last_source)
                            || failure + 1 == attempts
                        {
                            return Err(cause);
                        }
                        self.report(operation, cause, cursor, cursor, failure);
                        operation
                            .wait_for_source(cause, reconnect_delay(failure, self.last_source))
                            .map_err(|_| operation.limit_failure("exact_offer"))?;
                        continue;
                    }
                }
            }
            return Ok(());
        }
        Err(Failure::new("exact_offer", "connection_retry_limit", true)
            .with_connection_retries(RETRIES - 1))
    }

    #[cfg(test)]
    fn round<T>(
        &mut self,
        operation: &mut Operation,
        acquire: impl FnMut(
            &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>,
        ) -> Result<T, network::Error>,
    ) -> Result<T, Failure> {
        self.round_tracked(
            operation,
            "test_pull",
            &Cell::new(Cursor::default()),
            acquire,
        )
    }

    fn round_tracked<T>(
        &mut self,
        operation: &mut Operation,
        stage: &'static str,
        cursor: &Cell<Cursor>,
        acquire: impl FnMut(
            &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>,
        ) -> Result<T, network::Error>,
    ) -> Result<T, Failure> {
        let retry = if self.last_source {
            SourceRetry::Recover
        } else {
            SourceRetry::Standard(RETRIES)
        };
        self.round_with_retry(operation, stage, cursor, retry, acquire)
    }

    fn round_with_retry<T>(
        &mut self,
        operation: &mut Operation,
        stage: &'static str,
        cursor: &Cell<Cursor>,
        retry: SourceRetry,
        acquire: impl FnMut(
            &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>,
        ) -> Result<T, network::Error>,
    ) -> Result<T, Failure> {
        let result = self.try_round(operation, stage, cursor, retry, acquire);
        if result.is_err() {
            self.retire();
        }
        result
    }

    fn try_round<T>(
        &mut self,
        operation: &mut Operation,
        pull_stage: &'static str,
        cursor: &Cell<Cursor>,
        retry: SourceRetry,
        mut acquire: impl FnMut(
            &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>,
        ) -> Result<T, network::Error>,
    ) -> Result<T, Failure> {
        // Recovery of the final source shares one attempt budget across dial,
        // reauthentication, and object rounds. Other sources and range workers
        // retain their bounded connection probe.
        let connection_attempts = match retry {
            SourceRetry::Standard(attempts) => attempts.min(RETRIES),
            // The final authenticated source is allowed to recover for the
            // complete operation budget. This keeps a transient EOF from
            // discarding a durable cursor after only a few seconds.
            SourceRetry::Recover => RECOVERY_ATTEMPTS,
        };
        let mut native_misses = (None, 0);
        for retries in 0..retry.attempts() {
            let mut requested = cursor.get();
            // A body can become durable before a failed round close. The next
            // height starts its own missing-body backoff schedule.
            if native_misses.0 != requested.height {
                native_misses = (requested.height, 0);
            }
            requested.last_object_length = None;
            cursor.set(requested);
            let stage = Cell::new(crate::eng2::bootstrap::session::RoundStage::Pull);
            let mut ready = false;
            let attempt = (|| {
                self.ready(operation, requested, connection_attempts)?;
                ready = true;
                operation
                    .round()
                    .map_err(|_| operation.limit_failure(pull_stage))?;
                let single_header = self.single_header && pull_stage == "headers";
                let live = self
                    .live
                    .as_mut()
                    .expect("authenticated complete-cycle session");
                let _ = p2p::PeerIoFailure::take();
                live.cold
                    .round_observed(
                        &mut live.peer,
                        network::Limits::default(),
                        |pull| {
                            if single_header {
                                pull.limit_to_one_header();
                            }
                            acquire(pull)
                        },
                        |phase| {
                            stage.set(phase);
                        },
                    )
                    .map(|completed| {
                        live.retire_transport = completed.retire_transport;
                        operation.last_complete_round = operation.rounds;
                        completed.acquired
                    })
                    .map_err(|error| Failure::round(stage.get(), pull_stage, error))
            })();
            match attempt {
                Ok(result) => return Ok(result),
                Err(failure) => {
                    if !self.single_header && failure.header_round_interrupted() {
                        self.single_header = true;
                        eprintln!(
                            "{}",
                            json!({"event": "signed_bootstrap_single_header_fallback",
                                   "reason": failure.code, "stage": failure.stage,
                                   "durable_header_height": cursor.get().durable_header,
                                   "durable_header_suffix_count": cursor.get().durable_header_suffix_count})
                        );
                    }
                    self.report(operation, failure, requested, cursor.get(), retries);
                    self.retire();
                    // Preserve the bounded connection probe for unselected
                    // offers and parallel range workers.
                    if (matches!(retry, SourceRetry::Standard(_)) && !ready)
                        || object_supply_wait(requested, failure)
                        || (failure.retry_after_ms.is_some() && !self.last_source)
                    {
                        return Err(failure);
                    }
                    let native_miss = (requested.object == Some("native_tail")
                        && failure.stage == "objects"
                        && failure.code == "remote_unavailable")
                        .then(|| {
                            let miss = native_misses.1;
                            native_misses.1 += 1;
                            miss
                        });
                    let Some(delay) = retry.delay(failure, retries, native_miss) else {
                        return Err(failure);
                    };
                    if operation.connections >= operation.maximum_connections
                        || operation.wait_for_source(failure, delay).is_err()
                    {
                        let terminal = operation.limit_failure(pull_stage);
                        self.report(operation, terminal, requested, cursor.get(), retries);
                        return Err(terminal);
                    }
                }
            }
        }
        unreachable!("finite bootstrap retry loop always returns")
    }
}
impl Drop for Acquisition<'_> {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Find Tried records before canonical import. Signed New records still go
/// through the existing authenticated feeler and routing checks.
fn discover_ordinary_sources(
    directory: &Path,
    identity: Arc<NativeIdentity>,
    config: &config::Configuration,
    connector: &Connector,
    operation: &mut Operation,
) -> Result<Vec<(std::net::SocketAddr, SignedEndpoint)>, String> {
    if config.mesh_pinned_only || config.mesh_limits.is_none() {
        return Ok(Vec::new());
    }
    let discovery = super::mesh_discovery::Discovery::open(directory, identity, config)?;
    let known = config
        .peers
        .iter()
        .map(|peer| peer.expected.fingerprint())
        .collect::<BTreeSet<_>>();
    let connected = BTreeSet::new();
    let mut waited_for_second_probe = false;
    for _ in 0..DISCOVERY_ATTEMPTS {
        let records = discovery.candidates(&known, ORDINARY_SOURCE_LIMIT)?;
        if records.len() == ORDINARY_SOURCE_LIMIT {
            break;
        }
        let now = Instant::now();
        let mut query = discovery.next_query(now, &connected)?;
        if query.is_none()
            && records.len() == 1
            && !waited_for_second_probe
            && let Some(wait) = discovery.pending_bootstrap_probe_wait(now)?
            && wait < operation.remaining()
        {
            // Let a second ordinary source qualify under the existing feeler cadence.
            waited_for_second_probe = true;
            operation.wait(wait)?;
            query = discovery.next_query(Instant::now(), &connected)?;
        }
        let Some(query) = query else { break };
        operation.connect()?;
        let _ = discovery.query(query, connector, p2p::Role::Miner, operation.cancel.clone());
    }
    discovery.maintenance(Instant::now())?;
    discovery
        .candidates(&known, ORDINARY_SOURCE_LIMIT)?
        .into_iter()
        .map(|record| Ok((discovery.dial(&record)?, record)))
        .collect()
}

/// Highest tip offered by the pinned sources. The offers are only compared here.
/// Every selected offer still goes through complete header and work verification.
fn pinned_reference_tip<'a>(
    connector: &'a Connector,
    pinned: impl Iterator<Item = (usize, &'a config::Destination)>,
    genesis: &'a Genesis,
    accounting: &Arc<Mutex<Accounting>>,
    operation: &mut Operation,
) -> Option<u64> {
    let mut reference = None;
    for (index, destination) in pinned {
        let Some(mut attempt) =
            operation.child_operation(Instant::now() + REFERENCE_OFFER_TIME, 8, 4)
        else {
            break;
        };
        let mut session =
            Acquisition::new(connector, destination, genesis, accounting.clone(), None)
                .for_source(index);
        let cursor = Cell::new(Cursor::default());
        let offer = session.round_with_retry(
            &mut attempt,
            "offer",
            &cursor,
            SourceRetry::Standard(1),
            |pull| {
                pull.exact_manifest(None)?
                    .ok_or(network::Error::Unavailable)
            },
        );
        session.retire();
        operation.account_child(&attempt);
        if let Ok(offer) = offer
            && let Ok(manifest) = Manifest::decode(offer.bytes.as_slice(), genesis, limits())
        {
            reference = reference.max(Some(manifest.tip_height));
        }
    }
    let remembered =
        PINNED_TIP.fetch_max(reference.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    let config = genesis.config();
    let schedule = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| {
            schedule_reference(
                config.genesis_timestamp,
                config.target_interval,
                now.as_secs(),
            )
        });
    let selected = ordinary_reference(reference, remembered, schedule);
    eprintln!(
        "{}",
        json!({"event": "signed_bootstrap_reference", "pinned_tip": reference, "minimum": selected})
    );
    selected
}

fn acquire_headers<'a>(
    source: &mut Acquisition<'a>,
    operation: &mut Operation,
    alternates: &mut Peekable<impl Iterator<Item = (usize, &'a config::Destination)> + Clone>,
    cursor: &Cell<Cursor>,
    candidate: &mut Candidate,
    verified: Option<&HeaderCache>,
    previously_prepared: &[client::Prepared],
    mut report: impl FnMut(Progress),
) -> Result<(), Failure> {
    let update_cursor = |candidate: &Candidate| {
        if let Progress::Headers { next, .. } = candidate.progress() {
            cursor.set(match candidate.reverse_request_height() {
                Some(height) => {
                    Cursor::header_suffix(height, candidate.manifest().tip_height - height)
                }
                None => Cursor::header(next),
            });
        }
    };
    loop {
        candidate
            .find_verified_prefix(verified, previously_prepared, || operation.time_available())
            .map_err(|reason| {
                if operation.time_available() {
                    Failure::network("headers", network::Error::Owner(reason))
                } else {
                    operation.limit_failure("headers")
                }
            })?;
        update_cursor(candidate);
        let progress = candidate.progress();
        report(progress);
        if matches!(progress, Progress::Headers { next, total } if next > total) {
            return Ok(());
        }
        let acquired = source.resume_round(operation, alternates, "headers", cursor, |pull| {
            let result = if candidate.reverse_request_height().is_some() {
                candidate.pull_reverse_headers(pull, verified, previously_prepared)
            } else {
                candidate.pull_headers(pull, HEADER_BATCH_SIZE)
            };
            update_cursor(candidate);
            result
        });
        report(candidate.progress());
        acquired?;
    }
}

fn waiting_object(cursor: Cursor) -> bool {
    matches!(cursor.object, Some("snapshot" | "receipt"))
}

fn object_supply_wait(cursor: Cursor, failure: Failure) -> bool {
    waiting_object(cursor)
        && failure.retryable
        && matches!(
            (failure.stage, failure.code),
            ("objects", "remote_unavailable" | "remote_busy") | ("exact_offer", "remote_busy")
        )
}

#[derive(Default)]
struct ObjectMisses {
    unavailable: bool,
    retry_at: Option<Instant>,
}

impl ObjectMisses {
    fn record(&mut self, cursor: Cursor, failure: Failure, now: Instant) {
        if object_supply_wait(cursor, failure) {
            self.unavailable = true;
            if let Some(milliseconds) = failure.retry_after_ms {
                let retry_at =
                    now + Duration::from_millis(u64::from(milliseconds.clamp(250, 60_000)));
                self.retry_at = Some(
                    self.retry_at
                        .map_or(retry_at, |current| current.max(retry_at)),
                );
            }
        }
    }

    fn next_delay(
        &self,
        cursor: Cursor,
        failure: Failure,
        backoff: &mut u32,
        now: Instant,
    ) -> Option<Duration> {
        if !self.unavailable || !waiting_object(cursor) || !failure.retryable {
            return None;
        }
        let delay = self.retry_at.map_or_else(
            || Duration::from_secs(10 << *backoff),
            |retry_at| retry_at.saturating_duration_since(now),
        );
        *backoff = (*backoff + 1).min(2);
        Some(delay)
    }
}

fn object_position(cursor: Cursor) -> (Option<&'static str>, Option<u64>, u64) {
    (cursor.object, cursor.height, cursor.offset)
}

// This is a soft batch boundary. It is checked between completed pulls and
// never cancels an in-flight transport request. That request remains governed
// by the existing BootstrapPull transport deadline.
const RECEIPT_BATCH_MAX: Duration = Duration::from_secs(30);

fn latest_object_length(client: &client::Client) -> Option<u64> {
    let progress = client.progress().ok()?;
    let next = match progress {
        Progress::Receipts { next, .. } | Progress::NativeTail { next, .. } => next,
        Progress::Downloaded => client.manifest().tip_height.saturating_add(1),
        _ => return None,
    };
    if next <= 1 {
        return None;
    }
    next.checked_sub(1)
        .and_then(|height| client.durable_object_offset(height).ok())
}

fn refresh_object_cursor(
    cursor: &Cell<Cursor>,
    client: &client::Client,
    last_object_length: Option<u64>,
) -> Result<(), network::Error> {
    let mut current = Cursor::client(client).map_err(network::Error::Owner)?;
    current.last_object_length = latest_object_length(client).or(last_object_length);
    cursor.set(current);
    Ok(())
}

fn pull_receipt_batch<S: std::io::Read + std::io::Write>(
    client: &mut client::Client,
    pull: &mut network::BootstrapPull<'_, S>,
    cursor: &Cell<Cursor>,
    last_object_length: Option<u64>,
    deadline: Instant,
) -> Result<Progress, network::Error> {
    let mut progress = client.pull_step(pull)?;
    refresh_object_cursor(cursor, client, last_object_length)?;
    while receipt_batch_within_deadline(
        &progress,
        pull.remaining_requests(),
        Instant::now(),
        deadline,
    ) {
        match client.pull_step(pull) {
            Ok(next) => {
                progress = next;
                refresh_object_cursor(cursor, client, last_object_length)?;
            }
            Err(error) => {
                refresh_object_cursor(cursor, client, last_object_length)?;
                return Err(error);
            }
        }
    }
    Ok(progress)
}

fn receipt_batch_can_continue(progress: &Progress, remaining_requests: usize) -> bool {
    remaining_requests > 0 && matches!(progress, Progress::Receipts { .. })
}

fn receipt_batch_within_deadline(
    progress: &Progress,
    remaining_requests: usize,
    now: Instant,
    deadline: Instant,
) -> bool {
    now < deadline && receipt_batch_can_continue(progress, remaining_requests)
}

fn acquire_object_step<'a>(
    source: &mut Acquisition<'a>,
    operation: &mut Operation,
    alternates: &mut Peekable<impl Iterator<Item = (usize, &'a config::Destination)> + Clone>,
    cursor: &Cell<Cursor>,
    client: &mut client::Client,
    misses: &mut ObjectMisses,
) -> Result<(), Failure> {
    let batch_budget = operation.remaining().min(RECEIPT_BATCH_MAX);
    let retry = if cursor.get().object == Some("native_tail") {
        SourceRetry::Recover
    } else {
        SourceRetry::Standard(1)
    };
    source.resume_source(operation, alternates, |source, operation| {
        let result = source.round_with_retry(operation, "objects", cursor, retry, |pull| {
            let prior = cursor.get();
            let result = match prior.object {
                Some("receipt") => pull_receipt_batch(
                    client,
                    pull,
                    cursor,
                    prior.last_object_length,
                    Instant::now() + batch_budget,
                ),
                _ => client.pull_step(pull),
            };
            let written = prior
                .object
                .and_then(|_| client.durable_object_offset(prior.height.unwrap_or(0)).ok());
            if let Err(error) = result {
                cursor.set(Cursor {
                    last_object_length: written,
                    ..prior
                });
                return Err(error);
            }
            let mut next = Cursor::client(client).map_err(network::Error::Owner)?;
            next.last_object_length = written;
            cursor.set(next);
            Ok(())
        });
        if let Err(failure) = result {
            misses.record(cursor.get(), failure, Instant::now());
        }
        result
    })
}

#[cfg(test)]
mod receipt_batch_tests {
    use super::*;

    #[test]
    fn receipt_batch_uses_all_requests_but_not_the_tip_slot() {
        let round_request_limit = 8usize * 2 + 2;
        assert_eq!(round_request_limit, 18);
        assert_eq!(round_request_limit - 1 - 1, 16);
        assert!(receipt_batch_can_continue(
            &Progress::Receipts { next: 2, total: 20 },
            17
        ));
        assert!(!receipt_batch_can_continue(
            &Progress::Receipts {
                next: 19,
                total: 20
            },
            0
        ));
    }

    #[test]
    fn receipt_batch_stops_at_checkpoint_transition() {
        assert!(!receipt_batch_can_continue(
            &Progress::NativeTail {
                next: 73,
                total: 96
            },
            16
        ));
        assert!(!receipt_batch_can_continue(&Progress::Downloaded, 16));
    }

    #[test]
    fn receipt_batch_preserves_prefix_when_step_returns_error() {
        let mut committed = 0u64;
        let steps: [Result<Progress, ()>; 2] =
            [Ok(Progress::Receipts { next: 2, total: 4 }), Err(())];
        for step in steps {
            match step {
                Ok(progress) if receipt_batch_can_continue(&progress, 1) => committed += 1,
                Err(()) => break,
                _ => {}
            }
        }
        assert_eq!(committed, 1);
    }

    #[test]
    fn receipt_batch_busy_stops_without_advancing_the_next_height() {
        let progress = Progress::Receipts { next: 9, total: 20 };
        let result: Result<Progress, &'static str> = Err("remote_busy");
        assert!(result.is_err());
        assert!(receipt_batch_can_continue(&progress, 3));
        assert_eq!(progress, Progress::Receipts { next: 9, total: 20 });
    }

    #[test]
    fn receipt_batch_reconnect_reuses_the_durable_height() {
        let before_disconnect = Progress::Receipts {
            next: 12,
            total: 20,
        };
        let after_reconnect = before_disconnect;
        assert_eq!(before_disconnect, after_reconnect);
        assert!(receipt_batch_can_continue(&after_reconnect, 17));
    }

    #[test]
    fn duplicate_receipt_is_not_a_batch_transition() {
        let duplicate = Progress::Receipts {
            next: 12,
            total: 20,
        };
        assert!(receipt_batch_can_continue(&duplicate, 1));
        assert_eq!(
            duplicate,
            Progress::Receipts {
                next: 12,
                total: 20
            }
        );
    }

    #[test]
    fn receipt_batch_soft_deadline_is_checked_between_pulls() {
        let now = Instant::now();
        assert!(receipt_batch_within_deadline(
            &Progress::Receipts { next: 2, total: 20 },
            17,
            now,
            now + RECEIPT_BATCH_MAX
        ));
        assert!(!receipt_batch_within_deadline(
            &Progress::Receipts { next: 2, total: 20 },
            17,
            now + RECEIPT_BATCH_MAX,
            now + RECEIPT_BATCH_MAX
        ));
    }
}

fn range_evidence(source: &Acquisition<'_>, query: RangeRequest) -> Value {
    use crate::eng2::bootstrap::Object;

    let (kind, height, id) = match query.chunk.object {
        Object::Snapshot => ("snapshot", None, None),
        Object::Receipt { height, id } => ("receipt", Some(height), Some(crate::local::hex(&id))),
    };
    json!({
        "source": source.source,
        "source_fingerprint": crate::local::hex(&source.destination.expected.fingerprint()),
        "bundle": crate::local::hex(&query.chunk.bundle),
        "object": kind,
        "height": height,
        "block_id": id,
        "object_digest": crate::local::hex(&query.descriptor.digest),
        "object_length": query.descriptor.length,
        "offset": query.chunk.offset,
        "length": query.chunk.maximum,
    })
}

fn pull_exact_range(
    source: &mut Acquisition<'_>,
    operation: &mut Operation,
    query: RangeRequest,
) -> Result<(ReceivedChunk, u64), Failure> {
    use crate::eng2::transport::RangeResponse;
    let (object, height) = match query.chunk.object {
        crate::eng2::bootstrap::Object::Snapshot => ("snapshot", None),
        crate::eng2::bootstrap::Object::Receipt { height, .. } => ("receipt", Some(height)),
    };
    let cursor = Cell::new(Cursor {
        height,
        object: Some(object),
        offset: query.chunk.offset,
        ..Cursor::default()
    });
    let deadline = p2p::Deadline::cancellable(
        operation.remaining().min(Duration::from_secs(20)),
        operation.cancel.clone(),
    );
    // The caller can retain the contiguous first range and replace a slow
    // companion. Retrying the same slow range here would delay that choice.
    let mut evidence = range_evidence(source, query);
    let epoch = operation.started;
    source.round_with_retry(
        operation,
        "objects",
        &cursor,
        SourceRetry::Standard(1),
        |pull| match pull.range_before(query, &deadline)? {
            RangeResponse::Data(received) => {
                let generation = pull.session_generation();
                if let Some(window) = received.payload_window {
                    let elapsed_us = |instant: Instant| instant.duration_since(epoch).as_micros();
                    evidence["event"] = json!("signed_bootstrap_range_payload");
                    evidence["session_generation"] = json!(generation);
                    evidence["payload_us"] =
                        json!([elapsed_us(window.first_read), elapsed_us(window.last_read)]);
                    evidence["received_payload_bytes"] = json!(received.chunk.bytes.len());
                    eprintln!("{evidence}");
                }
                Ok((received, generation))
            }
            RangeResponse::Missing => Err(network::Error::Unavailable),
            RangeResponse::Busy(busy) => Err(network::Error::BootstrapBusy(busy.retry_ms)),
        },
    )
}

fn commit_measured_range(
    source: &Acquisition<'_>,
    client: &mut client::Client,
    query: RangeRequest,
    (received, generation): (ReceivedChunk, u64),
) -> Result<(), Failure> {
    let durable = client
        .commit_range(query, received)
        .map_err(|error| Failure::network("objects", error))?;
    let mut evidence = range_evidence(source, query);
    evidence["event"] = json!("signed_bootstrap_range_committed");
    evidence["session_generation"] = json!(generation);
    evidence["durable_offsets"] = json!(durable);
    eprintln!("{evidence}");
    Ok(())
}

fn timed_range(
    source: &mut Acquisition<'_>,
    operation: &mut Operation,
    query: RangeRequest,
    epoch: Instant,
) -> (Result<(ReceivedChunk, u64), Failure>, [u128; 2]) {
    let start = epoch.elapsed().as_millis();
    let result = pull_exact_range(source, operation, query);
    (result, [start, epoch.elapsed().as_millis()])
}

fn acquire_parallel_ranges<'a>(
    primary: &mut Acquisition<'a>,
    companions: &mut Vec<Acquisition<'a>>,
    operation: &mut Operation,
    client: &mut client::Client,
) -> Result<bool, Failure> {
    let queries = client
        .parallel_ranges(1 + companions.len())
        .map_err(|reason| Failure::network("objects", network::Error::Owner(reason)))?;
    let Some(mut workers) = operation.range_workers(queries.len()) else {
        return Ok(false);
    };
    // Finite workers split the existing parent budget. Only the caller commits
    // a contiguous prefix after every worker has released its transport result.
    let epoch = operation.started;
    let results = std::thread::scope(|scope| {
        let tasks: Vec<_> = std::iter::once(&mut *primary)
            .chain(companions.iter_mut())
            .zip(workers.iter_mut())
            .zip(queries.iter().copied())
            .map(|((source, worker), query)| {
                scope.spawn(move || timed_range(source, worker, query, epoch))
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| task.join())
            .collect::<Vec<_>>()
    });
    for worker in &workers {
        operation.account_child(worker);
    }
    let mut succeeded = Vec::with_capacity(results.len());
    let mut committed_sources = Vec::new();
    let mut committed_offsets = Vec::new();
    let mut committed_lengths = Vec::new();
    let mut committed_spans = Vec::new();
    let mut contiguous = true;
    for (index, (query, result)) in queries.into_iter().zip(results).enumerate() {
        let (result, span) =
            result.map_err(|_| Failure::new("objects", "range_worker_failed", false))?;
        succeeded.push(result.is_ok());
        match result {
            Ok(chunk) if contiguous => {
                let source = if index == 0 {
                    &*primary
                } else {
                    &companions[index - 1]
                };
                commit_measured_range(source, client, query, chunk)?;
                committed_sources.push(source.source);
                committed_offsets.push(query.chunk.offset);
                committed_lengths.push(query.chunk.maximum);
                committed_spans.push(span);
            }
            Err(_) => contiguous = false,
            _ => {}
        }
    }
    if committed_sources.len() > 1 {
        eprintln!(
            "{}",
            json!({
                "event": "signed_bootstrap_parallel_ranges",
                "bundle": crate::local::hex(&client.manifest().bundle()),
                "sources": committed_sources,
                "offsets": committed_offsets,
                "lengths": committed_lengths,
                "acquisition_ranges_ms": committed_spans
            })
        );
    }
    if !succeeded[0]
        && let Some(index) = succeeded.iter().position(|success| *success)
    {
        std::mem::swap(primary, &mut companions[index - 1]);
        succeeded.swap(0, index);
    }
    let mut statuses = succeeded.into_iter().skip(1);
    // Unused companions keep their qualification for later ranges. Failed
    // workers are dropped and must reauthenticate through the normal path.
    companions.retain(|_| statuses.next().unwrap_or(true));
    Ok(!committed_sources.is_empty())
}

struct Downloaded {
    client: client::Client,
    source: usize,
    object_source: Option<usize>,
}

enum DownloadFailure {
    Other(String),
    OfferUnavailable { bundle: Hash, failure: Failure },
    LagBelowThreshold,
}

impl From<String> for DownloadFailure {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

impl From<&str> for DownloadFailure {
    fn from(reason: &str) -> Self {
        Self::Other(reason.into())
    }
}

impl DownloadFailure {
    fn into_reason(self) -> String {
        match self {
            Self::Other(reason) => reason,
            Self::OfferUnavailable { failure, .. } => failure.label(),
            Self::LagBelowThreshold => "lag_below_checkpoint_threshold".into(),
        }
    }
}

#[derive(Default)]
struct StagedOffers {
    unavailable: Option<Hash>,
    charges: BTreeMap<usize, (Hash, u64)>,
    opened: BTreeSet<Hash>,
}

impl StagedOffers {
    fn allowance(&self, source: usize, bundle: Hash, original: u64) -> u64 {
        match self.charges.get(&source) {
            Some((previous, charge)) if *previous != bundle => original.saturating_sub(*charge),
            _ => original,
        }
    }

    fn charge_selected_cache(
        &mut self,
        owner: usize,
        bundle: Hash,
        charge: u64,
    ) -> Result<(), String> {
        let (_, bytes) = self
            .charges
            .get_mut(&owner)
            .filter(|(staged, _)| *staged == bundle)
            .ok_or("bootstrap selected quarantine accounting unavailable")?;
        *bytes = (*bytes).max(charge);
        Ok(())
    }
}

/// Keep a quarantine that cannot be reopened under another offer name. Its
/// verified objects are then copied like those of any earlier offer, and the
/// offer itself starts with a new quarantine instead of failing every time.
fn set_aside(path: &Path) -> Result<(), String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_offer_hash(name))
        .ok_or("bootstrap quarantine name unavailable")?;
    // The first copies may hold the most data, so only the last is replaced.
    const COPIES: u8 = 3;
    let targets: Vec<_> = (0..COPIES)
        .map(|copy| {
            let mut hash =
                blake3::Hasher::new_derive_key("siworld bootstrap quarantine set aside v1");
            hash.update(name.as_bytes());
            hash.update(&[copy]);
            path.with_file_name(crate::local::hex(hash.finalize().as_bytes()))
        })
        .collect();
    let free = targets
        .iter()
        .find(|target| target.symlink_metadata().is_err());
    let target = free.unwrap_or(&targets[targets.len() - 1]);
    if free.is_none() {
        std::fs::remove_dir_all(target)
            .map_err(|_| "older bootstrap quarantine could not be replaced")?;
    }
    std::fs::rename(path, target).map_err(|_| "bootstrap quarantine could not be set aside")?;
    crate::store::sync_parent(target)?;
    eprintln!(
        "An unfinished checkpoint download could not be reopened. Its verified data is copied to a new one."
    );
    Ok(())
}

fn offer_quarantine_path(directory: &Path, manifest: &Manifest) -> PathBuf {
    directory
        .join(format!(
            "signed-bootstrap-offers-{}",
            crate::local::hex(&manifest.certificate.statement.checkpoint_block)
        ))
        .join(crate::local::hex(&manifest.bundle()))
}

fn retained_offer_paths(path: &Path, resume: bool, opened: &BTreeSet<Hash>) -> Vec<PathBuf> {
    let Some(scope) = path.parent() else {
        return Vec::new();
    };
    let mut paths: BTreeSet<_> = opened
        .iter()
        .map(|bundle| scope.join(crate::local::hex(bundle)))
        .filter(|other| other != path)
        .collect();
    if resume && let Ok(entries) = std::fs::read_dir(scope) {
        let limit = ORDINARY_SOURCE_LIMIT + config::MAX_PINNED_MESH_PEERS;
        for entry in entries.take(limit).filter_map(Result::ok) {
            if let Some(name) = entry.file_name().to_str()
                && name.len() == 64
                && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                && entry.path() != path
            {
                paths.insert(entry.path());
            }
        }
    }
    paths.into_iter().collect()
}

/// The form `offer_quarantine_path` gives to a checkpoint block and a bundle.
fn is_offer_hash(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Quarantines left by offers of other checkpoints, newest first.
fn earlier_offer_paths(directory: &Path, current: &Path) -> Vec<PathBuf> {
    const EARLIER_OFFERS: usize = 4;
    let named = |entry: &std::fs::DirEntry, prefix: &str| {
        entry.file_name().to_str().is_some_and(|name| {
            name.strip_prefix(prefix)
                .is_some_and(|hash| is_offer_hash(hash))
        })
    };
    let entries = |path: &Path| {
        std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .take(1024)
            .filter_map(Result::ok)
    };
    let mut paths: Vec<_> = entries(directory)
        .filter(|entry| named(entry, "signed-bootstrap-offers-"))
        .flat_map(|scope| entries(&scope.path()).collect::<Vec<_>>())
        .filter(|entry| named(entry, "") && entry.path() != current)
        .filter_map(|entry| {
            let modified = entry
                .path()
                .join(cache::FILE)
                .metadata()
                .ok()?
                .modified()
                .ok()?;
            Some((modified, entry.path()))
        })
        .collect();
    paths.sort_by(|left, right| right.cmp(left));
    paths.truncate(EARLIER_OFFERS);
    paths.into_iter().map(|(_, path)| path).collect()
}

/// A replaced offer must not repeat finished downloads. Failure here only
/// means that the remaining objects are downloaded as usual.
fn continue_with_earlier_offers(
    client: &mut client::Client,
    directory: &Path,
    genesis: &Genesis,
    available: impl Fn() -> bool,
) {
    let current = offer_quarantine_path(directory, client.manifest());
    for path in earlier_offer_paths(directory, &current) {
        if matches!(client.progress(), Err(_) | Ok(Progress::Downloaded)) {
            break;
        }
        let Ok(Some(bytes)) = cache::Quarantine::retained_manifest(&path) else {
            continue;
        };
        let Ok(manifest) = Manifest::decode(&bytes, genesis, limits()) else {
            continue;
        };
        match client.adopt_objects(genesis, &path, manifest.checkpoint_height(), &available) {
            Ok(0) => (),
            Ok(count) => eprintln!(
                "Continuing with the data of {count} blocks downloaded for checkpoint height {}",
                manifest.checkpoint_height()
            ),
            Err(reason) => eprintln!("Earlier checkpoint data not reused: {reason}"),
        }
    }
}

/// The installed store replaces every unfinished offer. Only directories with
/// the exact names given by `offer_quarantine_path` are removed.
#[cfg(all(unix, feature = "linux-miner"))]
fn remove_finished_offers(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let named = entry.file_name().to_str().is_some_and(|name| {
            name.strip_prefix("signed-bootstrap-offers-")
                .is_some_and(|hash| is_offer_hash(hash))
        });
        if named
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && std::fs::remove_dir_all(entry.path()).is_err()
        {
            eprintln!("An unused checkpoint download could not be removed");
        }
    }
}

/// A store that fell behind already holds most of the receipts. They are read
/// as plain bytes and authenticate against the newly selected headers, so an
/// abandoned branch or a damaged row is simply downloaded again.
fn continue_with_local_receipts(
    client: &mut client::Client,
    directory: &Path,
    genesis: &Genesis,
    available: impl Fn() -> bool,
) {
    const FILES: usize = 3;
    const BATCH_BYTES: usize = 8 * 1024 * 1024;
    let mut files: Vec<_> = chain_files_for_migration(directory)
        .unwrap_or_default()
        .into_iter()
        .filter(|name| name == "chain.redb" || name.starts_with("chain-generation-"))
        .filter_map(|name| {
            let path = directory.join(name);
            Some((path.metadata().ok()?.modified().ok()?, path))
        })
        .collect();
    files.sort_by(|left, right| right.cmp(left));
    files.truncate(FILES);
    let result = (|| -> Result<u64, String> {
        use redb::ReadableDatabase;
        let mut copied = 0;
        for (_, path) in files {
            let missing = client.missing_receipts(1, u64::MAX)?;
            if missing.is_empty()
                || !matches!(
                    client.progress()?,
                    Progress::Snapshot { .. } | Progress::Receipts { .. }
                )
            {
                break;
            }
            // Another process or an unfinished write leaves this file unused.
            let Ok(database) = redb::ReadOnlyDatabase::open(&path) else {
                continue;
            };
            let Ok(read) = database.begin_read() else {
                continue;
            };
            let Ok(table) = read.open_table(crate::eng2::store::PERMANENT_RECEIPTS) else {
                continue;
            };
            let mut batch = Vec::new();
            let mut bytes = 0;
            for (position, height) in missing.iter().copied().enumerate() {
                if !available() {
                    return Ok(copied);
                }
                if let Ok(Some(receipt)) = table.get(height)
                    && receipt.value().len()
                        <= crate::eng2::wallet_history::codec::MAX_RECEIPT_BYTES
                {
                    bytes += receipt.value().len();
                    batch.push((height, receipt.value().to_vec()));
                }
                if bytes >= BATCH_BYTES || (position + 1 == missing.len() && !batch.is_empty()) {
                    copied += client
                        .insert_receipts(genesis, std::mem::take(&mut batch))?
                        .0;
                    bytes = 0;
                }
            }
        }
        Ok(copied)
    })();
    match result {
        Ok(0) => (),
        Ok(count) => eprintln!("Continuing with {count} receipts of the existing chain data"),
        Err(reason) => eprintln!("Receipts of the existing chain data not reused: {reason}"),
    }
}

/// Take finished receipts from the published files. Peers supply whatever is
/// missing afterward, so no failure here ends the start.
fn receipts_from_files(
    files: &Files,
    client: &mut client::Client,
    genesis: &Genesis,
    operation: &Operation,
    budget: &p2p::Budget,
    mut report: impl FnMut(Progress) -> Result<(), String>,
) -> Result<history_files::Outcome, String> {
    use history_files::{FILE_BLOCKS, MEMORY_BYTES, Outcome};
    let Ok(_reservation) = budget.reserve(MEMORY_BYTES) else {
        return Ok(Outcome::Retry);
    };
    let checkpoint = client.manifest().checkpoint_height();
    let starts: BTreeSet<_> = client
        .missing_receipts(1, checkpoint)?
        .into_iter()
        .map(|height| (height - 1) / FILE_BLOCKS * FILE_BLOCKS + 1)
        .filter(|first| first + FILE_BLOCKS - 1 <= checkpoint)
        .collect();
    let mut copied = 0;
    let outcome = files.collect(
        starts,
        operation.remaining(),
        || operation.time_available(),
        |receipts| {
            let (inserted, complete) = client.insert_receipts(genesis, receipts)?;
            copied += inserted;
            report(client.progress()?)?;
            Ok(complete)
        },
    )?;
    if copied > 0 {
        eprintln!("Received {copied} checkpoint receipts from the published history files");
    }
    Ok(outcome)
}

/// Take the blocks after the checkpoint from the published files. Peers supply
/// whatever is missing afterward, so no failure here ends the start.
fn blocks_from_files(
    files: &Files,
    client: &mut client::Client,
    operation: &Operation,
    budget: &p2p::Budget,
    mut report: impl FnMut(Progress) -> Result<(), String>,
) -> Result<history_files::Outcome, String> {
    let Ok(_reservation) = budget.reserve(history_files::BLOCK_MEMORY_BYTES) else {
        return Ok(history_files::Outcome::Retry);
    };
    let wanted = client.missing_blocks()?;
    let mut copied = 0;
    let outcome = files.collect_blocks(
        wanted,
        operation.remaining(),
        || operation.time_available(),
        |height, bytes| {
            let kept = client.insert_block(height, &bytes)?;
            copied += u32::from(kept);
            report(client.progress()?)?;
            Ok(kept)
        },
    )?;
    if copied > 0 {
        eprintln!("Received {copied} recent blocks from the published files");
    }
    Ok(outcome)
}

struct RetainedCandidate<'a> {
    index: usize,
    destination: &'a config::Destination,
    manifest: Vec<u8>,
    single_header: bool,
}

fn can_revisit_candidate(failure: Failure, cursor: Cursor, attempt: &Operation) -> bool {
    (cursor.durable_header.unwrap_or(0) > 0 || cursor.durable_header_suffix_count.unwrap_or(0) > 0)
        && (failure.operation_budget
            || (failure.code == "timeout" && attempt.remaining().is_zero()))
}

struct Download<'a> {
    directory: &'a Path,
    genesis: &'a Genesis,
    connector: &'a Connector,
    budget: &'a p2p::Budget,
    policy: &'a Policy,
    body_policy: crate::eng2::body::Policy,
    accounting: &'a Arc<Mutex<Accounting>>,
    records: &'a BTreeMap<Hash, SignedEndpoint>,
    body_scope: &'a p2p::BodyScope,
    ordinary_count: usize,
    per_candidate: u64,
    progress: &'a Reporter<'a>,
    verified_headers: Option<&'a HeaderCache>,
    migration: Option<MigrationBaseline>,
    reference_tip: Option<u64>,
}

impl Download<'_> {
    fn from_pool<'a>(
        &'a self,
        destinations: impl Iterator<Item = (usize, &'a config::Destination)> + Clone,
        fallback: impl Iterator<Item = (usize, &'a config::Destination)> + Clone,
        operation: &mut Operation,
        unavailable_sources: &mut Vec<usize>,
        observe: &mut impl FnMut(Progress) -> Result<(), String>,
    ) -> Result<Downloaded, String> {
        let mut staged = StagedOffers::default();
        let first = self.try_pool(
            destinations.clone(),
            fallback.clone(),
            operation,
            unavailable_sources,
            observe,
            &mut staged,
        );
        let Err(DownloadFailure::OfferUnavailable { bundle, failure }) = first else {
            return first.map_err(DownloadFailure::into_reason);
        };
        staged.unavailable = Some(bundle);
        let delay = reconnect_delay(0, true);
        if operation.remaining() <= (operation.deadline - operation.started) / 3 + delay {
            return Err(failure.label());
        }
        operation.wait_for_source(failure, delay)?;
        eprintln!(
            "{}",
            json!({"event": "signed_bootstrap_offer_rediscovery", "previous_bundle": crate::local::hex(&bundle), "reason": failure.code})
        );
        // One fresh discovery pass, through the original configured and
        // authenticated sources, under the existing deadline and counters.
        self.try_pool(
            destinations,
            fallback,
            operation,
            unavailable_sources,
            observe,
            &mut staged,
        )
        .map_err(DownloadFailure::into_reason)
    }

    fn try_pool<'a>(
        &'a self,
        mut destinations: impl Iterator<Item = (usize, &'a config::Destination)> + Clone,
        fallback: impl Iterator<Item = (usize, &'a config::Destination)> + Clone,
        operation: &mut Operation,
        unavailable_sources: &mut Vec<usize>,
        observe: &mut impl FnMut(Progress) -> Result<(), String>,
        staged: &mut StagedOffers,
    ) -> Result<Downloaded, DownloadFailure> {
        let Self {
            directory,
            genesis,
            connector,
            budget,
            policy,
            body_policy,
            accounting,
            records,
            body_scope,
            ordinary_count,
            per_candidate,
            progress,
            verified_headers,
            migration,
            reference_tip,
        } = *self;
        let ordinary = destinations
            .clone()
            .next()
            .is_some_and(|(index, _)| index < ordinary_count);
        // A pinned fallback may serve the selected ordinary offer within the
        // ordinary pool budget. Reauthenticate it and match the complete offer
        // before reusing the same quarantine cursor.
        let sources = destinations.clone().chain(fallback);
        let mut candidates = Vec::new();
        let mut bundles = Vec::new();
        let mut matching_routes = Vec::new();
        let count = destinations.clone().count() as u32;
        let mut unavailable_offer = None;
        let mut ineligible_migration_offer = false;
        let mut retained: Option<RetainedCandidate<'a>> = None;
        let mut initial = destinations.clone();
        for position in 0..=count {
            // One revisit follows the original pass, using only the remaining
            // preparation budget. Give other configured sources their turn first.
            let revisit = if position == count {
                let Some(candidate) = retained.take() else {
                    break;
                };
                Some(candidate)
            } else {
                None
            };
            let (index, destination) = match &revisit {
                Some(candidate) => (candidate.index, candidate.destination),
                None => initial.next().expect("counted bootstrap sources"),
            };
            let sources_left = (count - position + u32::from(retained.is_some())).max(1);
            let Some(mut attempt) = operation.candidate_operation(sources_left) else {
                break;
            };
            let mut session =
                Acquisition::new(connector, destination, genesis, accounting.clone(), None)
                    .for_source(index)
                    .with_ordinary_sources(records);
            session.last_source = sources.clone().nth(1).is_none();
            let cursor = Cell::new(Cursor::default());
            let mut alternates = sources
                .clone()
                .filter(|(other, _)| *other != index)
                .peekable();
            let recover_offer =
                position + 1 == count && candidates.is_empty() && retained.is_none();
            let mut bound_bundle = None;
            let mut opened = false;
            let mut history_error = None;
            let acquired = (|| -> Result<_, Failure> {
                let fresh_offer;
                let received = if let Some(candidate) = &revisit {
                    candidate.manifest.as_slice()
                } else {
                    let pull_offer =
                        |pull: &mut network::BootstrapPull<'_, p2p::NativeTlsChannel>| {
                            pull.exact_manifest(None)?
                                .ok_or(network::Error::Unavailable)
                        };
                    fresh_offer = if recover_offer {
                        session.resume_round(
                            &mut attempt,
                            &mut alternates,
                            "offer",
                            &cursor,
                            pull_offer,
                        )?
                    } else {
                        session.round_with_retry(
                            &mut attempt,
                            "offer",
                            &cursor,
                            SourceRetry::Standard(RETRIES),
                            pull_offer,
                        )?
                    };
                    fresh_offer.bytes.as_slice()
                };
                let manifest = Manifest::decode(received, genesis, limits())
                    .map_err(|_| Failure::new("offer", "manifest_rejected", false))?;
                if index < ordinary_count
                    && ordinary_offer_is_behind(manifest.tip_height, reference_tip)
                {
                    return Err(Failure::new("offer", "ordinary_offer_behind", false));
                }
                if let Some(local) = migration
                    && !checkpoint_migration_required(local.height, manifest.tip_height)
                {
                    return Err(Failure::new(
                        "offer",
                        "lag_below_checkpoint_threshold",
                        false,
                    ));
                }
                let bundle = manifest.bundle();
                bound_bundle = Some(bundle);
                session.bind(&manifest)?;
                if session.manifest.as_deref() != Some(received) {
                    return Err(Failure::new("offer", "manifest_mismatch", false));
                }
                if let Some(candidate) = &revisit {
                    session.alternate_needs_lease = true;
                    session.single_header = candidate.single_header;
                    session.resume_source(&mut attempt, &mut alternates, |source, operation| {
                        source.ready(operation, cursor.get(), 1)
                    })?;
                }
                if staged.unavailable == Some(bundle) {
                    return Err(Failure::new("offer", "previous_offer_unavailable", false));
                }
                let allowance = staged.allowance(index, bundle, per_candidate);
                if cache::minimum_payload(&manifest).map_or(true, |minimum| minimum > allowance) {
                    return Err(Failure::new("candidate_open", "limit", false));
                }
                if manifest.tip_height > policy.headers as u64 {
                    return Err(Failure::new("candidate_prepare", "limit", false));
                }
                let path = offer_quarantine_path(directory, &manifest);
                // A prepared candidate owns the sole open quarantine for this
                // exact offer. Keep duplicate offers as authenticated routes.
                if bundles.iter().any(|(staged, _, _)| *staged == bundle) {
                    return Ok((None, bundle, index));
                }
                let retained_manifest = |path: &Path| {
                    if policy.resume || revisit.is_some() || staged.opened.contains(&bundle) {
                        cache::Quarantine::retained_manifest(path)
                            .map_err(|_| Failure::new("candidate_open", "local_read", false))
                    } else {
                        Ok(None)
                    }
                };
                let scope =
                    path.parent()
                        .ok_or(Failure::new("candidate_open", "local_read", false))?;
                match scope.symlink_metadata() {
                    Ok(_) => cache::check_directory(scope),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        cache::create_directory(scope)
                            .and_then(|()| crate::store::sync_parent(scope))
                    }
                    Err(_) => Err("bootstrap checkpoint quarantine unavailable".into()),
                }
                .map_err(|_| Failure::new("candidate_open", "local_write", false))?;
                let recover = |path: &Path| {
                    // A candidate prepared in this start still refers to its rows.
                    if revisit.is_none() && attempt.time_available() {
                        set_aside(path).is_ok()
                    } else {
                        false
                    }
                };
                let saved = match retained_manifest(&path) {
                    Err(_) if recover(&path) => None,
                    saved => saved?,
                };
                if saved.as_deref().is_some_and(|bytes| bytes != received)
                    || (revisit.is_some() && saved.is_none())
                {
                    return Err(Failure::new("candidate_open", "manifest_mismatch", false));
                }
                eprintln!(
                    "Network checkpoint offer: height {}, source head {} (pending independent verification)",
                    manifest.checkpoint_height(),
                    manifest.tip_height
                );
                let cache_policy = cache::Policy {
                    max_bytes: per_candidate,
                    max_chunks_per_object: 1_048_576,
                    max_body_bytes: body_policy.max_body_bytes,
                };
                let mut reopened = None;
                if saved.is_some() {
                    match cache::Quarantine::reopen_bounded(
                        &path,
                        manifest.clone(),
                        cache_policy,
                        budget.clone(),
                        || attempt.time_available(),
                    ) {
                        Ok(cache) => reopened = Some(cache),
                        Err(reason) if !reason.contains("memory") && recover(&path) => (),
                        Err(_) if attempt.time_available() => {
                            return Err(Failure::new(
                                "candidate_open",
                                "local_read_or_validation",
                                false,
                            ));
                        }
                        Err(_) => return Err(attempt.limit_failure("candidate_open")),
                    }
                }
                let mut cache = if let Some(cache) = reopened {
                    cache
                } else {
                    cache::Quarantine::create(&path, manifest, cache_policy, budget.clone())
                        .map_err(|reason| {
                            let cause =
                                Failure::network("candidate_open", network::Error::Owner(reason));
                            if cause.code == "local_state_or_validation" {
                                Failure::new("candidate_open", "local_write", false)
                            } else {
                                cause
                            }
                        })?
                };
                if allowance < per_candidate {
                    cache.restrict_payload(allowance).map_err(|reason| {
                        Failure::network("candidate_open", network::Error::Owner(reason))
                    })?;
                }
                staged.charges.insert(
                    index,
                    (
                        bundle,
                        cache
                            .reserved_payload()
                            .map_err(|_| Failure::new("candidate_open", "local_read", false))?,
                    ),
                );
                staged.opened.insert(bundle);
                opened = true;
                let mut candidate = Candidate::new_bounded(
                    cache,
                    genesis,
                    import::Policy {
                        state: limits(),
                        max_headers: policy.headers,
                        max_verification_bytes: per_candidate
                            .checked_add(MAX_GENESIS_BYTES as u64 + 1024 * 1024)
                            .ok_or(Failure::new("candidate_prepare", "limit", false))?,
                    },
                    body_policy,
                    || attempt.time_available(),
                )
                .map_err(|_| {
                    if attempt.time_available() {
                        Failure::new("candidate_prepare", "local_state_or_validation", false)
                    } else {
                        attempt.limit_failure("candidate_prepare")
                    }
                })?;
                let reuse = (|| -> Result<(), String> {
                    for prepared in &candidates {
                        if candidate.reuse_prepared_tip(prepared)? {
                            return Ok(());
                        }
                    }
                    let mut retained = retained_offer_paths(&path, policy.resume, &staged.opened);
                    if retained.is_empty() && (policy.resume || staged.unavailable.is_some()) {
                        retained.extend(earlier_offer_paths(directory, &path).into_iter().take(1));
                    }
                    candidate.retain_header_prefixes(&retained, || attempt.time_available())?;
                    candidate.begin_header_reuse(verified_headers, &candidates, || {
                        attempt.time_available()
                    })
                })();
                reuse.map_err(|reason| {
                    if attempt.time_available() {
                        Failure::network("candidate_prepare", network::Error::Owner(reason))
                    } else {
                        attempt.limit_failure("candidate_prepare")
                    }
                })?;
                let target = Target::from(candidate.manifest());
                acquire_headers(
                    &mut session,
                    &mut attempt,
                    &mut alternates,
                    &cursor,
                    &mut candidate,
                    verified_headers,
                    &candidates,
                    |stage| progress.acquisition(target, stage),
                )?;
                progress.phase(
                    "verifying_headers",
                    Some(target),
                    Some(candidate.manifest().tip_height),
                    true,
                );
                let bundle = candidate.manifest().bundle();
                // Candidate verification reads the retained history without holding
                // an idle authenticated transport.
                session.retire();
                let prepared = candidate
                    .prepare_reusing(genesis, policy.floor, || attempt.time_available())
                    .map_err(|reason| {
                        if attempt.time_available() {
                            history_error = Some(reason);
                            Failure::new("history_verify", "history_rejected", false)
                        } else {
                            attempt.limit_failure("history_verify")
                        }
                    })?;
                if !attempt.time_available() {
                    return Err(attempt.limit_failure("history_verify"));
                }
                if migration.is_some_and(|baseline| !baseline.qualifies(&prepared)) {
                    return Err(Failure::new(
                        "history_verify",
                        "migration_history_not_qualified",
                        false,
                    ));
                }
                Ok((Some(prepared), bundle, session.source.unwrap_or(index)))
            })();
            operation.account_child(&attempt);
            match acquired {
                Ok((prepared, bundle, source)) => {
                    matching_routes.push((bundle, source));
                    if let Some(prepared) = prepared {
                        bundles.push((bundle, source, index));
                        candidates.push(prepared);
                    }
                    unavailable_sources.retain(|failed| *failed != index);
                }
                Err(failure) => {
                    if matches!(
                        failure.code,
                        "lag_below_checkpoint_threshold" | "migration_history_not_qualified"
                    ) {
                        ineligible_migration_offer = true;
                        continue;
                    }
                    if revisit.is_none()
                        && retained.is_none()
                        && can_revisit_candidate(failure, cursor.get(), &attempt)
                        && opened
                        && let Some(manifest) = session.manifest.take()
                    {
                        retained = Some(RetainedCandidate {
                            index: session.source.unwrap_or(index),
                            destination: session.destination,
                            manifest,
                            single_header: session.single_header,
                        });
                    }
                    if failure.lost_fixed_offer()
                        && let Some(bundle) = bound_bundle
                    {
                        unavailable_offer.get_or_insert((bundle, failure));
                        // A fixed offer whose signed body is no longer
                        // available must not be selected again on the next
                        // source sweep. Keep its quarantine as immutable
                        // evidence and suppress it through `staged.unavailable`.
                    }
                    unavailable_sources.push(index);
                    diagnostic::report(
                        session.source,
                        session.offer.as_ref(),
                        failure,
                        operation,
                        cursor.get(),
                        cursor.get(),
                        0,
                        history_error.as_deref(),
                    );
                }
            }
        }
        if candidates.is_empty() {
            if let Some((bundle, failure)) = unavailable_offer {
                return Err(DownloadFailure::OfferUnavailable { bundle, failure });
            }
            if ineligible_migration_offer {
                return Err(DownloadFailure::LagBelowThreshold);
            }
            return Err("no authenticated checkpoint source completed header verification; retained data preserved".into());
        }
        if !operation.time_available() {
            return Err(operation.limit_failure("select").label().into());
        }
        let (mut client, position) = client::select_indexed(candidates, policy.floor)?;
        client.bind_shared_body_scope(body_scope.clone())?;
        // The selected cache charge belongs to its preparing candidate,
        // which may differ from the source serving the selected offer.
        let (_, selected, cache_owner) = bundles[position];
        let selected_destination = sources
            .clone()
            .find(|(index, _)| *index == selected)
            .map(|(_, destination)| destination)
            .ok_or("signed bootstrap selected destination unavailable")?;
        let mut session = Acquisition::new(
            connector,
            selected_destination,
            genesis,
            accounting.clone(),
            None,
        )
        .for_source(selected)
        .with_ordinary_sources(records);
        session.bind(client.manifest()).map_err(Failure::label)?;
        let alternate_sources = || sources.clone().peekable();
        let mut alternates = alternate_sources();
        let mut companions = Vec::new();
        if selected < ordinary_count {
            let bundle = client.manifest().bundle();
            // Only ordinary routes that returned the same complete offer can
            // share its object prefix. Every new session reauthenticates it.
            for (_, index) in matching_routes
                .iter()
                .filter(|(other_bundle, index)| {
                    *other_bundle == bundle && *index != selected && *index < ordinary_count
                })
                .take(ORDINARY_SOURCE_LIMIT - 1)
            {
                let Some((_, destination)) = destinations
                    .clone()
                    .find(|(candidate, _)| candidate == index)
                else {
                    continue;
                };
                let mut companion =
                    Acquisition::new(connector, destination, genesis, accounting.clone(), None)
                        .for_source(*index)
                        .with_ordinary_sources(records);
                companion.bind(client.manifest()).map_err(Failure::label)?;
                companion.alternate_needs_lease = true;
                companions.push(companion);
            }
        }
        let target = Target::from(client.manifest());
        if policy.resume || staged.unavailable.is_some() {
            continue_with_earlier_offers(&mut client, directory, genesis, || {
                operation.time_available()
            });
        }
        if migration.is_some() {
            continue_with_local_receipts(&mut client, directory, genesis, || {
                operation.time_available()
            });
        }
        progress.acquisition(target, client.progress()?);
        if client.progress()? != Progress::Downloaded {
            let mut attempt = operation
                .object_operation()
                .ok_or_else(|| operation.limit_failure("objects").label())?;
            let result = (|| -> Result<(), DownloadFailure> {
                let cursor = Cell::new(Cursor::client(&client)?);
                let mut single_source_retry = None;
                let mut backoff = 0;
                let mut ask_files = policy.files.as_ref().map(|files| (files, Instant::now()));
                let mut ask_blocks = ask_files;
                while client.progress()? != Progress::Downloaded {
                    if let Some((files, at)) = ask_files
                        && Instant::now() >= at
                        && matches!(client.progress()?, Progress::Receipts { .. })
                    {
                        // Hold no idle session while the files are read.
                        session.retire();
                        session.alternate_needs_lease = true;
                        companions.iter_mut().for_each(Acquisition::retire);
                        let outcome = receipts_from_files(
                            files,
                            &mut client,
                            genesis,
                            &attempt,
                            budget,
                            |stage| {
                                progress.acquisition(target, stage);
                                observe(stage)
                            },
                        )?;
                        ask_files = (outcome == history_files::Outcome::Retry)
                            .then(|| (files, Instant::now() + history_files::RETRY_AFTER));
                        cursor.set(Cursor::client(&client)?);
                        continue;
                    }
                    if let Some((files, at)) = ask_blocks
                        && Instant::now() >= at
                        && matches!(client.progress()?, Progress::NativeTail { .. })
                    {
                        session.retire();
                        session.alternate_needs_lease = true;
                        companions.iter_mut().for_each(Acquisition::retire);
                        let outcome =
                            blocks_from_files(files, &mut client, &attempt, budget, |stage| {
                                progress.acquisition(target, stage);
                                observe(stage)
                            })?;
                        ask_blocks = (outcome == history_files::Outcome::Retry)
                            .then(|| (files, Instant::now() + history_files::RETRY_AFTER));
                        cursor.set(Cursor::client(&client)?);
                        continue;
                    }
                    let requested = cursor.get();
                    let object = (requested.object, requested.height);
                    let mut misses = ObjectMisses::default();
                    let acquisition = acquire_parallel_ranges(
                        &mut session,
                        &mut companions,
                        &mut attempt,
                        &mut client,
                    )
                    .and_then(|worked| {
                        if worked {
                            cursor.set(Cursor::client(&client).map_err(|error| {
                                Failure::network("objects", network::Error::Owner(error))
                            })?);
                            Ok(())
                        } else if single_source_retry == Some(object) {
                            acquire_object_step(
                                &mut session,
                                &mut attempt,
                                &mut std::iter::empty().peekable(),
                                &cursor,
                                &mut client,
                                &mut misses,
                            )
                        } else {
                            acquire_object_step(
                                &mut session,
                                &mut attempt,
                                &mut alternates,
                                &cursor,
                                &mut client,
                                &mut misses,
                            )
                        }
                    });
                    let durable = cursor.get();
                    if object_position(durable) != object_position(requested) {
                        backoff = 0;
                    }
                    match acquisition {
                        Err(error)
                            if error.code == "object_digest_mismatch"
                                && ordinary
                                && single_source_retry != Some(object) =>
                        {
                            session.report(&attempt, error, requested, Cursor::client(&client)?, 0);
                            client.discard_unverified_object()?;
                            cursor.set(Cursor::client(&client)?);
                            companions.clear();
                            single_source_retry = Some(object);
                        }
                        Err(failure)
                            if single_source_retry != Some(object)
                                && let Some(delay) = misses.next_delay(
                                    durable,
                                    failure,
                                    &mut backoff,
                                    Instant::now(),
                                ) =>
                        {
                            // Keep the selected offer and its committed cursor in this
                            // operation. A new sweep reauthenticates every source.
                            session.retire();
                            companions.clear();
                            let stage = client.progress()?;
                            progress.acquisition(target, stage);
                            observe(stage)?;
                            eprintln!(
                                "{}",
                                json!({
                                    "event": "signed_bootstrap_object_supply_wait",
                                    "bundle": crate::local::hex(&client.manifest().bundle()),
                                    "object": durable.object, "height": durable.height,
                                    "offset": durable.offset, "wait_ms": delay.as_millis()
                                })
                            );
                            attempt.wait(delay)?;
                            session.destination = selected_destination;
                            session.source = Some(selected);
                            session.alternate_needs_lease = true;
                            alternates = alternate_sources();
                            continue;
                        }
                        Err(failure)
                            if single_source_retry != Some(object)
                                && failure.lost_fixed_offer() =>
                        {
                            let bundle = client.manifest().bundle();
                            let charge = client.reserved_payload()?;
                            staged.charge_selected_cache(cache_owner, bundle, charge)?;
                            if durable.object == Some("native_tail") {
                                eprintln!(
                                    "Native tail failed at height {}; reason {}; switching to checkpoint height {}",
                                    durable.height.unwrap_or(0),
                                    failure.code,
                                    client.manifest().checkpoint_height()
                                );
                            }
                            return Err(DownloadFailure::OfferUnavailable { bundle, failure });
                        }
                        result => result.map_err(Failure::label)?,
                    }
                    if session.source != Some(selected) {
                        companions.clear();
                    }
                    let stage = client.progress()?;
                    progress.acquisition(target, stage);
                    observe(stage)?;
                }
                Ok(())
            })();
            operation.account_child(&attempt);
            result?;
        }
        drop(companions);

        Ok(Downloaded {
            client,
            source: selected,
            object_source: session.source,
        })
    }
}

pub fn bootstrap_signed(
    directory: &Path,
    configuration: &Path,
    policy_file: &Path,
    expected: &str,
    resume: bool,
) -> Result<Value, String> {
    bootstrap_signed_observed(
        directory,
        configuration,
        policy_file,
        expected,
        resume,
        Arc::new(Mutex::new(Accounting::default())),
        |_| Ok(()),
    )
}
fn bootstrap_signed_observed(
    directory: &Path,
    configuration: &Path,
    policy_file: &Path,
    expected: &str,
    resume: bool,
    accounting: Arc<Mutex<Accounting>>,
    mut observe: impl FnMut(Progress) -> Result<(), String>,
) -> Result<Value, String> {
    let mut policy = Policy::load(policy_file)?;
    policy.resume = resume;
    let _lease = service::Lease::acquire(directory)?;
    require_empty_target(directory)?;
    bootstrap_with_policy(
        directory,
        configuration,
        expected,
        policy,
        accounting,
        &mut observe,
        None,
        || Ok(()),
    )
}

/// Install a signed checkpoint for an empty public miner or a verified H0 store.
/// A positive-height canonical store stays on the normal resident restart path.
/// `files` may supply finished receipts; the peers remain a complete source.
#[cfg(all(unix, feature = "linux-miner"))]
pub fn bootstrap_linux_first_start(
    directory: &Path,
    configuration: &Path,
    expected: &str,
    stop: Arc<std::sync::atomic::AtomicBool>,
    files: Option<Files>,
) -> Result<Option<Value>, String> {
    let _lease = service::Lease::acquire(directory)?;
    recover_pending_migration(directory)?;
    let genesis = load_genesis(directory, expected)?;
    if legacy::recover_unclean(directory, &genesis)? {
        // The store that the unfinished installation replaced may still exist.
        recover_pending_migration(directory)?;
    }
    let inspected = legacy::inspect(directory, &genesis)?;
    let migration = if inspected.is_none() {
        let store = resume_store(directory, Genesis::decode(&genesis.encode()?)?)?;
        let baseline = MigrationBaseline::from_store(&store)?;
        (baseline.height > 0).then_some(baseline)
    } else {
        None
    };
    if inspected.is_none() && migration.is_none() {
        return Ok(None);
    }
    // A positive-height store is eligible for migration only after an
    // authenticated source advertises a head more than the threshold ahead.
    // The source check is performed in `Download::try_pool`.
    if let Some(baseline) = migration {
        eprintln!(
            "Existing canonical store at height {} will be considered for signed checkpoint migration.",
            baseline.height
        );
    }
    let old_files = inspected.unwrap_or_default();
    if !old_files.is_empty() {
        eprintln!(
            "Existing same-genesis height-zero store detected. Verifying a signed checkpoint before archiving the old store."
        );
    }
    let result = bootstrap_with_policy(
        directory,
        configuration,
        expected,
        Policy::first_start(&genesis, stop, files),
        Arc::new(Mutex::new(Accounting::default())),
        &mut |_| Ok(()),
        migration,
        || {
            if !old_files.is_empty() {
                legacy::archive(directory, &genesis, &old_files)?;
            }
            require_empty_target(directory)
        },
    );
    match result {
        Err(error) if error == "lag_below_checkpoint_threshold" => Ok(None),
        Ok(value) => {
            remove_finished_offers(directory);
            Ok(Some(value))
        }
        Err(error) => Err(error),
    }
}

fn require_empty_target(directory: &Path) -> Result<(), String> {
    for name in ["chain.redb", "chain-control.redb", "checkpoint-import.redb"] {
        match directory.join(name).symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(
                    "signed bootstrap never replaces a canonical or unadmitted database".into(),
                );
            }
        }
    }
    Ok(())
}

const MIGRATION_MARKER: &str = ".checkpoint-migration.json";

pub(super) fn migration_state(directory: &Path) -> Option<&'static str> {
    let bytes = fs::read(migration_marker_path(directory)).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    match value["state"].as_str()? {
        "preparing" => Some("preparing"),
        "archived" => Some("archived"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct ExistingChainArchive {
    directory: PathBuf,
    files: Vec<String>,
    moved: Vec<String>,
}

fn migration_marker_path(directory: &Path) -> PathBuf {
    directory.join(MIGRATION_MARKER)
}

fn chain_files_for_migration(directory: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    for entry in
        fs::read_dir(directory).map_err(|_| "checkpoint migration directory unavailable")?
    {
        let entry = entry.map_err(|_| "checkpoint migration directory entry unavailable")?;
        let name = entry
            .file_name()
            .to_str()
            .ok_or("checkpoint migration filename is not UTF-8")?
            .to_owned();
        let selected = name == "chain.redb"
            || name == "chain-control.redb"
            || name == "checkpoint-import.redb"
            || name == "branches.redb"
            || (name.starts_with("chain-generation-") && name.ends_with(".redb"));
        if !selected {
            continue;
        }
        let metadata = entry
            .path()
            .symlink_metadata()
            .map_err(|_| "checkpoint migration file metadata unavailable")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("checkpoint migration refuses a non-regular chain file".into());
        }
        files.push(name);
    }
    files.sort();
    Ok(files)
}

fn migration_archive_name(value: &Value) -> Result<&str, String> {
    let archive = value["archive"]
        .as_str()
        .ok_or("checkpoint migration archive marker missing")?;
    if archive.is_empty()
        || archive.contains('/')
        || archive.contains('\\')
        || !archive.starts_with("checkpoint-migration-")
    {
        return Err("checkpoint migration archive marker is unsafe".into());
    }
    Ok(archive)
}

fn write_migration_marker(
    directory: &Path,
    archive: &Path,
    files: &[String],
    moved: &[String],
    state: &str,
) -> Result<(), String> {
    let archive_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("checkpoint migration archive name unavailable")?;
    let record = json!({
        "version": 1,
        "state": state,
        "archive": archive_name,
        "files": files,
        "moved": moved,
    });
    service::atomic_json(&migration_marker_path(directory), &record)?;
    crate::store::sync_parent(&migration_marker_path(directory))
}

fn marker_archive(directory: &Path) -> Result<Option<(Value, ExistingChainArchive)>, String> {
    let marker = migration_marker_path(directory);
    let bytes = match fs::read(&marker) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("checkpoint migration marker read failed".into()),
    };
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "checkpoint migration marker malformed")?;
    if value["version"] != 1 {
        return Err("checkpoint migration marker version rejected".into());
    }
    let archive = directory.join(migration_archive_name(&value)?);
    let files = value["files"]
        .as_array()
        .ok_or("checkpoint migration marker files missing")?
        .iter()
        .map(|value| {
            let name = value
                .as_str()
                .ok_or("checkpoint migration marker filename malformed")?;
            if name.is_empty()
                || name.contains('/')
                || name.contains('\\')
                || !(name == "chain.redb"
                    || name == "chain-control.redb"
                    || name == "checkpoint-import.redb"
                    || name == "branches.redb"
                    || (name.starts_with("chain-generation-") && name.ends_with(".redb")))
            {
                return Err("checkpoint migration marker filename unsafe".into());
            }
            Ok(name.to_owned())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let moved = value["moved"]
        .as_array()
        .ok_or("checkpoint migration marker moved list missing")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "checkpoint migration marker moved filename malformed".to_owned())
                .map(str::to_owned)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Some((
        value,
        ExistingChainArchive {
            directory: archive,
            files,
            moved,
        },
    )))
}

pub(super) fn recover_pending_migration(directory: &Path) -> Result<(), String> {
    let Some((marker, archive)) = marker_archive(directory)? else {
        return Ok(());
    };
    let state = marker["state"].as_str().unwrap_or_default();
    if state == "preparing" {
        restore_existing_chain(&archive)?;
        return Ok(());
    }
    if state != "archived" {
        return Err("checkpoint migration marker state rejected".into());
    }
    // Only a name that is certainly absent counts as missing. A failed read of
    // the installed chain must not put an older one in its place.
    let exists = |path: PathBuf| match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("checkpoint migration file state unavailable"),
    };
    let present = |name: &str| exists(directory.join(name));
    let kept = |name: &str| exists(archive.directory.join(name));
    // Only a new installation puts a chain in place while all replaced files
    // are archived. An earlier version could stop halfway through a rollback
    // without recording it: the control file then waits in the archive alone.
    let halfway =
        kept("chain-control.redb")? && !kept("chain.redb")? && !present("chain-control.redb")?;
    if exists(archive.directory.clone())? && (!present("chain.redb")? || halfway) {
        restore_existing_chain(&archive)?;
    }
    Ok(())
}

/// A store imported from an older checkpoint may never have become ready. Its
/// predecessor is older still and is not needed once a newer import is verified.
fn discard_superseded_archive(directory: &Path) -> Result<(), String> {
    recover_pending_migration(directory)?;
    let Some((_, archive)) = marker_archive(directory)? else {
        return Ok(());
    };
    match archive.directory.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(&archive.directory)
            .map_err(|_| "superseded checkpoint archive removal failed")?,
        Ok(_) => return Err("superseded checkpoint archive is unsafe".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("superseded checkpoint archive unavailable".into()),
    }
    fs::remove_file(migration_marker_path(directory))
        .map_err(|_| "checkpoint migration marker removal failed")?;
    crate::store::sync_parent(&migration_marker_path(directory))
}

fn archive_existing_chain(directory: &Path) -> Result<ExistingChainArchive, String> {
    if migration_marker_path(directory)
        .try_exists()
        .unwrap_or(false)
    {
        return Err("checkpoint migration already has a pending archive".into());
    }
    let files = chain_files_for_migration(directory)?;
    if files.is_empty() {
        return Err("checkpoint migration found no canonical chain files".into());
    }
    let archive = (0..1000)
        .find_map(|index| {
            let candidate = directory.join(format!("checkpoint-migration-{index:03}"));
            match fs::create_dir(&candidate) {
                Ok(()) => Some(Ok(candidate)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(_) => Some(Err("checkpoint migration archive directory unavailable")),
            }
        })
        .ok_or("checkpoint migration archive name exhausted")??;
    let mut moved = Vec::new();
    if let Err(error) = write_migration_marker(directory, &archive, &files, &moved, "preparing") {
        let _ = fs::remove_dir(&archive);
        return Err(error);
    }
    for name in &files {
        let source = directory.join(name);
        let target = archive.join(name);
        if let Err(error) = fs::rename(&source, &target) {
            let partial = ExistingChainArchive {
                directory: archive.clone(),
                files: files.clone(),
                moved: moved.clone(),
            };
            let _ = restore_existing_chain(&partial);
            return Err(format!(
                "checkpoint migration archive rename failed: {error}"
            ));
        }
        moved.push(name.clone());
        if let Err(error) = write_migration_marker(directory, &archive, &files, &moved, "preparing")
        {
            let partial = ExistingChainArchive {
                directory: archive.clone(),
                files: files.clone(),
                moved: moved.clone(),
            };
            let _ = restore_existing_chain(&partial);
            return Err(error);
        }
    }
    if let Err(error) = write_migration_marker(directory, &archive, &files, &moved, "archived") {
        let partial = ExistingChainArchive {
            directory: archive.clone(),
            files: files.clone(),
            moved: moved.clone(),
        };
        let _ = restore_existing_chain(&partial);
        return Err(error);
    }
    Ok(ExistingChainArchive {
        directory: archive,
        files,
        moved,
    })
}

fn restore_existing_chain(archive: &ExistingChainArchive) -> Result<(), String> {
    let parent = archive
        .directory
        .parent()
        .ok_or("checkpoint migration parent unavailable")?;
    // Record the rollback first. A start that finds this state completes it.
    write_migration_marker(
        parent,
        &archive.directory,
        &archive.files,
        &archive.moved,
        "preparing",
    )?;
    // The marker may miss the last move, and an earlier rollback may have
    // stopped halfway. A name without an archived copy is in place already.
    for name in &archive.files {
        let source = archive.directory.join(name);
        match source.symlink_metadata() {
            Ok(_) => fs::rename(source, parent.join(name))
                .map_err(|_| "checkpoint migration rollback rename failed")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("checkpoint migration rollback source unavailable".into()),
        }
    }
    let marker = migration_marker_path(parent);
    crate::store::sync_parent(&marker)?;
    let _ = fs::remove_dir(&archive.directory);
    fs::remove_file(&marker).map_err(|_| "checkpoint migration marker removal failed")?;
    crate::store::sync_parent(&marker)
}

pub(super) fn finalize_migration_archive(directory: &Path, ready: bool) -> Result<bool, String> {
    if !ready {
        return Ok(false);
    }
    let marker = migration_marker_path(directory);
    let bytes = match fs::read(&marker) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("checkpoint migration marker read failed".into()),
    };
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "checkpoint migration marker malformed")?;
    if value["state"] != "archived" {
        return Ok(false);
    }
    let archive = directory.join(migration_archive_name(&value)?);
    match fs::remove_dir_all(&archive) {
        Ok(()) => {}
        // An earlier cleanup removed it and stopped before the marker.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("checkpoint migration archive removal failed".into()),
    }
    fs::remove_file(&marker).map_err(|_| "checkpoint migration marker removal failed")?;
    crate::store::sync_parent(&marker)?;
    Ok(true)
}

fn bootstrap_with_policy(
    directory: &Path,
    configuration: &Path,
    expected: &str,
    policy: Policy,
    accounting: Arc<Mutex<Accounting>>,
    mut observe: impl FnMut(Progress) -> Result<(), String>,
    migration: Option<MigrationBaseline>,
    prepare_target: impl Fn() -> Result<(), String>,
) -> Result<Value, String> {
    if std::env::var_os("GITHUB_ACTIONS").is_some()
        || matches!(std::env::var("CI").as_deref(), Ok("true") | Ok("1"))
    {
        return Err("signed bootstrap execution requires an owner-operated environment".into());
    }
    let genesis = Arc::new(load_genesis(directory, expected)?);
    let identity = Arc::new(
        NativeIdentity::load(directory, &genesis.peer_binding())
            .map_err(|_| "signed bootstrap requires a separately prepared existing identity")?,
    );
    let config = config::Configuration::load(directory, configuration, &genesis, &identity)?;
    // A miner limited to its pinned peers uses no other service.
    let mut policy = policy;
    policy.files.take_if(|_| config.mesh_pinned_only);
    if config.role != p2p::Role::Miner || config.listen.is_some() || config.checkpoint_key.is_some()
    {
        return Err(
            "signed bootstrap requires outbound-only miner mode without a checkpoint signing key"
                .into(),
        );
    }
    let destinations: Vec<_> = config.peers.iter().filter(|p| p.dial).collect();
    if destinations.is_empty() || destinations.len() > config::MAX_PINNED_MESH_PEERS {
        return Err(
            "signed bootstrap requires one through four independently pinned service destinations"
                .into(),
        );
    }
    let budget = p2p::Budget::new(MEMORY_BYTES);
    let engine =
        super::super::execution::Engine::new(Genesis::decode(&genesis.encode()?)?, limits().chain)?;
    let body_policy = engine.body_policy();
    drop(engine);
    let connector = Connector::new(
        genesis.clone(),
        identity.clone(),
        destinations.iter().map(|p| p.expected.clone()).collect(),
        budget.clone(),
        body_policy,
    )
    .map_err(|_| "signed bootstrap connector rejected")?
    .with_pinned_routes(config.pinned_routes());
    let mut operation = Operation::new(&policy)?;
    let progress = Reporter::new(
        directory,
        &genesis,
        operation.started,
        policy.stop.clone(),
        migration.is_some(),
    );
    progress.phase("discovering", None, None, true);
    let mut ordinary_operation = if config.mesh_limits.is_some() && !config.mesh_pinned_only {
        operation.ordinary_operation()
    } else {
        None
    };
    let discovered = ordinary_operation
        .as_mut()
        .and_then(|ordinary| {
            discover_ordinary_sources(directory, identity.clone(), &config, &connector, ordinary)
                .ok()
        })
        .unwrap_or_default();
    let records = discovered
        .iter()
        .map(|(_, record)| (record.descriptor().fingerprint(), record.clone()))
        .collect::<BTreeMap<_, _>>();
    let ordinary_destinations = discovered
        .iter()
        .map(|(endpoint, record)| config::Destination {
            endpoint: *endpoint,
            dial: true,
            checkpoint_reference: false,
            expected: p2p::ExpectedPeer::from_signed_endpoint(record),
            mesh_seed: false,
        })
        .collect::<Vec<_>>();
    let ordinary_count = ordinary_destinations.len();
    let destinations = ordinary_destinations
        .iter()
        .chain(destinations)
        .collect::<Vec<_>>();
    let per_candidate = policy.payload / destinations.len() as u64;
    // The ordinary and pinned pools draw from one body-ownership operation,
    // including when an ordinary source stalls after some tail downloads.
    let install_deadline = operation.deadline;
    let body_scope = budget
        .bootstrap_body_scope(install_deadline)
        .map_err(|_| "signed bootstrap original body operation unavailable")?;
    operation.body_scope = Some(body_scope.clone());
    let verified_headers = match HeaderCache::open_existing(
        directory,
        identity.clone(),
        client::header_rules(&genesis, policy.headers),
        genesis.rules_commitment(),
        &budget,
    ) {
        Ok(cache) => cache,
        Err(reason) => {
            eprintln!("Signed bootstrap verified header cache unavailable: {reason}");
            None
        }
    };
    let reference_tip = if ordinary_count > 0 {
        pinned_reference_tip(
            &connector,
            destinations
                .iter()
                .copied()
                .enumerate()
                .skip(ordinary_count),
            &genesis,
            &accounting,
            &mut operation,
        )
    } else {
        None
    };
    let download = Download {
        directory,
        genesis: &genesis,
        connector: &connector,
        budget: &budget,
        policy: &policy,
        body_policy,
        accounting: &accounting,
        records: &records,
        body_scope: &body_scope,
        ordinary_count,
        per_candidate,
        progress: &progress,
        verified_headers: verified_headers.as_ref(),
        migration,
        reference_tip,
    };
    let mut unavailable_sources = Vec::new();
    let indexed = destinations.iter().copied().enumerate();
    let started = operation.started;
    let migration_archive = Arc::new(Mutex::new(None::<ExistingChainArchive>));
    let migration_prepare = migration_archive.clone();
    let migration_rollback = migration_archive.clone();
    let admit = |downloaded: Downloaded, operation: &Operation| {
        let Downloaded {
            client,
            source,
            object_source,
        } = downloaded;
        let checkpoint = client.manifest().checkpoint_height();
        let head = client.manifest().tip_height;
        let target = Target::from(client.manifest());
        let elapsed_ms = started.elapsed().as_millis();
        let prepare_state = migration_prepare.clone();
        let rollback_state = migration_rollback.clone();
        client
            .admit_with_rollback(
                &genesis,
                directory,
                || operation.cancel.is_cancelled() || operation.remaining().is_zero(),
                || {
                    progress.phase("installing_checkpoint", Some(target), None, true);
                    if migration.is_some() {
                        discard_superseded_archive(directory)?;
                        let archive = archive_existing_chain(directory)?;
                        *prepare_state
                            .lock()
                            .map_err(|_| "checkpoint migration archive state poisoned")? =
                            Some(archive);
                    }
                    prepare_target()
                },
                || {
                    if let Ok(mut archived) = rollback_state.lock()
                        && let Some(archive) = archived.take()
                    {
                        if let Err(error) = restore_existing_chain(&archive) {
                            eprintln!(
                                "{error}. The next start checks the stored chain files again."
                            );
                        }
                    }
                },
                |admission| {
                    if !operation.time_available() {
                        return;
                    }
                    let write = |shared: &HeaderCache| {
                        shared.remember_admitted(admission, || operation.time_available())
                    };
                    let result = match &verified_headers {
                        Some(shared) => write(shared),
                        None => HeaderCache::open(
                            directory,
                            identity.clone(),
                            client::header_rules(&genesis, policy.headers),
                            genesis.rules_commitment(),
                            &budget,
                        )
                        .and_then(|shared| write(&shared)),
                    };
                    if let Err(reason) = result {
                        eprintln!(
                            "Signed bootstrap authorized header cache write skipped: {reason}"
                        );
                    }
                },
            )
            .map(|admitted| {
                (
                    admitted,
                    target,
                    source,
                    object_source,
                    checkpoint,
                    head,
                    elapsed_ms,
                )
            })
    };
    let mut ordinary_admission = None;
    if let Some(mut attempt) = ordinary_operation.take() {
        if ordinary_count > 0 {
            let fallback = match download.from_pool(
                indexed.clone().take(ordinary_count),
                indexed.clone().skip(ordinary_count),
                &mut attempt,
                &mut unavailable_sources,
                &mut observe,
            ) {
                Ok(downloaded) => match admit(downloaded, &attempt) {
                    Ok(admitted) => {
                        ordinary_admission = Some(admitted);
                        None
                    }
                    Err(client::AdmissionError::BeforeInstall(_)) => Some("candidate_rejected"),
                    Err(error) => return Err(error.into_reason()),
                },
                Err(_) => Some("download_failed"),
            };
            if let Some(reason) = fallback {
                eprintln!(
                    "{}",
                    json!({"event": "signed_bootstrap_pinned_fallback", "reason": reason})
                );
            }
        }
        operation.account_child(&attempt);
    }
    let (
        admitted,
        target,
        selected,
        object_source,
        checkpoint_height,
        source_head_height,
        download_elapsed_ms,
    ) = match ordinary_admission {
        Some(admitted) => admitted,
        None => {
            let downloaded = download.from_pool(
                indexed.skip(ordinary_count),
                std::iter::empty(),
                &mut operation,
                &mut unavailable_sources,
                &mut observe,
            )?;
            admit(downloaded, &operation).map_err(client::AdmissionError::into_reason)?
        }
    };
    let counts = accounting
        .lock()
        .map_err(|_| "signed bootstrap byte accounting unavailable")?;
    if counts.overflow {
        return Err("signed bootstrap byte accounting overflow".into());
    }
    let (received, sent, authenticated_sessions) = (counts.received, counts.sent, counts.sessions);
    drop(counts);
    let store = match admitted.installation {
        Installation::Durable(store) => store,
        Installation::DurabilityUnconfirmed => return Err("signed bootstrap canonical admission durability or reopen unconfirmed; preserve data and do not retry".into()),
    };
    progress.phase(
        "catching_up",
        Some(target),
        Some(store.engine().state().height()),
        false,
    );
    eprintln!(
        "Verified checkpoint installed: height {checkpoint_height}, source head {source_head_height}; native peer catchup follows."
    );
    let result = json!({"checkpoint_source":"authenticated_network_latest","selected_source_index":selected,"object_source_index":object_source,
        "ordinary_source_count":ordinary_count,"selected_ordinary_source":selected < ordinary_count,"unavailable_source_indexes":unavailable_sources,"selected_source_head_height":source_head_height,"version":1,"phase":"durably_imported_waiting_for_native_peer_catchup","ready":false,"mining_started":false,
        "height":store.engine().state().height(),"tip":crate::local::hex(&store.engine().state().tip()),
        "checkpoint_height":store.imported_checkpoint_height(),"elapsed_ms":started.elapsed().as_millis().to_string(),"rounds":operation.rounds,
        "verification_bytes":admitted.verification_bytes.to_string(),"local_reread_bytes":admitted.local_reread_bytes.to_string(),
        "download_elapsed_ms":download_elapsed_ms.to_string(),"native_verification_ms":admitted.verification_ms.to_string(),
        "installation_ms":admitted.installation_ms.to_string(),"authenticated_reopen_ms":admitted.authenticated_reopen_ms.to_string(),
        "encrypted_received_bytes":received.to_string(),"encrypted_sent_bytes":sent.to_string(),
        "connection_attempts":operation.connections,"authenticated_sessions":authenticated_sessions,
        "network_byte_scope":"all established candidate and retry sessions in this invocation, including hybrid handshake and framing; failed pre-session handshakes, previous invocations and packet-wire bytes excluded"});
    drop(store);
    Ok(result)
}

#[cfg(test)]
#[path = "bootstrap_tests.rs"]
mod reconnect_tests;

#[cfg(all(test, unix, feature = "eng2-rehearsal"))]
#[path = "bootstrap_h96.rs"]
mod native_qualification;

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Value {
        json!({"version":1,"work_floor":"1","max_headers":1000,"max_payload_bytes":"2147483648","max_rounds":1000,"max_seconds":3600})
    }

    #[test]
    fn existing_store_migration_requires_more_than_96_blocks_of_lag() {
        assert!(!checkpoint_migration_required(3_000, 3_095));
        assert!(!checkpoint_migration_required(3_000, 3_096));
        assert!(checkpoint_migration_required(3_000, 3_097));
        assert!(!checkpoint_migration_required(3_100, 3_000));
    }

    #[test]
    fn ordinary_offer_must_stay_near_the_pinned_tip() {
        assert!(ordinary_offer_is_behind(2_616, Some(4_715)));
        assert!(!ordinary_offer_is_behind(4_619, Some(4_715)));
        assert!(ordinary_offer_is_behind(4_618, Some(4_715)));
        assert!(!ordinary_offer_is_behind(4_720, Some(4_715)));
        assert!(!ordinary_offer_is_behind(2_616, None));
    }

    #[test]
    fn ordinary_offer_is_checked_when_no_pinned_source_answers() {
        // 4,666 target intervals after genesis. The network was at height 4,743.
        let (genesis, now) = (1_796_547_600, 1_797_947_514);
        let schedule = schedule_reference(genesis, 300, now);
        assert_eq!(schedule, Some(3_500));
        let reference = ordinary_reference(None, 0, schedule);
        assert!(ordinary_offer_is_behind(2_616, reference));
        assert!(!ordinary_offer_is_behind(4_720, reference));
        assert_eq!(ordinary_reference(None, 4_720, schedule), Some(4_720));
        assert_eq!(
            ordinary_reference(Some(4_743), 4_720, schedule),
            Some(4_743)
        );
        assert_eq!(schedule_reference(genesis, 300, genesis - 1), None);
        assert_eq!(schedule_reference(genesis, 0, now), None);
    }

    #[test]
    fn migration_archive_marker_restores_replaced_chain_files() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "signed-bootstrap-migration-{}-{}",
            std::process::id(),
            crate::local::hex(&entropy)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&directory).unwrap();
        let original = b"original chain";
        std::fs::write(directory.join("chain.redb"), original).unwrap();
        let archive = archive_existing_chain(&directory).unwrap();
        assert_eq!(migration_state(&directory), Some("archived"));
        std::fs::write(directory.join("chain.redb"), b"new chain").unwrap();
        restore_existing_chain(&archive).unwrap();
        assert_eq!(
            std::fs::read(directory.join("chain.redb")).unwrap(),
            original
        );
        assert!(migration_state(&directory).is_none());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn newer_import_replaces_the_archive_of_an_unready_import() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "signed-bootstrap-superseded-{}-{}",
            std::process::id(),
            crate::local::hex(&entropy)
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(directory.join("chain.redb"), b"height 1752").unwrap();
        let first = archive_existing_chain(&directory).unwrap();
        std::fs::write(directory.join("chain.redb"), b"height 2616").unwrap();
        assert!(archive_existing_chain(&directory).is_err());
        discard_superseded_archive(&directory).unwrap();
        assert!(!first.directory.exists());
        assert!(migration_state(&directory).is_none());
        let second = archive_existing_chain(&directory).unwrap();
        assert_eq!(migration_state(&directory), Some("archived"));
        // Without an installed store, the archive is the only copy. Keep it.
        discard_superseded_archive(&directory).unwrap();
        assert_eq!(
            std::fs::read(directory.join("chain.redb")).unwrap(),
            b"height 2616"
        );
        assert!(!second.directory.exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn pending_preparation_marker_is_recovered_before_retry() {
        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "signed-bootstrap-pending-{}-{}",
            std::process::id(),
            crate::local::hex(&entropy)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("chain.redb"), b"original chain").unwrap();
        let archive = archive_existing_chain(&directory).unwrap();
        let marker = migration_marker_path(&directory);
        write_migration_marker(
            &directory,
            &archive.directory,
            &archive.files,
            &archive.moved,
            "preparing",
        )
        .unwrap();
        recover_pending_migration(&directory).unwrap();
        assert!(marker.symlink_metadata().is_err());
        assert_eq!(
            std::fs::read(directory.join("chain.redb")).unwrap(),
            b"original chain"
        );
        let _ = std::fs::remove_dir_all(directory);
    }
    #[test]
    fn final_exact_offer_source_reconnects_are_spaced_within_the_existing_attempt_cap() {
        assert_eq!(RETRIES, 4);
        let last_source_waits = [0, 1, 2].map(|retry| reconnect_delay(retry, true).as_millis());
        let other_waits = [0, 1, 2].map(|retry| reconnect_delay(retry, false).as_millis());
        assert_eq!(last_source_waits, [1_000, 2_000, 4_000]);
        assert_eq!(other_waits, [100, 200, 400]);
        assert_eq!(reconnect_delay(u32::MAX, true), Duration::from_secs(16));
    }

    #[test]
    fn temporary_source_recovery_outlasts_the_previous_attempt_schedule() {
        let started = Instant::now();
        let mut recovery = RecoveryWindow::default();
        let mut now = started;
        for seconds in [1, 2, 4, 8, 16] {
            recovery.interrupted(now);
            let delay = recovery.next_wait(now).unwrap();
            assert_eq!(delay, Duration::from_secs(seconds));
            now += delay;
        }
        let mut attempted_after_stall = false;
        while let Some(delay) = recovery.next_wait(now) {
            assert!(delay <= Duration::from_secs(16));
            now += delay;
            attempted_after_stall |= now - started >= Duration::from_secs(150);
        }
        assert!(attempted_after_stall);
        assert_eq!(now - started, Duration::from_secs(300));
    }

    #[test]
    fn permanently_unavailable_final_source_exhausts_the_attempt_budget() {
        let failure = Failure::new("exact_offer", "transport_eof", true);
        let retry = SourceRetry::Recover;
        assert_eq!(retry.attempts(), RECOVERY_ATTEMPTS);
        let waits: Vec<_> = (0..retry.attempts())
            .filter_map(|attempt| {
                retry
                    .delay(failure, attempt, None)
                    .map(|delay| delay.as_secs())
            })
            .collect();
        assert_eq!(waits.len(), (RECOVERY_ATTEMPTS - 1) as usize);
        assert_eq!(&waits[..5], [1, 2, 4, 8, 16]);
        assert!(waits.iter().all(|delay| *delay <= 16));
        assert_eq!(retry.delay(failure, retry.attempts() - 1, None), None);
    }

    #[test]
    fn remote_unavailable_retries_only_the_final_source_native_tail() {
        let failure = Failure::new("objects", "remote_unavailable", true);
        let retry = SourceRetry::Recover;
        let eof = Failure::new("objects", "transport_eof", true);
        assert_eq!(retry.delay(eof, 0, None), Some(Duration::from_secs(1)));
        assert_eq!(
            retry.delay(failure, 0, Some(0)),
            Some(Duration::from_secs(10))
        );
        assert_eq!(retry.delay(failure, 1, Some(1)), None);
        assert_eq!(retry.delay(failure, 2, Some(2)), None);
        assert_eq!(retry.delay(failure, retry.attempts() - 1, Some(0)), None);
        assert_eq!(retry.delay(failure, 0, None), None);
        assert_eq!(
            SourceRetry::Standard(RETRIES).delay(failure, 0, Some(0)),
            None
        );
    }

    #[test]
    fn recovery_does_not_repeat_definitive_offer_misses_or_validation_errors() {
        let retry = SourceRetry::Recover;
        for failure in [
            Failure::new("exact_offer", "remote_unavailable", true),
            Failure::new("exact_offer", "protocol_rejected", false),
            Failure::new("objects", "object_digest_mismatch", false),
            Failure::new("objects", "limit", false),
        ] {
            assert_eq!(retry.delay(failure, 0, None), None, "{}", failure.code);
        }
    }

    #[test]
    fn only_transport_interruption_during_headers_or_round_close_reduces_batch_size() {
        use crate::eng2::bootstrap::session::RoundStage;
        for stage in [RoundStage::Pull, RoundStage::RoundClose] {
            assert!(
                Failure::round(
                    stage,
                    "headers",
                    network::Error::Transport(p2p::Error::Unavailable,)
                )
                .header_round_interrupted()
            );
            assert!(
                !Failure::round(
                    stage,
                    "headers",
                    network::Error::Transport(p2p::Error::ResourceExhausted,)
                )
                .header_round_interrupted()
            );
            assert!(
                !Failure::round(stage, "headers", network::Error::Protocol)
                    .header_round_interrupted()
            );
        }
        assert!(
            !Failure::round(
                RoundStage::RoundClose,
                "objects",
                network::Error::Transport(p2p::Error::Unavailable,)
            )
            .header_round_interrupted()
        );
    }

    #[test]
    fn rediscovery_requires_a_fixed_offer_miss_and_respects_the_prior_payload_charge() {
        for stage in ["exact_offer", "headers", "objects"] {
            assert!(Failure::new(stage, "remote_unavailable", true).lost_fixed_offer());
        }
        for (stage, reason, retryable) in [
            ("offer", "remote_unavailable", true),
            ("authenticate", "remote_unavailable", true),
            ("objects", "object_digest_mismatch", false),
            ("objects", "timeout", true),
            ("exact_offer", "protocol_rejected", false),
        ] {
            assert!(!Failure::new(stage, reason, retryable).lost_fixed_offer());
        }
        let mut staged = StagedOffers::default();
        staged.charges.insert(0, ([1; 32], 90));
        assert_eq!(staged.allowance(0, [2; 32], 100), 10);
        assert_eq!(staged.allowance(0, [2; 32], 80), 0);
        assert_eq!(staged.allowance(0, [1; 32], 100), 100);
        assert_eq!(staged.allowance(1, [2; 32], 100), 100);

        staged.charges.insert(1, ([1; 32], 20));
        assert!(staged.charge_selected_cache(1, [2; 32], 90).is_err());
        staged.charge_selected_cache(1, [1; 32], 90).unwrap();
        assert_eq!(staged.allowance(0, [2; 32], 100), 10);
        assert_eq!(staged.allowance(1, [2; 32], 100), 10);
        assert_eq!(staged.allowance(1, [1; 32], 100), 100);
    }

    #[test]
    fn final_source_wait_respects_operation_cancellation_and_round_budget() {
        let policy = Policy::decode(&policy()).unwrap();
        let mut operation = Operation::new(&policy).unwrap();
        operation.rounds = operation.maximum_rounds;
        let failure = Failure::new("objects", "remote_unavailable", true);
        let retry = SourceRetry::Recover;
        let delay = retry.delay(failure, 0, Some(0)).unwrap();
        assert!(operation.wait_for_source(failure, delay).is_err());

        operation.rounds = 0;
        operation.cancel.cancel();
        assert!(operation.wait_for_source(failure, delay).is_err());
    }

    #[test]
    fn policy_requires_canonical_explicit_nonzero_finite_work_and_resource_bounds() {
        let valid = policy();
        assert!(Policy::decode(&valid).is_ok());
        for (field, invalid) in [
            ("work_floor", json!("0")),
            ("work_floor", json!("01")),
            ("work_floor", json!("9".repeat(156))),
            ("work_floor", json!(1)),
            ("max_payload_bytes", json!("0")),
            ("max_payload_bytes", json!("01")),
            ("max_payload_bytes", json!("18446744073709551616")),
            ("max_headers", json!(95)),
            ("max_rounds", json!(0)),
            ("max_seconds", json!(36001)),
        ] {
            let mut value = valid.clone();
            value[field] = invalid;
            assert!(Policy::decode(&value).is_err(), "{field}");
        }
        let mut changed = valid.clone();
        changed["unknown"] = json!(false);
        assert!(Policy::decode(&changed).is_err());
        let mut bounded = Policy::decode(&valid).unwrap();
        bounded.rounds = 1;
        let mut operation = Operation::new(&bounded).unwrap();
        operation.round().unwrap();
        assert!(operation.round().is_err());
        // Dropping signals and reaps only this operation's deadline worker.
        drop(operation);
    }
}

#[cfg(test)]
mod ordinary_operation_tests {
    use super::*;

    #[test]
    fn candidate_limits_leave_object_and_admission_budgets_after_each_source() {
        let config = Policy {
            floor: Work::one(),
            headers: 96,
            payload: 1024,
            rounds: 120,
            seconds: 120,
            resume: false,
            stop: None,
            files: None,
        };
        let mut parent = Operation::new(&config).unwrap();
        for sources_left in (1..=3).rev() {
            let mut child = parent.candidate_operation(sources_left).unwrap();
            assert!(child.deadline <= parent.deadline - Duration::from_secs(40));
            assert_eq!(child.maximum_rounds, 30);
            for _ in 0..child.maximum_rounds {
                child.round().unwrap();
            }
            assert!(child.round().is_err());
            assert!(child.time_available());
            child.cancel.cancel();
            parent.account_child(&child);
            assert!(parent.time_available());
        }
        assert_eq!(parent.rounds, 90);
        let objects = parent.object_operation().unwrap();
        assert_eq!(objects.maximum_rounds, 30);
        assert!(objects.deadline <= parent.deadline - Duration::from_secs(12));
    }

    #[test]
    fn retained_prefix_revisit_spends_only_unreserved_candidate_budget() {
        let policy = Policy {
            floor: Work::one(),
            headers: 96,
            payload: 1024,
            rounds: 16,
            seconds: 120,
            resume: false,
            stop: None,
            files: None,
        };
        let mut parent = Operation::new(&policy).unwrap();
        let mut first = parent.candidate_operation(2).unwrap();
        for _ in 0..6 {
            first.round().unwrap();
        }
        assert!(first.round().is_err());
        let exhausted = first.limit_failure("headers");
        assert!(!can_revisit_candidate(exhausted, Cursor::header(1), &first));
        assert!(can_revisit_candidate(exhausted, Cursor::header(9), &first));
        assert!(!can_revisit_candidate(
            Failure::network(
                "headers",
                network::Error::Transport(p2p::Error::ResourceExhausted),
            ),
            Cursor::header(9),
            &first,
        ));
        parent.account_child(&first);
        let mut second = parent.candidate_operation(2).unwrap();
        for _ in 0..3 {
            second.round().unwrap();
        }
        parent.account_child(&second);
        let mut revisit = parent.candidate_operation(1).unwrap();
        assert!(revisit.deadline <= parent.deadline - Duration::from_secs(40));
        for _ in 0..3 {
            revisit.round().unwrap();
        }
        assert!(revisit.round().is_err());
        parent.account_child(&revisit);
        assert!(parent.candidate_operation(1).is_none());
        let objects = parent.object_operation().unwrap();
        assert_eq!(objects.maximum_rounds, 4);
        assert!(objects.deadline <= parent.deadline - Duration::from_secs(12));
    }

    #[test]
    fn ordinary_timeout_and_usage_leave_pinned_fallback_under_the_parent_limits() {
        let policy = Policy {
            floor: Work::one(),
            headers: 96,
            payload: 1024,
            rounds: 12,
            seconds: 60,
            resume: false,
            stop: None,
            files: None,
        };
        let mut parent = Operation::new(&policy).unwrap();
        let mut ordinary = parent.ordinary_operation().unwrap();
        assert!(ordinary.remaining() <= Duration::from_secs(40));
        for _ in 0..8 {
            ordinary.round().unwrap();
        }
        assert!(ordinary.round().is_err());
        ordinary.cancel.cancel();
        parent.account_child(&ordinary);
        drop(ordinary);

        assert!(!parent.cancel.is_cancelled());
        for _ in 0..4 {
            parent.round().unwrap();
        }
        assert!(parent.round().is_err());
    }
}

#[cfg(all(test, unix, feature = "linux-miner"))]
mod continued_download_tests {
    use super::*;

    #[test]
    fn only_finished_offer_directories_are_removed() {
        let directory = std::env::temp_dir().join(format!("siworld-offers-{}", std::process::id()));
        let offer = |name: String| directory.join(name);
        let keep = [
            offer("signed-bootstrap-offers-short".into()),
            offer(format!("signed-bootstrap-offers-{}x", "a".repeat(63))),
            offer(format!("checkpoint-migration-{}", "a".repeat(64))),
        ];
        let done = offer(format!("signed-bootstrap-offers-{}", "ab".repeat(32)));
        for path in keep.iter().chain([&done]) {
            fs::create_dir_all(path.join("inside")).unwrap();
        }
        let link = offer(format!("signed-bootstrap-offers-{}", "cd".repeat(32)));
        std::os::unix::fs::symlink(&keep[0], &link).unwrap();
        fs::write(directory.join("chain.redb"), b"chain").unwrap();
        remove_finished_offers(&directory);
        assert!(!done.exists());
        assert!(keep.iter().all(|path| path.join("inside").exists()));
        assert!(link.symlink_metadata().is_ok());
        assert_eq!(fs::read(directory.join("chain.redb")).unwrap(), b"chain");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn existing_chain_data_and_published_files_supply_the_receipts() {
        use crate::eng2::{bootstrap::client::tests::Receipts, store::PERMANENT_RECEIPTS};
        use history_files::{
            FILE_BLOCKS, Failure, Outcome,
            tests::{publish, supply},
        };
        let directory = std::env::temp_dir().join(format!("siworld-local-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let mut download = Receipts::new(8);
        download.snapshot();
        let genesis = Genesis::decode(&download.genesis.encode().unwrap()).unwrap();

        // Nothing to use yet, and a file that is not a database.
        continue_with_local_receipts(&mut download.client, &directory, &genesis, || true);
        fs::write(directory.join("chain-generation-1.redb"), b"unreadable").unwrap();
        // The old store left the chain at height 21 and holds one damaged row.
        let fork = Receipts::new(9);
        let database = redb::Database::create(directory.join("chain.redb")).unwrap();
        let write = database.begin_write().unwrap();
        {
            let mut table = write.open_table(PERMANENT_RECEIPTS).unwrap();
            for height in 1..=24 {
                let mut receipt = if height > 20 {
                    fork.receipt(height)
                } else {
                    download.receipt(height)
                };
                if height == 11 {
                    *receipt.last_mut().unwrap() ^= 1;
                }
                table.insert(height, receipt.as_slice()).unwrap();
            }
        }
        write.commit().unwrap();
        drop(database);
        let before = fs::read(directory.join("chain.redb")).unwrap();
        continue_with_local_receipts(&mut download.client, &directory, &genesis, || true);
        assert_eq!(download.next(), 11);
        assert_eq!(
            download.client.missing_receipts(1, 25).unwrap(),
            [11, 21, 22, 23, 24, 25]
        );
        assert_eq!(fs::read(directory.join("chain.redb")).unwrap(), before);
        fs::remove_dir_all(directory).unwrap();

        // The files fill the gaps up to the last complete file.
        let published: BTreeMap<_, _> = [1, 33]
            .map(|first| {
                let receipts: Vec<_> = (first..first + FILE_BLOCKS)
                    .map(|height| download.receipt(height))
                    .collect();
                (first, publish(first, &receipts))
            })
            .into();
        assert!(
            published
                .values()
                .all(|file| file.len() <= history_files::MAX_FILE_BYTES)
        );
        let files = supply(move |first| published.get(&first).cloned().ok_or(Failure::Missing));
        let policy = Policy::first_start(&genesis, Arc::default(), None);
        let operation = Operation::new(&policy).unwrap();
        let budget = p2p::Budget::new(64 * 1024 * 1024);
        let mut reports = 0;
        let mut fill = |files: &Files, client: &mut client::Client| {
            receipts_from_files(files, client, &genesis, &operation, &budget, |_| {
                reports += 1;
                Ok(())
            })
            .unwrap()
        };
        let foreign: Vec<_> = (1..=FILE_BLOCKS)
            .map(|height| fork.receipt(height))
            .collect();
        let foreign = publish(1, &foreign);
        let other = supply(move |_| Ok(foreign.clone()));
        assert_eq!(fill(&other, &mut download.client), Outcome::Finished);
        assert_eq!(download.next(), 11);
        assert_eq!(fill(&files, &mut download.client), Outcome::Finished);
        assert_eq!(download.next(), 65);
        assert_eq!(fill(&files, &mut download.client), Outcome::Finished);
        assert_eq!(reports, 3);
    }

    #[test]
    fn published_blocks_supply_the_end_of_the_chain_and_foreign_ones_are_refused() {
        use crate::eng2::bootstrap::client::tests::Receipts;
        use history_files::{Failure, Outcome, tests::supply_blocks};
        let mut download = Receipts::new(8);
        download.snapshot();
        let genesis = Genesis::decode(&download.genesis.encode().unwrap()).unwrap();
        let receipts = (1..=72)
            .map(|height| (height, download.receipt(height)))
            .collect();
        assert!(
            download
                .client
                .insert_receipts(&genesis, receipts)
                .unwrap()
                .1
        );
        let next = |client: &client::Client| match client.progress().unwrap() {
            Progress::NativeTail { next, .. } => Some(next),
            Progress::Downloaded => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(next(&download.client), Some(73));
        let blocks: BTreeMap<_, _> = (73..=96).map(|height| download.block(height)).collect();
        let (absent, _) = download.block(80);
        let policy = Policy::first_start(&genesis, Arc::default(), None);
        let operation = Operation::new(&policy).unwrap();
        let budget = p2p::Budget::new(256 * 1024 * 1024);
        let mut reports = 0;
        let mut fill = |files: &Files, client: &mut client::Client, budget: &p2p::Budget| {
            blocks_from_files(files, client, &operation, budget, |_| {
                reports += 1;
                Ok(())
            })
            .unwrap()
        };
        // Bytes of another block, a changed byte, and an empty file.
        let (_, wrong) = download.block(90);
        let mut damaged = download.block(73).1;
        *damaged.last_mut().unwrap() ^= 1;
        for bytes in [wrong, damaged, Vec::new()] {
            let files = supply_blocks(move |_| Ok(bytes.clone()));
            assert_eq!(
                fill(&files, &mut download.client, &budget),
                Outcome::Finished
            );
            assert_eq!(next(&download.client), Some(73));
        }
        // One file is not there; the later ones are used all the same.
        let published = blocks.clone();
        let files = supply_blocks(move |id| {
            published
                .get(&id)
                .filter(|_| id != absent)
                .cloned()
                .ok_or(Failure::Missing)
        });
        let small = p2p::Budget::new(1024 * 1024);
        assert_eq!(fill(&files, &mut download.client, &small), Outcome::Retry);
        assert_eq!(next(&download.client), Some(73));
        assert_eq!(
            fill(&files, &mut download.client, &budget),
            Outcome::Finished
        );
        assert_eq!(next(&download.client), Some(80));
        assert_eq!(download.client.missing_blocks().unwrap(), [(80, absent)]);
        let files = supply_blocks(move |id| Ok(blocks[&id].clone()));
        assert_eq!(
            fill(&files, &mut download.client, &budget),
            Outcome::Finished
        );
        assert_eq!(next(&download.client), None);
        assert_eq!(reports, 3 + 23 + 1);
        assert!(download.client.missing_blocks().unwrap().is_empty());
        assert!(!download.client.insert_block(97, b"later").unwrap());
        assert!(!download.client.insert_block(72, b"earlier").unwrap());
    }

    #[test]
    fn a_quarantine_that_cannot_be_reopened_becomes_an_earlier_offer() {
        let directory = std::env::temp_dir().join(format!("siworld-aside-{}", std::process::id()));
        let scope = directory.join(format!("signed-bootstrap-offers-{}", "a".repeat(64)));
        let path = scope.join("b".repeat(64));
        for (kept, content) in [(1, "first"), (2, "second"), (3, "third"), (3, "fourth")] {
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join(cache::FILE), content).unwrap();
            set_aside(&path).unwrap();
            assert!(!path.exists());
            let earlier = earlier_offer_paths(&directory, &path);
            let held: BTreeSet<_> = earlier
                .iter()
                .map(|path| fs::read_to_string(path.join(cache::FILE)).unwrap())
                .collect();
            assert_eq!(held.len(), kept);
            assert!(held.contains("first") && held.contains(content));
        }
        assert!(set_aside(&scope).is_err());
        assert!(scope.exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn earlier_offers_are_listed_newest_first_without_the_current_one() {
        let directory =
            std::env::temp_dir().join(format!("siworld-earlier-{}", std::process::id()));
        let path = |checkpoint: &str, bundle: &str| {
            directory
                .join(format!("signed-bootstrap-offers-{}", checkpoint.repeat(32)))
                .join(bundle.repeat(32))
        };
        let all = [
            path("aa", "01"),
            path("aa", "02"),
            path("bb", "03"),
            path("cc", "04"),
            path("dd", "05"),
            path("ee", "06"),
        ];
        for (age, path) in all.iter().enumerate() {
            fs::create_dir_all(path).unwrap();
            let file = fs::File::create(path.join(cache::FILE)).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000 + age as u64))
                .unwrap();
        }
        fs::create_dir_all(
            directory
                .join("signed-bootstrap-offers-x")
                .join("07".repeat(32)),
        )
        .unwrap();
        assert_eq!(
            earlier_offer_paths(&directory, &all[5]),
            vec![
                all[4].clone(),
                all[3].clone(),
                all[2].clone(),
                all[1].clone()
            ]
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
