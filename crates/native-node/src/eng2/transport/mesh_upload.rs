//! One bounded FIFO for mesh body sends on all authenticated sockets.

use crate::{
    p2p::{Cancellation, Deadline, Error},
    wire::Hash,
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

const MAX_QUEUE: usize = 512;
pub(super) const MAX_QUEUE_WAIT: Duration = Duration::from_secs(60);
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const PER_PEER_BYTES: usize = 56 * 1024 * 1024;
const BOOTSTRAP_BYTES: usize = 32 * 1024 * 1024;
const DIRECTORY_BYTES: usize = 8 * 1024 * 1024;
const MAX_BUDGET_PEERS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UploadBudget {
    pub(crate) bootstrap_per_peer_bytes: usize,
    pub(crate) bootstrap_bytes: usize,
    pub(crate) total_bytes: usize,
}

impl Default for UploadBudget {
    fn default() -> Self {
        Self {
            bootstrap_per_peer_bytes: 8 * 1024 * 1024,
            bootstrap_bytes: BOOTSTRAP_BYTES,
            total_bytes: DEFAULT_BUDGET_BYTES,
        }
    }
}

impl UploadBudget {
    pub(crate) fn new(
        bootstrap_per_peer_bytes: usize,
        bootstrap_bytes: usize,
        total_bytes: usize,
    ) -> Result<Self, &'static str> {
        if bootstrap_per_peer_bytes == 0
            || bootstrap_bytes == 0
            || total_bytes == 0
            || bootstrap_per_peer_bytes > bootstrap_bytes
            || bootstrap_bytes > total_bytes
        {
            return Err(
                "mesh upload budget limits must satisfy 0 < per-peer <= bootstrap <= total",
            );
        }
        Ok(Self {
            bootstrap_per_peer_bytes,
            bootstrap_bytes,
            total_bytes,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum UploadClass {
    RecentBlock,
    Bootstrap,
    Directory,
}

impl UploadClass {
    fn limits(self, budget: UploadBudget) -> (usize, usize) {
        match self {
            Self::RecentBlock => (DEFAULT_BUDGET_BYTES, PER_PEER_BYTES),
            Self::Bootstrap => (budget.bootstrap_bytes, budget.bootstrap_per_peer_bytes),
            Self::Directory => (DIRECTORY_BYTES, DIRECTORY_BYTES / 4),
        }
    }
}

#[derive(Default)]
struct Usage {
    total: usize,
    classes: [usize; 3],
}

impl Usage {
    fn fits(&self, class: UploadClass, bytes: usize, total: usize, class_limit: usize) -> bool {
        bytes <= total.saturating_sub(self.total)
            && bytes <= class_limit.saturating_sub(self.classes[class as usize])
    }

    fn add(&mut self, class: UploadClass, bytes: usize) {
        self.total += bytes;
        self.classes[class as usize] += bytes;
    }

    fn refund(&mut self, class: UploadClass, bytes: usize) {
        self.total -= bytes;
        self.classes[class as usize] -= bytes;
    }
}

struct State {
    active: usize,
    next: u64,
    settings: Option<(usize, Duration)>,
    waiters: VecDeque<u64>,
    budget_window: Instant,
    usage: Usage,
    peers: BTreeMap<Hash, Usage>,
    served: [u64; 3],
}
impl Default for State {
    fn default() -> Self {
        Self {
            active: 0,
            next: 0,
            settings: None,
            waiters: VecDeque::new(),
            budget_window: Instant::now(),
            usage: Usage::default(),
            peers: BTreeMap::new(),
            served: [0; 3],
        }
    }
}

#[derive(Default)]
pub(crate) struct Uploads {
    state: Mutex<State>,
    changed: Condvar,
    budget: UploadBudget,
}

#[derive(serde::Serialize)]
pub(crate) struct UploadSnapshot {
    pub(crate) served_bytes: u64,
    pub(crate) used_bytes: usize,
    pub(crate) limit_bytes: usize,
    pub(crate) window_seconds: u64,
    pub(crate) recent_block_served_bytes: u64,
    pub(crate) bootstrap_served_bytes: u64,
}

impl Uploads {
    pub(crate) fn with_budget(budget: UploadBudget) -> Self {
        Self {
            state: Mutex::default(),
            changed: Condvar::new(),
            budget,
        }
    }

    /// Block and bootstrap payload written into the authenticated channel. Pending
    /// reservations and directory transfers share the budget.
    pub(crate) fn snapshot(&self, now: Instant) -> Option<UploadSnapshot> {
        let state = self.state.lock().ok()?;
        let used_bytes = if now.saturating_duration_since(state.budget_window) < DEFAULT_WINDOW {
            state.usage.total
        } else {
            0
        };
        Some(UploadSnapshot {
            served_bytes: state.served[0].saturating_add(state.served[1]),
            used_bytes,
            limit_bytes: self.budget.total_bytes,
            window_seconds: DEFAULT_WINDOW.as_secs(),
            recent_block_served_bytes: state.served[UploadClass::RecentBlock as usize],
            bootstrap_served_bytes: state.served[UploadClass::Bootstrap as usize],
        })
    }

    pub(crate) fn reserve_directory(&self, peer: Hash, bytes: usize, now: Instant) -> bool {
        self.charge(peer, UploadClass::Directory, bytes, now)
            .is_ok()
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        peer: Hash,
        class: UploadClass,
        bytes: usize,
        now: Instant,
    ) -> Result<BodyReservation, Duration> {
        self.charge(peer, class, bytes, now)
            .map(|window| BodyReservation {
                owner: self.clone(),
                window,
                peer,
                class,
                remaining: bytes,
            })
    }

    fn charge(
        &self,
        peer: Hash,
        class: UploadClass,
        bytes: usize,
        now: Instant,
    ) -> Result<Instant, Duration> {
        let mut state = self.state.lock().map_err(|_| DEFAULT_WINDOW)?;
        if now.saturating_duration_since(state.budget_window) >= DEFAULT_WINDOW {
            state.budget_window = now;
            state.usage = Usage::default();
            state.peers.clear();
        }
        let remaining =
            DEFAULT_WINDOW.saturating_sub(now.saturating_duration_since(state.budget_window));
        let (class_limit, peer_class_limit) = class.limits(self.budget);
        if !state
            .usage
            .fits(class, bytes, self.budget.total_bytes, class_limit)
            || bytes > peer_class_limit
            || state
                .peers
                .get(&peer)
                .map_or(state.peers.len() >= MAX_BUDGET_PEERS, |usage| {
                    !usage.fits(
                        class,
                        bytes,
                        PER_PEER_BYTES.max(self.budget.bootstrap_per_peer_bytes),
                        peer_class_limit,
                    )
                })
        {
            return Err(remaining);
        }
        state.usage.add(class, bytes);
        state.peers.entry(peer).or_default().add(class, bytes);
        Ok(state.budget_window)
    }

    pub(crate) fn configure(&self, parallel: usize, wait: Duration) -> Result<(), Error> {
        if !(1..=8).contains(&parallel) || wait.is_zero() || wait > MAX_QUEUE_WAIT {
            return Err(Error::InvalidProtocol);
        }
        self.state.lock().map_err(|_| Error::Unavailable)?.settings = Some((parallel, wait));
        self.changed.notify_all();
        Ok(())
    }
    pub(super) fn try_acquire(self: &Arc<Self>) -> Result<Option<Permit>, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        let parallel = state.settings.map_or(8, |(parallel, _)| parallel);
        if !state.waiters.is_empty() || state.active >= parallel {
            return Ok(None);
        }
        state.active += 1;
        Ok(Some(Permit(self.clone())))
    }

    pub(super) fn acquire(
        self: &Arc<Self>,
        deadline: &Deadline,
        shutdown: &Cancellation,
        queued: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Option<Permit>, Error> {
        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        let (parallel, wait) = state.settings.unwrap_or((8, MAX_QUEUE_WAIT));
        let expiration = deadline.expires_at().min(Instant::now() + wait);
        if shutdown.is_cancelled() || deadline.check().is_err() {
            return Ok(None);
        }
        if state.waiters.is_empty() && state.active < parallel {
            state.active += 1;
            return Ok(Some(Permit(self.clone())));
        }
        if state.waiters.len() == MAX_QUEUE {
            return Ok(None);
        }
        state.next = state.next.checked_add(1).ok_or(Error::ResourceExhausted)?;
        let ticket = state.next;
        state.waiters.push_back(ticket);
        drop(state);
        let mut waiter = Waiter {
            owner: self,
            ticket,
        };
        queued()?;

        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        loop {
            let remaining = expiration.saturating_duration_since(Instant::now());
            if remaining.is_zero() || shutdown.is_cancelled() || deadline.check().is_err() {
                return Ok(None);
            }
            let parallel = state.settings.map_or(8, |(parallel, _)| parallel);
            if state.active < parallel && state.waiters.front() == Some(&ticket) {
                state.waiters.pop_front();
                state.active += 1;
                waiter.ticket = 0;
                self.changed.notify_all();
                return Ok(Some(Permit(self.clone())));
            }
            (state, _) = self
                .changed
                .wait_timeout(state, remaining.min(Duration::from_millis(250)))
                .map_err(|_| Error::Unavailable)?;
        }
    }
}

/// Owns a pending body charge. A failed response releases its unspent portion
/// without crediting a newer rate window.
pub(crate) struct BodyReservation {
    owner: Arc<Uploads>,
    window: Instant,
    peer: Hash,
    class: UploadClass,
    remaining: usize,
}
impl BodyReservation {
    pub(crate) fn wrote(&mut self, bytes: usize) {
        debug_assert!(bytes <= self.remaining);
        self.remaining = self.remaining.saturating_sub(bytes);
        if let Ok(mut state) = self.owner.state.lock() {
            let served = &mut state.served[self.class as usize];
            *served = served.saturating_add(bytes as u64);
        }
    }
}

impl Drop for BodyReservation {
    fn drop(&mut self) {
        if self.remaining != 0
            && let Ok(mut state) = self.owner.state.lock()
            && state.budget_window == self.window
        {
            state.usage.refund(self.class, self.remaining);
            if let Some(usage) = state.peers.get_mut(&self.peer) {
                usage.refund(self.class, self.remaining);
            }
        }
    }
}

struct Waiter<'a> {
    owner: &'a Uploads,
    ticket: u64,
}
impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if self.ticket != 0
            && let Ok(mut state) = self.owner.state.lock()
        {
            state.waiters.retain(|ticket| *ticket != self.ticket);
            self.owner.changed.notify_all();
        }
    }
}

pub(crate) struct Permit(Arc<Uploads>);
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.active -= 1;
            self.0.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_upload_queue_is_shared_and_releases_cancelled_waiters() {
        let uploads = Arc::new(Uploads::default());
        let deadline = Deadline::new(Duration::from_secs(3));
        let mut permits = (0..8)
            .map(|_| {
                uploads
                    .acquire(&deadline, &Cancellation::default(), || {
                        panic!("early queue")
                    })
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let cancel = crate::p2p::Cancellation::default();
        let short = Deadline::cancellable(Duration::from_secs(3), cancel.clone());
        let waiting = uploads
            .acquire(&short, &Cancellation::default(), || {
                cancel.cancel();
                Ok(())
            })
            .unwrap();
        assert!(waiting.is_none());
        assert!(uploads.state.lock().unwrap().waiters.is_empty());

        let (queued, entered) = std::sync::mpsc::channel();
        let worker = uploads.clone();
        let next = std::thread::spawn(move || {
            worker
                .acquire(&deadline, &Cancellation::default(), || {
                    queued.send(()).unwrap();
                    Ok(())
                })
                .unwrap()
                .unwrap()
        });
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(uploads.state.lock().unwrap().active, 8);
        assert!(uploads.try_acquire().unwrap().is_none());
        drop(permits.pop());
        let ninth = next.join().unwrap();
        assert_eq!(uploads.state.lock().unwrap().active, 8);
        drop(ninth);
        drop(permits);
        assert_eq!(uploads.state.lock().unwrap().active, 0);
        assert!(uploads.try_acquire().unwrap().is_some());
    }

    #[test]
    fn upload_budget_resets_after_a_window_and_rejects_over_budget() {
        let uploads = Arc::new(Uploads::default());
        let now = Instant::now();
        let peer = [1; 32];
        let recent = UploadClass::RecentBlock;
        let _prior = uploads
            .reserve([2; 32], recent, DEFAULT_BUDGET_BYTES - DIRECTORY_BYTES, now)
            .ok()
            .unwrap();
        let _second = uploads
            .reserve(peer, recent, DIRECTORY_BYTES - 160, now)
            .ok()
            .unwrap();
        let mut body = uploads.reserve(peer, recent, 160, now).ok().unwrap();
        assert!(uploads.reserve([2; 32], recent, 1, now).is_err());
        body.wrote(128);
        let before = uploads.snapshot(now).unwrap();
        assert_eq!(before.used_bytes, DEFAULT_BUDGET_BYTES);
        assert_eq!(before.limit_bytes, DEFAULT_BUDGET_BYTES);
        assert_eq!(before.served_bytes, 128);
        assert_eq!(before.window_seconds, 60);
        drop(body);
        assert_eq!(
            uploads.snapshot(now).unwrap().used_bytes,
            DEFAULT_BUDGET_BYTES - 32
        );
        let delayed_body = uploads.reserve(peer, recent, 32, now).ok().unwrap();
        let reset = now + DEFAULT_WINDOW;
        assert_eq!(uploads.snapshot(reset).unwrap().used_bytes, 0);
        let _new = uploads.reserve(peer, recent, 1, reset).ok().unwrap();
        drop(delayed_body);
        let after = uploads.snapshot(reset).unwrap();
        assert_eq!(after.used_bytes, 1);
        assert_eq!(after.served_bytes, 128);
    }
    #[test]
    fn bootstrap_has_independent_peer_and_category_limits_but_shares_the_global_limit() {
        let uploads = Arc::new(Uploads::default());
        let now = Instant::now();
        let bootstrap = UploadClass::Bootstrap;
        let recent = UploadClass::RecentBlock;
        let per_peer = BOOTSTRAP_BYTES / 4;
        for id in 0..4 {
            let mut charge = uploads
                .reserve([id; 32], bootstrap, per_peer, now)
                .ok()
                .unwrap();
            assert!(uploads.reserve([id; 32], bootstrap, 1, now).is_err());
            charge.wrote(per_peer);
        }
        assert!(uploads.reserve([4; 32], bootstrap, 1, now).is_err());
        let mut charge = uploads
            .reserve([0; 32], recent, DEFAULT_BUDGET_BYTES - BOOTSTRAP_BYTES, now)
            .ok()
            .unwrap();
        assert!(uploads.reserve([4; 32], recent, 1, now).is_err());
        charge.wrote(1);
        let snapshot = uploads.snapshot(now).unwrap();
        assert_eq!(snapshot.bootstrap_served_bytes, BOOTSTRAP_BYTES as u64);
        assert_eq!(snapshot.recent_block_served_bytes, 1);
        assert_eq!(snapshot.served_bytes, BOOTSTRAP_BYTES as u64 + 1);
    }

    #[test]
    fn default_bootstrap_budget_allows_four_receivers_per_window() {
        let uploads = Arc::new(Uploads::default());
        let now = Instant::now();
        let per_peer = 8 * 1024 * 1024;
        for id in 0..4 {
            let mut reservation = uploads
                .reserve([id; 32], UploadClass::Bootstrap, per_peer, now)
                .unwrap();
            reservation.wrote(per_peer);
        }
        assert!(
            uploads
                .reserve([4; 32], UploadClass::Bootstrap, 1, now)
                .is_err()
        );
        let snapshot = uploads.snapshot(now).unwrap();
        assert_eq!(snapshot.bootstrap_served_bytes, 32 * 1024 * 1024);
        assert_eq!(snapshot.limit_bytes, 64 * 1024 * 1024);
    }

    #[test]
    fn configured_bootstrap_budget_replaces_the_default_limits() {
        let uploads = Arc::new(Uploads::with_budget(
            UploadBudget::new(32, 256, 384).unwrap(),
        ));
        let now = Instant::now();
        let mut body = uploads
            .reserve([0; 32], UploadClass::Bootstrap, 32, now)
            .unwrap();
        body.wrote(32);
        assert!(
            uploads
                .reserve([0; 32], UploadClass::Bootstrap, 1, now)
                .is_err()
        );
        let snapshot = uploads.snapshot(now).unwrap();
        assert_eq!(snapshot.used_bytes, 32);
        assert_eq!(snapshot.limit_bytes, 384);
        assert_eq!(snapshot.bootstrap_served_bytes, 32);
    }

    #[test]
    fn configured_bootstrap_station_limit_and_shared_limit_are_enforced() {
        let uploads = Arc::new(Uploads::with_budget(UploadBudget::new(32, 64, 80).unwrap()));
        let now = Instant::now();
        for id in 0..2 {
            let mut reservation = uploads
                .reserve([id; 32], UploadClass::Bootstrap, 32, now)
                .unwrap();
            reservation.wrote(32);
        }
        assert!(
            uploads
                .reserve([2; 32], UploadClass::Bootstrap, 1, now)
                .is_err()
        );
        let mut recent = uploads
            .reserve([2; 32], UploadClass::RecentBlock, 16, now)
            .unwrap();
        recent.wrote(16);
        assert!(!uploads.reserve_directory([3; 32], 1, now));
        assert_eq!(uploads.snapshot(now).unwrap().used_bytes, 80);
    }

    #[test]
    fn configured_bootstrap_reservations_refund_and_reset_without_losing_served_totals() {
        let uploads = Arc::new(Uploads::with_budget(UploadBudget::new(32, 64, 80).unwrap()));
        let now = Instant::now();
        let mut first = uploads
            .reserve([1; 32], UploadClass::Bootstrap, 32, now)
            .unwrap();
        first.wrote(16);
        drop(first);
        assert_eq!(uploads.snapshot(now).unwrap().used_bytes, 16);
        let delayed = uploads
            .reserve([1; 32], UploadClass::Bootstrap, 16, now)
            .unwrap();
        let reset = now + DEFAULT_WINDOW;
        let mut next = uploads
            .reserve([1; 32], UploadClass::Bootstrap, 32, reset)
            .unwrap();
        drop(delayed);
        assert_eq!(uploads.snapshot(reset).unwrap().used_bytes, 32);
        next.wrote(32);
        assert_eq!(uploads.snapshot(reset).unwrap().bootstrap_served_bytes, 48);
    }

    #[test]
    fn larger_bootstrap_budget_preserves_recent_block_and_directory_limits() {
        let mib = 1024 * 1024;
        let uploads = Arc::new(Uploads::with_budget(
            UploadBudget::new(128 * mib, 256 * mib, 384 * mib).unwrap(),
        ));
        let now = Instant::now();
        let mut bootstrap = uploads
            .reserve([1; 32], UploadClass::Bootstrap, 128 * mib, now)
            .unwrap();
        bootstrap.wrote(128 * mib);
        assert!(
            uploads
                .reserve([2; 32], UploadClass::RecentBlock, PER_PEER_BYTES + 1, now)
                .is_err()
        );
        assert!(
            uploads
                .reserve(
                    [2; 32],
                    UploadClass::Directory,
                    DIRECTORY_BYTES / 4 + 1,
                    now
                )
                .is_err()
        );
        for id in 2..6 {
            assert!(uploads.reserve_directory([id; 32], DIRECTORY_BYTES / 4, now));
        }
        assert!(!uploads.reserve_directory([6; 32], 1, now));
        let mut first = uploads
            .reserve([2; 32], UploadClass::RecentBlock, PER_PEER_BYTES, now)
            .unwrap();
        first.wrote(PER_PEER_BYTES);
        let mut last = uploads
            .reserve(
                [3; 32],
                UploadClass::RecentBlock,
                DEFAULT_BUDGET_BYTES - PER_PEER_BYTES,
                now,
            )
            .unwrap();
        last.wrote(DEFAULT_BUDGET_BYTES - PER_PEER_BYTES);
        assert!(
            uploads
                .reserve([4; 32], UploadClass::RecentBlock, 1, now)
                .is_err()
        );
    }
}
