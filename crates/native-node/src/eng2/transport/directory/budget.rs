//! Directory quotas layered over the ordinary mesh upload budget.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use super::{Cursor, Id};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const WINDOW: Duration = Duration::from_secs(60);
const NOTICES: usize = 12;
const MAX_TRACKED_IDENTITIES: usize = 4096;

struct Bytes {
    per_minute: usize,
    cap: u128,
    credit: u128,
    updated: Instant,
}

impl Bytes {
    fn new(per_minute: usize, burst: usize, now: Instant) -> Self {
        let cap = WINDOW.as_nanos() * burst as u128;
        Self {
            per_minute,
            cap,
            credit: cap,
            updated: now,
        }
    }

    fn refresh(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.updated).min(WINDOW);
        self.updated = self.updated.max(now);
        self.credit = (self.credit + elapsed.as_nanos() * self.per_minute as u128).min(self.cap);
    }
}

struct Peer {
    bytes: Bytes,
    notices: VecDeque<Instant>,
    seen: Instant,
    head_progress: Option<Cursor>,
    page_progress: Option<(Cursor, Cursor)>,
    evidence_progress: u64,
}

pub struct Budget {
    global: Bytes,
    peers: BTreeMap<Id, Peer>,
}

impl Budget {
    pub fn new(now: Instant) -> Self {
        Self {
            global: Bytes::new(8 * MIB, 2 * MIB, now),
            peers: BTreeMap::new(),
        }
    }

    fn peer(peers: &mut BTreeMap<Id, Peer>, id: Id, now: Instant) -> Option<&mut Peer> {
        if !peers.contains_key(&id) && peers.len() == MAX_TRACKED_IDENTITIES {
            peers.retain(|_, peer| now.saturating_duration_since(peer.seen) < WINDOW);
            if peers.len() == MAX_TRACKED_IDENTITIES {
                return None;
            }
        }
        let peer = peers.entry(id).or_insert_with(|| Peer {
            bytes: Bytes::new(2 * MIB, 512 * KIB, now),
            notices: VecDeque::new(),
            seen: now,
            head_progress: None,
            page_progress: None,
            evidence_progress: 0,
        });
        peer.seen = peer.seen.max(now);
        Some(peer)
    }

    pub fn accept_notice(&mut self, id: Id, now: Instant) -> bool {
        let Some(peer) = Self::peer(&mut self.peers, id, now) else {
            return false;
        };
        while peer
            .notices
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= WINDOW)
        {
            peer.notices.pop_front();
        }
        if peer.notices.len() == NOTICES {
            return false;
        }
        peer.notices.push_back(now);
        true
    }

    pub(crate) fn head_progress(&self, id: Id) -> Option<Cursor> {
        self.peers.get(&id)?.head_progress
    }

    pub(crate) fn finish_head(&mut self, id: Id, head: Option<Cursor>) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.head_progress = head;
            peer.page_progress = None;
        }
    }

    pub(crate) fn page_progress(&self, id: Id, head: Cursor) -> Option<Cursor> {
        let (saved, cursor) = self.peers.get(&id)?.page_progress?;
        (saved == head).then_some(cursor)
    }

    pub(crate) fn finish_page(&mut self, id: Id, head: Cursor, cursor: Cursor) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.page_progress = Some((head, cursor));
        }
    }

    pub(crate) fn evidence_progress(&self, id: Id) -> u64 {
        self.peers.get(&id).map_or(0, |peer| peer.evidence_progress)
    }

    pub(crate) fn finish_evidence(&mut self, id: Id, sequence: u64) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.evidence_progress = sequence;
        }
    }

    /// The shared reservation uses the existing node-wide mesh upload budget.
    /// Refusal is a temporary directory BUSY response, not a peer violation.
    pub fn reserve_upload(
        &mut self,
        id: Id,
        bytes: usize,
        now: Instant,
        reserve_shared: impl FnOnce(usize) -> bool,
    ) -> bool {
        if bytes == 0 {
            return false;
        }
        let Some(peer) = Self::peer(&mut self.peers, id, now) else {
            return false;
        };
        let cost = WINDOW.as_nanos() * bytes as u128;
        self.global.refresh(now);
        peer.bytes.refresh(now);
        if cost > self.global.credit || cost > peer.bytes.credit || !reserve_shared(bytes) {
            return false;
        }
        self.global.credit -= cost;
        peer.bytes.credit -= cost;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_and_shared_budget_are_independent() {
        let now = Instant::now();
        let mut budget = Budget::new(now);
        let first = [1; 32];
        assert!(!budget.reserve_upload(first, 512 * KIB, now, |_| false));
        for n in 1..=4 {
            assert!(budget.reserve_upload([n; 32], 512 * KIB, now, |_| true));
        }
        assert!(!budget.reserve_upload(first, 1, now, |_| panic!("peer limit must apply first")));
        assert!(
            !budget.reserve_upload([5; 32], 1, now, |_| panic!("global limit must apply first"))
        );
        assert!(budget.reserve_upload(first, 512 * KIB, now + Duration::from_secs(15), |_| true));
    }

    #[test]
    fn archive_progress_survives_a_notice_cap_without_crossing_peer_or_head() {
        let now = Instant::now();
        let mut budget = Budget::new(now);
        let peer = [1; 32];
        let head = Cursor {
            sequence: 15,
            record_id: [2; 32],
        };
        let previous = Cursor {
            sequence: 12,
            record_id: [3; 32],
        };
        let middle = Cursor {
            sequence: 14,
            record_id: [4; 32],
        };
        for _ in 0..NOTICES {
            assert!(budget.accept_notice(peer, now));
        }
        budget.finish_head(peer, Some(previous));
        budget.finish_page(peer, head, middle);
        assert!(!budget.accept_notice(peer, now));
        assert!(budget.accept_notice(peer, now + WINDOW));
        assert_eq!(budget.head_progress(peer), Some(previous));
        assert_eq!(budget.page_progress(peer, head), Some(middle));
        assert_eq!(budget.page_progress(peer, previous), None);
        assert_eq!(budget.head_progress([9; 32]), None);
        budget.finish_head(peer, Some(head));
        assert_eq!(budget.head_progress(peer), Some(head));
        assert_eq!(budget.page_progress(peer, head), None);
    }

    #[test]
    fn notices_share_the_authenticated_identity_across_sessions() {
        let now = Instant::now();
        let mut budget = Budget::new(now);
        for _ in 0..NOTICES {
            assert!(budget.accept_notice([1; 32], now));
        }
        assert!(!budget.accept_notice([1; 32], now + WINDOW - Duration::from_secs(1)));
        assert!(budget.accept_notice([2; 32], now));
        assert!(budget.accept_notice([1; 32], now + WINDOW));
    }
}
