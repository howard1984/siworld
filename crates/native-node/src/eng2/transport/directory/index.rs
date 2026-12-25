//! Index and activation rules for already authenticated directory objects.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::{CAPACITY, Cursor, Id, PAGE_BYTES, PAGE_RECORDS};

pub(super) const MAX_CORROBORATING_PEERS: usize = 32;
const ORIGIN: Cursor = Cursor {
    sequence: 0,
    record_id: [0; 32],
};

// The wire validator constructs these values only after authenticating signed
// bytes, including the registration work. There is no unverified insertion API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRecord {
    pub(super) cursor: Cursor,
    pub(super) previous_id: Id,
    pub(super) fingerprint: Id,
    pub(super) signed: Arc<[u8]>,
}

#[derive(Debug)]
pub struct VerifiedPage {
    pub(super) head: Cursor,
    pub(super) after: Cursor,
    pub(super) records: Vec<VerifiedRecord>,
    pub(super) signed_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Equivocation {
    pub first: Arc<[u8]>,
    pub second: Arc<[u8]>,
    pub sequence: u64,
    pub(super) fingerprints: [Id; 2],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ApplyError {
    InvalidPage,
    DuplicateFingerprint(Id),
    WrongCursor,
    Equivocation(Equivocation),
    Quarantined,
}

#[derive(Default)]
pub struct Index {
    records: Vec<VerifiedRecord>,
    by_fingerprint: BTreeMap<Id, usize>,
    corroborated: BTreeMap<Id, BTreeSet<Id>>,
    quarantined_fingerprints: BTreeSet<Id>,
    quarantined_suffix: Option<u64>,
}

impl Index {
    pub fn cursor(&self) -> Cursor {
        self.records.last().map_or(ORIGIN, |record| record.cursor)
    }

    /// The peer count is exact below 32 and an inclusive lower bound at 32.
    pub fn lookup(&self, fingerprint: &Id) -> Option<(&[u8], usize)> {
        let index = *self.by_fingerprint.get(fingerprint)?;
        if self.quarantined(fingerprint) {
            return None;
        }
        let record = &self.records[index];
        let distinct_peers = self
            .corroborated
            .get(&record.cursor.record_id)
            .map_or(0, BTreeSet::len);
        Some((&record.signed, distinct_peers))
    }

    pub(super) fn sequence(&self, fingerprint: &Id) -> Option<u64> {
        let index = *self.by_fingerprint.get(fingerprint)?;
        Some(self.records[index].cursor.sequence)
    }

    pub(super) fn restore_sources(&mut self, sequence: u64, sources: Vec<Id>) {
        if let Some(record) = self.records.get(sequence as usize - 1) {
            self.corroborated
                .insert(record.cursor.record_id, sources.into_iter().collect());
        }
    }

    pub fn quarantined(&self, fingerprint: &Id) -> bool {
        self.quarantined_fingerprints.contains(fingerprint)
            || self.quarantined_suffix.is_some_and(|from| {
                self.by_fingerprint
                    .get(fingerprint)
                    .is_some_and(|index| self.records[*index].cursor.sequence >= from)
            })
    }

    /// The selected head is fixed for the entire catch-up. The caller keeps a
    /// cold catch-up index private until it reaches that head and publishes the
    /// complete generation. The same rules apply to later incremental pages.
    pub fn apply(
        &mut self,
        fixed_head: Cursor,
        page: VerifiedPage,
        authenticated_peer: Option<Id>,
    ) -> Result<(), ApplyError> {
        let VerifiedPage {
            head,
            after,
            records,
            signed_bytes,
        } = page;
        if !head.is_valid()
            || !after.is_valid()
            || head != fixed_head
            || signed_bytes > PAGE_BYTES
            || records.len() > usize::from(PAGE_RECORDS)
        {
            return Err(ApplyError::InvalidPage);
        }
        let mut previous = after;
        for record in &records {
            if record.cursor.sequence != previous.sequence + 1
                || !record.cursor.is_valid()
                || record.previous_id != previous.record_id
            {
                return Err(ApplyError::InvalidPage);
            }
            previous = record.cursor;
        }
        if previous.sequence > head.sequence
            || (previous.sequence == head.sequence && previous != head)
            || (records.is_empty() && after != head)
        {
            return Err(ApplyError::InvalidPage);
        }

        // Detect signed forks independently of the prefix check, so a valid
        // conflicting record still yields evidence if the peer is on a fork.
        let conflicting = records.iter().find_map(|record| {
            let existing = self.records.get(record.cursor.sequence as usize - 1)?;
            (existing.cursor.record_id != record.cursor.record_id)
                .then(|| (existing.clone(), record))
        });
        if let Some((existing, incoming)) = conflicting {
            return Err(ApplyError::Equivocation(
                self.quarantine(existing, incoming),
            ));
        }

        let active = self.cursor();
        let matches_prefix = after == ORIGIN
            || self
                .records
                .get(after.sequence as usize - 1)
                .is_some_and(|record| record.cursor == after);
        if !matches_prefix
            || after.sequence > active.sequence
            || (after.sequence < active.sequence && previous.sequence > active.sequence)
        {
            return Err(ApplyError::WrongCursor);
        }
        let mut page_index = BTreeSet::new();
        for record in &records {
            if !page_index.insert(record.fingerprint)
                || self
                    .by_fingerprint
                    .get(&record.fingerprint)
                    .is_some_and(|index| self.records[*index].cursor != record.cursor)
            {
                self.quarantine_fingerprint(record.fingerprint);
                return Err(ApplyError::DuplicateFingerprint(record.fingerprint));
            }
        }

        if records.iter().any(|record| {
            self.quarantined_fingerprints.contains(&record.fingerprint)
                || self
                    .quarantined_suffix
                    .is_some_and(|from| record.cursor.sequence >= from)
        }) {
            return Err(ApplyError::Quarantined);
        }

        for record in records {
            if let Some(peer) = authenticated_peer {
                let peers = self
                    .corroborated
                    .entry(record.cursor.record_id)
                    .or_default();
                if peers.len() < MAX_CORROBORATING_PEERS {
                    peers.insert(peer);
                }
            }
            if record.cursor.sequence > active.sequence {
                debug_assert!(self.records.len() < CAPACITY as usize);
                self.by_fingerprint
                    .insert(record.fingerprint, self.records.len());
                self.records.push(record);
            }
        }
        Ok(())
    }

    pub(super) fn quarantine_suffix(&mut self, sequence: u64) {
        self.quarantined_suffix = Some(
            self.quarantined_suffix
                .map_or(sequence, |from| from.min(sequence)),
        );
    }

    pub(super) fn quarantine_fingerprint(&mut self, fingerprint: Id) {
        if self.quarantined_fingerprints.len() >= CAPACITY as usize {
            if !self.quarantined_fingerprints.contains(&fingerprint) {
                self.quarantine_suffix(1);
            }
        } else {
            self.quarantined_fingerprints.insert(fingerprint);
        }
    }

    fn quarantine(&mut self, existing: VerifiedRecord, incoming: &VerifiedRecord) -> Equivocation {
        let conflict = existing.cursor.sequence;
        debug_assert_eq!(incoming.cursor.sequence, conflict);
        self.quarantine_suffix(conflict);
        self.quarantine_fingerprint(existing.fingerprint);
        self.quarantine_fingerprint(incoming.fingerprint);
        let (first, second) = if existing.cursor.record_id < incoming.cursor.record_id {
            (&existing, incoming)
        } else {
            (incoming, &existing)
        };
        Equivocation {
            first: Arc::clone(&first.signed),
            second: Arc::clone(&second.signed),
            sequence: conflict,
            fingerprints: [first.fingerprint, second.fingerprint],
        }
    }
}

/// Cold loads keep the partial directory private. A fully authenticated empty
/// page advertises the fixed head, and exact original signed pages can then
/// fill its prefix without reaching the published lookup.
pub struct ColdStart {
    head: Cursor,
    pending: Index,
}

impl ColdStart {
    pub fn new(announcement: VerifiedPage) -> Result<Self, ApplyError> {
        if !announcement.head.is_valid()
            || announcement.after != announcement.head
            || !announcement.records.is_empty()
        {
            return Err(ApplyError::InvalidPage);
        }
        Ok(Self {
            head: announcement.head,
            pending: Index::default(),
        })
    }

    pub fn range(&self) -> (Cursor, Cursor) {
        (self.head, self.pending.cursor())
    }

    pub fn apply(
        &mut self,
        page: VerifiedPage,
        authenticated_peer: Option<Id>,
    ) -> Result<(), ApplyError> {
        self.pending.apply(self.head, page, authenticated_peer)
    }

    /// The caller must publish the result only after the persistent generation
    /// has been committed and reopened successfully.
    pub fn finish(self) -> Option<Index> {
        (self.pending.cursor() == self.head).then_some(self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // This fixture exercises the index after cryptographic validation.
    fn record(sequence: u64, id: u8, previous: u8, fingerprint: u8) -> VerifiedRecord {
        VerifiedRecord {
            cursor: Cursor {
                sequence,
                record_id: [id; 32],
            },
            previous_id: [previous; 32],
            fingerprint: [fingerprint; 32],
            signed: Arc::from([id]),
        }
    }

    fn page(after: Cursor, records: Vec<VerifiedRecord>) -> VerifiedPage {
        VerifiedPage {
            head: records.last().unwrap().cursor,
            after,
            records,
            signed_bytes: 300,
        }
    }

    #[test]
    fn concurrent_registration_replies_propagate_one_record_to_sixty_four_indexes() {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        const NODES: usize = 64;
        const REGISTRANTS: [usize; 4] = [0, 9, 22, 41];
        // Test model only. The authority implements the idempotency contract.
        // These delays represent one notice, one pull and one page response.
        const EXCHANGE_MS: u64 = 3 * 25 + 5;

        let mut authority = BTreeMap::new();
        let mut nodes: [_; NODES] = std::array::from_fn(|_| Index::default());
        let mut pending = BinaryHeap::new();
        for node in REGISTRANTS {
            pending.push(Reverse((0, node, NODES)));
        }

        let mut reached = [None; NODES];
        while let Some(Reverse((at, node, source))) = pending.pop() {
            if source == NODES {
                authority
                    .entry([3; 32])
                    .or_insert_with(|| record(1, 1, 0, 3));
            }
            let accepted = authority.get(&[3; 32]).unwrap().clone();
            let candidate = page(ORIGIN, vec![accepted]);
            nodes[node]
                .apply(
                    candidate.head,
                    candidate,
                    (source != NODES).then_some([source as u8; 32]),
                )
                .unwrap();
            if reached[node].is_none() {
                reached[node] = Some(at);
                for step in [1, 8, NODES - 1, NODES - 8] {
                    pending.push(Reverse((at + EXCHANGE_MS, (node + step) % NODES, node)));
                }
            }
        }

        // No live directory server or network is involved in these lookups.
        drop(authority);
        for node in &nodes {
            assert_eq!(node.cursor().sequence, 1);
            let (bytes, _) = node.lookup(&[3; 32]).unwrap();
            assert_eq!(bytes, &[1]);
        }
        let mut convergence = reached.map(Option::unwrap);
        convergence.sort_unstable();
        println!(
            "64-index model: {} simultaneous requests, one record, model P50={} ms P95={} ms max={} ms",
            REGISTRANTS.len(),
            convergence[31],
            convergence[60],
            convergence[63]
        );
    }

    #[test]
    fn cold_start_requires_the_entire_fixed_head() {
        let head = record(2, 2, 1, 4).cursor;
        let announcement = || VerifiedPage {
            head,
            after: head,
            records: Vec::new(),
            signed_bytes: 290,
        };
        let first = || VerifiedPage {
            head,
            ..page(ORIGIN, vec![record(1, 1, 0, 3)])
        };

        let mut cold = ColdStart::new(announcement()).unwrap();
        cold.apply(first(), Some([7; 32])).unwrap();
        assert_eq!(cold.range(), (head, record(1, 1, 0, 3).cursor));
        assert!(cold.finish().is_none());

        let mut cold = ColdStart::new(announcement()).unwrap();
        cold.apply(first(), Some([7; 32])).unwrap();
        let after = cold.range().1;
        assert_eq!(
            cold.apply(page(after, vec![record(2, 9, 1, 4)]), Some([8; 32])),
            Err(ApplyError::InvalidPage)
        );
        assert_eq!(cold.range(), (head, after));
        cold.apply(page(after, vec![record(2, 2, 1, 4)]), Some([8; 32]))
            .unwrap();
        let index = cold.finish().unwrap();
        assert_eq!(index.lookup(&[3; 32]), Some((&[1][..], 1)));
        assert_eq!(index.lookup(&[4; 32]), Some((&[2][..], 1)));
    }

    #[test]
    fn activation_rejects_invalid_prefix_without_partial_writes() {
        let mut index = Index::default();
        let candidate = page(ORIGIN, vec![record(1, 1, 0, 3), record(2, 2, 9, 4)]);
        assert_eq!(
            index.apply(candidate.head, candidate, Some([8; 32])),
            Err(ApplyError::InvalidPage)
        );
        assert_eq!(index.cursor(), ORIGIN);
        assert_eq!(index.lookup(&[3; 32]), None);
    }

    #[test]
    fn a_replay_counts_only_distinct_authenticated_sources() {
        let mut index = Index::default();
        for peer in [7, 7, 8, 9] {
            let candidate = page(ORIGIN, vec![record(1, 1, 0, 3)]);
            index
                .apply(candidate.head, candidate, Some([peer; 32]))
                .unwrap();
        }
        assert_eq!(index.lookup(&[3; 32]), Some((&[1][..], 3)));
    }

    #[test]
    fn sequence_equivocation_rejects_page_and_quarantines_suffix() {
        let mut index = Index::default();
        let candidate = page(
            ORIGIN,
            vec![record(1, 1, 0, 3), record(2, 2, 1, 4), record(3, 3, 2, 5)],
        );
        index
            .apply(candidate.head, candidate, Some([8; 32]))
            .unwrap();
        let candidate = page(
            Cursor {
                sequence: 1,
                record_id: [1; 32],
            },
            vec![record(2, 9, 1, 6), record(3, 10, 9, 7)],
        );
        let Err(ApplyError::Equivocation(evidence)) =
            index.apply(candidate.head, candidate, Some([9; 32]))
        else {
            panic!("expected equivocation")
        };
        assert_eq!((&*evidence.first, &*evidence.second), (&[2][..], &[9][..]));
        assert_eq!(index.cursor().sequence, 3);
        assert!(index.lookup(&[3; 32]).is_some());
        for blocked in [4, 5, 6, 7] {
            assert!(index.lookup(&[blocked; 32]).is_none());
        }
    }

    #[test]
    fn equivocation_also_blocks_an_implicated_fingerprint_in_the_prefix() {
        let mut index = Index::default();
        let first = record(1, 1, 0, 3);
        let prefix = first.cursor;
        let authority = page(ORIGIN, vec![first, record(2, 2, 1, 4)]);
        index.apply(authority.head, authority, None).unwrap();
        let conflict = page(prefix, vec![record(2, 9, 1, 3)]);
        assert!(matches!(
            index.apply(conflict.head, conflict, None),
            Err(ApplyError::Equivocation(_))
        ));
        assert_eq!(index.lookup(&[3; 32]), None);
        assert_eq!(index.lookup(&[4; 32]), None);
    }

    #[test]
    fn quarantine_capacity_fails_closed_without_unbounded_growth() {
        let mut index = Index::default();
        for number in 0..=CAPACITY {
            let mut fingerprint = [0; 32];
            fingerprint[..8].copy_from_slice(&number.to_le_bytes());
            index.quarantine_fingerprint(fingerprint);
        }
        assert_eq!(index.quarantined_fingerprints.len(), CAPACITY as usize);
        assert_eq!(index.quarantined_suffix, Some(1));
    }

    #[test]
    fn duplicate_fingerprint_is_fatal_to_the_page_without_fork_evidence() {
        let mut index = Index::default();
        let candidate = page(ORIGIN, vec![record(1, 1, 0, 3), record(2, 2, 1, 4)]);
        index
            .apply(candidate.head, candidate, Some([8; 32]))
            .unwrap();
        let candidate = page(index.cursor(), vec![record(3, 3, 2, 3)]);
        assert_eq!(
            index.apply(candidate.head, candidate, Some([9; 32])),
            Err(ApplyError::DuplicateFingerprint([3; 32]))
        );
        assert_eq!(index.cursor().sequence, 2);
        assert_eq!(index.lookup(&[3; 32]), None);
        assert!(index.lookup(&[4; 32]).is_some());

        let mut index = Index::default();
        let candidate = page(ORIGIN, vec![record(1, 1, 0, 3), record(2, 2, 1, 3)]);
        assert_eq!(
            index.apply(candidate.head, candidate, Some([8; 32])),
            Err(ApplyError::DuplicateFingerprint([3; 32]))
        );
        assert_eq!(index.cursor(), ORIGIN);
    }
}
