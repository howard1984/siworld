//! Serial activation of authenticated pages and owner-local reads.

use std::path::Path;

#[cfg(feature = "eng2-runtime")]
use sha2::{Digest, Sha256};
#[cfg(feature = "eng2-runtime")]
use siworld_directory_wire::{Error as WireError, Verifier};

use super::{
    Cursor, EMPTY_PAGE_BYTES, Id, Pull, Status,
    index::{ApplyError, Equivocation, Index, VerifiedPage},
    journal::{Error as JournalError, Journal},
    lookup::Reply,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Journal(JournalError),
    InvalidPage(ApplyError),
    #[cfg(feature = "eng2-runtime")]
    InvalidSignedData(&'static str),
    Unavailable,
}

impl From<JournalError> for Error {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

pub struct Replica {
    journal: Journal,
    index: Index,
    published: Option<Cursor>,
    verified_cold_head: Option<Cursor>,
    healthy: bool,
    #[cfg(feature = "eng2-runtime")]
    conflict_notice: Option<(u64, Id)>,
}

impl Replica {
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn open_signed(
        path: &Path,
        binding: Id,
        verifier: &Verifier,
    ) -> Result<Self, Error> {
        Self::open(path, binding, &|bytes| {
            super::verification::page(verifier, bytes).ok()
        })
    }

    /// The caller provides the shared verifier. Unreadable or unauthenticated
    /// durable pages prevent the directory from answering lookups.
    pub fn open(
        path: &Path,
        binding: Id,
        verify: &impl Fn(&[u8]) -> Option<VerifiedPage>,
    ) -> Result<Self, Error> {
        let journal = Journal::open(path, binding)?;
        let (stored, published) = journal.cursors()?;
        let cold = journal.cold_head()?;
        if let Some(head) = cold {
            let announcement = journal
                .signed_cold_head()?
                .ok_or(JournalError::InvalidPosition)?;
            let page = verify(&announcement).ok_or(JournalError::InvalidPosition)?;
            if page.head != head || page.after != head || !page.records.is_empty() {
                return Err(JournalError::InvalidPosition.into());
            }
        } else if stored.sequence > 0 && published != Some(stored) {
            return Err(JournalError::InvalidPosition.into());
        }
        let mut index = Index::default();
        journal.visit_pages(true, |position, bytes| {
            let page = verify(bytes).ok_or(JournalError::InvalidPosition)?;
            if through(&page).sequence != position || cold.is_some_and(|head| page.head != head) {
                return Err(JournalError::InvalidPosition);
            }
            index
                .apply(page.head, page, None)
                .map_err(|_| JournalError::InvalidPosition)?;
            Ok(())
        })?;
        if index.cursor() != stored {
            return Err(JournalError::InvalidPosition.into());
        }
        for sequence in 1..=stored.sequence {
            let sources = journal.sources(sequence)?;
            if !sources.is_empty() {
                index.restore_sources(sequence, sources);
            }
        }
        if let Some(sequence) =
            journal.visit_quarantine(|fingerprint| index.quarantine_fingerprint(fingerprint))?
        {
            index.quarantine_suffix(sequence);
        }
        Ok(Self {
            journal,
            index,
            published,
            verified_cold_head: cold.filter(|&head| head == stored),
            healthy: true,
            #[cfg(feature = "eng2-runtime")]
            conflict_notice: None,
        })
    }

    pub fn cursor(&self) -> Cursor {
        self.index.cursor()
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn cold_position(&self) -> Result<Option<Cursor>, Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        Ok(self.journal.cold_head()?)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn is_published(&self) -> bool {
        self.healthy && self.published.is_some()
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn next_head(
        &self,
        after: Option<u64>,
    ) -> Result<Option<(u64, [u8; EMPTY_PAGE_BYTES])>, Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        Ok(self.journal.next_head(after)?)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn next_evidence(&self, after: u64) -> Result<Option<(u64, Id)>, Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        Ok(self.journal.next_evidence(after)?)
    }

    pub fn begin_cold(
        &mut self,
        announced_head: Cursor,
        announcement: &[u8; EMPTY_PAGE_BYTES],
    ) -> Result<(), Error> {
        self.storage(|journal| journal.begin_cold(announced_head, announcement))
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn begin_cold_signed(
        &mut self,
        announcement: &[u8; EMPTY_PAGE_BYTES],
        verifier: &Verifier,
    ) -> Result<Cursor, Error> {
        let page = super::verification::page(verifier, announcement)
            .map_err(|error| Error::InvalidSignedData(error.code()))?;
        if page.head != page.after || !page.records.is_empty() {
            return Err(Error::InvalidPage(ApplyError::InvalidPage));
        }
        self.begin_cold(page.head, announcement)?;
        Ok(page.head)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn apply_signed(
        &mut self,
        response: super::verification::CheckedPull<'_>,
        source: Option<Id>,
        verifier: &Verifier,
    ) -> Result<(), Error> {
        let page = match response.page {
            Ok(page) => page,
            Err(WireError::DuplicateFingerprint(fingerprint)) => {
                self.block_fingerprint(fingerprint)?;
                return Err(Error::InvalidSignedData("DIRECTORY_DUPLICATE_FINGERPRINT"));
            }
            Err(WireError::Equivocation(proof)) => {
                self.accept_signed_evidence(&proof, verifier)?;
                return Err(Error::InvalidSignedData("DIRECTORY_EQUIVOCATION"));
            }
            Err(error) => return Err(Error::InvalidSignedData(error.code())),
        };
        let (announcement, announced) = response.announcement;
        self.apply(
            response.request,
            page,
            response.bytes,
            source,
            Some((&announced, announcement)),
            |conflict| super::verification::from_overlap(verifier, conflict),
        )
    }

    /// Valid evidence can be forwarded by any authenticated directory peer.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn accept_signed_evidence(
        &mut self,
        bytes: &[u8],
        verifier: &Verifier,
    ) -> Result<bool, Error> {
        let (sequence, fingerprints) = super::verification::evidence(verifier, bytes)
            .map_err(|error| Error::InvalidSignedData(error.code()))?;
        self.block_equivocation(sequence, fingerprints, bytes)
    }

    /// The outer owner reopens and authenticates the complete journal before
    /// calling this on the reopened replica. No partial lookup is visible.
    pub fn publish_cold(&mut self) -> Result<(), Error> {
        let cursor = self.index.cursor();
        if self.verified_cold_head != Some(cursor) {
            return Err(Error::Journal(JournalError::InvalidPosition));
        }
        self.storage(|journal| journal.publish_cold(cursor))?;
        self.verified_cold_head = None;
        self.published = Some(cursor);
        Ok(())
    }

    /// The page is from the shared verifier and must describe these exact
    /// original bytes. Verification and network I/O take place outside the
    /// serial owner. Byte-exact retransmissions can add source confirmations.
    pub fn apply(
        &mut self,
        request: Pull,
        page: VerifiedPage,
        bytes: &[u8],
        source: Option<Id>,
        announcement: Option<(&VerifiedPage, &[u8; EMPTY_PAGE_BYTES])>,
        evidence: impl FnOnce(&Equivocation) -> Option<Vec<u8>>,
    ) -> Result<(), Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        if bytes.len() != page.signed_bytes {
            return Err(Error::InvalidPage(ApplyError::InvalidPage));
        }
        let Pull::Page {
            head: fixed_head,
            after,
            limit,
        } = request
        else {
            return Err(Error::InvalidPage(ApplyError::InvalidPage));
        };
        if page.head != fixed_head || page.after != after {
            return Err(Error::InvalidPage(ApplyError::WrongCursor));
        }
        if !(1..=super::PAGE_RECORDS).contains(&limit) || page.records.len() > usize::from(limit) {
            return Err(Error::InvalidPage(ApplyError::InvalidPage));
        }
        let through = through(&page);
        let before = self.index.cursor();
        let signed_head = match announcement {
            Some((head, bytes))
                if head.head == fixed_head
                    && head.after == fixed_head
                    && head.records.is_empty()
                    && head.signed_bytes == EMPTY_PAGE_BYTES =>
            {
                Some(bytes)
            }
            Some(_) => return Err(Error::InvalidPage(ApplyError::InvalidPage)),
            None => None,
        };
        let completes_increment =
            self.published.is_some() && before.sequence < through.sequence && through == fixed_head;
        if completes_increment && signed_head.is_none() {
            return Err(Error::InvalidPage(ApplyError::InvalidPage));
        }
        let cases = self.index.apply(fixed_head, page, source);
        match cases {
            Ok(()) if through == after => Ok(()),
            Ok(()) if before.sequence >= through.sequence => {
                if let Some(source) = source {
                    self.storage(|journal| journal.record_replay(after, through, source))?;
                }
                Ok(())
            }
            Ok(()) => {
                self.storage(|journal| {
                    journal.append(
                        fixed_head,
                        after,
                        through,
                        bytes,
                        source,
                        if completes_increment {
                            signed_head
                        } else {
                            None
                        },
                    )
                })?;
                if self.published.is_some() {
                    self.published = Some(through);
                }
                Ok(())
            }
            Err(ApplyError::DuplicateFingerprint(fingerprint)) => {
                self.block_fingerprint(fingerprint)?;
                Err(Error::InvalidPage(ApplyError::DuplicateFingerprint(
                    fingerprint,
                )))
            }
            Err(ApplyError::Equivocation(conflict)) => {
                let Some(proof) = evidence(&conflict) else {
                    self.healthy = false;
                    return Err(Error::Unavailable);
                };
                self.block_equivocation(conflict.sequence, conflict.fingerprints, &proof)?;
                Err(Error::InvalidPage(ApplyError::Equivocation(conflict)))
            }
            Err(error) => Err(Error::InvalidPage(error)),
        }
    }

    pub fn block_fingerprint(&mut self, fingerprint: Id) -> Result<(), Error> {
        self.storage(|journal| journal.record_duplicate(&fingerprint))?;
        self.index.quarantine_fingerprint(fingerprint);
        Ok(())
    }

    /// A proof returned directly by the shared verifier follows the same
    /// persistence path as a conflict with an already installed record.
    pub fn block_equivocation(
        &mut self,
        sequence: u64,
        fingerprints: [Id; 2],
        proof: &[u8],
    ) -> Result<bool, Error> {
        let inserted =
            self.storage(|journal| journal.equivocation(sequence, fingerprints, proof))?;
        #[cfg(feature = "eng2-runtime")]
        if inserted {
            self.conflict_notice = Some((sequence, Sha256::digest(proof).into()));
        }
        self.index.quarantine_suffix(sequence);
        for fingerprint in fingerprints {
            self.index.quarantine_fingerprint(fingerprint);
        }
        Ok(inserted)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn take_conflict_notice(&mut self) -> Option<(u64, Id)> {
        self.conflict_notice.take()
    }

    /// Return original signed bytes from a published range or the durable
    /// evidence journal. An unavailable range can be retried on another peer.
    pub fn read_pull(&self, request: Pull) -> Result<Vec<u8>, Status> {
        if !self.healthy {
            return Err(Status::Unavailable);
        }
        match request {
            Pull::Page { head, after, limit } if self.published.is_some() => self
                .journal
                .page(head, after, limit)
                .map_err(|_| Status::Unavailable)?
                .ok_or(Status::HeadMismatch),
            Pull::Page { .. } => Err(Status::Unavailable),
            Pull::Evidence(id) => self
                .journal
                .evidence_by_id(id)
                .map_err(|_| Status::Unavailable)?
                .ok_or(Status::Unavailable),
        }
    }

    pub fn lookup(&self, fingerprint: &Id) -> Result<Reply<'_>, Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        let sequence = self.index.sequence(fingerprint).unwrap_or(0);
        if self.journal.is_quarantined(sequence, fingerprint)? {
            return Ok(Reply::Quarantined);
        }
        if self.published.is_none() {
            return Ok(Reply::Syncing);
        }
        match self.index.lookup(fingerprint) {
            Some((record, peers)) => Reply::found(record, peers).map_err(|_| Error::Unavailable),
            None => Ok(Reply::Absent),
        }
    }

    fn storage<T>(
        &mut self,
        operation: impl FnOnce(&Journal) -> Result<T, JournalError>,
    ) -> Result<T, Error> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        operation(&self.journal).map_err(|error| {
            self.healthy = false;
            Error::Journal(error)
        })
    }
}

fn through(page: &VerifiedPage) -> Cursor {
    page.records
        .last()
        .map_or(page.after, |record| record.cursor)
}

#[cfg(test)]
mod tests {
    use super::super::{RECORD_BYTES, index::VerifiedRecord};
    use super::*;
    use std::{path::PathBuf, sync::Arc};

    const ORIGIN: Cursor = Cursor {
        sequence: 0,
        record_id: [0; 32],
    };
    const FIRST: Cursor = Cursor {
        sequence: 1,
        record_id: [1; 32],
    };
    const FIRST_PULL: Pull = Pull::Page {
        head: FIRST,
        after: ORIGIN,
        limit: 1,
    };
    const BINDING: Id = [5; 32];
    const FINGERPRINT: Id = [6; 32];

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("replica-{label}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("directory.redb")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_file(self.file()).unwrap();
            std::fs::remove_dir(&self.0).unwrap();
        }
    }

    fn unsigned_fixture(bytes: &[u8]) -> Option<VerifiedPage> {
        if bytes == [4; EMPTY_PAGE_BYTES] {
            return Some(VerifiedPage {
                head: FIRST,
                after: FIRST,
                records: Vec::new(),
                signed_bytes: EMPTY_PAGE_BYTES,
            });
        }
        if bytes.len() != EMPTY_PAGE_BYTES + 4 + RECORD_BYTES || bytes[0] != 7 {
            return None;
        }
        Some(VerifiedPage {
            head: FIRST,
            after: ORIGIN,
            records: vec![VerifiedRecord {
                cursor: FIRST,
                previous_id: ORIGIN.record_id,
                fingerprint: FINGERPRINT,
                signed: Arc::from(vec![7; RECORD_BYTES]),
            }],
            signed_bytes: bytes.len(),
        })
    }

    #[test]
    fn activation_reopens_the_complete_generation_and_keeps_corroboration() {
        let dir = Scratch::new("activate");
        let path = dir.file();
        let mut replica = Replica::open(&path, BINDING, &unsigned_fixture).unwrap();
        assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Syncing));
        replica.begin_cold(FIRST, &[4; EMPTY_PAGE_BYTES]).unwrap();
        let bytes = vec![7; EMPTY_PAGE_BYTES + 4 + RECORD_BYTES];
        for peer in [1, 1, 2] {
            replica
                .apply(
                    FIRST_PULL,
                    unsigned_fixture(&bytes).unwrap(),
                    &bytes,
                    Some([peer; 32]),
                    None,
                    |_| None,
                )
                .unwrap();
        }
        assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Syncing));
        assert_eq!(replica.read_pull(FIRST_PULL), Err(Status::Unavailable));
        assert_eq!(
            replica.publish_cold(),
            Err(Error::Journal(JournalError::InvalidPosition))
        );
        drop(replica);

        assert!(matches!(
            Replica::open(&path, BINDING, &|_| None),
            Err(Error::Journal(JournalError::InvalidPosition))
        ));
        let mut replica = Replica::open(&path, BINDING, &unsigned_fixture).unwrap();
        replica.publish_cold().unwrap();
        assert_eq!(replica.read_pull(FIRST_PULL), Ok(bytes));
        assert_eq!(
            replica.read_pull(Pull::Page {
                head: FIRST,
                after: FIRST,
                limit: 1
            }),
            Ok(vec![4; EMPTY_PAGE_BYTES])
        );
        assert_eq!(
            replica.read_pull(Pull::Page {
                head: FIRST,
                after: Cursor {
                    record_id: [8; 32],
                    ..FIRST
                },
                limit: 1,
            }),
            Err(Status::HeadMismatch)
        );
        assert!(matches!(
            replica.lookup(&FINGERPRINT),
            Ok(Reply::Found {
                distinct_peers: 2,
                ..
            })
        ));
        replica.block_fingerprint(FINGERPRINT).unwrap();
        assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Quarantined));
        drop(replica);

        let replica = Replica::open(&path, BINDING, &unsigned_fixture).unwrap();
        assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Quarantined));
        assert_eq!(replica.lookup(&[8; 32]), Ok(Reply::Absent));
    }

    #[test]
    fn quarantine_blocks_activation_before_and_after_restart() {
        let dir = Scratch::new("blocked-activation");
        let bytes = vec![7; EMPTY_PAGE_BYTES + 4 + RECORD_BYTES];
        for reopen in [false, true] {
            let mut replica = Replica::open(&dir.file(), BINDING, &unsigned_fixture).unwrap();
            if !reopen {
                replica.begin_cold(FIRST, &[4; EMPTY_PAGE_BYTES]).unwrap();
                replica.block_fingerprint(FINGERPRINT).unwrap();
            }
            assert_eq!(
                replica.apply(
                    FIRST_PULL,
                    unsigned_fixture(&bytes).unwrap(),
                    &bytes,
                    None,
                    None,
                    |_| panic!("a duplicate fingerprint does not create evidence"),
                ),
                Err(Error::InvalidPage(ApplyError::Quarantined))
            );
            assert_eq!(replica.cursor(), ORIGIN);
            assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Quarantined));
        }
    }

    #[test]
    fn a_valid_page_cannot_answer_a_different_range() {
        let dir = Scratch::new("wrong-range");
        let mut replica = Replica::open(&dir.file(), BINDING, &unsigned_fixture).unwrap();
        replica.begin_cold(FIRST, &[4; EMPTY_PAGE_BYTES]).unwrap();
        let bytes = vec![7; EMPTY_PAGE_BYTES + 4 + RECORD_BYTES];
        let request = Pull::Page {
            head: FIRST,
            after: FIRST,
            limit: 1,
        };
        assert_eq!(
            replica.apply(
                request,
                unsigned_fixture(&bytes).unwrap(),
                &bytes,
                Some([1; 32]),
                None,
                |_| panic!("a different range is not equivocation"),
            ),
            Err(Error::InvalidPage(ApplyError::WrongCursor))
        );
        assert_eq!(replica.cursor(), ORIGIN);
        assert_eq!(replica.lookup(&FINGERPRINT), Ok(Reply::Syncing));
    }

    #[test]
    fn persistence_failure_disables_queries_until_authenticated_recovery() {
        let dir = Scratch::new("failed-write");
        let path = dir.file();
        let mut replica = Replica::open(&path, BINDING, &unsigned_fixture).unwrap();
        let bytes = vec![7; EMPTY_PAGE_BYTES + 4 + RECORD_BYTES];
        assert!(matches!(
            replica.apply(
                FIRST_PULL,
                unsigned_fixture(&bytes).unwrap(),
                &bytes,
                None,
                None,
                |_| None
            ),
            Err(Error::Journal(JournalError::InvalidPosition))
        ));
        assert_eq!(replica.lookup(&FINGERPRINT), Err(Error::Unavailable));
        drop(replica);
        let replica = Replica::open(&path, BINDING, &unsigned_fixture).unwrap();
        assert_eq!(replica.cursor(), ORIGIN);
    }
}
