//! Durable signed pages and quarantine markers in their own database.
//!
//! The resident is the only writer. It verifies signed bytes before writing
//! them and revalidates complete pages during recovery.

use std::path::Path;

use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, Table,
    TableDefinition, WriteTransaction,
};

use sha2::{Digest, Sha256};

use super::{CAPACITY, Cursor, EMPTY_PAGE_BYTES, EVIDENCE_BYTES, Id, PAGE_RECORDS, RECORD_BYTES};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("directory-v3-meta");
const PAGES: TableDefinition<u64, &[u8]> = TableDefinition::new("directory-v3-pages");
const RANGES: TableDefinition<u64, &[u8]> = TableDefinition::new("directory-v3-ranges");
const HEADS: TableDefinition<u64, &[u8]> = TableDefinition::new("directory-v3-signed-heads");
const SOURCES: TableDefinition<u64, &[u8]> = TableDefinition::new("directory-v3-sources");
const EVIDENCE: TableDefinition<u64, &[u8]> = TableDefinition::new("directory-v3-equivocation");
const EVIDENCE_IDS: TableDefinition<&[u8], u64> = TableDefinition::new("directory-v3-evidence-ids");
const BLOCKED: TableDefinition<&[u8], u8> = TableDefinition::new("directory-v3-blocked");
const BINDING: &str = "chain-anchor-binding";
const STORED: &str = "stored-cursor";
const COLD_HEAD: &str = "cold-head";
const BOOTSTRAP: &str = "bootstrap-head";
const PUBLISHED: &str = "published-cursor";
const SUFFIX: &str = "quarantined-suffix";
const ORIGIN: Cursor = Cursor {
    sequence: 0,
    record_id: [0; 32],
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Storage,
    WrongBinding,
    InvalidPosition,
}

pub struct Journal(Database);

impl Journal {
    /// Binding covers network, genesis and the configured directory anchor.
    pub fn open(path: &Path, binding: Id) -> Result<Self, Error> {
        let journal = Self(Database::create(path).map_err(storage)?);
        let transaction = journal.write()?;
        {
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            let existing = metadata
                .get(BINDING)
                .map_err(storage)?
                .map(|v| v.value().to_vec());
            match existing {
                Some(existing) if existing.as_slice() == binding => {}
                Some(_) => return Err(Error::WrongBinding),
                None => {
                    metadata
                        .insert(BINDING, binding.as_slice())
                        .map_err(storage)?;
                }
            }
            transaction.open_table(PAGES).map_err(storage)?;
            transaction.open_table(RANGES).map_err(storage)?;
            transaction.open_table(HEADS).map_err(storage)?;
            transaction.open_table(SOURCES).map_err(storage)?;
            let proofs = transaction.open_table(EVIDENCE).map_err(storage)?;
            let mut ids = transaction.open_table(EVIDENCE_IDS).map_err(storage)?;
            // Existing journals may predate the content-addressed index.
            if ids.is_empty().map_err(storage)? && !proofs.is_empty().map_err(storage)? {
                for row in proofs.iter().map_err(storage)? {
                    let (sequence, proof) = row.map_err(storage)?;
                    let id = evidence_id(proof.value())?;
                    if ids
                        .insert(id.as_slice(), sequence.value())
                        .map_err(storage)?
                        .is_some()
                    {
                        return Err(Error::InvalidPosition);
                    }
                }
            }
            if ids.len().map_err(storage)? != proofs.len().map_err(storage)? {
                return Err(Error::InvalidPosition);
            }
            transaction.open_table(BLOCKED).map_err(storage)?;
        }
        transaction.commit().map_err(storage)?;
        Ok(journal)
    }

    fn write(&self) -> Result<WriteTransaction, Error> {
        let mut transaction = self.0.begin_write().map_err(storage)?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(storage)?;
        Ok(transaction)
    }

    pub fn cursors(&self) -> Result<(Cursor, Option<Cursor>), Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        Ok((
            read_cursor(&metadata, STORED)?.unwrap_or(ORIGIN),
            read_cursor(&metadata, PUBLISHED)?,
        ))
    }

    pub fn cold_head(&self) -> Result<Option<Cursor>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        read_cursor(&metadata, COLD_HEAD)
    }

    /// Pin the verified snapshot before making its first page durable. A
    /// retry may resume the same snapshot, including after a process restart.
    pub fn begin_cold(
        &self,
        head: Cursor,
        signed_head: &[u8; EMPTY_PAGE_BYTES],
    ) -> Result<(), Error> {
        if !head.is_valid() {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.write()?;
        {
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            if read_cursor(&metadata, PUBLISHED)?.is_some()
                || read_cursor(&metadata, COLD_HEAD)?.is_some_and(|current| current != head)
            {
                return Err(Error::InvalidPosition);
            }
            metadata
                .insert(COLD_HEAD, cursor_bytes(head).as_slice())
                .map_err(storage)?;
            write_head(&transaction, head, signed_head)?;
        }
        transaction.commit().map_err(storage)
    }

    /// Add one already verified page and its cursor atomically. Initial rows
    /// remain private until the complete cold generation is activated.
    pub fn append(
        &self,
        head: Cursor,
        after: Cursor,
        through: Cursor,
        page: &[u8],
        source: Option<Id>,
        signed_head: Option<&[u8; EMPTY_PAGE_BYTES]>,
    ) -> Result<(), Error> {
        let count = through
            .sequence
            .checked_sub(after.sequence)
            .ok_or(Error::InvalidPosition)?;
        if !head.is_valid()
            || !after.is_valid()
            || !through.is_valid()
            || through.sequence > head.sequence
            || (through.sequence == head.sequence && through != head)
            || !(1..=u64::from(PAGE_RECORDS)).contains(&count)
            || page.len() != super::EMPTY_PAGE_BYTES + count as usize * (4 + RECORD_BYTES)
        {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.write()?;
        {
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            let stored = read_cursor(&metadata, STORED)?.unwrap_or(ORIGIN);
            let published = read_cursor(&metadata, PUBLISHED)?;
            if stored != after {
                return Err(Error::InvalidPosition);
            }
            match published {
                Some(cursor) if cursor == after => {}
                None if read_cursor(&metadata, COLD_HEAD)? == Some(head) => {}
                _ => return Err(Error::InvalidPosition),
            }
            match (published.is_some() && through == head, signed_head) {
                (true, Some(announcement)) => write_head(&transaction, head, announcement)?,
                (false, None) => {}
                _ => return Err(Error::InvalidPosition),
            }
            let raw = cursor_bytes(through);
            transaction
                .open_table(PAGES)
                .map_err(storage)?
                .insert(through.sequence, page)
                .map_err(storage)?;
            let mut range = [0; 120];
            for (slot, cursor) in range
                .as_chunks_mut::<40>()
                .0
                .iter_mut()
                .zip([head, after, through])
            {
                *slot = cursor_bytes(cursor);
            }
            transaction
                .open_table(RANGES)
                .map_err(storage)?
                .insert(after.sequence, range.as_slice())
                .map_err(storage)?;
            if let Some(peer) = source {
                add_sources(&transaction, after.sequence, through.sequence, peer)?;
            }
            metadata.insert(STORED, raw.as_slice()).map_err(storage)?;
            if published.is_some() {
                metadata
                    .insert(PUBLISHED, raw.as_slice())
                    .map_err(storage)?;
            }
        }
        transaction.commit().map_err(storage)
    }

    /// Record an authenticated observation of records already in this
    /// prefix. The caller must first compare the exact signed record IDs.
    pub fn record_replay(&self, after: Cursor, through: Cursor, source: Id) -> Result<(), Error> {
        let Some(count) = through.sequence.checked_sub(after.sequence) else {
            return Err(Error::InvalidPosition);
        };
        if !after.is_valid()
            || !through.is_valid()
            || !(1..=u64::from(PAGE_RECORDS)).contains(&count)
        {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.write()?;
        {
            let metadata = transaction.open_table(META).map_err(storage)?;
            let stored = read_cursor(&metadata, STORED)?.unwrap_or(ORIGIN);
            if through.sequence > stored.sequence {
                return Err(Error::InvalidPosition);
            }
            add_sources(&transaction, after.sequence, through.sequence, source)?;
        }
        transaction.commit().map_err(storage)
    }

    /// Return authenticated peer identities only to the resident during
    /// recovery. Wallet responses contain the count, never these identities.
    pub fn sources(&self, sequence: u64) -> Result<Vec<Id>, Error> {
        if !(1..=CAPACITY).contains(&sequence) {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.0.begin_read().map_err(storage)?;
        let table = transaction.open_table(SOURCES).map_err(storage)?;
        let Some(entry) = table.get(sequence).map_err(storage)? else {
            return Ok(Vec::new());
        };
        let bytes = entry.value();
        if !valid_sources(bytes) {
            return Err(Error::InvalidPosition);
        }
        Ok(bytes.as_chunks::<32>().0.to_vec())
    }

    /// Activate an initial generation after reopening and authenticating all
    /// original pages through the advertised head.
    pub fn publish_cold(&self, independently_verified: Cursor) -> Result<(), Error> {
        if !independently_verified.is_valid() {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.write()?;
        {
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            let stored = read_cursor(&metadata, STORED)?.unwrap_or(ORIGIN);
            if stored != independently_verified
                || read_cursor(&metadata, COLD_HEAD)? != Some(independently_verified)
                || read_cursor(&metadata, PUBLISHED)?.is_some()
            {
                return Err(Error::InvalidPosition);
            }
            metadata
                .insert(PUBLISHED, cursor_bytes(independently_verified).as_slice())
                .map_err(storage)?;
            metadata
                .insert(BOOTSTRAP, cursor_bytes(independently_verified).as_slice())
                .map_err(storage)?;
            metadata.remove(COLD_HEAD).map_err(storage)?;
        }
        transaction.commit().map_err(storage)
    }

    pub fn signed_cold_head(&self) -> Result<Option<[u8; EMPTY_PAGE_BYTES]>, Error> {
        self.load_head(COLD_HEAD, false)
    }

    /// A new node must be offered a head reachable with the original signed
    /// pages starting at sequence zero, even after subsequent increments.
    pub fn bootstrap_head(&self) -> Result<Option<[u8; EMPTY_PAGE_BYTES]>, Error> {
        self.load_head(BOOTSTRAP, true)
    }

    pub fn latest_head(&self) -> Result<Option<[u8; EMPTY_PAGE_BYTES]>, Error> {
        self.load_head(PUBLISHED, true)
    }

    /// Enumerate retained signed heads in sequence order so a cold replica
    /// can discover intermediate ranges even when newer heads already exist.
    pub fn next_head(
        &self,
        after: Option<u64>,
    ) -> Result<Option<(u64, [u8; EMPTY_PAGE_BYTES])>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let Some(published) = read_cursor(&metadata, PUBLISHED)? else {
            return Ok(None);
        };
        let upper = read_suffix(&metadata)?
            .map_or(published.sequence, |from| published.sequence.min(from - 1));
        let start = after.map_or(0, |position| position.saturating_add(1));
        if start > upper {
            return Ok(None);
        }
        let heads = transaction.open_table(HEADS).map_err(storage)?;
        let Some(row) = heads.range(start..=upper).map_err(storage)?.next() else {
            return Ok(None);
        };
        let (sequence, raw) = row.map_err(storage)?;
        let signed = raw.value().get(32..).ok_or(Error::InvalidPosition)?;
        Ok(Some((
            sequence.value(),
            signed.try_into().map_err(storage)?,
        )))
    }

    fn load_head(
        &self,
        key: &str,
        require_unblocked: bool,
    ) -> Result<Option<[u8; EMPTY_PAGE_BYTES]>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let Some(head) = read_cursor(&metadata, key)? else {
            return Ok(None);
        };
        if require_unblocked && read_suffix(&metadata)?.is_some_and(|from| head.sequence >= from) {
            return Ok(None);
        }
        let heads = transaction.open_table(HEADS).map_err(storage)?;
        let Some(raw) = heads.get(head.sequence).map_err(storage)? else {
            return Ok(None);
        };
        let bytes = raw.value();
        if bytes.get(..32) != Some(head.record_id.as_slice()) {
            return Err(Error::InvalidPosition);
        }
        let signed = bytes.get(32..).ok_or(Error::InvalidPosition)?;
        signed.try_into().map(Some).map_err(storage)
    }

    /// Recovery and cold sync are the only callers that may visit staged rows.
    pub fn visit_pages(
        &self,
        include_staged: bool,
        mut visit: impl FnMut(u64, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let cursor = read_cursor(&metadata, if include_staged { STORED } else { PUBLISHED })?
            .unwrap_or(ORIGIN);
        let pages = transaction.open_table(PAGES).map_err(storage)?;
        for row in pages.range(..=cursor.sequence).map_err(storage)? {
            let (key, value) = row.map_err(storage)?;
            visit(key.value(), value.value())?;
        }
        Ok(())
    }

    /// Relay only an original page signed for this exact head and cursor.
    /// A cached incremental range must never be repackaged as a snapshot.
    pub fn page(&self, head: Cursor, after: Cursor, limit: u16) -> Result<Option<Vec<u8>>, Error> {
        if !head.is_valid()
            || !after.is_valid()
            || after.sequence > head.sequence
            || !(1..=PAGE_RECORDS).contains(&limit)
        {
            return Ok(None);
        }
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let Some(published) = read_cursor(&metadata, PUBLISHED)? else {
            return Ok(None);
        };
        if head.sequence > published.sequence
            || read_suffix(&metadata)?.is_some_and(|from| head.sequence >= from)
        {
            return Ok(None);
        }
        if after.sequence == head.sequence {
            if after != head {
                return Ok(None);
            }
            let heads = transaction.open_table(HEADS).map_err(storage)?;
            let Some(row) = heads.get(head.sequence).map_err(storage)? else {
                return Ok(None);
            };
            let raw = row.value();
            if raw.get(..32) != Some(head.record_id.as_slice()) {
                return Ok(None);
            }
            return raw
                .get(32..)
                .map(|signed| Some(signed.to_vec()))
                .ok_or(Error::InvalidPosition);
        }
        let ranges = transaction.open_table(RANGES).map_err(storage)?;
        let Some(range) = ranges.get(after.sequence).map_err(storage)? else {
            return Ok(None);
        };
        let raw: &[[u8; 40]; 3] = range
            .value()
            .as_chunks::<40>()
            .0
            .try_into()
            .map_err(storage)?;
        if range.value().len() != 120
            || raw[0] != cursor_bytes(head)
            || raw[1] != cursor_bytes(after)
        {
            return Ok(None);
        }
        let through = decode_cursor(raw[2])?;
        if !(1..=u64::from(limit)).contains(&through.sequence.saturating_sub(after.sequence)) {
            return Ok(None);
        }
        let originals = transaction.open_table(PAGES).map_err(storage)?;
        let Some(page) = originals.get(through.sequence).map_err(storage)? else {
            return Err(Error::InvalidPosition);
        };
        Ok(Some(page.value().to_vec()))
    }

    /// Preserve the first independently verified pair at this sequence and
    /// the earliest affected suffix in a single transaction.
    pub fn equivocation(
        &self,
        sequence: u64,
        fingerprints: [Id; 2],
        signed_pair: &[u8],
    ) -> Result<bool, Error> {
        if !(1..=CAPACITY).contains(&sequence) || signed_pair.len() != EVIDENCE_BYTES {
            return Err(Error::InvalidPosition);
        }
        let transaction = self.write()?;
        let inserted = {
            let mut proof = transaction.open_table(EVIDENCE).map_err(storage)?;
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            let mut blocked = transaction.open_table(BLOCKED).map_err(storage)?;
            for fingerprint in fingerprints {
                block_fingerprint(&mut blocked, &mut metadata, &fingerprint)?;
            }
            let inserted = proof.get(sequence).map_err(storage)?.is_none();
            if inserted {
                let id = evidence_id(signed_pair)?;
                let mut ids = transaction.open_table(EVIDENCE_IDS).map_err(storage)?;
                if ids
                    .insert(id.as_slice(), sequence)
                    .map_err(storage)?
                    .is_some()
                {
                    return Err(Error::InvalidPosition);
                }
                proof.insert(sequence, signed_pair).map_err(storage)?;
                block_suffix(&mut metadata, sequence)?;
            }
            inserted
        };
        transaction.commit().map_err(storage)?;
        Ok(inserted)
    }

    pub fn evidence(&self, sequence: u64) -> Result<Option<Vec<u8>>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let proof = transaction.open_table(EVIDENCE).map_err(storage)?;
        Ok(proof
            .get(sequence)
            .map_err(storage)?
            .map(|bytes| bytes.value().to_vec()))
    }

    /// Return one original signed proof matching the announced wire digest.
    pub fn evidence_by_id(&self, id: Id) -> Result<Option<Vec<u8>>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let ids = transaction.open_table(EVIDENCE_IDS).map_err(storage)?;
        let Some(sequence) = ids.get(id.as_slice()).map_err(storage)? else {
            return Ok(None);
        };
        let proofs = transaction.open_table(EVIDENCE).map_err(storage)?;
        let proof = proofs
            .get(sequence.value())
            .map_err(storage)?
            .ok_or(Error::InvalidPosition)?;
        if evidence_id(proof.value())? != id {
            return Err(Error::InvalidPosition);
        }
        Ok(Some(proof.value().to_vec()))
    }

    /// Walk the bounded evidence set without allocating a list of notices.
    pub fn next_evidence(&self, after: u64) -> Result<Option<(u64, Id)>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let proofs = transaction.open_table(EVIDENCE).map_err(storage)?;
        let Some(start) = after.checked_add(1) else {
            return Ok(None);
        };
        let Some(row) = proofs.range(start..).map_err(storage)?.next() else {
            return Ok(None);
        };
        let (sequence, proof) = row.map_err(storage)?;
        Ok(Some((sequence.value(), evidence_id(proof.value())?)))
    }

    pub fn record_duplicate(&self, fingerprint: &Id) -> Result<(), Error> {
        let transaction = self.write()?;
        {
            let mut blocked = transaction.open_table(BLOCKED).map_err(storage)?;
            let mut metadata = transaction.open_table(META).map_err(storage)?;
            block_fingerprint(&mut blocked, &mut metadata, fingerprint)?;
        }
        transaction.commit().map_err(storage)
    }

    pub(super) fn visit_quarantine(&self, mut visit: impl FnMut(Id)) -> Result<Option<u64>, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let blocked = transaction.open_table(BLOCKED).map_err(storage)?;
        for row in blocked.iter().map_err(storage)? {
            let (fingerprint, _) = row.map_err(storage)?;
            visit(fingerprint.value().try_into().map_err(storage)?);
        }
        read_suffix(&metadata)
    }

    pub fn is_quarantined(&self, sequence: u64, fingerprint: &Id) -> Result<bool, Error> {
        let transaction = self.0.begin_read().map_err(storage)?;
        let metadata = transaction.open_table(META).map_err(storage)?;
        let blocked = transaction.open_table(BLOCKED).map_err(storage)?;
        Ok(read_suffix(&metadata)?.is_some_and(|from| sequence >= from)
            || blocked
                .get(fingerprint.as_slice())
                .map_err(storage)?
                .is_some())
    }
}

fn evidence_id(bytes: &[u8]) -> Result<Id, Error> {
    if bytes.len() != EVIDENCE_BYTES {
        return Err(Error::InvalidPosition);
    }
    Ok(Sha256::digest(bytes).into())
}

fn write_head(
    transaction: &WriteTransaction,
    head: Cursor,
    signed_head: &[u8; EMPTY_PAGE_BYTES],
) -> Result<(), Error> {
    let mut heads = transaction.open_table(HEADS).map_err(storage)?;
    let mut bytes = [0; 32 + EMPTY_PAGE_BYTES];
    bytes[..32].copy_from_slice(&head.record_id);
    bytes[32..].copy_from_slice(signed_head);
    if let Some(existing) = heads.get(head.sequence).map_err(storage)? {
        return if existing.value() == bytes {
            Ok(())
        } else {
            Err(Error::InvalidPosition)
        };
    }
    heads
        .insert(head.sequence, bytes.as_slice())
        .map_err(storage)?;
    Ok(())
}

fn valid_sources(bytes: &[u8]) -> bool {
    bytes.len() <= 32 * super::index::MAX_CORROBORATING_PEERS && bytes.len().is_multiple_of(32)
}

fn add_sources(
    transaction: &WriteTransaction,
    after: u64,
    through: u64,
    source: Id,
) -> Result<(), Error> {
    let mut table = transaction.open_table(SOURCES).map_err(storage)?;
    for sequence in (after + 1)..=through {
        let existing = table.get(sequence).map_err(storage)?;
        let bytes = existing.as_ref().map_or(&[][..], |value| value.value());
        if !valid_sources(bytes) {
            return Err(Error::InvalidPosition);
        }
        if bytes.len() == 32 * super::index::MAX_CORROBORATING_PEERS
            || bytes.as_chunks::<32>().0.contains(&source)
        {
            continue;
        }
        let mut updated = bytes.to_vec();
        updated.extend_from_slice(&source);
        drop(existing);
        table
            .insert(sequence, updated.as_slice())
            .map_err(storage)?;
    }
    Ok(())
}

fn block_suffix(
    metadata: &mut Table<'_, &'static str, &'static [u8]>,
    sequence: u64,
) -> Result<(), Error> {
    let freeze = read_suffix(metadata)?.map_or(sequence, |old| old.min(sequence));
    metadata
        .insert(SUFFIX, freeze.to_le_bytes().as_slice())
        .map_err(storage)?;
    Ok(())
}

fn block_fingerprint(
    blocked: &mut Table<'_, &'static [u8], u8>,
    metadata: &mut Table<'_, &'static str, &'static [u8]>,
    fingerprint: &Id,
) -> Result<(), Error> {
    if blocked
        .get(fingerprint.as_slice())
        .map_err(storage)?
        .is_some()
    {
        return Ok(());
    }
    if blocked.len().map_err(storage)? >= CAPACITY {
        return block_suffix(metadata, 1);
    }
    blocked.insert(fingerprint.as_slice(), 1).map_err(storage)?;
    Ok(())
}

fn cursor_bytes(cursor: Cursor) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..8].copy_from_slice(&cursor.sequence.to_le_bytes());
    bytes[8..].copy_from_slice(&cursor.record_id);
    bytes
}

fn read_cursor(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<Cursor>, Error> {
    let Some(bytes) = table.get(key).map_err(storage)? else {
        return Ok(None);
    };
    decode_cursor(bytes.value().try_into().map_err(storage)?).map(Some)
}

fn decode_cursor(bytes: [u8; 40]) -> Result<Cursor, Error> {
    let cursor = Cursor {
        sequence: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        record_id: bytes[8..].try_into().unwrap(),
    };
    cursor
        .is_valid()
        .then_some(cursor)
        .ok_or(Error::InvalidPosition)
}

fn read_suffix(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<u64>, Error> {
    let Some(bytes) = table.get(SUFFIX).map_err(storage)? else {
        return Ok(None);
    };
    let sequence = u64::from_le_bytes(bytes.value().try_into().map_err(storage)?);
    (1..=CAPACITY)
        .contains(&sequence)
        .then_some(Some(sequence))
        .ok_or(Error::InvalidPosition)
}

fn storage(_: impl std::fmt::Debug) -> Error {
    Error::Storage
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("directory-{label}-{}", std::process::id()));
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

    fn cursor(sequence: u64, id: u8) -> Cursor {
        Cursor {
            sequence,
            record_id: [id; 32],
        }
    }

    fn visit(journal: &Journal, staged: bool) -> Vec<(u64, u8)> {
        let mut seen = Vec::new();
        journal
            .visit_pages(staged, |key, bytes| {
                seen.push((key, bytes[0]));
                Ok(())
            })
            .unwrap();
        seen
    }

    // Opaque bytes here test storage and restart, not signature verification.
    #[test]
    fn cold_pages_remain_private_until_the_reopened_generation_is_published() {
        let scratch = Scratch::new("publication");
        let path = scratch.file();
        let journal = Journal::open(&path, [4; 32]).unwrap();
        let first = cursor(1, 5);
        let second = cursor(2, 6);
        let page_len = super::super::EMPTY_PAGE_BYTES + 4 + RECORD_BYTES;
        assert_eq!(
            journal.append(
                second,
                ORIGIN,
                first,
                &vec![1; page_len],
                Some([9; 32]),
                None
            ),
            Err(Error::InvalidPosition)
        );
        let signed_second = [22; EMPTY_PAGE_BYTES];
        let signed_next = [23; EMPTY_PAGE_BYTES];
        journal.begin_cold(second, &signed_second).unwrap();
        journal
            .append(
                second,
                ORIGIN,
                first,
                &vec![1; page_len],
                Some([9; 32]),
                None,
            )
            .unwrap();
        assert_eq!(journal.cursors(), Ok((first, None)));
        assert!(visit(&journal, false).is_empty());
        assert_eq!(journal.page(second, ORIGIN, 128), Ok(None));
        drop(journal);

        let journal = Journal::open(&path, [4; 32]).unwrap();
        assert_eq!(visit(&journal, true), vec![(1, 1)]);
        assert_eq!(journal.cold_head(), Ok(Some(second)));
        assert_eq!(journal.signed_cold_head(), Ok(Some(signed_second)));
        assert_eq!(journal.bootstrap_head(), Ok(None));
        assert_eq!(
            journal.begin_cold(first, &signed_next),
            Err(Error::InvalidPosition)
        );
        assert_eq!(journal.publish_cold(first), Err(Error::InvalidPosition));
        assert_eq!(journal.publish_cold(second), Err(Error::InvalidPosition));
        let next = cursor(3, 7);
        assert_eq!(
            journal.append(next, first, second, &vec![2; page_len], Some([9; 32]), None),
            Err(Error::InvalidPosition)
        );
        journal
            .append(
                second,
                first,
                second,
                &vec![2; page_len],
                Some([9; 32]),
                None,
            )
            .unwrap();
        journal.publish_cold(second).unwrap();
        assert_eq!(journal.cold_head(), Ok(None));
        assert_eq!(journal.bootstrap_head(), Ok(Some(signed_second)));
        assert_eq!(journal.latest_head(), Ok(Some(signed_second)));
        assert_eq!(visit(&journal, false), vec![(1, 1), (2, 2)]);
        assert_eq!(
            journal.append(next, first, next, &vec![3; page_len], Some([9; 32]), None),
            Err(Error::InvalidPosition)
        );
        assert_eq!(
            journal.append(next, second, next, &vec![3; page_len], Some([9; 32]), None),
            Err(Error::InvalidPosition)
        );
        assert_eq!(journal.cursors(), Ok((second, Some(second))));
        journal
            .append(
                next,
                second,
                next,
                &vec![3; page_len],
                Some([9; 32]),
                Some(&signed_next),
            )
            .unwrap();
        assert_eq!(journal.cursors(), Ok((next, Some(next))));
        assert_eq!(journal.latest_head(), Ok(Some(signed_next)));
        assert_eq!(journal.bootstrap_head(), Ok(Some(signed_second)));
        assert_eq!(journal.next_head(None), Ok(Some((2, signed_second))));
        assert_eq!(journal.next_head(Some(2)), Ok(Some((3, signed_next))));
        assert_eq!(journal.next_head(Some(3)), Ok(None));
        assert_eq!(visit(&journal, false), vec![(1, 1), (2, 2), (3, 3)]);
        assert_eq!(
            journal.page(second, ORIGIN, 128),
            Ok(Some(vec![1; page_len]))
        );
        assert_eq!(
            journal.page(second, first, 128),
            Ok(Some(vec![2; page_len]))
        );
        assert_eq!(journal.page(next, second, 128), Ok(Some(vec![3; page_len])));
        assert_eq!(journal.page(next, ORIGIN, 128), Ok(None));
        assert_eq!(journal.page(second, cursor(1, 8), 128), Ok(None));
        journal.record_replay(ORIGIN, second, [9; 32]).unwrap();
        journal.record_replay(ORIGIN, second, [10; 32]).unwrap();
        assert_eq!(
            journal.record_replay(next, cursor(4, 8), [11; 32]),
            Err(Error::InvalidPosition)
        );
        drop(journal);
        let journal = Journal::open(&path, [4; 32]).unwrap();
        assert_eq!(journal.sources(1).unwrap(), [[9; 32], [10; 32]]);
        assert_eq!(journal.sources(2).unwrap(), [[9; 32], [10; 32]]);
        assert_eq!(journal.sources(3).unwrap(), [[9; 32]]);
        assert!(journal.sources(4).unwrap().is_empty());
        assert_eq!(journal.next_head(None), Ok(Some((2, signed_second))));
        assert_eq!(journal.next_head(Some(2)), Ok(Some((3, signed_next))));
        drop(journal);
        assert!(matches!(
            Journal::open(&path, [7; 32]),
            Err(Error::WrongBinding)
        ));
    }

    #[test]
    fn older_evidence_reopens_with_a_content_addressed_index() {
        let scratch = Scratch::new("evidence-index");
        let path = scratch.file();
        let journal = Journal::open(&path, [4; 32]).unwrap();
        let signed_pair = vec![9; EVIDENCE_BYTES];
        let transaction = journal.write().unwrap();
        transaction
            .open_table(EVIDENCE)
            .unwrap()
            .insert(1, signed_pair.as_slice())
            .unwrap();
        transaction.commit().unwrap();
        drop(journal);

        let journal = Journal::open(&path, [4; 32]).unwrap();
        let id = evidence_id(&signed_pair).unwrap();
        assert_eq!(journal.next_evidence(0), Ok(Some((1, id))));
        assert_eq!(journal.evidence_by_id(id), Ok(Some(signed_pair)));
    }

    #[test]
    fn signed_pair_and_lookup_barriers_survive_reopen() {
        let scratch = Scratch::new("equivocation");
        let path = scratch.file();
        let journal = Journal::open(&path, [4; 32]).unwrap();
        let evidence = vec![7; EVIDENCE_BYTES];
        assert_eq!(
            journal.equivocation(3, [[6; 32], [7; 32]], &evidence),
            Ok(true)
        );
        assert_eq!(
            journal.equivocation(3, [[7; 32], [8; 32]], &vec![8; EVIDENCE_BYTES]),
            Ok(false)
        );
        assert_eq!(
            journal.equivocation(2, [[6; 32], [7; 32]], &evidence[..10]),
            Err(Error::InvalidPosition)
        );
        journal.record_duplicate(&[5; 32]).unwrap();
        drop(journal);

        let journal = Journal::open(&path, [4; 32]).unwrap();
        let id = evidence_id(&evidence).unwrap();
        let omitted = evidence_id(&vec![8; EVIDENCE_BYTES]).unwrap();
        assert_eq!(journal.evidence(3), Ok(Some(evidence.clone())));
        assert_eq!(journal.next_evidence(0), Ok(Some((3, id))));
        assert_eq!(journal.next_evidence(3), Ok(None));
        assert_eq!(journal.evidence_by_id(id), Ok(Some(evidence)));
        assert_eq!(journal.evidence_by_id(omitted), Ok(None));
        assert_eq!(journal.is_quarantined(2, &[0; 32]), Ok(false));
        for fingerprint in 5..=8 {
            assert_eq!(journal.is_quarantined(2, &[fingerprint; 32]), Ok(true));
        }
        assert_eq!(journal.is_quarantined(3, &[0; 32]), Ok(true));
    }
}
