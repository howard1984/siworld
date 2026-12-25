//! Shared local header verification records. Network data never writes this table.
use super::{HeaderRules, VerifiedHeaders};
use crate::{
    eng2::{
        bootstrap::{cache, client::AdmittedHeaders},
        header::{HEADER_BYTES, Header},
    },
    identity::NativeIdentity,
    p2p,
    wire::Hash,
};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use siworld_core::pow::{self, Work};
use std::{io::ErrorKind, path::Path, sync::Arc};

const DATA_BYTES: usize = HEADER_BYTES + 64;
const RECORD_BYTES: usize = DATA_BYTES + 32;
// Change the domain when the meaning of locally verified header work changes.
const VALIDATOR_DOMAIN: &str = "siworld eng2 authorized bootstrap headers v2";
const HEADERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("authorized-header-work-v2");
const ADMISSIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("header-admissions-v2");

pub(crate) struct HeaderCache {
    database: Database,
    identity: Arc<NativeIdentity>,
    rules: HeaderRules,
    context: Hash,
    maximum_rows: u64,
    _reservation: p2p::Reservation,
}

impl HeaderCache {
    const DIRECTORY: &str = "signed-bootstrap-authorized-headers-v2";

    pub(crate) fn open_existing(
        directory: &Path,
        identity: Arc<NativeIdentity>,
        rules: HeaderRules,
        rules_commitment: Hash,
        budget: &p2p::Budget,
    ) -> Result<Option<Self>, String> {
        match directory.join(Self::DIRECTORY).symlink_metadata() {
            Ok(_) => Self::open(directory, identity, rules, rules_commitment, budget).map(Some),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err("verified bootstrap header cache path unavailable".into()),
        }
    }

    pub(crate) fn open(
        directory: &Path,
        identity: Arc<NativeIdentity>,
        rules: HeaderRules,
        rules_commitment: Hash,
        budget: &p2p::Budget,
    ) -> Result<Self, String> {
        let directory = directory.join(Self::DIRECTORY);
        let reservation = budget
            .reserve(16 * 1024 * 1024)
            .map_err(|_| "verified bootstrap header cache memory unavailable")?;
        let create = match directory.symlink_metadata() {
            Ok(_) => false,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                cache::create_directory(&directory)?;
                true
            }
            Err(_) => return Err("verified bootstrap header cache path unavailable".into()),
        };
        let database = cache::open_database(&directory, create)?;
        if create {
            let mut tx = database
                .begin_write()
                .map_err(|_| "verified headers begin")?;
            tx.set_durability(Durability::Immediate)
                .map_err(|_| "verified header durability unavailable")?;
            tx.set_quick_repair(true);
            tx.open_table(HEADERS)
                .map_err(|_| "verified headers table")?;
            tx.open_table(ADMISSIONS)
                .map_err(|_| "verified header admissions table")?;
            tx.commit().map_err(|_| "verified headers commit")?;
            crate::store::sync_parent(&directory.join(cache::FILE))?;
            crate::store::sync_parent(&directory)?;
        }
        let mut context = blake3::Hasher::new_derive_key(VALIDATOR_DOMAIN);
        context.update(&rules.network);
        context.update(&rules.genesis);
        context.update(&rules_commitment);
        context.update(&rules.genesis_timestamp.to_le_bytes());
        context.update(&rules.genesis_target);
        context.update(&rules.target_interval.to_le_bytes());
        context.update(&rules.asert_half_life.seconds().to_le_bytes());
        context.update(&rules.pow_iterations.to_le_bytes());
        context.update(&(siworld_core::params::MEDIAN_TIME_PAST_WINDOW as u64).to_le_bytes());
        match rules.pow_algorithm {
            pow::Algorithm::SequentialBlake3 => context.update(b"sequential-blake3"),
            pow::Algorithm::SiworldRandomX => {
                pow::bind_randomx(&mut context);
                &mut context
            }
        };
        let maximum_rows = (rules.max_headers as u64).saturating_mul(4);
        Ok(Self {
            database,
            identity,
            rules,
            context: *context.finalize().as_bytes(),
            maximum_rows,
            _reservation: reservation,
        })
    }

    pub(crate) fn has_headers(&self) -> Result<bool, String> {
        let tx = self
            .database
            .begin_read()
            .map_err(|_| "verified headers read")?;
        let rows = tx
            .open_table(HEADERS)
            .map_err(|_| "verified headers table")?;
        Ok(!rows.is_empty().map_err(|_| "verified headers count")?)
    }

    pub(crate) fn contains(&self, id: Hash) -> Result<bool, String> {
        let tx = self
            .database
            .begin_read()
            .map_err(|_| "verified headers read")?;
        let rows = tx
            .open_table(HEADERS)
            .map_err(|_| "verified headers table")?;
        Ok(rows
            .get(id.as_slice())
            .map_err(|_| "verified header lookup")?
            .is_some())
    }

    pub(crate) fn load(
        &self,
        height: u64,
        mut id: Hash,
        available: impl Fn() -> bool,
    ) -> Result<VerifiedHeaders, String> {
        let count = usize::try_from(height)
            .ok()
            .filter(|count| *count <= self.rules.max_headers)
            .ok_or("verified header count exceeds policy")?;
        let tx = self
            .database
            .begin_read()
            .map_err(|_| "verified headers read")?;
        let rows = tx
            .open_table(HEADERS)
            .map_err(|_| "verified headers table")?;
        let mut headers = Vec::new();
        let mut work = Vec::new();
        headers
            .try_reserve_exact(count)
            .map_err(|_| "verified header memory")?;
        work.try_reserve_exact(count)
            .map_err(|_| "verified header memory")?;
        for expected in (1..=height).rev() {
            if !available() {
                return Err("verified header read deadline expired".into());
            }
            let bytes = rows
                .get(id.as_slice())
                .map_err(|_| "verified header read")?
                .ok_or("verified header ancestry is incomplete")?;
            let bytes = bytes.value();
            if bytes.len() != RECORD_BYTES
                || bytes[DATA_BYTES..]
                    != self.identity.bootstrap_header_cache_tag(
                        &self.context,
                        &id,
                        &bytes[..DATA_BYTES],
                    )
            {
                return Err("verified header local authentication failed".into());
            }
            let header = Header::decode(&bytes[..HEADER_BYTES], &self.rules.network)
                .map_err(|_| "verified header encoding rejected")?;
            if header.height != expected || header.id().ok() != Some(id) {
                return Err("verified header identity differs".into());
            }
            let cumulative = Work::from_big_endian(
                bytes[HEADER_BYTES..DATA_BYTES]
                    .try_into()
                    .expect("fixed work"),
            );
            id = header.parent;
            headers.push(header);
            work.push(cumulative);
        }
        if id != self.rules.genesis {
            return Err("verified header ancestry does not reach pinned genesis".into());
        }
        headers.reverse();
        work.reverse();
        Ok(VerifiedHeaders {
            rules: self.rules.clone(),
            headers,
            work,
        })
    }

    pub(crate) fn remember_admitted(
        &self,
        admission: AdmittedHeaders<'_>,
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        let (verified, manifest) = admission.into_parts();
        let statement = &manifest.certificate.statement;
        if verified.height() != manifest.tip_height
            || verified.id(manifest.tip_height).ok() != Some(manifest.tip_id)
            || verified.cumulative_work() != manifest.cumulative_work
            || verified.id(statement.checkpoint_height).ok() != Some(statement.checkpoint_block)
            || verified.id(statement.authorization_height).ok()
                != Some(statement.authorization_block)
        {
            return Err("verified headers differ from authenticated installed checkpoint".into());
        }
        let certificate = manifest
            .certificate
            .encode()
            .map_err(|_| "admitted certificate encoding")?;
        let mut admission = statement
            .encode()
            .map_err(|_| "admitted statement encoding")?
            .to_vec();
        admission.extend_from_slice(blake3::hash(&certificate).as_bytes());
        admission.extend_from_slice(&manifest.bundle());
        let tag =
            self.identity
                .bootstrap_header_cache_tag(&self.context, &manifest.tip_id, &admission);
        admission.extend_from_slice(&tag);
        self.remember(verified, 0, &admission, available)
    }

    #[cfg(test)]
    pub(crate) fn remember_for_test(
        &self,
        verified: &VerifiedHeaders,
        previous: u64,
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        self.remember(verified, previous, b"test-only admission", available)
    }

    fn remember(
        &self,
        verified: &VerifiedHeaders,
        previous: u64,
        admission: &[u8],
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        let previous = usize::try_from(previous).map_err(|_| "verified prefix height overflow")?;
        if verified.rules != self.rules || previous > verified.headers.len() {
            return Err("verified header rules or prefix differs".into());
        }
        let mut tx = self
            .database
            .begin_write()
            .map_err(|_| "verified headers begin")?;
        tx.set_durability(Durability::Immediate)
            .map_err(|_| "verified header durability unavailable")?;
        tx.set_quick_repair(true);
        {
            let mut rows = tx
                .open_table(HEADERS)
                .map_err(|_| "verified headers table")?;
            for (header, work) in verified.headers[previous..]
                .iter()
                .zip(&verified.work[previous..])
            {
                if !available() {
                    return Err("verified header write deadline expired".into());
                }
                let id = header
                    .id()
                    .map_err(|_| "verified header identity rejected")?;
                let mut bytes = [0u8; RECORD_BYTES];
                bytes[..HEADER_BYTES].copy_from_slice(
                    &header
                        .encode()
                        .map_err(|_| "verified header encoding rejected")?,
                );
                bytes[HEADER_BYTES..DATA_BYTES].copy_from_slice(&work.to_big_endian());
                let tag = self.identity.bootstrap_header_cache_tag(
                    &self.context,
                    &id,
                    &bytes[..DATA_BYTES],
                );
                bytes[DATA_BYTES..].copy_from_slice(&tag);
                let old = rows
                    .get(id.as_slice())
                    .map_err(|_| "verified header read")?;
                if old.as_ref().is_some_and(|old| old.value() == bytes) {
                    continue;
                }
                if old.is_none()
                    && rows.len().map_err(|_| "verified headers count")? >= self.maximum_rows
                {
                    return Err("verified header cache is full".into());
                }
                drop(old);
                rows.insert(id.as_slice(), bytes.as_slice())
                    .map_err(|_| "verified header write")?;
            }
        }
        if !available() {
            return Err("verified header write deadline expired".into());
        }
        let tip = verified
            .id(verified.height())
            .map_err(|_| "verified header tip unavailable")?;
        tx.open_table(ADMISSIONS)
            .map_err(|_| "verified header admissions table")?
            .insert(tip.as_slice(), admission)
            .map_err(|_| "verified header admission write")?;
        tx.commit().map_err(|_| "verified header commit".into())
    }
}
