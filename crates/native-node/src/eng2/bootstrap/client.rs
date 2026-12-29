//! Explicit signed-bootstrap acquisition. Quarantine and verified header work
//! never become accepted state; only native verification and durable install do.
#[cfg(feature = "eng2-runtime")]
use super::cache::{RetainedPrefix, ReverseCursor};
use super::{HEADER_BATCH_SIZE, MAX_CHUNK_BYTES, Manifest, Object, cache::Quarantine};
#[cfg(feature = "eng2-runtime")]
use crate::eng2::selection::header_cache::HeaderCache;
#[cfg(feature = "eng2-runtime")]
use crate::eng2::wallet_history::codec;
use crate::{
    eng2::{
        admission::AdmissionPlan,
        body,
        genesis::{FeeMode, Genesis},
        import::{self, Installation},
        network::{BootstrapPull, Error},
        selection::{HeaderRules, VerifiedHeaders},
        store::Store,
        transport::ChunkRequest,
    },
    wire::Hash,
};
use siworld_core::pow::Work;
use std::{
    io::{Read, Write},
    path::Path,
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Headers { next: u64, total: u64 },
    Snapshot { received: u64, total: u64 },
    Receipts { next: u64, total: u64 },
    NativeTail { next: u64, total: u64 },
    Downloaded,
}

/// A supplied candidate is immutable for the lifetime of this acquisition.
/// Reconnects must use the exact manifest required by Quarantine::reopen.
pub struct Candidate {
    cache: Quarantine,
    next_header: u64,
    import_policy: import::Policy,
    body_policy: body::Policy,
    binding: crate::p2p::Binding,
    #[cfg(feature = "eng2-runtime")]
    reverse: Option<ReverseCursor>,
    #[cfg(feature = "eng2-runtime")]
    verified_prefix: Option<(VerifiedHeaders, crate::p2p::Reservation)>,
    #[cfg(feature = "eng2-runtime")]
    skip_cached_prefix: bool,
    #[cfg(feature = "eng2-runtime")]
    retained_prefixes: Vec<RetainedPrefix>,
}

impl Candidate {
    pub fn new(
        cache: Quarantine,
        genesis: &Genesis,
        import_policy: import::Policy,
        body_policy: body::Policy,
    ) -> Result<Self, String> {
        Self::new_bounded(cache, genesis, import_policy, body_policy, || true)
    }

    pub(crate) fn new_bounded(
        cache: Quarantine,
        genesis: &Genesis,
        import_policy: import::Policy,
        body_policy: body::Policy,
        available: impl Fn() -> bool,
    ) -> Result<Self, String> {
        if genesis.fee_mode() != FeeMode::LegacyMiner
            || import_policy.max_headers == 0
            || import_policy.max_verification_bytes == 0
            || body_policy.profile != crate::proofs::protocol_profile_fingerprint()
            || body_policy.max_body_bytes == 0
            || body_policy.max_settlement_proof_bytes == 0
        {
            return Err("signed bootstrap client policy or genesis mode rejected".into());
        }
        let manifest = Manifest::decode(&cache.manifest().encode()?, genesis, import_policy.state)?;
        if manifest.tip_height > import_policy.max_headers as u64 {
            return Err("bootstrap candidate exceeds complete header limit".into());
        }
        let next_header = cache.next_header(available)?;
        Ok(Self {
            cache,
            next_header,
            import_policy,
            body_policy,
            binding: genesis.peer_binding(),
            #[cfg(feature = "eng2-runtime")]
            reverse: None,
            #[cfg(feature = "eng2-runtime")]
            verified_prefix: None,
            #[cfg(feature = "eng2-runtime")]
            skip_cached_prefix: false,
            #[cfg(feature = "eng2-runtime")]
            retained_prefixes: Vec::new(),
        })
    }
    pub fn manifest(&self) -> &Manifest {
        self.cache.manifest()
    }
    pub fn progress(&self) -> Progress {
        #[cfg(feature = "eng2-runtime")]
        if let Some(cursor) = self.reverse {
            let total = self.manifest().tip_height;
            let next = if self.verified_prefix.is_some() || self.retained_parent(cursor).is_some() {
                total + 1
            } else {
                total - cursor.height + 1
            };
            return Progress::Headers { next, total };
        }
        Progress::Headers {
            next: self.next_header,
            total: self.manifest().tip_height,
        }
    }
    /// Acquire and commit one header using the existing round protocol.
    pub fn pull_header<S: Read + Write>(
        &mut self,
        pull: &mut BootstrapPull<'_, S>,
    ) -> Result<(), Error> {
        self.pull_headers(pull, 1)
    }

    /// Fetch consecutive heights using ordinary, sequential header requests.
    /// Publish the durable cursor only after the whole batch commits.
    pub(crate) fn pull_headers<S: Read + Write>(
        &mut self,
        pull: &mut BootstrapPull<'_, S>,
        batch_size: usize,
    ) -> Result<(), Error> {
        if self.next_header > self.manifest().tip_height {
            return Ok(());
        }
        let count = batch_size
            .min(HEADER_BATCH_SIZE)
            .min(pull.remaining_requests())
            .min((self.manifest().tip_height - self.next_header + 1) as usize);
        if count == 0 {
            return Err(Error::RequestLimit);
        }
        let mut headers = Vec::with_capacity(count);
        let end = self.next_header + count as u64;
        let result = (self.next_header..end).try_for_each(|height| {
            let header = pull.header(height)?.ok_or(Error::Unavailable)?;
            if header.height != height {
                return Err(Error::Protocol);
            }
            headers.push(header);
            Ok(())
        });
        if !headers.is_empty() {
            self.cache.put_headers(&headers).map_err(Error::Owner)?;
            self.next_header += headers.len() as u64;
        }
        result
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn reuse_prepared_tip(&mut self, prepared: &Prepared) -> Result<bool, String> {
        let headers = prepared.plan.headers();
        let tip = ReverseCursor {
            height: self.manifest().tip_height,
            id: self.manifest().tip_id,
        };
        if headers.height() != tip.height || headers.id(tip.height).ok() != Some(tip.id) {
            return Ok(false);
        }
        let reservation = self.cache.reserve_history()?;
        self.reverse = Some(tip);
        self.verified_prefix = Some((headers.clone(), reservation));
        Ok(true)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn retain_header_prefixes(
        &mut self,
        others: &[std::path::PathBuf],
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        if self.next_header > 1 {
            let prefix = self.cache.forward_prefix(&available)?;
            if !prefix.headers.is_empty() {
                self.retained_prefixes.push(prefix);
            }
        }
        for path in others {
            if !available() {
                break;
            }
            if let Ok(prefix) = self.cache.other_forward_prefix(path, &available)
                && !prefix.headers.is_empty()
            {
                self.retained_prefixes.push(prefix);
            }
        }
        Ok(())
    }

    #[cfg(feature = "eng2-runtime")]
    fn prepared_parent(cursor: ReverseCursor, local: &[Prepared]) -> Option<&VerifiedHeaders> {
        local
            .iter()
            .map(|candidate| candidate.plan.headers())
            .find(|headers| cursor.height != 0 && headers.id(cursor.height).ok() == Some(cursor.id))
    }

    #[cfg(feature = "eng2-runtime")]
    fn retained_parent(&self, cursor: ReverseCursor) -> Option<usize> {
        self.retained_prefixes
            .iter()
            .position(|prefix| prefix.contains(cursor))
    }

    /// Cold candidates without retained work use the existing forward path.
    /// Resumed candidates bind retained bytes to the requested tip by ancestry.
    /// A complete locally verified tip takes priority.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn begin_header_reuse(
        &mut self,
        cache: Option<&HeaderCache>,
        local: &[Prepared],
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        let tip = ReverseCursor {
            height: self.manifest().tip_height,
            id: self.manifest().tip_id,
        };
        if let Some(shared) = cache.filter(|shared| shared.contains(tip.id).unwrap_or(false)) {
            self.reverse = Some(tip);
            self.find_verified_prefix(Some(shared), local, &available)?;
            if self.verified_prefix.is_some() {
                return Ok(());
            }
            self.reverse = None;
        }
        let cursor = self.cache.reverse_cursor(&available)?;
        if cursor != tip
            || !local.is_empty()
            || self.next_header > 1
            || !self.retained_prefixes.is_empty()
            || (!self.skip_cached_prefix
                && cache.is_some_and(|shared| shared.has_headers().unwrap_or(false)))
        {
            self.reverse = Some(cursor);
        }
        Ok(())
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn reverse_request_height(&self) -> Option<u64> {
        self.reverse.map(|cursor| cursor.height)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn find_verified_prefix(
        &mut self,
        cache: Option<&HeaderCache>,
        local: &[Prepared],
        available: impl Fn() -> bool,
    ) -> Result<(), String> {
        let Some(cursor) = self.reverse else {
            return Ok(());
        };
        if cursor.height == 0 {
            if cursor.id != self.manifest().genesis {
                return Err("bootstrap reverse headers do not reach pinned genesis".into());
            }
            return Ok(());
        }
        if self.verified_prefix.is_some() {
            return Ok(());
        }
        if let Some(headers) = Self::prepared_parent(cursor, local) {
            let reservation = self.cache.reserve_history()?;
            let prefix = headers
                .prefix(cursor.height)
                .map_err(|_| "bootstrap candidate prefix rejected")?;
            self.verified_prefix = Some((prefix, reservation));
            return Ok(());
        }
        if self.skip_cached_prefix {
            return Ok(());
        }
        if let Some(cache) = cache {
            match cache.contains(cursor.id) {
                Ok(false) => {}
                Ok(true) => {
                    let reservation = self.cache.reserve_history()?;
                    match cache.load(cursor.height, cursor.id, available) {
                        Ok(prefix) => self.verified_prefix = Some((prefix, reservation)),
                        Err(_) => self.skip_cached_prefix = true,
                    }
                }
                Err(_) => self.skip_cached_prefix = true,
            }
        }
        Ok(())
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn pull_reverse_headers<S: Read + Write>(
        &mut self,
        pull: &mut BootstrapPull<'_, S>,
        cache: Option<&HeaderCache>,
        local: &[Prepared],
    ) -> Result<(), Error> {
        let start = self.reverse.ok_or(Error::Protocol)?;
        let count = HEADER_BATCH_SIZE.min(pull.remaining_requests());
        if start.height > 0 && count == 0 {
            return Err(Error::RequestLimit);
        }
        let mut next = start;
        let mut headers = Vec::with_capacity(count);
        let mut stopped = None;
        // A capability probe may consume one request before exact ancestors.
        while next.height > 0 && headers.len() < count && pull.remaining_requests() > 0 {
            if self.retained_parent(next).is_some()
                || Self::prepared_parent(next, local).is_some()
                || (!self.skip_cached_prefix
                    && cache.is_some_and(|cache| cache.contains(next.id).unwrap_or(false)))
            {
                break;
            }
            let header = match pull.bootstrap_header_for_id(next.height, next.id) {
                Ok(Some(header)) => header,
                Ok(None) => {
                    stopped = Some(Error::Unavailable);
                    break;
                }
                Err(error) => {
                    stopped = Some(error);
                    break;
                }
            };
            next.step(&header).map_err(Error::Owner)?;
            headers.push(header);
        }
        if !headers.is_empty() {
            self.reverse = Some(
                self.cache
                    .put_reverse_headers(start, &headers)
                    .map_err(Error::Owner)?,
            );
        }
        stopped.map_or(Ok(()), Err)
    }

    /// Validate the complete acquired PoW history, including every difficulty
    /// transition. This still grants no snapshot, certificate or state authority.
    pub fn prepare(self, genesis: &Genesis, floor: Work) -> Result<Prepared, String> {
        self.prepare_bounded(genesis, floor, || true)
    }

    pub(crate) fn prepare_bounded(
        self,
        genesis: &Genesis,
        floor: Work,
        available: impl Fn() -> bool,
    ) -> Result<Prepared, String> {
        if !available() {
            return Err("bootstrap header verification deadline expired".into());
        }
        if self.next_header <= self.manifest().tip_height {
            return Err("bootstrap complete header acquisition is unfinished".into());
        }
        let history = self.cache.headers_bounded(&available)?;
        let headers = VerifiedHeaders::verify_bounded(
            header_rules(genesis, self.import_policy.max_headers),
            history.headers,
            available,
        )
        .map_err(|error| format!("bootstrap complete header history rejected: {error:?}"))?;
        self.finish_prepare(headers, history.reservation, floor)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn prepare_reusing(
        mut self,
        genesis: &Genesis,
        floor: Work,
        available: impl Fn() -> bool,
    ) -> Result<Prepared, String> {
        let (prepared, reused) = if let Some(cursor) = self.reverse {
            let (headers, reservation, reused) =
                if let Some((prefix, reservation)) = self.verified_prefix.take() {
                    let headers = if cursor.height == self.manifest().tip_height {
                        prefix
                    } else {
                        let suffix = self.cache.reverse_suffix(cursor, &available)?;
                        prefix
                            .verify_extension_bounded(&suffix, &available)
                            .map_err(|error| {
                                format!("bootstrap header extension rejected: {error:?}")
                            })?
                    };
                    (headers, reservation, cursor.height)
                } else {
                    let reservation = self.cache.reserve_history()?;
                    let suffix = self.cache.reverse_suffix(cursor, &available)?;
                    let mut history = if let Some(index) = self.retained_parent(cursor) {
                        let mut raw = self.retained_prefixes.swap_remove(index).headers;
                        raw.truncate(cursor.height as usize);
                        raw
                    } else if cursor.height == 0 && cursor.id == genesis.id() {
                        Vec::new()
                    } else {
                        return Err("bootstrap reverse history has no matching parent".into());
                    };
                    history.extend(suffix);
                    let headers = VerifiedHeaders::verify_bounded(
                        header_rules(genesis, self.import_policy.max_headers),
                        history,
                        &available,
                    )
                    .map_err(|error| {
                        format!("bootstrap complete reverse history rejected: {error:?}")
                    })?;
                    (headers, reservation, 0)
                };
            (self.finish_prepare(headers, reservation, floor)?, reused)
        } else {
            (self.prepare_bounded(genesis, floor, &available)?, 0)
        };
        let headers = prepared.plan.headers();
        eprintln!(
            "Signed bootstrap head {}: {} cached headers, {} newly verified headers",
            headers.height(),
            reused,
            headers.height() - reused,
        );
        Ok(prepared)
    }

    fn finish_prepare(
        mut self,
        headers: VerifiedHeaders,
        reservation: crate::p2p::Reservation,
        floor: Work,
    ) -> Result<Prepared, String> {
        let manifest = self.manifest();
        if headers.height() != manifest.tip_height
            || headers
                .id(headers.height())
                .map_err(|_| "bootstrap header tip unavailable")?
                != manifest.tip_id
            || headers.cumulative_work() != manifest.cumulative_work
        {
            return Err("bootstrap advertised work or tip differs from verified headers".into());
        }
        let plan = AdmissionPlan::select_signed(&[&headers], floor)
            .map_err(|error| format!("bootstrap header selection rejected: {error:?}"))?;
        let plan = plan
            .at_checkpoint(
                manifest.checkpoint_height(),
                manifest.checkpoint_height() + 1,
                manifest.tip_height,
            )
            .map_err(|error| format!("bootstrap checkpoint plan rejected: {error:?}"))?;
        self.cache.bind_verified_headers(&headers)?;
        Ok(Prepared {
            candidate: self,
            plan,
            _header_reservation: reservation,
        })
    }
}

pub(crate) fn header_rules(genesis: &Genesis, max_headers: usize) -> HeaderRules {
    let config = genesis.config();
    HeaderRules {
        network: config.network,
        genesis: genesis.id(),
        genesis_timestamp: config.genesis_timestamp,
        genesis_target: config.genesis_target,
        target_interval: config.target_interval,
        asert_half_life: config.asert_half_life(),
        pow_iterations: config.pow_iterations,
        pow_algorithm: config.pow_algorithm(),
        max_headers,
    }
}

pub struct Prepared {
    candidate: Candidate,
    plan: AdmissionPlan,
    // Keep the acquisition charge while the plan owns headers.
    _header_reservation: crate::p2p::Reservation,
}

#[cfg(feature = "eng2-runtime")]
impl Prepared {
    pub(crate) fn headers(&self) -> &VerifiedHeaders {
        self.plan.headers()
    }

    pub(crate) fn checkpoint_height(&self) -> u64 {
        self.plan.pin().anchor_height
    }
}

/// Selection is explicit over all supplied complete candidates. Equal-work
/// forks fail closed; an invalid selected certificate never causes a silent
/// fallback to a lower-work candidate.
pub fn select(candidates: Vec<Prepared>, floor: Work) -> Result<Client, String> {
    select_indexed(candidates, floor).map(|(client, _)| client)
}

pub(crate) fn select_indexed(
    candidates: Vec<Prepared>,
    floor: Work,
) -> Result<(Client, usize), String> {
    if candidates.is_empty() || candidates.len() > 64 {
        return Err("bootstrap candidate count exceeds selection bound".into());
    }
    let headers: Vec<_> = candidates.iter().map(|c| c.plan.headers()).collect();
    let selected = AdmissionPlan::select_signed(&headers, floor).map_err(|error| {
        format!("bootstrap greatest-work candidate selection rejected: {error:?}")
    })?;
    let tip = selected.pin().tip_id;
    let (index, prepared) = candidates
        .into_iter()
        .enumerate()
        .filter(|(_, p)| p.plan.pin().tip_id == tip)
        .max_by_key(|(_, p)| p.candidate.manifest().checkpoint_height())
        .ok_or("bootstrap selected candidate unavailable")?;
    let manifest = prepared.candidate.manifest();
    let plan = selected
        .at_checkpoint(
            manifest.checkpoint_height(),
            manifest.checkpoint_height() + 1,
            manifest.tip_height,
        )
        .map_err(|error| format!("bootstrap selected checkpoint rejected: {error:?}"))?;
    let mut client = Client {
        candidate: prepared.candidate,
        plan,
        _header_reservation: prepared._header_reservation,
        next_object: 0,
        body_scope: None,
        current_body: None,
    };
    client.advance()?;
    Ok((client, index))
}

/// Downloaded data remains unadmitted and cannot expose an accepted Store,
/// signing handle, mining readiness or a nonzero advertised chain head.
pub struct Client {
    candidate: Candidate,
    plan: AdmissionPlan,
    _header_reservation: crate::p2p::Reservation,
    next_object: u64,
    body_scope: Option<crate::p2p::BodyScope>,
    current_body: Option<crate::p2p::BodyAuthorization>,
}
pub(crate) enum AdmissionError {
    BeforeInstall(String),
    Install(String),
}

impl AdmissionError {
    pub(crate) fn into_reason(self) -> String {
        match self {
            Self::BeforeInstall(reason) | Self::Install(reason) => reason,
        }
    }
}

#[cfg(feature = "eng2-runtime")]
fn receipt_context(genesis: &Genesis) -> Result<codec::Context, String> {
    codec::Context::from_genesis(&genesis.encode()?, genesis.id())
}

#[cfg(feature = "eng2-runtime")]
fn receipt_matches(
    context: &codec::Context,
    headers: &VerifiedHeaders,
    height: u64,
    bytes: &[u8],
) -> bool {
    headers
        .header(height)
        .and_then(|header| header.encode().ok())
        .is_some_and(|header| codec::ReceiptBlock::decode(context, &header, bytes).is_ok())
}

pub struct Admission {
    pub installation: Installation,
    /// Logical importer inputs, excluding headers and installation rereads.
    pub verification_bytes: u64,
    /// All cache object rereads, including preparation and installation. This
    /// value excludes network I/O and is never reported as downloaded bytes.
    pub local_reread_bytes: u64,
    pub verification_ms: u128,
    pub installation_ms: u128,
    pub authenticated_reopen_ms: u128,
}
impl Client {
    /// Bind one explicit acquisition operation after immutable plan selection.
    /// Reconnects and repeated pull steps retain this original deadline.
    pub fn bind_body_operation(
        &mut self,
        budget: &crate::p2p::Budget,
        expires: Instant,
    ) -> Result<(), String> {
        if self.body_scope.is_some() || self.current_body.is_some() {
            return Err("bootstrap body operation already bound".into());
        }
        self.body_scope = Some(
            budget
                .bootstrap_body_scope(expires)
                .map_err(|_| "bootstrap original body operation unavailable")?,
        );
        Ok(())
    }
    /// End the original operation without refunding or reopening its accounts.
    pub fn cancel_body_operation(&mut self) {
        if let Some(scope) = &self.body_scope {
            scope.close();
        }
        self.current_body = None;
    }
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn bind_shared_body_scope(
        &mut self,
        scope: crate::p2p::BodyScope,
    ) -> Result<(), String> {
        if self.body_scope.is_some() || self.current_body.is_some() {
            return Err("bootstrap body operation already bound".into());
        }
        self.body_scope = Some(scope);
        Ok(())
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn operation_body_scope(&self) -> Result<crate::p2p::BodyScope, String> {
        self.body_scope
            .clone()
            .ok_or("bootstrap body operation not bound".into())
    }
    /// Continue with receipts and recent blocks already downloaded for an
    /// earlier offer whose checkpoint height is `through`.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn adopt_objects(
        &mut self,
        genesis: &Genesis,
        directory: &std::path::Path,
        through: u64,
        available: impl Fn() -> bool,
    ) -> Result<u64, String> {
        let context = receipt_context(genesis)?;
        let headers = self.plan.headers();
        let checkpoint = self.manifest().checkpoint_height();
        let maximum = self.candidate.body_policy.max_body_bytes;
        let copied =
            self.candidate
                .cache
                .adopt_objects(directory, through, &available, &|height, bytes| {
                    if height <= checkpoint {
                        return receipt_matches(&context, headers, height, bytes);
                    }
                    headers
                        .header(height)
                        .is_some_and(|header| header.verify_body(bytes, maximum).is_ok())
                });
        self.advance()?;
        copied
    }
    /// Receipt heights of this checkpoint that still have to be acquired.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn missing_receipts(&self, first: u64, last: u64) -> Result<Vec<u64>, String> {
        self.candidate.cache.missing_receipts(first, last)
    }
    /// Keep receipts from a source outside the signed offer. Each one must
    /// authenticate completely against its selected header; others are left
    /// out. Returns how many were new and whether every receipt belonged here.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn insert_receipts(
        &mut self,
        genesis: &Genesis,
        mut receipts: Vec<(u64, Vec<u8>)>,
    ) -> Result<(u64, bool), String> {
        let context = receipt_context(genesis)?;
        let headers = self.plan.headers();
        let count = receipts.len();
        receipts.retain(|(height, bytes)| receipt_matches(&context, headers, *height, bytes));
        let inserted = self.candidate.cache.insert_receipts(&receipts)?;
        self.advance()?;
        Ok((inserted, receipts.len() == count))
    }
    /// Blocks after the checkpoint of which nothing has been acquired.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn missing_blocks(&self) -> Result<Vec<(u64, Hash)>, String> {
        let headers = self.plan.headers();
        let mut missing = Vec::new();
        for height in self.manifest().checkpoint_height() + 1..=self.plan.pin().tip_height {
            if self.candidate.cache.progress_at(height)?.is_none() {
                let id = headers
                    .id(height)
                    .map_err(|_| "bootstrap tail header unavailable")?;
                missing.push((height, id));
            }
        }
        Ok(missing)
    }
    /// Keep one block from a source outside the signed offer. It must be the
    /// exact body of its selected header; the importer still validates it.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn insert_block(&mut self, height: u64, bytes: &[u8]) -> Result<bool, String> {
        let maximum = self.candidate.body_policy.max_body_bytes;
        let Some(header) = self
            .plan
            .headers()
            .header(height)
            .filter(|header| header.verify_body(bytes, maximum).is_ok())
        else {
            return Ok(false);
        };
        self.candidate.cache.put_body(header, bytes)?;
        // A request to the peers may have been left open for this block.
        self.current_body = None;
        self.advance()?;
        Ok(true)
    }
    pub(crate) fn reserved_payload(&self) -> Result<u64, String> {
        self.candidate.cache.reserved_payload()
    }

    pub fn manifest(&self) -> &Manifest {
        self.candidate.manifest()
    }
    pub fn selected_tip(&self) -> (u64, Hash) {
        (self.plan.pin().tip_height, self.plan.pin().tip_id)
    }
    pub fn progress(&self) -> Result<Progress, String> {
        if self.next_object == 0 {
            return Ok(Progress::Snapshot {
                received: self.candidate.cache.progress(Object::Snapshot)?,
                total: self.manifest().snapshot.length,
            });
        }
        if self.next_object <= self.manifest().checkpoint_height() {
            return Ok(Progress::Receipts {
                next: self.next_object,
                total: self.manifest().checkpoint_height(),
            });
        }
        if self.next_object <= self.plan.pin().tip_height {
            return Ok(Progress::NativeTail {
                next: self.next_object,
                total: self.plan.pin().tip_height,
            });
        }
        Ok(Progress::Downloaded)
    }
    /// Stored object bytes are the next legal offset. Snapshot and receipt
    /// chunks commit atomically with that cursor; incomplete wire frames do
    /// not advance it. Full native bodies use the ordinary body transport.
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn durable_object_offset(&self, height: u64) -> Result<u64, String> {
        Ok(self.candidate.cache.progress_at(height)?.map_or(0, |p| p.0))
    }

    fn ranged_object(&self) -> Result<Option<Object>, String> {
        Ok(match self.progress()? {
            Progress::Snapshot { .. } => Some(Object::Snapshot),
            Progress::Receipts { next, .. } => Some(Object::Receipt {
                height: next,
                id: self
                    .plan
                    .headers()
                    .id(next)
                    .map_err(|_| "bootstrap range header unavailable")?,
            }),
            _ => None,
        })
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn parallel_ranges(
        &self,
        maximum: usize,
    ) -> Result<Vec<crate::eng2::transport::RangeRequest>, String> {
        use crate::eng2::transport::RangeRequest;
        let Some(object) = self.ranged_object()? else {
            return Ok(Vec::new());
        };
        let Some(descriptor) = self.candidate.cache.descriptor(object)? else {
            return Ok(Vec::new());
        };
        let offset = self.candidate.cache.progress(object)?;
        let remaining = descriptor
            .length
            .checked_sub(offset)
            .ok_or("bootstrap range cursor exceeds object")?;
        let count = maximum
            .min(8)
            .min(remaining.div_ceil(MAX_CHUNK_BYTES as u64) as usize);
        if count < 2 {
            return Ok(Vec::new());
        }
        Ok((0..count)
            .map(|index| {
                let relative = index as u64 * MAX_CHUNK_BYTES as u64;
                RangeRequest {
                    chunk: ChunkRequest {
                        bundle: self.manifest().bundle(),
                        object,
                        offset: offset + relative,
                        maximum: (remaining - relative).min(MAX_CHUNK_BYTES as u64) as u32,
                    },
                    descriptor,
                }
            })
            .collect())
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn commit_range(
        &mut self,
        query: crate::eng2::transport::RangeRequest,
        received: crate::eng2::transport::ReceivedChunk,
    ) -> Result<[u64; 2], Error> {
        if self.ranged_object().map_err(Error::Owner)? != Some(query.chunk.object)
            || self.manifest().bundle() != query.chunk.bundle
            || received.chunk.descriptor != query.descriptor
            || received.chunk.bytes.len() != query.chunk.maximum as usize
        {
            return Err(Error::Protocol);
        }
        let object = query.chunk.object;
        let before = self
            .candidate
            .cache
            .progress(object)
            .map_err(Error::Owner)?;
        self.commit_chunk(query.chunk, &received.chunk)?;
        let after = self
            .candidate
            .cache
            .progress(object)
            .map_err(Error::Owner)?;
        Ok([before, after])
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn discard_unverified_object(&mut self) -> Result<(), String> {
        let object = self
            .ranged_object()?
            .ok_or("bootstrap has no unfinished range object")?;
        self.candidate.cache.discard_unverified(object)
    }

    fn commit_chunk(&mut self, query: ChunkRequest, chunk: &super::Chunk) -> Result<(), Error> {
        self.candidate
            .cache
            .push(query.object, query.offset, chunk)
            .map_err(|reason| {
                if reason == "bootstrap completed object digest differs" {
                    Error::BootstrapDigestMismatch
                } else {
                    Error::Owner(reason)
                }
            })?;
        self.advance().map_err(Error::Owner)
    }

    fn advance(&mut self) -> Result<(), String> {
        while self.next_object <= self.plan.pin().tip_height {
            if !self
                .candidate
                .cache
                .progress_at(self.next_object)?
                .is_some_and(|(received, total)| received == total && total > 0)
            {
                break;
            }
            self.next_object += 1;
        }
        Ok(())
    }
    pub fn pull_step<S: Read + Write>(
        &mut self,
        pull: &mut BootstrapPull<'_, S>,
    ) -> Result<Progress, Error> {
        let progress = self.progress().map_err(Error::Owner)?;
        let object = match progress {
            Progress::Snapshot { .. } => Some(Object::Snapshot),
            Progress::Receipts { next, .. } => Some(Object::Receipt {
                height: next,
                id: self.plan.headers().id(next).map_err(|_| Error::Protocol)?,
            }),
            Progress::NativeTail { next, .. } => {
                let header = self.plan.headers().header(next).ok_or(Error::Protocol)?;
                if self.current_body.is_none() {
                    let scope = self.body_scope.as_ref().ok_or(Error::Protocol)?;
                    self.current_body =
                        Some(pull.authorize_body(scope, self.candidate.binding, header)?);
                }
                let authorization = self.current_body.as_ref().ok_or(Error::Protocol)?;
                let body = pull.body_authorized(header, authorization, self.manifest().bundle())?;
                let encoded = body
                    .body
                    .encode(self.candidate.body_policy)
                    .map_err(Error::Owner)?;
                body.ownership.check_active()?;
                self.candidate
                    .cache
                    .put_body(header, &encoded)
                    .map_err(Error::Owner)?;
                body.ownership.complete();
                drop(body);
                self.current_body = None;
                None
            }
            Progress::Downloaded => None,
            Progress::Headers { .. } => return Err(Error::Protocol),
        };
        if let Some(object) = object {
            let offset = self
                .candidate
                .cache
                .progress(object)
                .map_err(Error::Owner)?;
            let mut query = ChunkRequest {
                bundle: self.manifest().bundle(),
                object,
                offset,
                maximum: MAX_CHUNK_BYTES as u32,
            };
            let descriptor = self
                .candidate
                .cache
                .descriptor(object)
                .map_err(Error::Owner)?;
            let received = if let Some(descriptor) = descriptor.filter(|_| pull.supports_ranges()) {
                query.maximum = descriptor
                    .length
                    .checked_sub(offset)
                    .ok_or(Error::Protocol)?
                    .min(u64::from(query.maximum)) as u32;
                match pull.range(crate::eng2::transport::RangeRequest {
                    chunk: query,
                    descriptor,
                })? {
                    crate::eng2::transport::RangeResponse::Data(received) => received,
                    crate::eng2::transport::RangeResponse::Missing => {
                        return Err(Error::Unavailable);
                    }
                    crate::eng2::transport::RangeResponse::Busy(busy) => {
                        return Err(Error::BootstrapBusy(busy.retry_ms));
                    }
                }
            } else {
                pull.chunk(query)?.ok_or(Error::Unavailable)?
            };
            self.commit_chunk(query, &received.chunk)?;
        }
        self.advance().map_err(Error::Owner)?;
        self.progress().map_err(Error::Owner)
    }
    /// Durable success additionally requires authenticated canonical reopen.
    /// This grants no network readiness; the caller must catch up through the
    /// normal native round before attaching mining. Errors preserve quarantine.
    pub fn verify_and_install(
        self,
        genesis: &Genesis,
        directory: &Path,
        canceled: impl Fn() -> bool,
    ) -> Result<Admission, String> {
        self.admit(genesis, directory, canceled, || Ok(()), |_| {})
            .map_err(AdmissionError::into_reason)
    }

    pub(crate) fn admit(
        self,
        genesis: &Genesis,
        directory: &Path,
        canceled: impl Fn() -> bool,
        prepare_target: impl FnOnce() -> Result<(), String>,
        after_reopen: impl FnOnce(AdmittedHeaders<'_>),
    ) -> Result<Admission, AdmissionError> {
        self.admit_with_rollback(
            genesis,
            directory,
            canceled,
            prepare_target,
            || {},
            after_reopen,
        )
    }

    pub(crate) fn admit_with_rollback(
        mut self,
        genesis: &Genesis,
        directory: &Path,
        canceled: impl Fn() -> bool,
        prepare_target: impl FnOnce() -> Result<(), String>,
        rollback_target: impl FnOnce(),
        after_reopen: impl FnOnce(AdmittedHeaders<'_>),
    ) -> Result<Admission, AdmissionError> {
        use AdmissionError::{BeforeInstall, Install};
        if self.progress().map_err(BeforeInstall)? != Progress::Downloaded {
            return Err(BeforeInstall(
                "bootstrap artifact acquisition is unfinished".into(),
            ));
        }
        let snapshot = self.candidate.cache.snapshot().map_err(BeforeInstall)?;
        let certificate = self
            .manifest()
            .certificate
            .encode()
            .map_err(|_| BeforeInstall("bootstrap certificate encoding rejected".into()))?;
        let witness = self
            .manifest()
            .witness
            .encode(self.candidate.import_policy.state.chain.max_component_bytes)
            .map_err(|_| BeforeInstall("bootstrap witness encoding rejected".into()))?;
        let genesis_bytes = genesis.encode().map_err(BeforeInstall)?;
        let (installation, verification_bytes, verification_ms, installation_ms) = {
            let mut source = self.candidate.cache.source().map_err(BeforeInstall)?;
            let started = Instant::now();
            let verified = import::verify(
                import::Input {
                    genesis: &genesis_bytes,
                    pinned_genesis: genesis.id(),
                    plan: &self.plan,
                    certificate: &certificate,
                    witness: &witness,
                    snapshot: &snapshot.bytes,
                },
                &mut source,
                self.candidate.import_policy,
                &canceled,
            )
            .map_err(BeforeInstall)?;
            if canceled() {
                return Err(BeforeInstall(
                    "bootstrap admission canceled before installation".into(),
                ));
            }
            let verification_ms = started.elapsed().as_millis();
            let verification_bytes = verified.verification_bytes();
            let started = Instant::now();
            // Preparing the target can archive legacy files. Never fall back
            // to another candidate once this local mutation begins.
            if let Err(error) = prepare_target() {
                rollback_target();
                return Err(Install(error));
            }
            let installation = match verified.install(directory, &mut source, canceled) {
                Ok(installation) => installation,
                Err(error) => {
                    rollback_target();
                    return Err(Install(error));
                }
            };
            (
                installation,
                verification_bytes,
                verification_ms,
                started.elapsed().as_millis(),
            )
        };
        // Installation has crossed the no-replace boundary. A failed reopen is
        // never a retryable input error or permission to replace canonical data.
        let reopen_started = Instant::now();
        let installation = match installation {
            Installation::DurabilityUnconfirmed => Installation::DurabilityUnconfirmed,
            Installation::Durable(store) => {
                drop(store);
                let reopened = (|| {
                    let genesis = Genesis::decode(&genesis_bytes)?;
                    #[cfg(all(unix, feature = "eng2-runtime"))]
                    let store = Store::resume_selected(
                        directory,
                        genesis,
                        self.candidate.import_policy.state.chain,
                    )?;
                    #[cfg(not(all(unix, feature = "eng2-runtime")))]
                    let store = Store::resume_existing(
                        &directory.join("chain.redb"),
                        genesis,
                        self.candidate.import_policy.state.chain,
                    )?;
                    let pin = self.plan.pin();
                    let state = store.engine().state();
                    let expected = self
                        .plan
                        .headers()
                        .header(pin.tip_height)
                        .ok_or("bootstrap selected final header unavailable")?;
                    if state.height() != pin.tip_height
                        || state.tip() != pin.tip_id
                        || state.chain().cumulative_work != pin.cumulative_work
                        || store.header(pin.tip_height)? != *expected
                        || store.imported_checkpoint_height() != Some(pin.anchor_height)
                    {
                        return Err("bootstrap authenticated reopened state differs".to_owned());
                    }
                    #[cfg(all(unix, feature = "eng2-runtime"))]
                    if store.engine().genesis().checkpoint_fork_choice()
                        && store.finalized_checkpoint()?.as_ref()
                            != Some(&self.manifest().certificate)
                    {
                        return Err("bootstrap reopened checkpoint floor differs".into());
                    }
                    Ok(store)
                })();
                match reopened {
                    Ok(store) => {
                        after_reopen(AdmittedHeaders {
                            headers: self.plan.headers(),
                            manifest: self.manifest(),
                        });
                        Installation::Durable(Box::new(store))
                    }
                    Err(_) => {
                        rollback_target();
                        Installation::DurabilityUnconfirmed
                    }
                }
            }
        };
        Ok(Admission {
            installation,
            verification_bytes,
            local_reread_bytes: self.candidate.cache.local_reread_bytes(),
            verification_ms,
            installation_ms,
            authenticated_reopen_ms: reopen_started.elapsed().as_millis(),
        })
    }
}

/// Constructed only after full import verification, durable installation and
/// authenticated reopen have succeeded for this candidate.
pub(crate) struct AdmittedHeaders<'a> {
    headers: &'a VerifiedHeaders,
    manifest: &'a Manifest,
}

#[cfg(feature = "eng2-runtime")]
impl<'a> AdmittedHeaders<'a> {
    pub(crate) fn into_parts(self) -> (&'a VerifiedHeaders, &'a Manifest) {
        (self.headers, self.manifest)
    }
}

#[cfg(all(test, unix, feature = "eng2-runtime"))]
#[path = "header_reuse_tests.rs"]
mod header_reuse_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        eng2::{
            bootstrap::{Chunk, Descriptor, cache},
            header::Header,
        },
        p2p,
    };
    #[cfg(unix)]
    use std::{os::unix::net::UnixStream, thread, time::Duration};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    pub(super) struct Directory(pub(super) PathBuf);
    impl Directory {
        pub(super) fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "signed-client-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            assert!(!path.exists());
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            if self.0.exists() {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
    }
    // Header/framing fixtures have no valid native proofs or checkpoint
    // signatures. They cannot stand in for a completed admission rehearsal.
    pub(super) fn fixture(directory: &Directory, count: u64, tag: u8) -> (Genesis, Candidate) {
        fixture_claim(directory, count, tag, Work::from(count))
    }
    fn fixture_claim(
        directory: &Directory,
        count: u64,
        tag: u8,
        claimed: Work,
    ) -> (Genesis, Candidate) {
        fixture_content(directory, count, tag, claimed, 1024 * 1024, None)
    }

    #[test]
    fn reports_which_work_floor_rejected_verified_history() {
        let history = Directory::new();
        let (genesis, candidate) = fixture(&history, 96, 1);
        assert_eq!(
            candidate
                .prepare(&genesis, Work::from(97u64))
                .err()
                .unwrap(),
            "bootstrap header selection rejected: Selection(WorkFloor)"
        );

        let checkpoint = Directory::new();
        let (genesis, candidate) = fixture(&checkpoint, 96, 1);
        assert_eq!(
            candidate
                .prepare(&genesis, Work::from(25u64))
                .err()
                .unwrap(),
            "bootstrap checkpoint plan rejected: Selection(WorkFloor)"
        );
    }

    /// Include the complete synthetic tail in the quarantine byte budget
    /// without changing production limits.
    fn body_cache_bytes(genesis: &Genesis, count: u64) -> u64 {
        (count - 72) * tail_body(genesis, 73).encoded_len(tail_policy()).unwrap() as u64
            + count * crate::eng2::header::HEADER_BYTES as u64
            + 16 * 1024 * 1024
    }

    fn fixture_content(
        directory: &Directory,
        count: u64,
        tag: u8,
        claimed: Work,
        cache_body_limit: usize,
        // Complete synthetic bodies that these headers commit to.
        bodies: Option<fn(&Genesis, u64) -> Option<body::Body>>,
    ) -> (Genesis, Candidate) {
        let (genesis, limits, mut manifest) = super::super::tests::framing_fixture();
        let config = genesis.config();
        let mut parent = genesis.id();
        let headers: Vec<_> = (1..=count)
            .map(|height| {
                let header = Header {
                    network: config.network,
                    height,
                    parent,
                    timestamp: config.genesis_timestamp + 300 * height,
                    target: [255; 32],
                    execution_commitment: [tag; 32],
                    body_commitment: bodies
                        .and_then(|body| body(&genesis, height))
                        .map_or([tag; 32], |body| body.commitment(tail_policy()).unwrap()),
                    nonce: 0,
                };
                parent = header.id().unwrap();
                header
            })
            .collect();
        manifest.tip_height = count;
        manifest.tip_id = parent;
        manifest.cumulative_work = claimed;
        manifest.certificate.statement.checkpoint_block = headers[71].id().unwrap();
        manifest.certificate.statement.authorization_block = headers[95].id().unwrap();
        manifest.bundle = *blake3::hash(&manifest.prefix().unwrap()).as_bytes();
        let cache = Quarantine::create(
            &directory.0,
            manifest,
            cache::Policy {
                max_bytes: if bodies.is_some() {
                    body_cache_bytes(&genesis, count)
                } else {
                    4 * 1024 * 1024
                },
                max_chunks_per_object: 16,
                max_body_bytes: cache_body_limit,
            },
            p2p::Budget::new(64 * 1024 * 1024),
        )
        .unwrap();
        for header in headers {
            cache.put_header(&header).unwrap();
        }
        let candidate = Candidate::new(
            cache,
            &genesis,
            import::Policy {
                state: limits,
                max_headers: 1000,
                max_verification_bytes: 8 * 1024 * 1024,
            },
            body::Policy {
                profile: crate::proofs::protocol_profile_fingerprint(),
                max_body_bytes: 1024 * 1024,
                slot_rule: crate::wire::SlotRule::Legacy,
                max_settlement_proof_bytes: 4096,
            },
        )
        .unwrap();
        (genesis, candidate)
    }

    pub(super) fn tail_policy() -> body::Policy {
        body::Policy {
            profile: crate::proofs::protocol_profile_fingerprint(),
            max_body_bytes: 1024 * 1024,
            slot_rule: crate::wire::SlotRule::Legacy,
            max_settlement_proof_bytes: 4096,
        }
    }

    fn tail_body(genesis: &Genesis, height: u64) -> body::Body {
        let mut body = body::tests::body();
        body.network = genesis.config().network;
        body.height = height;
        body.profile = tail_policy().profile;
        body.governance.clear();
        body.fund_claims.clear();
        body.transactions
            .sort_by_key(|tx| tx.record.statement_id(&body.network));
        body
    }
    #[test]
    fn cold_client_recomputes_work_selects_greatest_and_rejects_equal_forks() {
        let a = Directory::new();
        let b = Directory::new();
        let (genesis, short) = fixture(&a, 96, 1);
        let (_, long) = fixture(&b, 97, 2);
        let short = short.prepare(&genesis, Work::one()).unwrap();
        let long = long.prepare(&genesis, Work::one()).unwrap();
        let client = select(vec![short, long], Work::one()).unwrap();
        assert_eq!(client.selected_tip().0, 97);
        assert_eq!(
            client.progress().unwrap(),
            Progress::Snapshot {
                received: 0,
                total: 7
            }
        );
        drop(client);
        let c = Directory::new();
        let d = Directory::new();
        let (_, left) = fixture(&c, 96, 1);
        let (_, right) = fixture(&d, 96, 2);
        assert!(
            select(
                vec![
                    left.prepare(&genesis, Work::one()).unwrap(),
                    right.prepare(&genesis, Work::one()).unwrap()
                ],
                Work::one()
            )
            .is_err()
        );
        let e = Directory::new();
        let (_, liar) = fixture_claim(&e, 96, 1, Work::from(97));
        assert!(liar.prepare(&genesis, Work::one()).is_err());
    }
    #[cfg(feature = "eng2-runtime")]
    #[test]
    fn range_commits_report_contiguous_durable_offsets_across_object_transition() {
        use crate::eng2::transport::{RangeRequest, ReceivedChunk};

        let directory = Directory::new();
        let (genesis, candidate) = fixture(&directory, 96, 1);
        let prepared = candidate.prepare(&genesis, Work::one()).unwrap();
        let mut client = select(vec![prepared], Work::one()).unwrap();
        let budget = p2p::Budget::new(64 * 1024);
        let manifest = client.manifest();
        let descriptor = manifest.snapshot;
        let bundle = manifest.bundle();
        let input = |offset, bytes: &[u8]| {
            let query = RangeRequest {
                chunk: ChunkRequest {
                    bundle,
                    object: Object::Snapshot,
                    offset,
                    maximum: bytes.len() as u32,
                },
                descriptor,
            };
            let received = ReceivedChunk {
                chunk: Chunk {
                    descriptor,
                    bytes: bytes.to_vec(),
                },
                reservation: budget.reserve(bytes.len()).unwrap(),
                payload_window: None,
            };
            (query, received)
        };

        let (last, chunk) = input(3, b"ture");
        assert!(client.commit_range(last, chunk).is_err());
        let (first, chunk) = input(0, b"fix");
        assert_eq!(client.commit_range(first, chunk).unwrap(), [0, 3]);
        let (first, chunk) = input(0, b"fix");
        assert!(client.commit_range(first, chunk).is_err());
        let (last, chunk) = input(3, b"ture");
        assert_eq!(client.commit_range(last, chunk).unwrap(), [3, 7]);
        assert!(matches!(
            client.progress(),
            Ok(Progress::Receipts { next: 1, .. })
        ));
        assert_eq!(client.durable_object_offset(0).unwrap(), 7);
    }

    #[cfg(feature = "eng2-runtime")]
    #[test]
    fn receipt_prefix_commits_and_resume_use_durable_cursor() {
        let directory = Directory::new();
        let (genesis, candidate) =
            fixture_content(&directory, 96, 8, Work::from(96), 1024 * 1024, None);
        let prepared = candidate.prepare(&genesis, Work::one()).unwrap();
        let mut client = select(vec![prepared], Work::one()).unwrap();
        client
            .candidate
            .cache
            .push(
                Object::Snapshot,
                0,
                &Chunk {
                    descriptor: client.manifest().snapshot,
                    bytes: b"fixture".to_vec(),
                },
            )
            .unwrap();
        client.advance().unwrap();
        let bytes = b"receipt-prefix";
        let descriptor = Descriptor {
            length: bytes.len() as u64,
            digest: *blake3::hash(bytes).as_bytes(),
        };
        for height in 1..=3 {
            client
                .candidate
                .cache
                .push(
                    Object::Receipt {
                        height,
                        id: client.plan.headers().id(height).unwrap(),
                    },
                    0,
                    &Chunk {
                        descriptor,
                        bytes: bytes.to_vec(),
                    },
                )
                .unwrap();
            client.advance().unwrap();
        }
        assert_eq!(
            client.candidate.cache.progress_at(3).unwrap(),
            Some((bytes.len() as u64, bytes.len() as u64))
        );
        assert!(matches!(
            client.progress().unwrap(),
            Progress::Receipts { next: 4, .. }
        ));
    }

    #[cfg(feature = "eng2-runtime")]
    fn receipt_body(genesis: &Genesis, height: u64) -> body::Body {
        crate::eng2::wallet_history::tests::receipt_body(genesis, height, 64)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) struct Receipts {
        directory: Directory,
        pub(crate) genesis: Genesis,
        pub(crate) client: Client,
    }

    #[cfg(feature = "eng2-runtime")]
    impl Receipts {
        /// A selected offer whose headers commit to complete synthetic blocks.
        pub(crate) fn new(tag: u8) -> Self {
            let directory = Directory::new();
            let (genesis, candidate) = fixture_content(
                &directory,
                96,
                tag,
                Work::from(96),
                1024 * 1024,
                Some(|genesis, height| Some(receipt_body(genesis, height))),
            );
            let prepared = candidate.prepare(&genesis, Work::one()).unwrap();
            let client = select(vec![prepared], Work::one()).unwrap();
            Self {
                directory,
                genesis,
                client,
            }
        }
        pub(crate) fn snapshot(&mut self) {
            let descriptor = self.client.manifest().snapshot;
            self.client
                .candidate
                .cache
                .push(
                    Object::Snapshot,
                    0,
                    &Chunk {
                        descriptor,
                        bytes: b"fixture".to_vec(),
                    },
                )
                .unwrap();
            self.client.advance().unwrap();
        }
        pub(crate) fn receipt(&self, height: u64) -> Vec<u8> {
            let header = self
                .client
                .plan
                .headers()
                .header(height)
                .unwrap()
                .encode()
                .unwrap();
            let body = receipt_body(&self.genesis, height)
                .encode(tail_policy())
                .unwrap();
            codec::ReceiptBlock::export(&receipt_context(&self.genesis).unwrap(), &header, &body)
                .unwrap()
        }
        pub(crate) fn block(&self, height: u64) -> (Hash, Vec<u8>) {
            (
                self.client.plan.headers().id(height).unwrap(),
                receipt_body(&self.genesis, height)
                    .encode(tail_policy())
                    .unwrap(),
            )
        }
        /// Store the first `length` bytes as a source would deliver them.
        fn push(&mut self, height: u64, bytes: &[u8], length: usize) {
            let id = self.client.plan.headers().id(height).unwrap();
            let descriptor = Descriptor {
                length: bytes.len() as u64,
                digest: *blake3::hash(bytes).as_bytes(),
            };
            let mut offset = 0;
            for part in bytes[..length].chunks(MAX_CHUNK_BYTES) {
                self.client
                    .candidate
                    .cache
                    .push(
                        Object::Receipt { height, id },
                        offset,
                        &Chunk {
                            descriptor,
                            bytes: part.to_vec(),
                        },
                    )
                    .unwrap();
                offset += part.len() as u64;
            }
        }
        pub(crate) fn next(&self) -> u64 {
            match self.client.progress().unwrap() {
                Progress::Receipts { next, .. } => next,
                other => panic!("{other:?}"),
            }
        }
        fn close(self) -> Directory {
            self.directory
        }
    }

    #[cfg(feature = "eng2-runtime")]
    #[test]
    fn a_new_offer_continues_with_receipts_of_the_same_blocks_only() {
        let mut earlier = Receipts::new(8);
        for height in [1, 2, 3, 4, 5, 7] {
            let receipt = earlier.receipt(height);
            earlier.push(height, &receipt, receipt.len());
        }
        let partial = earlier.receipt(6);
        earlier.push(6, &partial, 100);
        // A source once supplied bytes that do not belong to this block.
        let foreign = earlier.receipt(7);
        earlier.push(8, &foreign, foreign.len());
        // Two recent blocks, one of them with another body.
        for (height, source) in [(73, 73), (74, 75)] {
            let header = earlier
                .client
                .plan
                .headers()
                .header(height)
                .unwrap()
                .clone();
            let body = receipt_body(&earlier.genesis, source)
                .encode(tail_policy())
                .unwrap();
            earlier
                .client
                .candidate
                .cache
                .put_body(&header, &body)
                .unwrap();
        }
        let genesis = Genesis::decode(&earlier.genesis.encode().unwrap()).unwrap();
        let old = earlier.close();

        // Another branch shares no header, so no receipt may be copied. Its
        // block 73 commits to the same body.
        let mut fork = Receipts::new(9);
        fork.snapshot();
        assert_eq!(
            fork.client
                .adopt_objects(&genesis, &old.0, 72, || true)
                .unwrap(),
            1
        );
        assert_eq!(fork.next(), 1);
        assert_eq!(fork.client.missing_receipts(1, 72).unwrap().len(), 72);

        let mut new = Receipts::new(8);
        new.snapshot();
        assert!(
            new.client
                .adopt_objects(&genesis, &old.0, 72, || false)
                .is_err()
        );
        assert_eq!(
            new.client
                .adopt_objects(&genesis, &old.0, 3, || true)
                .unwrap(),
            4
        );
        assert_eq!(new.next(), 4);
        // The unfinished receipt is requested again, the later one is kept and
        // the foreign one is not carried on.
        assert_eq!(
            new.client
                .adopt_objects(&genesis, &old.0, 72, || true)
                .unwrap(),
            3
        );
        assert_eq!(new.next(), 6);
        assert!(
            new.client
                .candidate
                .cache
                .progress_at(73)
                .unwrap()
                .is_some()
        );
        assert_eq!(new.client.candidate.cache.progress_at(74).unwrap(), None);
        assert_eq!(new.client.candidate.cache.progress_at(6).unwrap(), None);
        assert_eq!(new.client.candidate.cache.progress_at(8).unwrap(), None);
        assert_eq!(
            new.client
                .adopt_objects(&genesis, &old.0, 72, || true)
                .unwrap(),
            0
        );
        new.push(6, &partial, partial.len());
        new.client.advance().unwrap();
        assert_eq!(new.next(), 8);

        // The copied receipts carry over again.
        let mut third = Receipts::new(8);
        third.snapshot();
        let new = new.close();
        assert_eq!(
            third
                .client
                .adopt_objects(&genesis, &new.0, 72, || true)
                .unwrap(),
            8
        );
        assert_eq!(third.next(), 8);
    }

    #[cfg(feature = "eng2-runtime")]
    #[test]
    fn receipts_from_another_source_must_belong_to_the_selected_headers() {
        let mut new = Receipts::new(8);
        new.snapshot();
        let genesis = Genesis::decode(&new.genesis.encode().unwrap()).unwrap();
        let receipts = |range: std::ops::RangeInclusive<u64>, source: &Receipts| -> Vec<_> {
            range
                .map(|height| (height, source.receipt(height)))
                .collect()
        };
        let first = receipts(1..=4, &new);
        assert_eq!(
            new.client.insert_receipts(&genesis, first.clone()).unwrap(),
            (4, true)
        );
        assert_eq!(new.next(), 5);
        assert_eq!(new.client.missing_receipts(1, 8).unwrap(), vec![5, 6, 7, 8]);
        // Existing receipts stay as they are.
        assert_eq!(
            new.client.insert_receipts(&genesis, first).unwrap(),
            (0, true)
        );

        let mut damaged = receipts(5..=7, &new);
        let last = damaged[1].1.len() - 1;
        damaged[1].1[last] ^= 1;
        assert_eq!(
            new.client.insert_receipts(&genesis, damaged).unwrap(),
            (2, false)
        );
        assert_eq!(new.next(), 6);
        assert_eq!(new.client.missing_receipts(1, 8).unwrap(), vec![6, 8]);

        // A receipt of the same height on another branch.
        let fork = Receipts::new(9);
        assert_eq!(
            new.client
                .insert_receipts(&genesis, receipts(6..=6, &fork))
                .unwrap(),
            (0, false)
        );
        // Peers continue with exactly the missing heights.
        for height in [6, 8] {
            let receipt = new.receipt(height);
            new.push(height, &receipt, receipt.len());
        }
        new.client.advance().unwrap();
        assert_eq!(new.next(), 9);
        // Everything is still readable after a restart.
        let manifest = Manifest::decode(
            &new.client.manifest().encode().unwrap(),
            &genesis,
            new.client.candidate.import_policy.state,
        )
        .unwrap();
        let expected = new.receipt(7);
        let directory = new.close();
        let cache = Quarantine::reopen(
            &directory.0,
            manifest,
            cache::Policy {
                max_bytes: body_cache_bytes(&genesis, 96),
                max_chunks_per_object: 16,
                max_body_bytes: 1024 * 1024,
            },
            p2p::Budget::new(64 * 1024 * 1024),
        )
        .unwrap();
        let length = expected.len() as u64;
        assert_eq!(cache.progress_at(7).unwrap(), Some((length, length)));
    }

    #[test]
    fn downloaded_framing_never_admits_forged_certificate_or_creates_destination() {
        let directory = Directory::new();
        let destination = Directory::new();
        let (genesis, candidate) = fixture(&directory, 96, 1);
        let prepared = candidate.prepare(&genesis, Work::one()).unwrap();
        let mut client = select(vec![prepared], Work::one()).unwrap();
        client
            .candidate
            .cache
            .push(
                Object::Snapshot,
                0,
                &Chunk {
                    descriptor: client.manifest().snapshot,
                    bytes: b"fixture".to_vec(),
                },
            )
            .unwrap();
        for height in 1..=72 {
            let bytes = b"synthetic receipt";
            client
                .candidate
                .cache
                .push(
                    Object::Receipt {
                        height,
                        id: client.plan.headers().id(height).unwrap(),
                    },
                    0,
                    &Chunk {
                        descriptor: Descriptor {
                            length: bytes.len() as u64,
                            digest: *blake3::hash(bytes).as_bytes(),
                        },
                        bytes: bytes.to_vec(),
                    },
                )
                .unwrap();
        }
        for height in 73..=96 {
            client
                .candidate
                .cache
                .put_body(
                    client.plan.headers().header(height).unwrap(),
                    b"synthetic body",
                )
                .unwrap();
        }
        client.advance().unwrap();
        assert_eq!(client.progress().unwrap(), Progress::Downloaded);
        assert!(
            client
                .verify_and_install(&genesis, &destination.0, || false)
                .is_err()
        );
        assert!(!destination.0.exists());
        assert!(directory.0.join("bootstrap-quarantine.redb").exists());
    }
    #[cfg(unix)]
    mod tail_tests {
        include!("client/tail_tests.rs");
    }
}
