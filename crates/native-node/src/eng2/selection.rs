//! Complete-header work validation and local source-diversity admission.

use super::header::{Header, HeaderError};
use crate::wire::Hash;
use siworld_core::pow::{self, Work};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

#[cfg(feature = "eng2-runtime")]
pub(crate) mod header_cache;

pub const TAIL_BLOCKS: u64 = 312;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderRules {
    pub network: Hash,
    pub genesis: Hash,
    pub genesis_timestamp: u64,
    pub genesis_target: Hash,
    pub target_interval: u64,
    pub asert_half_life: pow::AsertHalfLife,
    pub pow_iterations: u64,
    pub pow_algorithm: pow::Algorithm,
    pub max_headers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionError {
    Header(HeaderError),
    Rules,
    Limit,
    Link,
    Time,
    Difficulty,
    Work,
    WorkUnavailable,
    WorkOverflow,
    Sources,
    Equivocation,
    EqualWork,
    WorkFloor,
    Empty,
}

#[derive(Clone, Debug)]
pub struct VerifiedHeaders {
    rules: HeaderRules,
    headers: Vec<Header>,
    work: Vec<Work>,
}

/// Result of comparing independently qualified headers with a local fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointAncestry {
    Matches,
    Conflicts,
    Incomplete,
}

#[derive(Clone, Copy, Debug)]
pub struct SourceObservation<'a> {
    /// Supplied by the authenticated transport, never by peer metadata.
    pub authenticated_identity: Hash,
    pub transport_address: IpAddr,
    pub chain: &'a VerifiedHeaders,
}

impl HeaderRules {
    /// A release that starts at genesis can rely only on the work committed
    /// by that genesis. Every nonempty valid prefix includes this first block.
    pub(crate) fn mesh_work_floor(&self) -> Work {
        pow::block_work(&self.genesis_target)
    }
}

fn branch_epoch(genesis: Hash, candidate_height: u64, verified_prefix: &[Header]) -> Option<Hash> {
    pow::randomx_epoch_key(genesis, candidate_height, |height| {
        let index = usize::try_from(height.checked_sub(1)?).ok()?;
        let header = verified_prefix.get(index)?;
        if header.height != height {
            return None;
        }
        header.id().ok()
    })
}

impl VerifiedHeaders {
    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn prefix(&self, height: u64) -> Result<Self, SelectionError> {
        let end = usize::try_from(height).map_err(|_| SelectionError::Limit)?;
        Ok(Self {
            rules: self.rules.clone(),
            headers: self
                .headers
                .get(..end)
                .ok_or(SelectionError::Link)?
                .to_vec(),
            work: self.work.get(..end).ok_or(SelectionError::Link)?.to_vec(),
        })
    }
    pub fn rules(&self) -> &HeaderRules {
        &self.rules
    }
    pub fn work_at(&self, height: u64) -> Result<Work, SelectionError> {
        if height == 0 {
            return Ok(Work::zero());
        }
        usize::try_from(height - 1)
            .ok()
            .and_then(|index| self.work.get(index))
            .copied()
            .ok_or(SelectionError::Link)
    }
    pub fn timestamp_window(&self, height: u64) -> Result<VecDeque<u64>, SelectionError> {
        if height > self.height() {
            return Err(SelectionError::Link);
        }
        let first = height.saturating_sub(siworld_core::params::MEDIAN_TIME_PAST_WINDOW as u64 - 1);
        (first..=height)
            .map(|height| {
                if height == 0 {
                    Ok(self.rules.genesis_timestamp)
                } else {
                    self.header(height)
                        .map(|h| h.timestamp)
                        .ok_or(SelectionError::Link)
                }
            })
            .collect()
    }
    pub fn verify(rules: HeaderRules, headers: Vec<Header>) -> Result<Self, SelectionError> {
        Self::verify_bounded(rules, headers, || true)
    }
    /// The same header checks with an owner-selected finite work deadline.
    /// Cancellation changes no proof, work or selection rule.
    pub(crate) fn verify_bounded(
        rules: HeaderRules,
        headers: Vec<Header>,
        available: impl Fn() -> bool,
    ) -> Result<Self, SelectionError> {
        if !available() {
            return Err(SelectionError::Limit);
        }
        if rules.network == [0; 32]
            || rules.genesis == [0; 32]
            || rules.genesis_timestamp == 0
            || rules.genesis_target == [0; 32]
            || rules.target_interval != 300
            || rules.pow_iterations > crate::state::MAX_POW_ITERATIONS
            || (rules.pow_algorithm == pow::Algorithm::SiworldRandomX
                && (rules.pow_iterations != 0
                    || rules.asert_half_life != pow::AsertHalfLife::OneHour))
            || rules.max_headers == 0
        {
            return Err(SelectionError::Rules);
        }
        if headers.len() > rules.max_headers {
            return Err(SelectionError::Limit);
        }
        let mut parent = rules.genesis;
        let mut timestamps = VecDeque::from([rules.genesis_timestamp]);
        let mut work = Vec::new();
        work.try_reserve_exact(headers.len())
            .map_err(|_| SelectionError::Limit)?;
        let mut cumulative = Work::zero();
        for (index, header) in headers.iter().enumerate() {
            if !available() {
                return Err(SelectionError::Limit);
            }
            if header.network != rules.network
                || header.height != index as u64 + 1
                || header.parent != parent
            {
                return Err(SelectionError::Link);
            }
            let times: Vec<_> = timestamps.iter().copied().collect();
            if header.timestamp <= pow::median_time_past(&times).ok_or(SelectionError::Time)? {
                return Err(SelectionError::Time);
            }
            let target = pow::asert_target_with_half_life(
                &rules.genesis_target,
                rules.genesis_timestamp,
                rules.target_interval,
                index as u64,
                *timestamps.back().ok_or(SelectionError::Time)?,
                rules.asert_half_life,
            );
            if header.target != target {
                return Err(SelectionError::Difficulty);
            }
            if !super::proof_of_work::verify(
                rules.pow_algorithm,
                rules.pow_iterations,
                header,
                || branch_epoch(rules.genesis, header.height, &headers[..index]),
            )
            .map_err(|_| SelectionError::WorkUnavailable)?
            {
                return Err(SelectionError::Work);
            }
            if !available() {
                return Err(SelectionError::Limit);
            }
            cumulative = cumulative
                .checked_add(pow::block_work(&header.target))
                .ok_or(SelectionError::WorkOverflow)?;
            work.push(cumulative);
            parent = header.id().map_err(SelectionError::Header)?;
            timestamps.push_back(header.timestamp);
            while timestamps.len() > siworld_core::params::MEDIAN_TIME_PAST_WINDOW {
                timestamps.pop_front();
            }
        }
        Ok(Self {
            rules,
            headers,
            work,
        })
    }
    /// Qualify new headers against this already checked prefix. The existing
    /// headers are immutable; an error leaves the original path unchanged.
    /// Body commitments remain claims until ordinary native body admission.
    pub fn verify_extension(&self, additional: &[Header]) -> Result<Self, SelectionError> {
        self.verify_extension_bounded(additional, || true)
    }

    pub(crate) fn verify_extension_bounded(
        &self,
        additional: &[Header],
        available: impl Fn() -> bool,
    ) -> Result<Self, SelectionError> {
        if !available() {
            return Err(SelectionError::Limit);
        }
        let count = self
            .headers
            .len()
            .checked_add(additional.len())
            .ok_or(SelectionError::Limit)?;
        if count > self.rules.max_headers {
            return Err(SelectionError::Limit);
        }
        let mut result = self.clone();
        result
            .headers
            .try_reserve_exact(additional.len())
            .map_err(|_| SelectionError::Limit)?;
        result
            .work
            .try_reserve_exact(additional.len())
            .map_err(|_| SelectionError::Limit)?;
        let window = siworld_core::params::MEDIAN_TIME_PAST_WINDOW;
        let mut timestamps = VecDeque::new();
        if self.headers.len() < window {
            timestamps.push_back(self.rules.genesis_timestamp);
        }
        timestamps.extend(
            self.headers
                .iter()
                .skip(self.headers.len().saturating_sub(window))
                .map(|header| header.timestamp),
        );
        let mut parent = self.id(self.height())?;
        let mut cumulative = self.cumulative_work();
        for header in additional {
            if !available() {
                return Err(SelectionError::Limit);
            }
            let index = result.headers.len();
            if header.network != self.rules.network
                || header.height != index as u64 + 1
                || header.parent != parent
            {
                return Err(SelectionError::Link);
            }
            let times: Vec<_> = timestamps.iter().copied().collect();
            if header.timestamp <= pow::median_time_past(&times).ok_or(SelectionError::Time)? {
                return Err(SelectionError::Time);
            }
            let target = pow::asert_target_with_half_life(
                &self.rules.genesis_target,
                self.rules.genesis_timestamp,
                self.rules.target_interval,
                index as u64,
                *timestamps.back().ok_or(SelectionError::Time)?,
                self.rules.asert_half_life,
            );
            if header.target != target {
                return Err(SelectionError::Difficulty);
            }
            if !super::proof_of_work::verify(
                self.rules.pow_algorithm,
                self.rules.pow_iterations,
                header,
                || branch_epoch(self.rules.genesis, header.height, &result.headers),
            )
            .map_err(|_| SelectionError::WorkUnavailable)?
            {
                return Err(SelectionError::Work);
            }
            if !available() {
                return Err(SelectionError::Limit);
            }
            cumulative = cumulative
                .checked_add(pow::block_work(&header.target))
                .ok_or(SelectionError::WorkOverflow)?;
            parent = header.id().map_err(SelectionError::Header)?;
            result.headers.push(header.clone());
            result.work.push(cumulative);
            timestamps.push_back(header.timestamp);
            while timestamps.len() > window {
                timestamps.pop_front();
            }
        }
        Ok(result)
    }
    pub fn height(&self) -> u64 {
        self.headers.len() as u64
    }
    pub fn cumulative_work(&self) -> Work {
        self.work.last().copied().unwrap_or_default()
    }
    pub fn id(&self, height: u64) -> Result<Hash, SelectionError> {
        if height == 0 {
            return Ok(self.rules.genesis);
        }
        self.header(height)
            .ok_or(SelectionError::Link)?
            .id()
            .map_err(SelectionError::Header)
    }
    /// Compare exact ancestry against a caller-authenticated checkpoint.
    /// This checks neither the certificate nor any candidate body or state.
    /// A prefix ending below the fence cannot qualify for a switch.
    pub fn checkpoint_ancestry(
        &self,
        local_network: Hash,
        local_genesis: Hash,
        height: u64,
        block: Hash,
    ) -> Result<CheckpointAncestry, SelectionError> {
        if self.rules.network != local_network || self.rules.genesis != local_genesis {
            return Err(SelectionError::Rules);
        }
        if self.height() < height {
            return Ok(CheckpointAncestry::Incomplete);
        }
        Ok(if self.id(height)? == block {
            CheckpointAncestry::Matches
        } else {
            CheckpointAncestry::Conflicts
        })
    }

    pub fn header(&self, height: u64) -> Option<&Header> {
        usize::try_from(height.checked_sub(1)?)
            .ok()
            .and_then(|index| self.headers.get(index))
    }
    pub fn anchor_height(&self) -> u64 {
        self.height().saturating_sub(TAIL_BLOCKS)
    }
    pub fn tail_work(&self) -> Work {
        let anchor = self.anchor_height();
        let base = if anchor == 0 {
            Work::zero()
        } else {
            self.work[anchor as usize - 1]
        };
        self.cumulative_work() - base
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SourceGroup {
    V4([u8; 2]),
    V6([u8; 4]),
}

fn source_group(ip: IpAddr) -> SourceGroup {
    match ip {
        IpAddr::V4(ip) => SourceGroup::V4(ip.octets()[..2].try_into().expect("IPv4 prefix")),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => source_group(IpAddr::V4(v4)),
            None => SourceGroup::V6(ip.octets()[..4].try_into().expect("IPv6 prefix")),
        },
    }
}

pub fn select<'a>(
    observations: &[SourceObservation<'a>],
    floor: Work,
) -> Result<&'a VerifiedHeaders, SelectionError> {
    if floor.is_zero() {
        return Err(SelectionError::WorkFloor);
    }
    if observations.len() < 3 || observations.len() > 64 {
        return Err(SelectionError::Sources);
    }
    let first = observations.first().ok_or(SelectionError::Sources)?.chain;
    let mut identities = BTreeMap::new();
    let mut groups = BTreeSet::new();
    let mut selected = first;
    let mut equal_competitor = false;
    for source in observations {
        if source.authenticated_identity == [0; 32] || source.chain.rules != first.rules {
            return Err(SelectionError::Sources);
        }
        let group = source_group(source.transport_address);
        let tip = source.chain.id(source.chain.height())?;
        if let Some((prior_tip, _prior_group)) = identities.get(&source.authenticated_identity) {
            if prior_tip != &tip {
                return Err(SelectionError::Equivocation);
            }
        } else {
            identities.insert(source.authenticated_identity, (tip, group.clone()));
            groups.insert(group);
        }
        if source.chain.cumulative_work() > selected.cumulative_work() {
            selected = source.chain;
            equal_competitor = false;
        } else if source.chain.cumulative_work() == selected.cumulative_work()
            && tip != selected.id(selected.height())?
        {
            equal_competitor = true;
        }
    }
    if identities.len() < 3 || groups.len() < 3 {
        return Err(SelectionError::Sources);
    }
    if equal_competitor {
        return Err(SelectionError::EqualWork);
    }
    if selected.tail_work() < floor {
        return Err(SelectionError::WorkFloor);
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use siworld_core::pow;

    fn rules() -> HeaderRules {
        HeaderRules {
            network: [1; 32],
            genesis: [2; 32],
            genesis_timestamp: 1,
            genesis_target: [0xff; 32],
            target_interval: 300,
            asert_half_life: siworld_core::pow::AsertHalfLife::FourHours,
            pow_iterations: 0,
            pow_algorithm: siworld_core::pow::Algorithm::SequentialBlake3,
            max_headers: 1000,
        }
    }
    fn headers(count: u64, tag: u8) -> Vec<Header> {
        let rules = rules();
        let mut parent = rules.genesis;
        let mut result = Vec::new();
        for height in 1..=count {
            let header = Header {
                network: rules.network,
                height,
                parent,
                timestamp: rules.genesis_timestamp + height * 300,
                target: [0xff; 32],
                execution_commitment: [tag; 32],
                body_commitment: [7; 32],
                nonce: 0,
            };
            assert!(pow::meets_target(
                &pow::pow_hash(&header.pow_seed().unwrap(), 0, 0),
                &header.target
            ));
            parent = header.id().unwrap();
            result.push(header);
        }
        result
    }
    fn chain(count: u64, tag: u8) -> VerifiedHeaders {
        VerifiedHeaders::verify(rules(), headers(count, tag)).unwrap()
    }
    fn sources(chain: &VerifiedHeaders) -> Vec<SourceObservation<'_>> {
        (1..=3)
            .map(|i| SourceObservation {
                authenticated_identity: [i; 32],
                transport_address: IpAddr::from([10, i, 0, 1]),
                chain,
            })
            .collect()
    }

    #[test]
    fn randomx_epoch_uses_the_verified_branch_only_at_activation() {
        let activation = pow::RANDOMX_KEY_INTERVAL + pow::RANDOMX_KEY_DELAY;
        let path = headers(pow::RANDOMX_KEY_INTERVAL, 3);
        let mut competing = path.clone();
        competing.last_mut().unwrap().body_commitment[0] ^= 1;
        let genesis = rules().genesis;

        let prior = branch_epoch(genesis, activation - 1, &[]).unwrap();
        assert_eq!(branch_epoch(genesis, activation - 1, &path), Some(prior));
        assert_eq!(
            branch_epoch(genesis, activation - 1, &competing),
            Some(prior)
        );
        assert!(branch_epoch(genesis, activation, &path[..path.len() - 1]).is_none());
        let current = branch_epoch(genesis, activation, &path).unwrap();
        assert_ne!(current, prior);
        assert_ne!(
            current,
            branch_epoch(genesis, activation, &competing).unwrap()
        );
        competing.last_mut().unwrap().height -= 1;
        assert!(branch_epoch(genesis, activation, &competing).is_none());
    }

    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        any(
            target_os = "linux",
            target_os = "macos",
            all(target_os = "windows", target_env = "msvc")
        )
    ))]
    #[test]
    fn randomx_header_admission_qualifies_both_full_path_and_extension() {
        let mut candidate = rules();
        candidate.asert_half_life = pow::AsertHalfLife::OneHour;
        candidate.pow_algorithm = pow::Algorithm::SiworldRandomX;
        let path = headers(2, 3);
        let full = VerifiedHeaders::verify(candidate.clone(), path.clone()).unwrap();
        let first = VerifiedHeaders::verify(candidate, path[..1].to_vec()).unwrap();
        let extended = first.verify_extension(&path[1..]).unwrap();
        assert_eq!(extended.id(2), full.id(2));
        assert_eq!(extended.cumulative_work(), full.cumulative_work());
        assert_eq!(first.height(), 1);
        let mut different_target = path[1].clone();
        different_target.target[31] = 254;
        assert_eq!(
            first.verify_extension(&[different_target]).unwrap_err(),
            SelectionError::Difficulty
        );
    }

    #[test]
    fn incremental_qualification_matches_full_path_without_mutating_the_prefix() {
        let all = headers(24, 3);
        for split in [0, 1, 10, 11, 12, 23, 24] {
            let prefix = VerifiedHeaders::verify(rules(), all[..split].to_vec()).unwrap();
            let extended = prefix.verify_extension(&all[split..]).unwrap();
            let complete = VerifiedHeaders::verify(rules(), all.clone()).unwrap();
            assert_eq!(extended.cumulative_work(), complete.cumulative_work());
            assert_eq!(extended.id(24), complete.id(24));
            assert_eq!(prefix.height(), split as u64);
        }
        let prefix = VerifiedHeaders::verify(rules(), all[..12].to_vec()).unwrap();
        for field in 0..5 {
            let mut suffix = all[12..].to_vec();
            match field {
                0 => suffix[0].network = [9; 32],
                1 => suffix[0].parent = [9; 32],
                2 => suffix[0].height += 1,
                3 => suffix[0].timestamp = 1,
                _ => suffix[0].target[0] = 0,
            }
            let mut full = all[..12].to_vec();
            full.extend_from_slice(&suffix);
            assert_eq!(
                prefix.verify_extension(&suffix).unwrap_err(),
                VerifiedHeaders::verify(rules(), full).unwrap_err()
            );
            assert_eq!(prefix.height(), 12);
        }
    }

    #[test]
    fn qualified_header_drift_uses_genesis_half_life() {
        let mut legacy = rules();
        legacy.genesis_target[0] = 0x7f;
        let mut current = legacy.clone();
        current.asert_half_life = pow::AsertHalfLife::OneHour;
        let mut first = headers(1, 3).remove(0);
        first.timestamp = current.genesis_timestamp + current.target_interval + 3600;
        first.target = current.genesis_target;
        let seal = |header: &mut Header| {
            let limit = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let seed = header.pow_seed().unwrap();
            header.nonce = (0..32)
                .take_while(|_| std::time::Instant::now() < limit)
                .find(|nonce| pow::meets_target(&pow::pow_hash(&seed, *nonce, 0), &header.target))
                .expect("bounded fixture nonce");
        };
        seal(&mut first);
        let mut second = first.clone();
        second.height = 2;
        second.timestamp += 300;
        second.parent = first.id().unwrap();
        second.target = pow::asert_target_with_half_life(
            &current.genesis_target,
            current.genesis_timestamp,
            300,
            1,
            first.timestamp,
            current.asert_half_life,
        );
        seal(&mut second);
        assert!(
            VerifiedHeaders::verify(current.clone(), vec![first.clone(), second.clone()]).is_ok()
        );
        assert_eq!(
            VerifiedHeaders::verify(legacy, vec![first.clone(), second.clone()]).unwrap_err(),
            SelectionError::Difficulty,
        );
        let prefix = VerifiedHeaders::verify(current, vec![first]).unwrap();
        assert_eq!(prefix.verify_extension(&[second]).unwrap().height(), 2);
    }

    #[test]
    fn checkpoint_ancestry_requires_exact_block_and_local_context() {
        let rules = rules();
        let current = chain(3, 1);
        let checkpoint = current.id(2).unwrap();
        let compare = |candidate: &VerifiedHeaders| {
            candidate.checkpoint_ancestry(rules.network, rules.genesis, 2, checkpoint)
        };
        assert_eq!(compare(&chain(8, 1)), Ok(CheckpointAncestry::Matches));
        for additional in [30, 60, 100] {
            let incompatible = chain(current.height() + additional, 2);
            assert!(incompatible.cumulative_work() > current.cumulative_work());
            assert_eq!(compare(&incompatible), Ok(CheckpointAncestry::Conflicts));
        }
        assert_eq!(compare(&chain(1, 1)), Ok(CheckpointAncestry::Incomplete));
        assert_eq!(
            current.checkpoint_ancestry(rules.network, [9; 32], 2, checkpoint),
            Err(SelectionError::Rules)
        );
        assert_eq!(
            current.checkpoint_ancestry(rules.network, rules.genesis, 0, rules.genesis),
            Ok(CheckpointAncestry::Matches)
        );
    }

    #[test]
    fn validates_all_headers_and_locally_derives_work() {
        let c = chain(313, 3);
        assert_eq!(c.height(), 313);
        assert_eq!(c.cumulative_work(), Work::from(313));
        assert_eq!(c.anchor_height(), 1);
        assert_eq!(c.tail_work(), Work::from(312));
        assert_eq!(c.id(0), Ok(rules().genesis));
        assert_eq!(c.header(1).unwrap().height, 1);
        assert!(c.id(314).is_err());
    }

    #[test]
    fn rejects_substituted_link_network_time_and_difficulty() {
        for changed in 0..5 {
            let mut h = headers(3, 3);
            match changed {
                0 => h[1].network = [9; 32],
                1 => h[1].parent = [9; 32],
                2 => h[1].height = 7,
                3 => h[1].timestamp = 1,
                _ => h[1].target[0] = 0,
            }
            assert!(VerifiedHeaders::verify(rules(), h).is_err());
        }
        let mut limited = rules();
        limited.max_headers = 2;
        assert_eq!(
            VerifiedHeaders::verify(limited, headers(3, 3)).unwrap_err(),
            SelectionError::Limit
        );
        let mut invalid = rules();
        invalid.genesis_target = [0; 32];
        assert_eq!(
            VerifiedHeaders::verify(invalid, headers(3, 3)).unwrap_err(),
            SelectionError::Rules
        );
    }

    #[test]
    fn false_header_work_is_rejected_without_nonce_search() {
        let mut r = rules();
        r.genesis_target = [0; 32];
        r.genesis_target[31] = 1;
        let mut h = headers(1, 3);
        h[0].target = r.genesis_target;
        assert_eq!(
            VerifiedHeaders::verify(r, h).unwrap_err(),
            SelectionError::Work
        );
    }

    #[test]
    fn three_authenticated_identities_and_transport_groups_are_required() {
        let c = chain(2, 3);
        let mut s = sources(&c);
        assert!(select(&s, Work::one()).is_ok());
        assert_eq!(
            select(&s[..2], Work::one()).unwrap_err(),
            SelectionError::Sources
        );
        s[2].transport_address = IpAddr::from([10, 2, 8, 8]);
        assert_eq!(
            select(&s, Work::one()).unwrap_err(),
            SelectionError::Sources
        );
        s = sources(&c);
        s[2].authenticated_identity = s[1].authenticated_identity;
        assert_eq!(
            select(&s, Work::one()).unwrap_err(),
            SelectionError::Sources
        );
        s = sources(&c);
        s[2].transport_address = "::ffff:10.2.8.8".parse().unwrap();
        assert_eq!(
            select(&s, Work::one()).unwrap_err(),
            SelectionError::Sources
        );
    }

    #[test]
    fn selects_unique_greatest_work_without_majority_or_timing() {
        let short = chain(1, 3);
        let longest = chain(3, 5);
        let mut s = sources(&short);
        s[2].chain = &longest;
        assert_eq!(select(&s, Work::one()).unwrap().id(3), longest.id(3));
        let competing = chain(3, 6);
        s[1].chain = &competing;
        assert_eq!(
            select(&s, Work::one()).unwrap_err(),
            SelectionError::EqualWork
        );
        s[1].authenticated_identity = s[2].authenticated_identity;
        assert_eq!(
            select(&s, Work::one()).unwrap_err(),
            SelectionError::Equivocation
        );
    }

    #[test]
    fn short_history_uses_genesis_and_work_floor_never_relaxes() {
        for count in [0, 1, 312, 313] {
            let c = chain(count, 3);
            assert_eq!(c.anchor_height(), count.saturating_sub(312));
            assert_eq!(c.tail_work(), Work::from(count.min(312)));
        }
        let c = chain(3, 3);
        let s = sources(&c);
        assert_eq!(
            select(&s, Work::zero()).unwrap_err(),
            SelectionError::WorkFloor
        );
        assert_eq!(
            select(&s, Work::from(4)).unwrap_err(),
            SelectionError::WorkFloor
        );
        assert!(select(&s, Work::from(3)).is_ok());
    }
}
