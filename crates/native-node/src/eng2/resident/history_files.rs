//! Finalized receipts published as fixed files, 32 blocks per file, and recent
//! complete blocks, one file per block.
//!
//! The files only take load off the network and speed up the first start.
//! Nothing in them is trusted: a receipt or block is kept only after it
//! authenticates completely against a header the miner has already selected.
//! When a file is missing, slow or damaged, the peers of the signed offer supply
//! the rest.
//!
//! The program that starts the miner supplies the download. This crate keeps no
//! HTTP client: its dependency lock is part of the network's proof profile.
use super::super::header::{HEADER_BYTES, Header};
use crate::wire::Hash;
use std::{
    collections::VecDeque,
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    time::{Duration, Instant},
};

const BASE: &str = "https://history.siworld.io/chain-data/v1";
/// Named by block identity, so a file never changes and never means another branch.
const BLOCKS: &str = "https://blocks.siworld.io/v1";
const GENESIS: &str = "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068";
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const FILE_TIMEOUT: Duration = Duration::from_secs(300);
pub(super) const FILE_BLOCKS: u64 = 32;
pub(super) const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Downloads in progress and the file being checked.
pub(super) const MEMORY_BYTES: usize = (RECEIPTS.parallel + 2) * MAX_FILE_BYTES;
/// A block is about 10 MB. The peers supply an unusually large one.
const MAX_BLOCK_BYTES: usize = 32 * 1024 * 1024;
pub(super) const BLOCK_MEMORY_BYTES: usize = (RECENT.parallel + 1) * MAX_BLOCK_BYTES;
/// The headers of the newest blocks, oldest first. The bucket keeps files for a day.
const LIST: &str = "https://blocks.siworld.io/v1/recent.bin";
pub(super) const LIST_MAGIC: &[u8; 8] = b"SWRB\x01\0\0\0";
pub(super) const LIST_HEADERS: u64 = 270;
/// Magic, network, genesis, rules, profile, fee mode, height, tip, first, count.
const FILE_PREFIX: usize = 187;
const BINDING: std::ops::Range<usize> = 8..137;
const RECEIPTS: Kind = Kind {
    limit: MAX_FILE_BYTES,
    parallel: 4,
    missing: 0,
};
/// The newest blocks may not be published yet, and one may be left out.
const RECENT: Kind = Kind {
    limit: MAX_BLOCK_BYTES,
    parallel: 2,
    missing: 3,
};
const HEADERS: Kind = Kind {
    limit: LIST_MAGIC.len() + LIST_HEADERS as usize * HEADER_BYTES,
    parallel: 1,
    missing: 0,
};
/// A download that receives nothing for this long is given up.
const STALL: Duration = Duration::from_secs(10);
/// Set in the received byte count when nothing waits for the download.
const GIVEN_UP: u64 = 1 << 63;
const POLL: Duration = Duration::from_millis(200);
const MAX_FAILURES: u32 = 3;
/// All downloads of one start together. A slow service must leave the peers
/// enough time to supply the rest.
pub(super) const TOTAL: Duration = Duration::from_secs(30 * 60);
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// This file is not published yet.
    Missing,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// Every published file was used, or the files cannot help any further.
    Finished,
    /// The service did not answer well. Ask again later.
    Retry,
}

/// How files of one kind are read.
struct Kind {
    limit: usize,
    parallel: usize,
    /// Files that may be missing before the rest is left to the peers.
    missing: u32,
}

/// Counts the received bytes of one download and bounds them.
pub struct Meter {
    received: AtomicU64,
    limit: usize,
}

impl Meter {
    fn new(limit: usize) -> Self {
        Self {
            received: AtomicU64::new(0),
            limit,
        }
    }
    fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }
    /// False when nothing waits for this download any more.
    fn add(&self, count: usize) -> bool {
        self.received.fetch_add(count as u64, Ordering::Relaxed) & GIVEN_UP == 0
    }
}

type Receipts = Vec<(u64, Vec<u8>)>;
type Fetch = Arc<dyn Fn(&str, &Meter) -> Result<Vec<u8>, Failure> + Send + Sync>;

pub struct Files {
    fetch: Fetch,
    stall: Duration,
    left: Mutex<Duration>,
}

impl Files {
    /// The files belong to the public network; another network has none.
    /// `fetch` downloads one address and counts the received bytes. It must end
    /// within `FILE_TIMEOUT`; the caller may stop waiting for it earlier.
    pub fn public(
        genesis: &str,
        fetch: impl Fn(&str, &Meter) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> Option<Self> {
        (genesis == GENESIS).then(|| Self::new(fetch))
    }

    /// The same files with a new time limit.
    pub(super) fn renewed(&self) -> Self {
        Self {
            fetch: self.fetch.clone(),
            stall: self.stall,
            left: Mutex::new(TOTAL),
        }
    }

    /// The published headers, each the parent of the next. Whoever uses them
    /// still has to check their work and rules.
    pub(super) fn recent_headers(
        &self,
        network: &Hash,
        available: impl Fn() -> bool,
    ) -> Result<Option<Vec<Header>>, String> {
        let mut found = None;
        self.within(FILE_TIMEOUT, available, |available| {
            self.fetch_all(
                &HEADERS,
                [()],
                |_| LIST.into(),
                available,
                |(), bytes| {
                    found = headers(&bytes, network);
                    Ok(found.is_some())
                },
            )
        })?;
        Ok(found)
    }

    fn new(
        fetch: impl Fn(&str, &Meter) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> Self {
        Self {
            fetch: Arc::new(fetch),
            stall: STALL,
            left: Mutex::new(TOTAL),
        }
    }

    /// Fetch the files that start at these heights, in order. `keep` returns
    /// false when a receipt does not belong to the selected chain. At most half
    /// of `remaining`, the time left to complete the download, is used.
    pub(super) fn collect(
        &self,
        starts: impl IntoIterator<Item = u64>,
        remaining: Duration,
        available: impl Fn() -> bool,
        mut keep: impl FnMut(Receipts) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        self.within(remaining, available, |available| {
            self.fetch_all(
                &RECEIPTS,
                starts,
                |first| address(*first),
                available,
                |first, bytes| split(first, &bytes).map_or(Ok(false), &mut keep),
            )
        })
    }

    /// Fetch these recent blocks, each named by its height and identity. `keep`
    /// returns false when the bytes are not that block.
    pub(super) fn collect_blocks(
        &self,
        wanted: impl IntoIterator<Item = (u64, Hash)>,
        remaining: Duration,
        available: impl Fn() -> bool,
        mut keep: impl FnMut(u64, Vec<u8>) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        self.within(remaining, available, |available| {
            self.fetch_all(
                &RECENT,
                wanted,
                |(_, id)| block_address(id),
                available,
                |(height, _), bytes| keep(height, bytes),
            )
        })
    }

    /// Use at most half of `remaining` and what is left for all files.
    fn within(
        &self,
        remaining: Duration,
        available: impl Fn() -> bool,
        run: impl FnOnce(&dyn Fn() -> bool) -> Result<Outcome, String>,
    ) -> Result<Outcome, String> {
        let begin = Instant::now();
        let mut left = self
            .left
            .lock()
            .map_err(|_| "history file time is unavailable")?;
        let limit = (*left).min(remaining / 2);
        let result = run(&|| begin.elapsed() < limit && available());
        *left = left.saturating_sub(begin.elapsed());
        result
    }

    /// `keep` returns false when a file cannot be used.
    fn fetch_all<T>(
        &self,
        kind: &Kind,
        wanted: impl IntoIterator<Item = T>,
        address: impl Fn(&T) -> String,
        available: &dyn Fn() -> bool,
        mut keep: impl FnMut(T, Vec<u8>) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        let mut wanted = wanted.into_iter();
        let mut running = VecDeque::new();
        let (mut failures, mut missing) = (0, 0);
        loop {
            if !available() {
                return Ok(Outcome::Finished);
            }
            while running.len() < kind.parallel
                && let Some(file) = wanted.next()
            {
                let Some(download) = self.start(address(&file), file, kind.limit) else {
                    return Ok(Outcome::Retry);
                };
                running.push_back(download);
            }
            let Some(front) = running.front_mut() else {
                return Ok(Outcome::Finished);
            };
            let result = match front.finished() {
                Ok(result) => result,
                Err(RecvTimeoutError::Disconnected) => Err(Failure::Unavailable),
                Err(RecvTimeoutError::Timeout) => {
                    if !available() {
                        return Ok(Outcome::Finished);
                    }
                    if !running
                        .iter_mut()
                        .any(|download| download.stalled(self.stall))
                    {
                        continue;
                    }
                    // The thread ends by its own deadline; nothing waits for it.
                    running.retain(|download| !download.expired);
                    failures += 1;
                    if failures >= MAX_FAILURES {
                        return Ok(Outcome::Retry);
                    }
                    continue;
                }
            };
            let Some(file) = running.pop_front().and_then(|mut front| front.file.take()) else {
                return Ok(Outcome::Finished);
            };
            match result {
                Ok(bytes) => {
                    if !keep(file, bytes)? {
                        return Ok(Outcome::Finished);
                    }
                    failures = 0;
                }
                Err(Failure::Missing) => {
                    missing += 1;
                    if missing > kind.missing {
                        return Ok(Outcome::Finished);
                    }
                }
                Err(Failure::Unavailable) => {
                    failures += 1;
                    if failures >= MAX_FAILURES {
                        return Ok(Outcome::Retry);
                    }
                }
            }
        }
    }

    fn start<T>(&self, address: String, file: T, limit: usize) -> Option<Download<T>> {
        let (send, result) = channel();
        let meter = Arc::new(Meter::new(limit));
        let (fetch, counter) = (self.fetch.clone(), meter.clone());
        std::thread::Builder::new()
            .name("history-file".into())
            .spawn(move || {
                let _ = send.send(fetch(&address, &counter));
            })
            .ok()?;
        Some(Download {
            file: Some(file),
            result,
            meter,
            arrived: None,
            seen: 0,
            changed: Instant::now(),
            expired: false,
        })
    }
}

/// A given up download ends with the next bytes it receives.
impl<T> Drop for Download<T> {
    fn drop(&mut self) {
        self.meter.received.fetch_or(GIVEN_UP, Ordering::Relaxed);
    }
}

struct Download<T> {
    file: Option<T>,
    result: Receiver<Result<Vec<u8>, Failure>>,
    meter: Arc<Meter>,
    /// A complete result that waits for an earlier file.
    arrived: Option<Result<Vec<u8>, Failure>>,
    seen: u64,
    changed: Instant,
    expired: bool,
}

impl<T> Download<T> {
    fn finished(&mut self) -> Result<Result<Vec<u8>, Failure>, RecvTimeoutError> {
        match self.arrived.take() {
            Some(result) => Ok(result),
            None => self.result.recv_timeout(POLL),
        }
    }

    fn stalled(&mut self, limit: Duration) -> bool {
        if self.arrived.is_none() {
            self.arrived = self.result.try_recv().ok();
        }
        if self.arrived.is_some() {
            return false;
        }
        let received = self.meter.received();
        if received != self.seen {
            self.seen = received;
            self.changed = Instant::now();
        }
        self.expired = self.changed.elapsed() >= limit;
        self.expired
    }
}

fn address(first: u64) -> String {
    format!("{BASE}/{first:08}.bin")
}
fn block_address(id: &Hash) -> String {
    format!("{BLOCKS}/{}.bin", crate::local::hex(id))
}

fn headers(bytes: &[u8], network: &Hash) -> Option<Vec<Header>> {
    let (rows, rest) = bytes.strip_prefix(LIST_MAGIC)?.as_chunks::<HEADER_BYTES>();
    let list = rows
        .iter()
        .map(|row| Header::decode(row, network))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let linked = list.windows(2).all(|pair| {
        pair[0].height.checked_add(1) == Some(pair[1].height)
            && pair[0].id().is_ok_and(|id| id == pair[1].parent)
    });
    (rest.is_empty() && !list.is_empty() && linked).then_some(list)
}

/// Read a response body within the size of one file.
pub fn read_body(mut body: impl Read, meter: &Meter) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let mut part = vec![0; 64 * 1024];
    loop {
        let count = body.read(&mut part).map_err(|_| Failure::Unavailable)?;
        if count == 0 {
            return Ok(bytes);
        }
        // The peers supply what an unusually large file holds.
        if !meter.add(count) || bytes.len() + count > meter.limit {
            return Err(Failure::Unavailable);
        }
        bytes.extend_from_slice(&part[..count]);
    }
}

/// macOS always has this program, so the desktop's node needs no HTTP client.
#[cfg(any(target_os = "macos", test))]
pub(super) fn system_download(address: &str, meter: &Meter) -> Result<Vec<u8>, Failure> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/bin/curl")
        .args(["-q", "--silent", "--proto", "=https", "--max-redirs", "0"])
        .args(["--connect-timeout", &CONNECT_TIMEOUT.as_secs().to_string()])
        .args(["--max-time", &FILE_TIMEOUT.as_secs().to_string()])
        // The status follows the body.
        .args([
            "--user-agent",
            "siworld-miner",
            "--write-out",
            "%{http_code}",
            "--",
            address,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::Unavailable)?;
    let body = child
        .stdout
        .take()
        .ok_or(Failure::Unavailable)
        .and_then(|out| read_body(out, meter));
    if body.is_err() {
        let _ = child.kill();
    }
    let finished = child.wait().is_ok_and(|status| status.success());
    let mut bytes = body?;
    let status = bytes.split_off(bytes.len().saturating_sub(3));
    match status.as_slice() {
        b"200" if finished => Ok(bytes),
        b"404" if finished => Err(Failure::Missing),
        _ => Err(Failure::Unavailable),
    }
}

/// Separate one file into its receipts. Only the framing is checked here.
fn split(first: u64, bytes: &[u8]) -> Option<Receipts> {
    let word = |range: std::ops::Range<usize>| -> Option<u64> {
        Some(u64::from_le_bytes(bytes.get(range)?.try_into().ok()?))
    };
    if bytes.len() > MAX_FILE_BYTES
        || bytes.get(..8)? != b"SWE2WRB1"
        || word(137..145)? != first + FILE_BLOCKS - 1
        || word(177..185)? != first
        || u64::from(u16::from_le_bytes(bytes.get(185..187)?.try_into().ok()?)) != FILE_BLOCKS
    {
        return None;
    }
    let mut rest = &bytes[FILE_PREFIX..];
    let mut receipts = Vec::with_capacity(FILE_BLOCKS as usize);
    for height in first..first + FILE_BLOCKS {
        let (length, body) = rest.split_at_checked(4)?;
        let length = u32::from_le_bytes(length.try_into().ok()?) as usize;
        let (receipt, tail) = body.split_at_checked(length)?;
        if receipt.get(..8)? != b"SWE2WLT1" || receipt.get(BINDING)? != &bytes[BINDING] {
            return None;
        }
        receipts.push((height, receipt.to_vec()));
        rest = tail;
    }
    rest.is_empty().then_some(receipts)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// One file in the published format.
    pub(in super::super) fn publish(first: u64, receipts: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = b"SWE2WRB1".to_vec();
        bytes.extend(&receipts[0][BINDING]);
        bytes.extend((first + FILE_BLOCKS - 1).to_le_bytes());
        bytes.extend([6; 32]);
        bytes.extend(first.to_le_bytes());
        bytes.extend((FILE_BLOCKS as u16).to_le_bytes());
        for receipt in receipts {
            bytes.extend((receipt.len() as u32).to_le_bytes());
            bytes.extend(receipt);
        }
        bytes
    }

    pub(in super::super) fn supply(
        fetch: impl Fn(u64) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> Files {
        Files::new(move |address, _| fetch(first_of(address)))
    }
    pub(in super::super) fn supply_blocks(
        fetch: impl Fn(Hash) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> Files {
        Files::new(move |address, _| {
            let name = address.strip_prefix(BLOCKS).unwrap();
            let name = name[1..].strip_suffix(".bin").unwrap();
            fetch(std::array::from_fn(|n| {
                u8::from_str_radix(&name[2 * n..2 * n + 2], 16).unwrap()
            }))
        })
    }
    fn first_of(address: &str) -> u64 {
        let name = address.strip_prefix(BASE).unwrap();
        name[1..].strip_suffix(".bin").unwrap().parse().unwrap()
    }

    fn file(first: u64) -> Vec<u8> {
        let receipts: Vec<_> = (first..first + FILE_BLOCKS)
            .map(|height| [b"SWE2WLT1".as_slice(), &[5; 129], &height.to_le_bytes()].concat())
            .collect();
        publish(first, &receipts)
    }

    fn starts(count: u64) -> impl Iterator<Item = u64> {
        (0..count).map(|index| index * FILE_BLOCKS + 1)
    }

    fn heights(files: &Files, count: u64) -> (Outcome, Vec<u64>) {
        let mut kept = Vec::new();
        let outcome = files
            .collect(
                starts(count),
                TOTAL,
                || true,
                |receipts| {
                    kept.extend(receipts.iter().map(|(height, _)| *height));
                    Ok(true)
                },
            )
            .unwrap();
        (outcome, kept)
    }

    #[test]
    fn files_arrive_in_order_and_stop_at_the_first_unpublished_one() {
        let files = Files::new(|address, _| {
            let first = first_of(address);
            // Later files finish first.
            std::thread::sleep(Duration::from_millis(40u64.saturating_sub(first / 8)));
            if first > 6 * FILE_BLOCKS {
                Err(Failure::Missing)
            } else {
                Ok(file(first))
            }
        });
        let (outcome, kept) = heights(&files, 9);
        assert_eq!(outcome, Outcome::Finished);
        assert_eq!(kept, (1..=6 * FILE_BLOCKS).collect::<Vec<_>>());
    }

    #[test]
    fn a_failed_file_is_skipped_and_repeated_failures_ask_for_a_later_retry() {
        let files = supply(|first| {
            if first == 33 {
                Err(Failure::Unavailable)
            } else {
                Ok(file(first))
            }
        });
        let (outcome, kept) = heights(&files, 4);
        assert_eq!(outcome, Outcome::Finished);
        assert_eq!(kept, (1..=32).chain(65..=128).collect::<Vec<_>>());

        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let files = supply(move |first| {
            seen.lock().unwrap().push(first);
            Err(Failure::Unavailable)
        });
        assert_eq!(heights(&files, 100), (Outcome::Retry, Vec::new()));
        assert!(asked.lock().unwrap().len() <= RECEIPTS.parallel + MAX_FAILURES as usize);
    }

    #[test]
    fn a_connection_without_new_data_is_given_up_while_a_slow_one_is_kept() {
        let limit = Duration::from_millis(600);
        let mut stuck = Files::new(|_, meter| {
            meter.add(1);
            std::thread::sleep(Duration::from_secs(20));
            Err(Failure::Unavailable)
        });
        stuck.stall = limit;
        let started = Instant::now();
        assert_eq!(heights(&stuck, 100), (Outcome::Retry, Vec::new()));
        assert!(started.elapsed() < Duration::from_secs(10));

        let mut slow = Files::new(|address, meter| {
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(200));
                meter.add(1);
            }
            Ok(file(first_of(address)))
        });
        slow.stall = limit;
        assert_eq!(heights(&slow, 2), (Outcome::Finished, (1..=64).collect()));
    }

    #[test]
    fn a_finished_file_waits_for_a_slow_earlier_one() {
        let limit = Duration::from_millis(400);
        let requests = Arc::new(AtomicU64::new(0));
        let asked = requests.clone();
        let mut files = Files::new(move |url, meter| {
            asked.fetch_add(1, Ordering::Relaxed);
            if url == block_address(&[1; 32]) {
                for _ in 0..12 {
                    std::thread::sleep(Duration::from_millis(100));
                    if !meter.add(1) {
                        return Err(Failure::Unavailable);
                    }
                }
            }
            Ok(vec![7])
        });
        files.stall = limit;
        let mut kept = Vec::new();
        files
            .collect_blocks(
                [(1, [1; 32]), (2, [2; 32])],
                Duration::from_secs(60),
                || true,
                |height, _| {
                    kept.push(height);
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(kept, [1, 2]);
        assert_eq!(requests.load(Ordering::Relaxed), 2);
    }
    #[test]
    fn a_slow_service_leaves_time_for_the_peers() {
        let drip = || {
            Files::new(|address, meter| {
                let first = first_of(address);
                // Data keeps arriving, so no download is given up as stalled.
                while meter.add(1) {
                    std::thread::sleep(Duration::from_millis(20));
                    if first == 1 && meter.received() > 10 {
                        return Ok(file(first));
                    }
                }
                Err(Failure::Unavailable)
            })
        };
        let run = |files: &Files, remaining| {
            let (begin, mut kept) = (Instant::now(), 0);
            let outcome = files.collect(
                starts(9),
                remaining,
                || true,
                |receipts| {
                    kept += receipts.len();
                    Ok(true)
                },
            );
            (outcome.unwrap(), kept, begin.elapsed())
        };
        // Half of the remaining time, and what arrived is kept.
        let (outcome, kept, took) = run(&drip(), Duration::from_secs(4));
        assert_eq!((outcome, kept), (Outcome::Finished, 32));
        assert!(took >= Duration::from_secs(2) && took < Duration::from_millis(3500));
        // One limit for all requests of a start.
        let mut files = drip();
        files.left = Mutex::new(Duration::from_secs(1));
        let (outcome, kept, took) = run(&files, TOTAL);
        assert_eq!((outcome, kept), (Outcome::Finished, 32));
        assert!(took < Duration::from_millis(2500));
        let (outcome, kept, took) = run(&files, TOTAL);
        assert_eq!((outcome, kept), (Outcome::Finished, 0));
        assert!(took < Duration::from_millis(500));
    }

    #[test]
    fn damaged_or_foreign_files_and_a_stop_request_end_the_use_of_files() {
        let good = file(33);
        assert_eq!(split(33, &good).unwrap().len(), 32);
        assert!(split(1, &good).is_none());
        assert!(split(33, &good[..good.len() - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(split(33, &longer).is_none());
        let mut other = good.clone();
        other[FILE_PREFIX + 4 + 9] ^= 1;
        assert!(split(33, &other).is_none());

        let files = supply(|first| {
            Ok(if first == 33 {
                b"not a file".to_vec()
            } else {
                file(first)
            })
        });
        assert_eq!(heights(&files, 4), (Outcome::Finished, (1..=32).collect()));
        let mut calls = 0;
        let good = supply(|first| Ok(file(first)));
        let outcome = good.collect(
            starts(9),
            TOTAL,
            || true,
            |_| {
                calls += 1;
                Ok(false)
            },
        );
        assert_eq!((outcome.unwrap(), calls), (Outcome::Finished, 1));
        let stopped = good.collect(starts(9), TOTAL, || false, |_| panic!("stopped"));
        assert_eq!(stopped.unwrap(), Outcome::Finished);
    }

    #[test]
    fn a_list_holds_linked_headers_of_one_network() {
        let mut parent = [9; 32];
        let mut bytes = LIST_MAGIC.to_vec();
        for height in 5..8 {
            let header = Header {
                network: [1; 32],
                height,
                parent,
                timestamp: height,
                target: [255; 32],
                execution_commitment: [4; 32],
                body_commitment: [3; 32],
                nonce: 0,
            };
            parent = header.id().unwrap();
            bytes.extend(header.encode().unwrap());
        }
        let list = headers(&bytes, &[1; 32]).unwrap();
        assert_eq!(list.iter().map(|h| h.height).collect::<Vec<_>>(), [5, 6, 7]);
        assert!(headers(&bytes, &[2; 32]).is_none());
        assert!(headers(&bytes[..bytes.len() - 1], &[1; 32]).is_none());
        assert!(headers(LIST_MAGIC, &[1; 32]).is_none());
        let mut broken = bytes.clone();
        broken.drain(8 + HEADER_BYTES..8 + 2 * HEADER_BYTES);
        assert!(headers(&broken, &[1; 32]).is_none());

        let published = bytes.clone();
        let files = Files::new(move |address, _| {
            (address == LIST)
                .then(|| published.clone())
                .ok_or(Failure::Missing)
        });
        for _ in 0..2 {
            let found = files.renewed().recent_headers(&[1; 32], || true).unwrap();
            assert_eq!(found.unwrap().len(), 3);
        }
        let empty = Files::new(|_, _| Err(Failure::Missing));
        assert!(empty.recent_headers(&[1; 32], || true).unwrap().is_none());
    }
    #[test]
    fn only_the_public_network_has_files_and_a_body_is_bounded() {
        let seen = Arc::new(Mutex::new(String::new()));
        let asked = seen.clone();
        let files = Files::public(GENESIS, move |address, _| {
            *asked.lock().unwrap() = address.to_owned();
            Err(Failure::Missing)
        })
        .unwrap();
        assert_eq!(heights(&files, 1), (Outcome::Finished, Vec::new()));
        assert_eq!(
            *seen.lock().unwrap(),
            "https://history.siworld.io/chain-data/v1/00000001.bin"
        );
        assert!(Files::public(&"0".repeat(64), |_, _| Err(Failure::Missing)).is_none());

        let meter = Meter::new(100_000);
        assert_eq!(
            read_body(&[7u8; 100_000][..], &meter).unwrap().len(),
            100_000
        );
        assert_eq!(meter.received(), 100_000);
        assert_eq!(
            read_body(std::io::repeat(1), &meter),
            Err(Failure::Unavailable)
        );
        assert!(meter.received() < 400_000);
    }

    #[test]
    fn blocks_are_named_by_identity_and_a_few_missing_ones_are_left_to_the_peers() {
        let wanted = |count: u8| (1..=count).map(|n| (u64::from(n), [n; 32]));
        let run = |files: &Files, count, mut keep: Box<dyn FnMut(u64, Vec<u8>) -> bool>| {
            let mut kept = Vec::new();
            let outcome = files.collect_blocks(
                wanted(count),
                TOTAL,
                || true,
                |height, bytes| {
                    kept.push(height);
                    Ok(keep(height, bytes))
                },
            );
            (outcome.unwrap(), kept)
        };
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let files = Files::new(move |address, meter| {
            assert_eq!(meter.limit, MAX_BLOCK_BYTES);
            seen.lock().unwrap().push(address.to_owned());
            let name = address
                .strip_prefix("https://blocks.siworld.io/v1/")
                .unwrap();
            match u8::from_str_radix(&name[..2], 16).unwrap() {
                2 | 5 => Err(Failure::Missing),
                n => Ok(vec![n; 3]),
            }
        });
        let same = |height: u64, bytes: Vec<u8>| bytes == [height as u8; 3];
        assert_eq!(
            run(&files, 8, Box::new(same)),
            (Outcome::Finished, vec![1, 3, 4, 6, 7, 8])
        );
        assert_eq!(
            asked.lock().unwrap()[0].len(),
            "https://blocks.siworld.io/v1/".len() + 64 + 4
        );
        // Bytes of another block end the use of this service.
        let (outcome, kept) = run(&files, 8, Box::new(|height, _| height != 3));
        assert_eq!((outcome, kept), (Outcome::Finished, vec![1, 3]));
        // Nothing published yet.
        asked.lock().unwrap().clear();
        let seen = asked.clone();
        let none = Files::new(move |_, _| {
            seen.lock().unwrap().push(String::new());
            Err(Failure::Missing)
        });
        assert_eq!(run(&none, 40, Box::new(same)), (Outcome::Finished, vec![]));
        assert!(asked.lock().unwrap().len() <= RECENT.missing as usize + RECENT.parallel + 1);
        let failing = Files::new(|_, _| Err(Failure::Unavailable));
        assert_eq!(run(&failing, 40, Box::new(same)), (Outcome::Retry, vec![]));
    }

    #[test]
    #[ignore = "requires the public file service"]
    fn the_system_program_downloads_a_published_file() {
        let received = Meter::new(MAX_FILE_BYTES);
        let bytes = system_download(&address(1), &received).unwrap();
        assert_eq!(split(1, &bytes).unwrap().len(), 32);
        assert!(received.received() >= bytes.len() as u64);
        assert_eq!(
            system_download(&address(99_999_969), &received),
            Err(Failure::Missing)
        );
        assert_eq!(
            system_download("http://history.siworld.io/", &received),
            Err(Failure::Unavailable)
        );
    }

    /// Published files must authenticate with the node's own receipt decoder.
    /// The sample directory holds `genesis.bin` and files named by first height.
    #[test]
    #[ignore = "requires downloaded public files"]
    fn published_files_authenticate() {
        use crate::eng2::wallet_history::codec::{Context, HEADER_BYTES, ReceiptBlock};
        let sample = std::path::PathBuf::from(std::env::var("SIWORLD_HISTORY_SAMPLE").unwrap());
        let genesis = std::fs::read(sample.join("genesis.bin")).unwrap();
        let id = crate::eng2::genesis::Genesis::decode(&genesis)
            .unwrap()
            .id();
        let context = Context::from_genesis(&genesis, id).unwrap();
        let mut checked = 0;
        for entry in std::fs::read_dir(&sample).unwrap().filter_map(Result::ok) {
            let name = entry.file_name().into_string().unwrap();
            let Some(first) = name.strip_suffix(".bin").and_then(|name| name.parse().ok()) else {
                continue;
            };
            for (height, receipt) in split(first, &std::fs::read(entry.path()).unwrap()).unwrap() {
                let header = receipt[BINDING.end..BINDING.end + HEADER_BYTES]
                    .try_into()
                    .unwrap();
                let block = ReceiptBlock::decode(&context, header, &receipt).unwrap();
                assert_eq!(block.header().height, height);
                let mut damaged = receipt.clone();
                *damaged.last_mut().unwrap() ^= 1;
                assert!(ReceiptBlock::decode(&context, header, &damaged).is_err());
                checked += 1;
            }
        }
        assert!(checked > 0);
        eprintln!("authenticated {checked} published receipts");
    }
}
