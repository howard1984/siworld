//! Finalized receipts published as fixed files, 32 blocks per file.
//!
//! The files only take load off the network and speed up the first start.
//! Nothing in them is trusted: a receipt is kept only after it authenticates
//! completely against a header the miner has already selected. When a file is
//! missing, slow or damaged, the peers of the signed offer supply the rest.
//!
//! The program that starts the miner supplies the download. This crate keeps no
//! HTTP client: its dependency lock is part of the network's proof profile.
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
const GENESIS: &str = "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068";
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const FILE_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const FILE_BLOCKS: u64 = 32;
pub(super) const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Downloads in progress and the file being checked.
pub(super) const MEMORY_BYTES: usize = (PARALLEL + 2) * MAX_FILE_BYTES;
/// Magic, network, genesis, rules, profile, fee mode, height, tip, first, count.
const FILE_PREFIX: usize = 187;
const BINDING: std::ops::Range<usize> = 8..137;
const PARALLEL: usize = 4;
/// A download that receives nothing for this long is given up.
const STALL: Duration = Duration::from_secs(10);
/// Set in the received byte count when nothing waits for the download.
const GIVEN_UP: u64 = 1 << 63;
const POLL: Duration = Duration::from_millis(200);
const MAX_FAILURES: u32 = 3;
/// All downloads of one start together. A slow service must leave the peers
/// enough time to supply the rest.
const TOTAL: Duration = Duration::from_secs(30 * 60);
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// This file is not published yet.
    Missing,
    Unavailable,
    Damaged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// Every published file was used, or the files cannot help any further.
    Finished,
    /// The service did not answer well. Ask again later.
    Retry,
}

type Receipts = Vec<(u64, Vec<u8>)>;
type Fetch = Arc<dyn Fn(u64, &AtomicU64) -> Result<Vec<u8>, Failure> + Send + Sync>;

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
        fetch: impl Fn(&str, &AtomicU64) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> Option<Self> {
        (genesis == GENESIS)
            .then(|| Self::new(move |first, received| fetch(&address(first), received)))
    }

    fn new(
        fetch: impl Fn(u64, &AtomicU64) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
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
        keep: impl FnMut(Receipts) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        let begin = Instant::now();
        let mut left = self
            .left
            .lock()
            .map_err(|_| "history file time is unavailable")?;
        let limit = (*left).min(remaining / 2);
        let result = self.fetch_all(starts, || begin.elapsed() < limit && available(), keep);
        *left = left.saturating_sub(begin.elapsed());
        result
    }

    fn fetch_all(
        &self,
        starts: impl IntoIterator<Item = u64>,
        available: impl Fn() -> bool,
        mut keep: impl FnMut(Receipts) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        let mut starts = starts.into_iter();
        let mut running = VecDeque::new();
        let mut failures = 0;
        loop {
            if !available() {
                return Ok(Outcome::Finished);
            }
            while running.len() < PARALLEL
                && let Some(first) = starts.next()
            {
                let Some(download) = self.start(first) else {
                    return Ok(Outcome::Retry);
                };
                running.push_back(download);
            }
            let Some(front) = running.front() else {
                return Ok(Outcome::Finished);
            };
            let first = front.first;
            let result = match front.result.recv_timeout(POLL) {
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
            running.pop_front();
            match result.and_then(|bytes| split(first, &bytes).ok_or(Failure::Damaged)) {
                Ok(receipts) => {
                    if !keep(receipts)? {
                        return Ok(Outcome::Finished);
                    }
                    failures = 0;
                }
                // Later files are not published yet.
                Err(Failure::Missing) => return Ok(Outcome::Finished),
                Err(Failure::Damaged) => return Ok(Outcome::Finished),
                Err(Failure::Unavailable) => {
                    failures += 1;
                    if failures >= MAX_FAILURES {
                        return Ok(Outcome::Retry);
                    }
                }
            }
        }
    }

    fn start(&self, first: u64) -> Option<Download> {
        let (send, result) = channel();
        let received = Arc::new(AtomicU64::new(0));
        let (fetch, counter) = (self.fetch.clone(), received.clone());
        std::thread::Builder::new()
            .name("history-file".into())
            .spawn(move || {
                let _ = send.send(fetch(first, &counter));
            })
            .ok()?;
        Some(Download {
            first,
            result,
            received,
            seen: 0,
            changed: Instant::now(),
            expired: false,
        })
    }
}

/// A given up download ends with the next bytes it receives.
impl Drop for Download {
    fn drop(&mut self) {
        self.received.fetch_or(GIVEN_UP, Ordering::Relaxed);
    }
}

struct Download {
    first: u64,
    result: Receiver<Result<Vec<u8>, Failure>>,
    received: Arc<AtomicU64>,
    seen: u64,
    changed: Instant,
    expired: bool,
}

impl Download {
    fn stalled(&mut self, limit: Duration) -> bool {
        let received = self.received.load(Ordering::Relaxed);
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

/// Read a response body within the size of one file.
pub fn read_body(mut body: impl Read, received: &AtomicU64) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let mut part = vec![0; 64 * 1024];
    loop {
        let count = body.read(&mut part).map_err(|_| Failure::Unavailable)?;
        if count == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&part[..count]);
        let before = received.fetch_add(count as u64, Ordering::Relaxed);
        // The peers supply the receipts of an unusually large file.
        if bytes.len() > MAX_FILE_BYTES || before & GIVEN_UP != 0 {
            return Err(Failure::Unavailable);
        }
    }
}

/// macOS always has this program, so the desktop's node needs no HTTP client.
#[cfg(any(target_os = "macos", test))]
pub(super) fn system_download(address: &str, received: &AtomicU64) -> Result<Vec<u8>, Failure> {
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
        .and_then(|out| read_body(out, received));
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
        Files::new(move |first, _| fetch(first))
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
        let files = Files::new(|first, _| {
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
        let files = Files::new(|first, _| {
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
        let files = Files::new(move |first, _| {
            seen.lock().unwrap().push(first);
            Err(Failure::Unavailable)
        });
        assert_eq!(heights(&files, 100), (Outcome::Retry, Vec::new()));
        assert!(asked.lock().unwrap().len() <= PARALLEL + MAX_FAILURES as usize);
    }

    #[test]
    fn a_connection_without_new_data_is_given_up_while_a_slow_one_is_kept() {
        let limit = Duration::from_millis(600);
        let mut stuck = Files::new(|_, received| {
            received.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_secs(20));
            Err(Failure::Unavailable)
        });
        stuck.stall = limit;
        let started = Instant::now();
        assert_eq!(heights(&stuck, 100), (Outcome::Retry, Vec::new()));
        assert!(started.elapsed() < Duration::from_secs(10));

        let mut slow = Files::new(|first, received| {
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(200));
                received.fetch_add(1, Ordering::Relaxed);
            }
            Ok(file(first))
        });
        slow.stall = limit;
        assert_eq!(heights(&slow, 2), (Outcome::Finished, (1..=64).collect()));
    }

    #[test]
    fn a_slow_service_leaves_time_for_the_peers() {
        let drip = || {
            Files::new(|first, received| {
                // Data keeps arriving, so no download is given up as stalled.
                while received.fetch_add(1, Ordering::Relaxed) & GIVEN_UP == 0 {
                    std::thread::sleep(Duration::from_millis(20));
                    if first == 1 && received.load(Ordering::Relaxed) > 10 {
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

        let files = Files::new(|first, _| {
            Ok(if first == 33 {
                b"not a file".to_vec()
            } else {
                file(first)
            })
        });
        assert_eq!(heights(&files, 4), (Outcome::Finished, (1..=32).collect()));
        let mut calls = 0;
        let good = Files::new(|first, _| Ok(file(first)));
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

        let received = AtomicU64::new(0);
        assert_eq!(
            read_body(&[7u8; 100_000][..], &received).unwrap().len(),
            100_000
        );
        assert_eq!(received.load(Ordering::Relaxed), 100_000);
        assert_eq!(
            read_body(std::io::repeat(1), &received),
            Err(Failure::Unavailable)
        );
    }

    #[test]
    #[ignore = "requires the public file service"]
    fn the_system_program_downloads_a_published_file() {
        let received = AtomicU64::new(0);
        let bytes = system_download(&address(1), &received).unwrap();
        assert_eq!(split(1, &bytes).unwrap().len(), 32);
        assert!(received.load(Ordering::Relaxed) >= bytes.len() as u64);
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
