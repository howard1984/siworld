//! Helps a miner that no longer advances with published recent blocks.
//!
//! A miner far from its peers, or with very few of them, may fail to receive
//! complete blocks of about 10 MB and then stays where it is. The published
//! files are another way to get the same blocks. They carry no authority: every
//! block takes the path of a block received from a peer and is verified
//! completely before it changes anything.
use super::{
    super::{body::Body, driver::Driver, header::Header},
    Shared,
    history_files::{self, Files},
};
use crate::wire::Hash;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_secs(5);
/// Blocks are five minutes apart on average, so most waits need no help. The
/// list of headers is small and cached, and asking for it costs little.
const AFTER: Duration = Duration::from_secs(3 * 60);
/// A miner that starts behind the chain gets help sooner.
const AFTER_START: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(2 * 60);
const LONGEST_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// The node itself refuses to give up more of its own blocks.
const MAX_DEPTH: u64 = 24;

/// Decides when to ask.
struct Watch {
    head: Option<(u64, Hash)>,
    next: Instant,
    interval: Duration,
}

impl Watch {
    fn new(now: Instant) -> Self {
        Self {
            head: None,
            next: now + AFTER_START,
            interval: INTERVAL,
        }
    }

    fn due(&mut self, head: (u64, Hash), now: Instant) -> bool {
        if self.head != Some(head) {
            // The first look keeps the shorter wait of a start.
            if self.head.replace(head).is_some() {
                self.next = now + AFTER;
                self.interval = INTERVAL;
            }
            return false;
        }
        now >= self.next
    }

    fn asked(&mut self, result: Round, now: Instant) {
        self.interval = match result {
            Round::Nothing | Round::Helped => INTERVAL,
            // Files that cannot be used must not be asked for again and again.
            Round::Failed => (self.interval * 2).min(LONGEST_INTERVAL),
        };
        self.next = now + self.interval;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Round {
    /// The published chain has nothing for this miner.
    Nothing,
    Helped,
    Failed,
}

/// The published blocks that this node lacks: those after the newest block that
/// it shares with the list. `canonical` returns the accepted block at a height.
fn missing(
    list: &[Header],
    head: u64,
    mut canonical: impl FnMut(u64) -> Result<Hash, String>,
) -> Result<Vec<Header>, String> {
    if list.last().is_none_or(|last| last.height <= head) {
        return Ok(Vec::new());
    }
    for (index, header) in list.iter().enumerate().rev() {
        let below = header
            .height
            .checked_sub(1)
            .ok_or("invalid published header")?;
        if below > head {
            continue;
        }
        if head - below > MAX_DEPTH {
            break;
        }
        if canonical(below)? == header.parent {
            return Ok(list[index..].to_vec());
        }
    }
    Ok(Vec::new())
}

/// Give one checked block to the chain owner. False when it does not fit now.
fn admit(owner: &mut Driver, header: &Header, body: &Body) -> Result<bool, String> {
    if !owner.activities_allowed() {
        return Ok(false);
    }
    let head = owner.head()?;
    if head.height >= header.height && owner.header(header.height)?.id() == header.id() {
        return Ok(true);
    }
    if head.height.checked_add(1) == Some(header.height) && head.id == header.parent {
        owner.accept(header, body)?;
        return Ok(true);
    }
    // Another branch. The node compares the work and switches by itself.
    owner.retain_fast_body(header, body)
}

pub(super) fn run(shared: Arc<Shared>, files: Files) {
    let mut watch = Watch::new(Instant::now());
    while !shared.cancel.is_cancelled() {
        if !pause(&shared, POLL) {
            return;
        }
        let head = match shared.owner.lock() {
            Ok(owner) if owner.activities_allowed() => owner.head(),
            Ok(_) => continue,
            Err(_) => return,
        };
        let Ok(head) = head else { continue };
        if !watch.due((head.height, head.id), Instant::now()) {
            continue;
        }
        let result = round(&shared, &files.renewed()).unwrap_or_else(|error| {
            eprintln!("Published blocks were not used: {error}");
            Round::Failed
        });
        watch.asked(result, Instant::now());
    }
}

/// False when the node stops.
pub(super) fn pause(shared: &Shared, time: Duration) -> bool {
    let begin = Instant::now();
    while begin.elapsed() < time {
        if shared.cancel.is_cancelled() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

fn round(shared: &Shared, files: &Files) -> Result<Round, String> {
    let available = || !shared.cancel.is_cancelled();
    let network = lock(shared)?.engine().genesis().config().network;
    // A service that is away or without a list is asked less and less often.
    let Some(list) = files.recent_headers(&network, available)? else {
        return Err("the list of recent blocks is unavailable".into());
    };
    let (wanted, policy) = {
        let owner = lock(shared)?;
        let head = owner.head()?.height;
        let wanted = missing(&list, head, |height| {
            if height == 0 {
                return Ok(owner.engine().genesis().id());
            }
            let header = owner.header(height)?;
            header.id().map_err(|_| "invalid accepted header".into())
        })?;
        // Blocks of another branch stay here until the node has switched to it.
        let mut kept = 0;
        for header in &wanted {
            let id = header.id().map_err(|_| "invalid published header")?;
            if owner.branch_block_size(id)?.is_none() {
                break;
            }
            kept += 1;
        }
        (wanted[kept..].to_vec(), owner.engine().body_policy())
    };
    if wanted.is_empty() {
        return Ok(Round::Nothing);
    }
    // Two downloads and the decoded block share one bounded reservation.
    let Ok(_memory) = shared.budget.reserve(2 * history_files::BLOCK_MEMORY_BYTES) else {
        return Ok(Round::Nothing);
    };
    let mut ids = Vec::with_capacity(wanted.len());
    for header in &wanted {
        ids.push((
            header.height,
            header.id().map_err(|_| "invalid published header")?,
        ));
    }
    let first = wanted[0].height;
    let (mut used, mut failure) = (0u32, None);
    files.collect_blocks(ids, history_files::TOTAL * 2, available, |height, bytes| {
        let index = usize::try_from(height - first).map_err(|_| "block index overflow")?;
        // Every block needs the one before it. The rest waits for the next time.
        if index != used as usize {
            return Ok(false);
        }
        let header = &wanted[index];
        if header.verify_body(&bytes, policy.max_body_bytes).is_err() {
            failure = Some("a published block is damaged".to_owned());
            return Ok(false);
        }
        let body = Body::decode(&bytes, header.network, header.height, policy)?;
        let mut owner = lock(shared)?;
        match admit(&mut owner, header, &body) {
            Ok(true) => {
                shared.observe_mining_head(&owner);
                used += 1;
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(error) => {
                failure = Some(error);
                Ok(false)
            }
        }
    })?;
    if used > 0 {
        eprintln!(
            "Received {used} blocks from the published files, up to height {}",
            first + u64::from(used) - 1
        );
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(if used > 0 {
        Round::Helped
    } else {
        Round::Failed
    })
}

fn lock(shared: &Shared) -> Result<std::sync::MutexGuard<'_, Driver>, String> {
    shared
        .owner
        .lock()
        .map_err(|_| "resident owner lock poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(first: u64, count: u64, parent: Hash, tag: u8) -> Vec<Header> {
        let mut parent = parent;
        (first..first + count)
            .map(|height| {
                let header = Header {
                    network: [1; 32],
                    height,
                    parent,
                    timestamp: height * 300,
                    target: [255; 32],
                    execution_commitment: [tag; 32],
                    body_commitment: [3; 32],
                    nonce: height,
                };
                parent = header.id().unwrap();
                header
            })
            .collect()
    }
    fn heights(list: &[Header], own: &[Header]) -> Vec<u64> {
        let head = own.last().map_or(0, |last| last.height);
        missing(list, head, |height| {
            own.iter()
                .find(|header| header.height == height)
                .map(|header| header.id().unwrap())
                .ok_or_else(|| "no such block".into())
        })
        .unwrap()
        .iter()
        .map(|header| header.height)
        .collect()
    }

    #[test]
    fn the_blocks_after_the_newest_shared_one_are_missing() {
        let all = chain(100, 60, [9; 32], 1);
        let list = &all[10..];
        // Behind on the same chain, at the end of it and ahead of the list.
        assert_eq!(heights(list, &all[..21]), (121..160).collect::<Vec<_>>());
        assert!(heights(list, &all).is_empty());
        assert!(heights(&all[10..50], &all).is_empty());
        // The list begins directly after this node's block, or too late.
        assert_eq!(heights(list, &all[..10]), (110..160).collect::<Vec<_>>());
        assert!(heights(list, &all[..9]).is_empty());
        assert!(heights(&[], &all[..21]).is_empty());

        // On a branch of its own that left the chain after block 120.
        let branch = |count| {
            let mut own = all[..21].to_vec();
            own.extend(chain(121, count, all[20].id().unwrap(), 2));
            own
        };
        assert_eq!(heights(list, &branch(4)), (121..160).collect::<Vec<_>>());
        assert_eq!(heights(list, &branch(MAX_DEPTH)).len(), 39);
        assert!(heights(list, &branch(MAX_DEPTH + 1)).is_empty());
        // A longer branch of its own needs nothing.
        assert!(heights(&all[10..25], &branch(4)).is_empty());
        // A list of another chain.
        assert!(heights(&chain(110, 60, [7; 32], 3), &all[..21]).is_empty());
    }

    #[test]
    fn help_is_asked_only_after_a_wait_and_less_often_when_it_fails() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut watch = Watch::new(start);
        let (first, second) = ((1, [1; 32]), (2, [2; 32]));
        assert!(!watch.due(first, at(5)));
        assert!(!watch.due(first, at(55)));
        assert!(watch.due(first, at(60)));
        watch.asked(Round::Nothing, at(61));
        assert!(!watch.due(first, at(180)));
        assert!(watch.due(first, at(181)));
        // A new block starts the longer wait again.
        assert!(!watch.due(second, at(200)));
        assert!(!watch.due(second, at(379)));
        assert!(watch.due(second, at(380)));
        let mut now = 380;
        for wait in [240, 480, 960, 1800, 1800] {
            watch.asked(Round::Failed, at(now));
            assert!(!watch.due(second, at(now + wait - 1)));
            assert!(watch.due(second, at(now + wait)));
            now += wait;
        }
        watch.asked(Round::Helped, at(now));
        assert!(watch.due(second, at(now + 120)));
    }
}
