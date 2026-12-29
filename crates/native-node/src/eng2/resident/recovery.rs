//! The last help for a miner that no longer follows the network: a new start.
//!
//! Peers and published files repair an ordinary gap while the node runs. A
//! fault inside the running node, such as a store that must be opened again or
//! a wait that never ends, needs a new process. The published list of recent
//! blocks shows that the network went on without this node.
use super::{Shared, history_files::Files};
use crate::{service, wire::Hash};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Why the node ends. Whoever runs it starts it again.
pub const RESTART: &str = "The miner starts again because it no longer follows the network";
/// The exit status for this reason.
pub const RESTART_STATUS: i32 = 75;
const FILE: &str = "recovery.json";
const POLL: Duration = Duration::from_secs(15);
/// The time without any new block. Every block, also one of another branch
/// after a switch, starts it again.
const PATIENCE: Duration = Duration::from_secs(30 * 60);
/// Verifying another branch takes a while on a slow computer.
const SWITCH_PATIENCE: Duration = Duration::from_secs(60 * 60);
/// The list is only read once the time has passed.
const ASK_AGAIN: Duration = Duration::from_secs(5 * 60);
/// A start that did not help is repeated after 1, 2, 4 and at most 8 hours.
const MAX_DOUBLINGS: u32 = 4;
const MAX_PATIENCE: Duration = Duration::from_secs(8 * 60 * 60);
const BEHIND: u64 = 4;
const LAST_LOOK: Duration = Duration::from_secs(1);
const LAST_LOOKS: u32 = 60;
/// An orderly end closes the store. A node that cannot end is ended.
const GRACE: Duration = Duration::from_secs(5 * 60);

type Head = (u64, Hash);

/// What earlier starts at the same block already tried.
fn earlier(path: &Path, head: Option<Head>) -> u32 {
    let saved = std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let Some(saved) = saved else { return 0 };
    let same = head.is_none_or(|(_, id)| saved["block"] == crate::local::hex(&id));
    let starts = saved["starts"]
        .as_u64()
        .and_then(|starts| starts.try_into().ok());
    starts.filter(|_| same).unwrap_or(0)
}

struct Stuck {
    head: Option<Head>,
    since: Instant,
    asked: Option<Instant>,
}

impl Stuck {
    fn new(now: Instant) -> Self {
        Self {
            head: None,
            since: now,
            asked: None,
        }
    }

    /// `head` is absent when the node cannot tell it, which is no progress.
    fn observe(&mut self, head: Option<Head>, now: Instant) {
        if head.is_some() && head != self.head {
            *self = Self {
                head,
                ..Self::new(now)
            };
        }
    }

    fn due(&self, starts: u32, switching: bool, now: Instant) -> bool {
        let patience = if switching { SWITCH_PATIENCE } else { PATIENCE };
        let patience = (patience * (1 << starts.min(MAX_DOUBLINGS))).min(MAX_PATIENCE);
        now.duration_since(self.since) >= patience
            && self
                .asked
                .is_none_or(|asked| now.duration_since(asked) >= ASK_AGAIN)
    }

    fn behind(&self, network: u64) -> bool {
        network
            >= self
                .head
                .map_or(0, |(height, _)| height)
                .saturating_add(BEHIND)
    }
}

/// Runs until the node stops, or asks for a new start and makes sure of it.
pub(super) fn run(shared: Arc<Shared>, files: Files, directory: &Path, restart: &AtomicBool) {
    let path = directory.join(FILE);
    let mut stuck = Stuck::new(Instant::now());
    let mut network = None;
    let mut switching = false;
    // A node that never releases its owner makes no progress either. What it
    // did when it was last seen still counts.
    let mut look = |network: &mut Option<Hash>, switching: &mut bool| match shared.owner.try_lock()
    {
        Ok(owner) => {
            *network = Some(owner.engine().genesis().config().network);
            *switching = matches!(
                owner.reorganization_status(),
                "verifying_shadow_branch" | "applying_validated_branch"
            );
            Some(owner.head().ok().map(|head| (head.height, head.id)))
        }
        Err(TryLockError::WouldBlock) => Some(None),
        Err(TryLockError::Poisoned(_)) => None,
    };
    loop {
        if !super::catch_up::pause(&shared, POLL) {
            return;
        }
        let Some(head) = look(&mut network, &mut switching) else {
            return;
        };
        let now = Instant::now();
        stuck.observe(head, now);
        let starts = earlier(&path, stuck.head);
        let Some(id) = network.filter(|_| stuck.due(starts, switching, now)) else {
            continue;
        };
        stuck.asked = Some(now);
        let list = files
            .renewed()
            .recent_headers(&id, || !shared.cancel.is_cancelled());
        let Ok(Some(newest)) = list.map(|list| list.and_then(|list| list.last().map(|h| h.height)))
        else {
            continue;
        };
        // The node may have gone on, or been stopped, while the list was read.
        // An owner that works on a block gets a moment to finish it.
        let mut head = None;
        for _ in 0..LAST_LOOKS {
            match look(&mut network, &mut switching) {
                None => return,
                Some(None) if super::catch_up::pause(&shared, LAST_LOOK) => (),
                Some(None) => return,
                Some(seen) => {
                    head = seen;
                    break;
                }
            }
        }
        let read = Instant::now();
        stuck.observe(head, read);
        stuck.asked = None;
        let still = stuck.due(starts, switching, read) && stuck.behind(newest);
        stuck.asked = Some(now);
        if !still {
            continue;
        }
        if shared.cancel.is_cancelled() {
            return;
        }
        let (height, block) = stuck.head.unwrap_or_default();
        eprintln!(
            "{RESTART}: no new block for {} minutes at height {height}, the network is at {newest}",
            now.duration_since(stuck.since).as_secs() / 60
        );
        let saved = json!({
            "block": crate::local::hex(&block),
            "height": height,
            "starts": starts.saturating_add(1),
        });
        // Without this note the next start waits as long as the first one did.
        if let Err(error) = service::atomic_json(&path, &saved) {
            eprintln!("{error}");
        }
        restart.store(true, Ordering::Release);
        drop(shared);
        std::thread::sleep(GRACE);
        std::process::exit(RESTART_STATUS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_long_time_without_blocks_behind_the_network_asks_for_a_new_start() {
        let start = Instant::now();
        let at = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let mut stuck = Stuck::new(start);
        stuck.observe(Some((100, [1; 32])), at(1));
        assert!(!stuck.due(0, false, at(30)));
        assert!(stuck.due(0, false, at(31)));
        // Neither the same block nor an unknown one is progress.
        stuck.observe(Some((100, [1; 32])), at(20));
        stuck.observe(None, at(25));
        assert!(stuck.due(0, false, at(31)));
        assert!(!stuck.due(0, true, at(60)));
        assert!(stuck.due(0, true, at(61)));
        for (starts, minutes) in [(1, 60), (2, 120), (3, 240), (4, 480), (9, 480)] {
            assert!(!stuck.due(starts, false, at(minutes)));
            assert!(stuck.due(starts, false, at(minutes + 1)));
            assert!(!stuck.due(starts, true, at(480.min(minutes * 2))));
            assert!(stuck.due(starts, true, at(480.min(minutes * 2) + 1)));
        }
        stuck.asked = Some(at(31));
        assert!(!stuck.due(0, false, at(35)));
        assert!(stuck.due(0, false, at(36)));
        assert!(!stuck.behind(100));
        assert!(!stuck.behind(103));
        assert!(stuck.behind(104));
        // A switch to another branch of the same height is progress.
        stuck.observe(Some((100, [2; 32])), at(40));
        assert!(!stuck.due(0, false, at(69)));
        assert!(stuck.due(0, false, at(70)));
    }

    #[test]
    fn a_new_start_remembers_only_what_was_tried_at_the_same_block() {
        let mut entropy = [0; 8];
        getrandom::fill(&mut entropy).unwrap();
        let path = std::env::temp_dir().join(format!("recovery-{}", crate::local::hex(&entropy)));
        assert_eq!(earlier(&path, Some((7, [1; 32]))), 0);
        std::fs::write(
            &path,
            json!({"block": crate::local::hex(&[1; 32]), "height": 7, "starts": 2}).to_string(),
        )
        .unwrap();
        assert_eq!(earlier(&path, Some((7, [1; 32]))), 2);
        assert_eq!(earlier(&path, None), 2);
        assert_eq!(earlier(&path, Some((8, [2; 32]))), 0);
        std::fs::write(&path, "{").unwrap();
        assert_eq!(earlier(&path, None), 0);
        std::fs::remove_file(path).unwrap();
    }
}
