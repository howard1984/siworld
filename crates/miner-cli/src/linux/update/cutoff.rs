//! The CLI lease gives the resident sole write ownership of the height watermark.

use super::{
    ORIGIN, STATE_FILE, Version, bounded, compatible_targets, open_state, private,
    required_version, trust, write_private,
};
use rustix::fs::OFlags;
use siworld_native_node::eng2::resident::{MiningHold, MiningPolicy};
use siworld_update_policy::{Trust, state::PolicyHistory};
use std::path::PathBuf;
use std::{
    fs,
    fs::OpenOptions,
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) const HEIGHT_FILE: &str = "update-canonical-height";

pub(super) fn read_height(path: &Path) -> Result<Option<u64>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path.join(HEIGHT_FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Cannot open the canonical update height".into()),
    };
    private(&file)?;
    let height = bounded(file, 8)?
        .try_into()
        .map_err(|_| "Invalid saved canonical update height")?;
    Ok(Some(u64::from_le_bytes(height)))
}

#[derive(Eq, PartialEq)]
struct StateFile {
    device: u64,
    inode: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn state_file(path: &Path) -> Result<Option<StateFile>, String> {
    match fs::symlink_metadata(path.join(STATE_FILE)) {
        Ok(metadata) => Ok(Some(StateFile {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("Cannot inspect the saved update state".into()),
    }
}

struct Gate {
    path: PathBuf,
    trust: Result<Trust, String>,
    origin: &'static str,
    running: Version,
    targets: &'static [&'static str],
    high_seen: u64,
    persisted: Option<u64>,
    policy: Option<(StateFile, PolicyHistory)>,
}

impl Gate {
    fn observe(&mut self, height: u64) -> Option<MiningHold> {
        self.high_seen = self.high_seen.max(height);
        self.evaluate()
            .unwrap_or(Some(MiningHold::UpdatePolicyUnavailable))
    }

    fn evaluate(&mut self) -> Result<Option<MiningHold>, String> {
        let prior = match self.persisted {
            Some(prior) => Some(prior),
            None => read_height(&self.path)?,
        };
        let high = prior.map_or(self.high_seen, |prior| prior.max(self.high_seen));
        if prior != Some(high) {
            // Use a separate resident-owned file. The update command holds the
            // policy writer lock through service stop and restart.
            write_private(&self.path, HEIGHT_FILE, &high.to_le_bytes())?;
        }
        self.persisted = Some(high);

        let Some(file) = state_file(&self.path)? else {
            return if self.policy.is_some() {
                Err("Previously authenticated update policy is missing".into())
            } else {
                Ok(None)
            };
        };
        if self
            .policy
            .as_ref()
            .is_none_or(|(previous, _)| *previous != file)
        {
            let trust = self.trust.as_ref().map_err(|error| error.clone())?;
            let (_, history) = open_state(&self.path, trust, self.origin)?
                .ok_or("Saved update policy disappeared")?;
            self.policy = Some((file, history));
        }
        let (_, history) = self.policy.as_mut().expect("authenticated policy cached");
        history.observe_verified_height(high);
        Ok(required_version(history, self.running, self.targets)
            .map(|_| MiningHold::UpdateRequired))
    }
}

pub(in crate::linux) fn mining_policy(path: &Path) -> MiningPolicy {
    let mut gate = Gate {
        path: path.to_owned(),
        trust: trust(),
        origin: ORIGIN,
        running: Version::parse(env!("CARGO_PKG_VERSION")).expect("stable Linux miner version"),
        targets: compatible_targets(),
        high_seen: 0,
        persisted: None,
        policy: None,
    };
    MiningPolicy::new(move |height| gate.observe(height))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::update::{
        acquire, save_feed,
        tests::{MANDATORY, ORIGIN, PUBLIC, SIG, TestRoot},
    };

    fn gate(path: &Path, version: &str) -> Gate {
        Gate {
            path: path.to_owned(),
            trust: Ok(Trust::from_minisign(PUBLIC).unwrap()),
            origin: ORIGIN,
            running: Version::parse(version).unwrap(),
            targets: &["linux-x86_64-baseline", "linux-x86_64-v3"],
            high_seen: 0,
            persisted: None,
            policy: None,
        }
    }

    fn save(path: &Path) {
        save_feed(
            path,
            &Trust::from_minisign(PUBLIC).unwrap(),
            ORIGIN,
            MANDATORY,
            SIG,
        )
        .unwrap();
    }

    #[test]
    fn authenticated_cutoff_survives_writer_lock_reorg_and_restart() {
        let root = TestRoot::new();
        save(&root.0);
        let mut running = gate(&root.0, "0.1.1");
        assert_eq!(running.observe(119), None);
        let writer = acquire(&root.0).unwrap();
        assert_eq!(running.observe(120), Some(MiningHold::UpdateRequired));
        assert_eq!(running.observe(119), Some(MiningHold::UpdateRequired));
        assert_eq!(
            gate(&root.0, "0.1.1").observe(119),
            Some(MiningHold::UpdateRequired)
        );
        assert_eq!(gate(&root.0, "0.1.2").observe(119), None);
        assert_eq!(read_height(&root.0).unwrap(), Some(120));
        drop(writer);
    }

    #[test]
    fn policy_loaded_after_deadline_stops_even_on_a_lower_canonical_head() {
        let root = TestRoot::new();
        let mut running = gate(&root.0, "0.1.1");
        assert_eq!(running.observe(120), None);
        save(&root.0);
        assert_eq!(running.observe(119), Some(MiningHold::UpdateRequired));
        fs::remove_file(root.0.join(STATE_FILE)).unwrap();
        assert_eq!(
            running.observe(119),
            Some(MiningHold::UpdatePolicyUnavailable)
        );
    }

    #[test]
    fn bad_signed_state_or_bad_height_never_grants_mining_permission() {
        let root = TestRoot::new();
        save(&root.0);
        let mut stored: super::super::Stored =
            serde_json::from_slice(&fs::read(root.0.join(STATE_FILE)).unwrap()).unwrap();
        stored.history["current"]["signature"] = serde_json::json!("invalid");
        write_private(&root.0, STATE_FILE, &serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(
            gate(&root.0, "0.1.1").observe(120),
            Some(MiningHold::UpdatePolicyUnavailable)
        );
    }

    #[test]
    fn malformed_height_watermark_is_preserved_and_blocks_mining() {
        let root = TestRoot::new();
        let path = &root.0;
        write_private(path, HEIGHT_FILE, b"short").unwrap();
        assert_eq!(
            gate(path, "0.1.1").observe(120),
            Some(MiningHold::UpdatePolicyUnavailable)
        );
        assert_eq!(fs::read(path.join(HEIGHT_FILE)).unwrap(), b"short");
    }
}
