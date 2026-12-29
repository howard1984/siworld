//! Writes recently accepted blocks into a directory, one file per block.
//!
//! Set only on a node that feeds a public file service. Another program with
//! its own account uploads the files; this node holds no upload key. Downloads
//! are checked by whoever reads them, so the files carry no authority.
use super::{super::store::Store, history_files};
use crate::wire::Hash;
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const VARIABLE: &str = "SIWORLD_ENG2_BLOCK_FILES";
pub(super) const INTERVAL: Duration = Duration::from_secs(1);
pub(super) const RETRY: Duration = Duration::from_secs(60);
/// About 1.5 GB. A first start needs the blocks after the latest checkpoint.
const KEEP: u64 = 150;
/// While the node still catches up, its old blocks are of no use to others.
const MAX_AGE_SECONDS: u64 = 6 * 60 * 60;

pub(super) struct Writer {
    directory: PathBuf,
    written: BTreeMap<Hash, u64>,
    /// Nothing is missing for this accepted block.
    complete: Option<Hash>,
    /// The new list of recent headers, once all its new blocks have a file.
    list: Option<Vec<u8>>,
}

impl Writer {
    /// The directory must exist. Files of an earlier run are removed.
    pub(super) fn open(directory: &Path) -> Result<Self, String> {
        let entries = fs::read_dir(directory)
            .map_err(|error| format!("block file directory unavailable: {error}"))?;
        for entry in entries {
            let path = entry.map_err(|_| "block file directory unreadable")?.path();
            if is_ours(&path) {
                fs::remove_file(&path)
                    .map_err(|error| format!("old block file not removed: {error}"))?;
            }
        }
        Ok(Self {
            directory: directory.into(),
            written: BTreeMap::new(),
            complete: None,
            list: None,
        })
    }

    /// The next canonical block without a file, oldest first. This only reads,
    /// so the caller can release the chain before the file is written.
    pub(super) fn next(
        &mut self,
        store: &Store,
        now: u64,
    ) -> Result<Option<(Hash, u64, Vec<u8>)>, String> {
        let (head, tip) = (
            store.engine().state().height(),
            store.engine().state().tip(),
        );
        if self.complete == Some(tip) {
            return Ok(None);
        }
        for height in head.saturating_sub(KEEP - 1).max(1)..=head {
            let header = store.header(height)?;
            let id = header.id().map_err(|_| "invalid accepted header")?;
            if header.timestamp.saturating_add(MAX_AGE_SECONDS) < now
                || self.written.contains_key(&id)
            {
                continue;
            }
            if let Some(bytes) = store.body_bytes(height)? {
                return Ok(Some((id, height, bytes)));
            }
        }
        let mut list = history_files::LIST_MAGIC.to_vec();
        for height in head.saturating_sub(history_files::LIST_HEADERS - 1).max(1)..=head {
            let header = store.header(height)?;
            list.extend(header.encode().map_err(|_| "invalid accepted header")?);
        }
        self.list = Some(list);
        self.complete = Some(tip);
        Ok(None)
    }

    /// Replace the list after the files that it names. Older blocks in it are
    /// still online, although their files are no longer kept here.
    pub(super) fn write_list(&mut self) -> Result<(), String> {
        let Some(bytes) = &self.list else {
            return Ok(());
        };
        let partial = self.directory.join("recent.tmp");
        fs::write(&partial, bytes)
            .and_then(|()| fs::rename(&partial, self.directory.join("recent.bin")))
            .map_err(|error| format!("block list not written: {error}"))?;
        self.list = None;
        Ok(())
    }

    pub(super) fn write(&mut self, id: Hash, height: u64, bytes: &[u8]) -> Result<(), String> {
        let name = crate::local::hex(&id);
        let partial = self.directory.join(format!("{name}.tmp"));
        fs::File::create(&partial)
            .and_then(|mut file| file.write_all(bytes))
            .and_then(|()| fs::rename(&partial, self.path(&id)))
            .map_err(|error| format!("block file not written: {error}"))?;
        self.written.insert(id, height);
        let old: Vec<_> = self
            .written
            .iter()
            .filter(|(_, written)| **written + KEEP <= height)
            .map(|(id, _)| *id)
            .collect();
        for id in old {
            let _ = fs::remove_file(self.path(&id));
            self.written.remove(&id);
        }
        Ok(())
    }

    fn path(&self, id: &Hash) -> PathBuf {
        self.directory
            .join(format!("{}.bin", crate::local::hex(id)))
    }
}

fn is_ours(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "bin" || extension == "tmp")
        && path
            .file_stem()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name == "recent"
                    || name.len() == 64
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_replaced_by_newer_blocks_and_other_files_are_left_alone() {
        let directory =
            std::env::temp_dir().join(format!("siworld-block-files-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let names = || {
            let mut names: Vec<_> = fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        fs::write(directory.join("notes.txt"), b"keep").unwrap();
        fs::write(directory.join("short.bin"), b"keep").unwrap();
        fs::write(directory.join(format!("{}.tmp", "0a".repeat(32))), b"cut").unwrap();
        fs::write(directory.join(format!("{}.bin", "0b".repeat(32))), b"old").unwrap();
        fs::write(directory.join("recent.bin"), b"old").unwrap();
        let mut writer = Writer::open(&directory).unwrap();
        assert_eq!(names(), ["notes.txt", "short.bin"]);
        writer.write_list().unwrap();
        assert_eq!(names().len(), 2);
        writer.list = Some(b"list".to_vec());
        writer.write_list().unwrap();
        assert!(writer.list.is_none());
        assert_eq!(fs::read(directory.join("recent.bin")).unwrap(), b"list");
        fs::remove_file(directory.join("recent.bin")).unwrap();

        writer.write([1; 32], 10, b"first").unwrap();
        // Another block at the same height keeps its own file.
        writer.write([2; 32], 10, b"other").unwrap();
        writer.write([3; 32], 9 + KEEP, b"later").unwrap();
        assert_eq!(names().len(), 5);
        assert_eq!(
            fs::read(directory.join(format!("{}.bin", "02".repeat(32)))).unwrap(),
            b"other"
        );
        writer.write([4; 32], 10 + KEEP, b"last").unwrap();
        assert_eq!(
            names(),
            [
                format!("{}.bin", "03".repeat(32)),
                format!("{}.bin", "04".repeat(32)),
                "notes.txt".into(),
                "short.bin".into()
            ]
        );
        assert_eq!(writer.written.len(), 2);
        fs::remove_dir_all(&directory).unwrap();
        assert!(Writer::open(&directory).is_err());
        assert!(writer.write([5; 32], 200, b"gone").is_err());
        assert!(!writer.written.contains_key(&[5; 32]));
    }
}
