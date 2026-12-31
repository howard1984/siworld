//! One-time signed bootstrap for a stopped miner with an empty legacy store.

use super::*;
use crate::eng2::store::generations::GenerationControl;
use std::fs::{DirBuilder, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

const CHAIN: &str = "chain.redb";
const CONTROL: &str = "chain-control.redb";
const IMPORT: &str = "checkpoint-import.redb";
const BRANCHES: &str = "branches.redb";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FileStamp {
    name: &'static str,
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
}

fn stamp(directory: &Path, name: &'static str) -> Result<Option<FileStamp>, String> {
    let meta = match fs::symlink_metadata(directory.join(name)) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(format!(
                "Cannot inspect {name}. Existing data was preserved."
            ));
        }
    };
    if !meta.is_file()
        || meta.len() == 0
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(format!(
            "Unsafe or incomplete {name}. Existing data was preserved."
        ));
    }
    Ok(Some(file_stamp(name, &meta)))
}

fn file_stamp(name: &'static str, meta: &Metadata) -> FileStamp {
    FileStamp {
        name,
        device: meta.dev(),
        inode: meta.ino(),
        length: meta.len(),
        modified: (meta.mtime(), meta.mtime_nsec()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Condition {
    /// Ready for the usual checks, or an error that those checks report.
    Usable,
    /// A creation that a power loss cut off before its first commit.
    Unfinished,
    Damaged,
}

/// Close a database that a power loss or a stopped WSL left open. Opening it
/// for writing returns to the last committed state, as an ordinary restart
/// does. A full repair is never attempted, and a busy file is left alone.
fn settle(path: &Path) -> Condition {
    use redb::{Database, DatabaseError, ReadableDatabase, StorageError};
    let failed = |error: &DatabaseError| match error {
        DatabaseError::RepairAborted | DatabaseError::Storage(StorageError::Corrupted(_)) => {
            Condition::Damaged
        }
        DatabaseError::Storage(StorageError::Io(error))
            if error.kind() == ErrorKind::InvalidData =>
        {
            Condition::Unfinished
        }
        _ => Condition::Usable,
    };
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() == 0 => return Condition::Unfinished,
        Ok(meta) if meta.is_file() => {}
        _ => return Condition::Usable,
    }
    let mut builder = Database::builder();
    builder.set_cache_size(8 * 1024 * 1024);
    let database = match builder.open_read_only(path) {
        Err(error) if failed(&error) == Condition::Damaged => {
            let Some(backend) = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                )
                .open(path)
                .ok()
                .and_then(|file| redb::backends::FileBackend::new(file).ok())
            else {
                return Condition::Usable;
            };
            builder.set_repair_callback(|session| session.abort());
            match builder.create_with_backend(backend) {
                Ok(database) => drop(database),
                Err(error) => return failed(&error),
            }
            builder.open_read_only(path)
        }
        opened => opened,
    };
    match database {
        Ok(database) => {
            let empty = database.begin_read().is_ok_and(|read| {
                read.list_tables()
                    .is_ok_and(|mut tables| tables.next().is_none())
            });
            if empty {
                Condition::Unfinished
            } else {
                Condition::Usable
            }
        }
        Err(error) => failed(&error),
    }
}

/// Prepare the files of a miner that did not stop cleanly for the usual start.
/// Committed chain data stays in place and keeps its selection and floor. Only
/// files that were never in use move aside: an unfinished creation, and a chain
/// whose installation stopped before its selection was recorded. Returns whether
/// such a chain moved. The caller holds the service lease.
pub(super) fn recover_unclean(directory: &Path, genesis: &Genesis) -> Result<bool, String> {
    // An interrupted installation leaves a candidate that was never selected.
    if fs::symlink_metadata(directory.join(IMPORT)).is_ok_and(|meta| meta.is_file()) {
        fs::remove_file(directory.join(IMPORT))
            .map_err(|_| "Cannot remove the unfinished checkpoint import")?;
    }
    let aside = |name: &str| {
        // One earlier copy of each file is enough; the rename replaces it.
        fs::rename(
            directory.join(name),
            directory.join(format!("unfinished-{name}")),
        )
        .map_err(|_| format!("Cannot move the unfinished {name}"))?;
        crate::store::sync_parent(&directory.join(name))?;
        eprintln!("{name} was not finished before the miner stopped. It is created again.");
        Ok::<_, String>(())
    };
    let chain = settle(&directory.join(CHAIN));
    // The branch archive only holds alternatives to the chain, never the chain.
    if settle(&directory.join(BRANCHES)) != Condition::Usable {
        aside(BRANCHES)?;
    }
    if !genesis.checkpoint_fork_choice() {
        return Ok(false);
    }
    if settle(&directory.join(CONTROL)) == Condition::Unfinished {
        aside(CONTROL)?;
    }
    let present = |name: &str| fs::symlink_metadata(directory.join(name)).is_ok();
    let later = chain_files_for_migration(directory)?
        .iter()
        .any(|name| name.starts_with("chain-generation-"));
    if !present(CHAIN) || present(CONTROL) || later {
        return Ok(false);
    }
    // Without a recorded selection this chain can never be opened again.
    let installed = chain == Condition::Usable
        && matches!(
            Store::inspect_legacy_height_zero(
                &directory.join(CHAIN),
                genesis,
                limits().chain,
                false,
                false,
            ),
            Ok(false)
        );
    if installed || chain == Condition::Unfinished {
        aside(CHAIN)?;
        return Ok(true);
    }
    Ok(false)
}

/// A nonempty canonical chain proceeds to ordinary restart. Any files selected
/// for archival need an exact local-genesis H0 readback under the service lease.
pub(super) fn inspect(
    directory: &Path,
    genesis: &Genesis,
) -> Result<Option<Vec<FileStamp>>, String> {
    let chain = stamp(directory, CHAIN)?;
    let control = stamp(directory, CONTROL)?;
    if chain.is_none() && control.is_some() {
        // Later generations can be selected without the initial chain file.
        return Ok(None);
    }

    let inspect_height = |file: &FileStamp| {
        Store::inspect_legacy_height_zero(
            &directory.join(file.name),
            genesis,
            limits().chain,
            file.name == IMPORT,
            file.name == CHAIN && control.is_some(),
        )
        .map_err(|reason| {
            format!(
                "Cannot qualify {} for signed bootstrap: {reason}. Existing data was preserved.",
                file.name
            )
        })
    };
    if let Some(file) = &chain {
        if !inspect_height(file)? {
            return Ok(None);
        }
        if control.is_some() {
            if !genesis.checkpoint_fork_choice() {
                return Err("Unexpected canonical selector. Existing data was preserved.".into());
            }
            let identity = NativeIdentity::load(directory, &genesis.peer_binding()).map_err(
                |_| "Cannot load the existing selector identity. Existing data was preserved.",
            )?;
            if !GenerationControl::selects_initial_height_zero(directory, &identity)
                .map_err(|reason| format!("Cannot authenticate the existing chain selector: {reason}. Existing data was preserved."))?
            {
                return Ok(None);
            }
        }
    }
    let staged = stamp(directory, IMPORT)?;
    if let Some(file) = &staged {
        if !inspect_height(file)? {
            return Err("Existing checkpoint-import.redb has a positive height. Preserve it and use a separate miner directory or recover it from backup.".into());
        }
    }
    // Keep the canonical filename until the other archived names are removed.
    Ok(Some(
        staged.into_iter().chain(control).chain(chain).collect(),
    ))
}

pub(super) fn archive(
    directory: &Path,
    genesis: &Genesis,
    expected: &[FileStamp],
) -> Result<(), String> {
    if inspect(directory, genesis)?.as_deref() != Some(expected) {
        return Err("Height-zero store changed during checkpoint verification. Existing data was preserved.".into());
    }
    let backup = (0..1000)
        .find_map(|index| {
            let path = directory.join(format!("legacy-height-zero-{index:03}"));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => Some(Ok(path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => None,
                Err(_) => Some(Err("Cannot create a private height-zero store backup.")),
            }
        })
        .ok_or("No available height-zero store backup name.")??;
    for file in expected {
        let mut original = OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(directory.join(file.name))
            .map_err(
                |_| "Cannot open the original height-zero store. Existing data was preserved.",
            )?;
        let unchanged = |original: &fs::File| {
            original
                .metadata()
                .is_ok_and(|metadata| file_stamp(file.name, &metadata) == *file)
        };
        if !unchanged(&original) {
            return Err(
                "Height-zero store changed before backup. Existing data was preserved.".into(),
            );
        }
        let mut saved = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(backup.join(file.name))
            .map_err(
                |_| "Cannot create the height-zero backup file. Existing data was preserved.",
            )?;
        if std::io::copy(&mut original, &mut saved).ok() != Some(file.length)
            || !unchanged(&original)
            || saved.sync_all().is_err()
        {
            return Err(
                "Cannot save a complete height-zero backup. Existing data was preserved.".into(),
            );
        }
    }
    // Persist the independent backup before removing any canonical name.
    crate::store::sync_parent(&backup.join(CHAIN))?;
    crate::store::sync_parent(&backup)?;
    eprintln!(
        "Height-zero chain files backed up in {}. The wallet and reward settings were preserved.",
        backup.file_name().unwrap_or_default().to_string_lossy()
    );
    for file in expected {
        if stamp(directory, file.name)?.as_ref() != Some(file) {
            return Err("The height-zero store changed after backup. Check the retained backup before retrying.".into());
        }
        fs::remove_file(directory.join(file.name))
            .map_err(|_| "Cannot clear the backed-up height-zero filename. Check the retained backup before retrying.")?;
    }
    crate::store::sync_parent(&backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eng2::{genesis::FeeMode, snapshot};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("legacy-h0-{}-{id}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn genesis() -> Genesis {
        let state = snapshot::tests::bootstrap();
        Genesis::seal(
            state.chain.config.clone(),
            state.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap()
    }

    #[test]
    fn archives_only_h0_chain_files_and_keeps_exact_bytes() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = genesis();
        for name in [CHAIN, IMPORT] {
            drop(
                Store::create(
                    &dir.join(name),
                    Genesis::decode(&genesis.encode().unwrap()).unwrap(),
                    limits().chain,
                )
                .unwrap(),
            );
        }
        fs::write(dir.join("wallet-fixture"), b"wallet fixture").unwrap();
        fs::write(dir.join("reward-fixture"), b"reward fixture").unwrap();
        let chain = fs::read(dir.join(CHAIN)).unwrap();
        let staged = fs::read(dir.join(IMPORT)).unwrap();
        let files = inspect(dir, &genesis).unwrap().unwrap();
        assert_eq!(files.len(), 2);
        archive(dir, &genesis, &files).unwrap();
        assert!(inspect(dir, &genesis).unwrap().unwrap().is_empty());
        let saved = dir.join("legacy-height-zero-000");
        assert_eq!(fs::read(saved.join(CHAIN)).unwrap(), chain);
        assert_eq!(fs::read(saved.join(IMPORT)).unwrap(), staged);
        assert_eq!(
            fs::read(dir.join("wallet-fixture")).unwrap(),
            b"wallet fixture"
        );
        assert_eq!(
            fs::read(dir.join("reward-fixture")).unwrap(),
            b"reward fixture"
        );
    }

    #[test]
    fn authenticates_the_original_selector_without_writing_either_database() {
        use crate::wire::SlotRule;

        let directory = TestDirectory::new();
        let dir = &directory.0;
        let state = snapshot::tests::bootstrap();
        let prior = &state.chain.config;
        let config = crate::state::Config::asert_development(prior.network, 1, [255; 32], 1)
            .unwrap()
            .with_fund_wallets(
                prior.fund_allocation.clone().unwrap(),
                prior.fund_verifying_keys.clone(),
            )
            .unwrap()
            .with_one_hour_asert()
            .unwrap();
        let genesis = Genesis::seal_with_rule(
            config,
            state.governance.clone(),
            FeeMode::LegacyMiner,
            SlotRule::PublicGenesis,
        )
        .unwrap();
        assert!(genesis.checkpoint_fork_choice());
        let owner = NativeIdentity::initialize(dir, genesis.peer_binding()).unwrap();
        drop(
            Store::initialize_selected(
                dir,
                Genesis::decode(&genesis.encode().unwrap()).unwrap(),
                limits().chain,
                owner,
            )
            .unwrap(),
        );
        let expected = [CHAIN, CONTROL].map(|name| fs::read(dir.join(name)).unwrap());
        let files = inspect(dir, &genesis).unwrap().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(
            [CHAIN, CONTROL].map(|name| fs::read(dir.join(name)).unwrap()),
            expected
        );
        archive(dir, &genesis, &files).unwrap();
        let saved = dir.join("legacy-height-zero-000");
        assert_eq!(
            [CHAIN, CONTROL].map(|name| fs::read(saved.join(name)).unwrap()),
            expected
        );
    }

    fn fork_genesis() -> Genesis {
        let state = snapshot::tests::bootstrap();
        let prior = &state.chain.config;
        let config = crate::state::Config::asert_development(prior.network, 1, [255; 32], 1)
            .unwrap()
            .with_fund_wallets(
                prior.fund_allocation.clone().unwrap(),
                prior.fund_verifying_keys.clone(),
            )
            .unwrap()
            .with_one_hour_asert()
            .unwrap();
        Genesis::seal_with_rule(
            config,
            state.governance.clone(),
            FeeMode::LegacyMiner,
            crate::wire::SlotRule::PublicGenesis,
        )
        .unwrap()
    }

    fn copy(genesis: &Genesis) -> Genesis {
        Genesis::decode(&genesis.encode().unwrap()).unwrap()
    }

    fn selected(dir: &Path, genesis: &Genesis) -> Store {
        let owner = NativeIdentity::initialize(dir, genesis.peer_binding()).unwrap();
        Store::initialize_selected(dir, copy(genesis), limits().chain, owner).unwrap()
    }

    fn put(path: &Path, bytes: &[u8]) {
        let _ = fs::remove_file(path);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, bytes))
            .unwrap();
    }

    /// The bytes that a creation stopped before its first commit leaves behind.
    fn uncommitted(scratch: &Path) -> Vec<u8> {
        let _ = fs::remove_file(scratch);
        let database = redb::Database::create(scratch).unwrap();
        let bytes = fs::read(scratch).unwrap();
        drop(database);
        fs::remove_file(scratch).unwrap();
        bytes
    }

    fn set_positive_height(path: &Path) {
        use redb::ReadableTable;
        const META: redb::TableDefinition<&str, &[u8]> =
            redb::TableDefinition::new("eng2-canonical-meta-v1");
        let database = redb::Database::open(path).unwrap();
        let mut write = database.begin_write().unwrap();
        write.set_quick_repair(true);
        {
            let mut meta = write.open_table(META).unwrap();
            let mut head = meta.get("head").unwrap().unwrap().value().to_vec();
            head[0] = 1;
            meta.insert("head", head.as_slice()).unwrap();
        }
        write.commit().unwrap();
    }

    #[test]
    fn files_left_open_by_a_power_loss_stay_in_place_and_open_again() {
        let (directory, source) = (TestDirectory::new(), TestDirectory::new());
        let genesis = fork_genesis();
        let store = selected(&source.0, &genesis);
        let archive = redb::Database::create(source.0.join(BRANCHES)).unwrap();
        let mut write = archive.begin_write().unwrap();
        write.set_quick_repair(true);
        write
            .open_table(redb::TableDefinition::<u64, u64>::new("rows"))
            .unwrap()
            .insert(1, 1)
            .unwrap();
        write.commit().unwrap();
        // A copy of an open store is what a power loss leaves behind.
        for entry in fs::read_dir(&source.0).unwrap() {
            let entry = entry.unwrap();
            put(
                &directory.0.join(entry.file_name()),
                &fs::read(entry.path()).unwrap(),
            );
        }
        drop((store, archive));
        assert!(
            inspect(&directory.0, &genesis)
                .unwrap_err()
                .contains("repair")
        );
        for _ in 0..2 {
            assert!(!recover_unclean(&directory.0, &genesis).unwrap());
            assert_eq!(inspect(&directory.0, &genesis).unwrap().unwrap().len(), 2);
            assert!(directory.0.join(BRANCHES).is_file());
        }
        Store::resume_selected(&directory.0, copy(&genesis), limits().chain).unwrap();
        assert!(fs::read_dir(&directory.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("unfinished")
        }));
    }

    #[test]
    fn an_unusable_branch_archive_never_moves_the_chain() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = fork_genesis();
        drop(selected(dir, &genesis));
        let empty = uncommitted(&dir.join("scratch"));
        // Not closed cleanly, and the last commit cannot be trusted as it is.
        let mut damaged = empty.clone();
        damaged[9] = damaged[9] & !4 | 2;
        for bytes in [Vec::new(), empty, damaged, vec![0; 4096]] {
            let kept = [CHAIN, CONTROL].map(|name| fs::read(dir.join(name)).unwrap());
            put(&dir.join(BRANCHES), &bytes);
            assert!(!recover_unclean(dir, &genesis).unwrap());
            assert!(!dir.join(BRANCHES).exists());
            assert_eq!(
                [CHAIN, CONTROL].map(|name| fs::read(dir.join(name)).unwrap()),
                kept
            );
            Store::resume_selected(dir, copy(&genesis), limits().chain).unwrap();
        }
    }

    #[test]
    fn an_installation_without_its_selection_starts_over() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = fork_genesis();
        drop(selected(dir, &genesis));
        let empty = uncommitted(&dir.join("scratch"));
        set_positive_height(&dir.join(CHAIN));
        let chain = fs::read(dir.join(CHAIN)).unwrap();
        for control in [None, Some(Vec::new()), Some(empty)] {
            put(&dir.join(CHAIN), &chain);
            let _ = fs::remove_file(dir.join(CONTROL));
            if let Some(bytes) = control {
                put(&dir.join(CONTROL), &bytes);
            }
            put(&dir.join(IMPORT), b"");
            assert!(recover_unclean(dir, &genesis).unwrap());
            assert!(!recover_unclean(dir, &genesis).unwrap());
            assert!(require_empty_target(dir).is_ok());
            assert_eq!(fs::read(dir.join("unfinished-chain.redb")).unwrap(), chain);
        }
    }

    #[test]
    fn a_selected_or_later_chain_is_never_moved() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = fork_genesis();
        drop(selected(dir, &genesis));
        set_positive_height(&dir.join(CHAIN));
        assert!(!recover_unclean(dir, &genesis).unwrap());
        // A lost record cannot say which generation was in use.
        fs::remove_file(dir.join(CONTROL)).unwrap();
        put(&dir.join("chain-generation-1.redb"), b"later");
        assert!(!recover_unclean(dir, &genesis).unwrap());
        assert!(dir.join(CHAIN).is_file());
    }

    #[test]
    fn an_interrupted_archive_or_rollback_is_completed() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let names = [BRANCHES, CONTROL, CHAIN];
        for name in names {
            put(&dir.join(name), name.as_bytes());
        }
        let files = names.map(str::to_owned);
        let archive = dir.join("checkpoint-migration-000");
        // Stop after each rename, before and after the marker names it.
        for moved in 0..=names.len() {
            for listed in [moved.saturating_sub(1), moved] {
                DirBuilder::new().mode(0o700).create(&archive).unwrap();
                for name in &names[..moved] {
                    fs::rename(dir.join(name), archive.join(name)).unwrap();
                }
                write_migration_marker(dir, &archive, &files, &files[..listed], "preparing")
                    .unwrap();
                // A rollback that stopped halfway has returned the last name.
                if moved > 1 {
                    let name = names[moved - 1];
                    fs::rename(archive.join(name), dir.join(name)).unwrap();
                }
                recover_pending_migration(dir).unwrap();
                recover_pending_migration(dir).unwrap();
                for name in names {
                    assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
                }
                assert!(!archive.exists());
            }
        }
    }

    #[test]
    fn a_rollback_after_a_finished_archive_is_completed() {
        // `installed` says how far the replacement came: nothing in place yet,
        // or a new chain and a new control file under the canonical names.
        for (installed, names) in [
            (false, &[BRANCHES, CONTROL, CHAIN][..]),
            (true, &[BRANCHES, CONTROL, CHAIN]),
            (
                false,
                &[BRANCHES, CONTROL, "chain-generation-1.redb", CHAIN],
            ),
        ] {
            for returned in 0..=names.len() {
                let directory = TestDirectory::new();
                let dir = &directory.0;
                for name in names {
                    put(&dir.join(name), name.as_bytes());
                }
                let archive = archive_existing_chain(dir).unwrap();
                assert_eq!(archive.files.len(), names.len());
                if installed {
                    put(&dir.join(CHAIN), b"new chain");
                    put(&dir.join(CONTROL), b"new control");
                    // Without a rollback the new installation stays.
                    recover_pending_migration(dir).unwrap();
                    assert_eq!(fs::read(dir.join(CHAIN)).unwrap(), b"new chain");
                }
                // A blocked name stops the rollback after `returned` files.
                let blocked = archive.files.get(returned).map(|name| dir.join(name));
                if let Some(path) = &blocked {
                    let _ = fs::remove_file(path);
                    DirBuilder::new().mode(0o700).create(path).unwrap();
                    put(&path.join("inside"), b"");
                    restore_existing_chain(&archive).unwrap_err();
                    fs::remove_dir_all(path).unwrap();
                }
                for _ in 0..2 {
                    recover_pending_migration(dir).unwrap();
                    if blocked.is_none() {
                        break;
                    }
                    for name in names {
                        assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
                    }
                    assert!(!archive.directory.exists());
                }
            }
        }
    }

    #[test]
    fn an_unrecorded_rollback_of_an_earlier_version_is_completed() {
        // Earlier versions returned the last name first and kept the marker.
        for reversed in [true, false] {
            for returned in 0..3 {
                let directory = TestDirectory::new();
                let dir = &directory.0;
                let names = [BRANCHES, CONTROL, CHAIN];
                for name in names {
                    put(&dir.join(name), name.as_bytes());
                }
                let archive = archive_existing_chain(dir).unwrap();
                let mut order = names;
                if reversed {
                    order.reverse();
                }
                for name in &order[..returned] {
                    fs::rename(archive.directory.join(name), dir.join(name)).unwrap();
                }
                recover_pending_migration(dir).unwrap();
                for name in [CONTROL, CHAIN] {
                    assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
                }
            }
        }
    }

    #[test]
    fn a_partly_removed_archive_never_replaces_the_installed_chain() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let names = [BRANCHES, CONTROL, CHAIN];
        for removed in 0..=names.len() {
            for name in names {
                put(&dir.join(name), b"old");
            }
            let archive = archive_existing_chain(dir).unwrap();
            for name in names {
                put(&dir.join(name), b"new");
            }
            for name in &names[..removed] {
                fs::remove_file(archive.directory.join(name)).unwrap();
            }
            recover_pending_migration(dir).unwrap();
            for name in names {
                assert_eq!(fs::read(dir.join(name)).unwrap(), b"new");
            }
            if removed == names.len() {
                // The directory went before the marker did.
                fs::remove_dir(&archive.directory).unwrap();
                recover_pending_migration(dir).unwrap();
            }
            assert!(finalize_migration_archive(dir, true).unwrap());
            assert!(!finalize_migration_archive(dir, true).unwrap());
        }
    }

    #[test]
    fn a_rollback_that_stopped_before_clearing_its_marker_is_finished() {
        for directory_left in [true, false] {
            let directory = TestDirectory::new();
            let dir = &directory.0;
            let names = [BRANCHES, CONTROL, CHAIN];
            for name in names {
                put(&dir.join(name), name.as_bytes());
            }
            let archive = archive_existing_chain(dir).unwrap();
            write_migration_marker(
                dir,
                &archive.directory,
                &archive.files,
                &archive.moved,
                "preparing",
            )
            .unwrap();
            for name in names {
                fs::rename(archive.directory.join(name), dir.join(name)).unwrap();
            }
            if !directory_left {
                fs::remove_dir(&archive.directory).unwrap();
            }
            recover_pending_migration(dir).unwrap();
            for name in names {
                assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
            }
            assert!(!archive.directory.exists());
            assert!(marker_archive(dir).unwrap().is_none());
        }
    }

    #[test]
    fn a_busy_store_is_left_alone() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = fork_genesis();
        let store = selected(dir, &genesis);
        assert!(!recover_unclean(dir, &genesis).unwrap());
        assert!(dir.join(CHAIN).is_file() && dir.join(CONTROL).is_file());
        drop(store);
    }

    #[test]
    fn refuses_a_symlink_without_touching_its_target() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let target = dir.join("target");
        fs::write(&target, b"separate data").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(IMPORT)).unwrap();
        assert!(inspect(dir, &genesis()).unwrap_err().contains("preserved"));
        assert_eq!(fs::read(&target).unwrap(), b"separate data");
    }

    #[test]
    fn rejects_an_incomplete_file_and_requalifies_before_archival() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = genesis();
        drop(
            Store::create(
                &dir.join(CHAIN),
                Genesis::decode(&genesis.encode().unwrap()).unwrap(),
                limits().chain,
            )
            .unwrap(),
        );
        let files = inspect(dir, &genesis).unwrap().unwrap();
        fs::File::create(dir.join(IMPORT)).unwrap();
        assert!(
            archive(dir, &genesis, &files)
                .unwrap_err()
                .contains("incomplete")
        );
        assert!(dir.join(CHAIN).is_file());
        assert!(dir.join(IMPORT).is_file());
        assert!(!dir.join("legacy-height-zero-000").exists());
    }

    #[test]
    fn refuses_a_store_with_an_active_writer() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let genesis = genesis();
        let store = Store::create(
            &dir.join(CHAIN),
            Genesis::decode(&genesis.encode().unwrap()).unwrap(),
            limits().chain,
        )
        .unwrap();
        assert!(
            inspect(dir, &genesis)
                .unwrap_err()
                .contains("writer is active")
        );
        drop(store);
        assert_eq!(inspect(dir, &genesis).unwrap().unwrap().len(), 1);
    }

    #[test]
    fn refuses_a_second_service_lease() {
        let directory = TestDirectory::new();
        let dir = &directory.0;
        let expected = crate::local::hex(&genesis().id());
        let _lease = service::Lease::acquire(dir).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let error = bootstrap_linux_first_start(dir, &dir.join("unused"), &expected, stop, None)
            .unwrap_err();
        assert!(error.contains("another service"));
    }
}
