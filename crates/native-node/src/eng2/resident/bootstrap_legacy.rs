//! One-time signed bootstrap for a stopped miner with an empty legacy store.

use super::*;
use crate::eng2::store::generations::GenerationControl;
use std::fs::{DirBuilder, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

const CHAIN: &str = "chain.redb";
const CONTROL: &str = "chain-control.redb";
const IMPORT: &str = "checkpoint-import.redb";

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
