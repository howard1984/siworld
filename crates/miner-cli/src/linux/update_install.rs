//! Replacement of the user-installed miner and recovery of its previous executable.

use super::{config, read_session, service};
use rustix::{
    fs::{OFlags, fcntl_setfl},
    process::geteuid,
};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Seek},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

const UNIT: &str = "siworld-miner.service";
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const START_TIMEOUT: Duration = Duration::from_secs(45);

fn same_image(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn executable(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|_| "Cannot open the installed miner executable")?;
    let metadata = file
        .metadata()
        .map_err(|_| "Cannot inspect the installed miner executable")?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7022 != 0
        || metadata.mode() & 0o100 == 0
    {
        return Err("The installed miner must be a user-owned regular executable".into());
    }
    Ok(file)
}

fn destination() -> Result<PathBuf, String> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or("HOME must be set to the user's absolute home directory")?;
    let parent = home
        .join(".local/bin")
        .canonicalize()
        .map_err(|_| "Cannot resolve the user installation directory")?;
    let metadata =
        fs::metadata(&parent).map_err(|_| "Cannot inspect the user installation directory")?;
    if !metadata.is_dir() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err("The user installation directory must be owned by the current user".into());
    }
    let path = parent.join("siworld-miner");
    let installed = executable(&path)?
        .metadata()
        .map_err(|_| "Cannot inspect the installed executable")?;
    let running =
        fs::metadata("/proc/self/exe").map_err(|_| "Cannot identify the running updater")?;
    if !same_image(&installed, &running) {
        return Err("Run update using the installed ~/.local/bin/siworld-miner".into());
    }
    Ok(path)
}

fn systemctl() -> Command {
    let mut command = Command::new("systemctl");
    command.args(["--user", "--no-ask-password", "--no-pager"]);
    command
}

fn unit_pid() -> Result<Option<u32>, String> {
    let output = systemctl()
        .args(["show", "--property=LoadState,ActiveState,MainPID", UNIT])
        .output()
        .map_err(|_| "Cannot query the miner's systemd user service")?;
    let text = String::from_utf8(output.stdout).map_err(|_| "Invalid systemd response")?;
    let property = |key: &str| {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
    };
    if !output.status.success() || property("LoadState") != Some("loaded") {
        return Err("The siworld-miner systemd user service must be installed".into());
    }
    let pid = property("MainPID")
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or("The miner user service returned no process ID")?;
    match (property("ActiveState"), pid) {
        (Some("active"), 1..) => Ok(Some(pid)),
        (Some("inactive" | "failed"), 0) => Ok(None),
        _ => Err("The miner user service is changing state".into()),
    }
}

fn service_action(action: &str) -> Result<(), String> {
    let status = systemctl()
        .args([action, UNIT])
        .status()
        .map_err(|_| format!("Cannot {action} the miner user service"))?;
    if !status.success() {
        return Err(format!("The miner user service could not {action}"));
    }
    Ok(())
}

fn process_uses(pid: u32, binary: &Metadata) -> bool {
    fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|actual| same_image(binary, &actual))
}

fn ensure_stopped(root: &Path) -> Result<(), String> {
    if unit_pid()?.is_some()
        || read_session(root)?.is_some_and(|session| session.running() != Ok(false))
    {
        return Err("A miner still owns the configured data directory".into());
    }
    Ok(())
}

fn start_and_observe(root: &Path, image: &Metadata) -> Result<(), String> {
    service_action("start")?;
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok(Some(pid)) = unit_pid()
            && process_uses(pid, image)
            && let Some(session) = read_session(root)?
            && session.pid == pid
            && session.running()?
            && service::exported_status(&root.join(config::NODE_DIR))
                .is_ok_and(|status| session.matches_status(&status))
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("The restarted miner did not publish a fresh health frame".into())
}

fn sync(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn checksum(file: &mut File) -> io::Result<[u8; 32]> {
    file.rewind()?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let amount = file.read(&mut buffer)?;
        if amount == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buffer[..amount]);
    }
}

fn verified_backup(path: &Path, parent: &Path, running: &Metadata) -> Result<PathBuf, String> {
    let mut original = executable(path)?;
    if !same_image(
        &original
            .metadata()
            .map_err(|_| "Cannot inspect the installed miner")?,
        running,
    ) {
        return Err("The installed miner changed during the update".into());
    }
    let mut backup = tempfile::Builder::new()
        .prefix(".siworld-miner-backup-")
        .tempfile_in(parent)
        .map_err(|_| "Cannot create a backup of the installed miner")?;
    if io::copy(&mut original, backup.as_file_mut())
        .map_err(|_| "Cannot copy the installed miner")?
        != running.len()
    {
        return Err("The backup length does not match the installed miner".into());
    }
    let prior_hash = checksum(&mut original).map_err(|_| "Cannot hash the previous executable")?;
    let backup_hash =
        checksum(backup.as_file_mut()).map_err(|_| "Cannot hash the backup executable")?;
    if backup_hash != prior_hash {
        return Err("The backup SHA-256 does not match the previous executable".into());
    }
    backup
        .as_file()
        .set_permissions(Permissions::from_mode(running.mode() & 0o755))
        .and_then(|()| backup.as_file().sync_all())
        .map_err(|_| "Cannot persist the backup executable")?;
    sync(parent).map_err(|_| "Cannot synchronize the installed miner directory")?;
    backup
        .keep()
        .map(|(_, path)| path)
        .map_err(|_| "Cannot retain the backup executable".into())
}

fn probe_staged_version(staged: &Path, version: &str) -> Result<(), String> {
    let mut child = Command::new(staged)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "The staged Linux miner could not execute on this host")?;
    let deadline = Instant::now() + VERSION_TIMEOUT;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(exit)) => break exit,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The staged miner did not return its version in time".into());
            }
        }
    };
    let stdout = child.stdout.take().expect("version stdout is piped");
    fcntl_setfl(&stdout, OFlags::NONBLOCK).map_err(|_| "Cannot read the staged miner version")?;
    let mut bytes = Vec::new();
    stdout
        .take(513)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read the staged miner version")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "Invalid staged miner version")?;
    let mut fields = text.split_ascii_whitespace();
    if !exit.success()
        || bytes.len() > 512
        || fields.next() != Some("siworld-miner")
        || fields.next() != Some(version)
    {
        return Err("The staged miner did not report its signed version".into());
    }
    Ok(())
}

/// Authenticate and stage an update before calling this function. The staging
/// callback must not publish or run the candidate.
pub(super) fn apply(
    root: &Path,
    version: &str,
    stage: impl FnOnce(&mut File) -> Result<(), String>,
) -> Result<(), String> {
    let path = destination()?;
    let parent = path
        .parent()
        .expect("the miner has an installation directory");
    let running =
        fs::metadata("/proc/self/exe").map_err(|_| "Cannot identify the running updater")?;
    let mut staged = tempfile::Builder::new()
        .prefix(".siworld-miner-update-")
        .tempfile_in(parent)
        .map_err(|_| "Cannot create a candidate in the miner installation directory")?;
    stage(staged.as_file_mut())?;
    staged
        .as_file()
        .set_permissions(Permissions::from_mode(0o700))
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|_| "Cannot synchronize the staged executable")?;
    let staged = staged.into_temp_path();
    probe_staged_version(&staged, version)?;
    let image = executable(&staged)?
        .metadata()
        .map_err(|_| "Cannot inspect the staged miner")?;

    let prior = unit_pid()?;
    if let Some(pid) = prior {
        let session = read_session(root)?
            .ok_or("The running user service does not own this miner data directory")?;
        if session.pid != pid || !session.running()? || !process_uses(pid, &running) {
            return Err(
                "The running user service uses a different executable or data directory".into(),
            );
        }
    } else {
        ensure_stopped(root)?;
    }
    let backup = verified_backup(&path, parent, &running)?;
    if unit_pid()? != prior {
        return Err("The miner user service changed during installation preparation".into());
    }
    let mut replaced = false;
    let transaction = (|| {
        if prior.is_some() {
            service_action("stop")?;
        }
        ensure_stopped(root)?;
        let installed = executable(&path)?
            .metadata()
            .map_err(|_| "Cannot inspect the installed miner")?;
        if !same_image(&installed, &running) {
            return Err("The installed miner changed before replacement".into());
        }
        staged
            .persist(&path)
            .map_err(|_| "Cannot replace the installed executable")?;
        replaced = true;
        sync(parent).map_err(|_| "Cannot synchronize the new installed executable")?;
        if prior.is_some() {
            start_and_observe(root, &image)?;
        }
        Ok::<(), String>(())
    })();

    if let Err(reason) = transaction {
        let recovery = (|| {
            if replaced {
                service_action("stop")?;
                ensure_stopped(root)?;
                fs::rename(&backup, &path).map_err(|_| "Cannot restore the previous executable")?;
                sync(parent).map_err(|_| "Cannot synchronize the restored executable")?;
            }
            if prior.is_some() && unit_pid()?.is_none() {
                let previous = executable(&path)?
                    .metadata()
                    .map_err(|_| "Cannot inspect the restored executable")?;
                start_and_observe(root, &previous)?;
            }
            Ok::<(), String>(())
        })();
        return Err(match recovery {
            Ok(()) if replaced => {
                format!("Update failed. The previous executable was restored. {reason}")
            }
            Ok(()) => format!("Update failed before replacing the previous executable. {reason}"),
            Err(recovery) => format!(
                "Update failed. Recovery also failed. {reason} {recovery} Backup path: {}",
                backup.display()
            ),
        });
    }

    println!(
        "Installed miner {version}. Previous executable: {}",
        backup.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn systemctl_uses_path_lookup_and_the_user_manager() {
        let command = systemctl();
        assert_eq!(command.get_program(), "systemctl");
        assert!(
            command
                .get_args()
                .eq(["--user", "--no-ask-password", "--no-pager"])
        );
    }

    #[test]
    fn backup_matches_the_running_image_and_rejects_a_different_inode() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("siworld-miner");
        fs::write(&path, b"previous executable").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        let installed = fs::metadata(&path).unwrap();
        let backup = verified_backup(&path, temporary.path(), &installed).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), fs::read(&path).unwrap());
        assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o755);
        assert!(verified_backup(&path, temporary.path(), &fs::metadata(backup).unwrap()).is_err());
    }

    #[test]
    fn staged_process_must_report_the_signed_version() {
        let temporary = tempfile::tempdir().unwrap();
        let mut script = NamedTempFile::new_in(temporary.path()).unwrap();
        write!(
            script,
            "#!/bin/sh\nprintf 'siworld-miner 3.2.1 (fixture)\\n'\n"
        )
        .unwrap();
        script
            .as_file()
            .set_permissions(Permissions::from_mode(0o700))
            .unwrap();
        let script = script.into_temp_path();
        assert!(probe_staged_version(&script, "3.2.1").is_ok());
        assert!(probe_staged_version(&script, "3.2.0").is_err());
    }
}
