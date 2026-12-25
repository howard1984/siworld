//! Bounded stable-feed checks for the Linux miner.

use super::{config, update_archive, update_install};
use rustix::{
    fs::{FlockOperation, OFlags, flock},
    process::geteuid,
    rand::{GetRandomFlags, getrandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use siworld_update_policy::{
    Artifact, MANIFEST_LIMIT, SIGNATURE_LIMIT, Trust, Version,
    state::{PolicyHistory, STATE_LIMIT},
};
use std::{
    fs::{File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use ureq::Agent;

#[path = "update/cutoff.rs"]
mod cutoff;
pub(super) use cutoff::mining_policy;

const ORIGIN: &str = "https://siworld.io";
const MANIFEST: &str = "/updates/stable/manifest.json";
const SIGNATURE: &str = "/updates/stable/manifest.json.minisig";
const ROOT_RECORD_START: usize = b"SIWORLD:UPDATE:ROOT:v1\0".len() + 2;
const ROOT_RECORD_END: usize = ROOT_RECORD_START + 42;
static UPDATE_ROOT: &[u8; ROOT_RECORD_END + 32] =
    include_bytes!(concat!(env!("OUT_DIR"), "/update-root.bin"));
const STATE_FILE: &str = "update-state.json";
const LOCK_FILE: &str = "update.lock";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    cohort: u8,
    history: Value,
}

fn trust() -> Result<Trust, String> {
    // Keep the verifier tied to the complete, loadable artifact record under LTO.
    let frame = std::hint::black_box(UPDATE_ROOT);
    let record: &[u8; 42] = frame[ROOT_RECORD_START..ROOT_RECORD_END]
        .try_into()
        .expect("embedded update root record length");
    let digest: [u8; 32] = Sha256::digest(record).into();
    if frame[ROOT_RECORD_END..] != digest {
        return Err("Invalid embedded update public key fingerprint".into());
    }
    Trust::from_minisign_record(record).map_err(|_| "Invalid embedded update public key".into())
}

fn bounded(input: impl Read, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read update data")?;
    if bytes.len() as u64 > limit {
        return Err("Update data exceeds its size limit".into());
    }
    Ok(bytes)
}

fn private(file: &File) -> Result<(), String> {
    let metadata = file.metadata().map_err(|_| "Cannot inspect update file")?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err("Update file must be private, regular and owned by the current user".into());
    }
    Ok(())
}

fn open_state(
    path: &Path,
    trust: &Trust,
    origin: &str,
) -> Result<Option<(u8, PolicyHistory)>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path.join(STATE_FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Cannot open the saved update state".into()),
    };
    private(&file)?;
    let bytes = bounded(file, STATE_LIMIT)?;
    let stored: Stored =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid saved update state")?;
    if stored.cohort >= 100 {
        return Err("Invalid saved update cohort".into());
    }
    let mut history = PolicyHistory::decode(
        &serde_json::to_vec(&stored.history).map_err(|_| "Invalid saved update state")?,
        trust,
        origin,
    )
    .map_err(|_| "Cannot authenticate the saved update state")?;
    if let Some(height) = cutoff::read_height(path)? {
        history.observe_verified_height(height);
    }
    Ok(Some((stored.cohort, history)))
}

fn acquire(path: &Path) -> Result<File, String> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path.join(LOCK_FILE))
        .map_err(|_| "Cannot open the update lock")?;
    private(&lock)?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "Another update check is active")?;
    Ok(lock)
}

fn new_cohort() -> Result<u8, String> {
    loop {
        let mut byte = [0];
        if getrandom(&mut byte, GetRandomFlags::empty())
            .map_err(|_| "Cannot assign an update cohort")?
            != 1
        {
            return Err("Cannot assign an update cohort".into());
        }
        if byte[0] < 200 {
            return Ok(byte[0] % 100);
        }
    }
}

fn save_feed(
    path: &Path,
    trust: &Trust,
    origin: &str,
    manifest: &[u8],
    signature: &[u8],
) -> Result<(u8, PolicyHistory), String> {
    let _lock = acquire(path)?;
    let (cohort, history) = match open_state(path, trust, origin)? {
        Some(previous) => previous,
        None => (new_cohort()?, PolicyHistory::default()),
    };
    let mut history = history
        .accept(manifest, signature, trust, origin)
        .map_err(|_| "The update feed failed signature or policy validation")?;
    if let Some(height) = cutoff::read_height(path)? {
        history.observe_verified_height(height);
    }
    let record = history
        .encode()
        .map_err(|_| "Cannot encode update history")?
        .ok_or("No authenticated update history")?;
    let stored = Stored {
        cohort,
        history: serde_json::from_slice(&record).map_err(|_| "Cannot encode update history")?,
    };
    let serialized = serde_json::to_vec(&stored).map_err(|_| "Cannot encode update state")?;
    if serialized.len() as u64 > STATE_LIMIT {
        return Err("The update state exceeds its size limit".into());
    }
    write_private(path, STATE_FILE, &serialized)?;
    Ok((cohort, history))
}

fn write_private(path: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let mut temporary =
        tempfile::NamedTempFile::new_in(path).map_err(|_| "Cannot create a private update file")?;
    private(temporary.as_file())?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| "Cannot persist the authenticated update state")?;
    temporary
        .persist(path.join(name))
        .map_err(|_| "Cannot activate the authenticated update state")?;
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "Cannot synchronize the update-state directory")?;
    Ok(())
}

fn open_response(agent: &Agent, url: &str) -> Result<ureq::Body, String> {
    let response = agent
        .get(url)
        .call()
        .map_err(|_| "The stable update channel is unavailable")?;
    if response.status() != 200 {
        return Err("The stable update channel did not return HTTP 200".into());
    }
    Ok(response.into_body())
}

fn fetch(agent: &Agent, endpoint: &str, limit: u64) -> Result<Vec<u8>, String> {
    bounded(
        open_response(agent, &format!("{ORIGIN}{endpoint}"))?.as_reader(),
        limit,
    )
}

#[cfg(any(target_arch = "x86_64", test))]
fn cpuinfo_supports_v3(input: &str) -> bool {
    use std::collections::HashSet;

    const REQUIRED: &[&str] = &[
        "cx16", "lahf_lm", "ssse3", "sse4_1", "sse4_2", "popcnt", "avx", "avx2", "bmi1", "bmi2",
        "f16c", "fma", "movbe", "xsave",
    ];
    let mut cpus = 0;
    for record in input.split("\n\n") {
        if !record.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.trim() == "processor")
        }) {
            continue;
        }
        cpus += 1;
        let Some(flags) = record.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "flags").then_some(value)
        }) else {
            return false;
        };
        let flags: HashSet<_> = flags.split_ascii_whitespace().collect();
        if !REQUIRED.iter().all(|flag| flags.contains(flag))
            || !(flags.contains("pni") || flags.contains("sse3"))
            || !(flags.contains("abm") || flags.contains("lzcnt"))
        {
            return false;
        }
    }
    cpus != 0
}

#[cfg(target_arch = "x86_64")]
fn supports_v3() -> bool {
    std::arch::is_x86_feature_detected!("avx")
        && File::open("/proc/cpuinfo")
            .ok()
            .and_then(|file| bounded(file, 4 * 1024 * 1024).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .is_some_and(|cpuinfo| cpuinfo_supports_v3(&cpuinfo))
}

fn compatible_targets() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    let targets = if supports_v3() {
        &["linux-x86_64-v3", "linux-x86_64-baseline"][..]
    } else {
        &["linux-x86_64-baseline"][..]
    };
    #[cfg(target_arch = "aarch64")]
    let targets = &["linux-aarch64"][..];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let targets: &[&str] = &[];

    targets
}

fn required_version(
    history: &PolicyHistory,
    running: Version,
    targets: &[&str],
) -> Option<Version> {
    targets
        .iter()
        .filter_map(|target| history.required_version(target, running))
        .max()
}

fn selected_offer(cohort: u8, history: &PolicyHistory) -> Option<(&'static str, &Artifact)> {
    let running = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
    let targets = compatible_targets();
    let required = required_version(history, running, targets);
    targets
        .iter()
        .filter_map(|target| {
            history
                .offer_meeting_floor(target, running, cohort, required)
                .map(|artifact| (*target, artifact))
        })
        .reduce(|preferred, candidate| {
            if Version::parse(candidate.1.version()).ok()
                > Version::parse(preferred.1.version()).ok()
            {
                candidate
            } else {
                preferred
            }
        })
}

fn summary(cohort: u8, history: &PolicyHistory) -> Value {
    let offer = selected_offer(cohort, history);
    json!({
        "revision": history.revision(),
        "available_target": offer.map(|(target, _)| target),
        "available_version": offer.map(|(_, artifact)| artifact.version()),
    })
}

fn agent(timeout: Duration) -> Agent {
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(timeout))
        .build()
        .new_agent()
}

fn refresh(path: &Path, trust: &Trust) -> Result<(u8, PolicyHistory), String> {
    config::check_root(path)?;
    let agent = agent(Duration::from_secs(15));
    let manifest = fetch(&agent, MANIFEST, MANIFEST_LIMIT)?;
    let signature = fetch(&agent, SIGNATURE, SIGNATURE_LIMIT)?;
    save_feed(path, trust, ORIGIN, &manifest, &signature)
}

pub(super) fn check(path: &Path) -> Result<(), String> {
    let (cohort, history) = refresh(path, &trust()?)?;
    println!("{}", summary(cohort, &history));
    Ok(())
}

pub(super) fn install(path: &Path) -> Result<(), String> {
    let trust = trust()?;
    let (cohort, history) = refresh(path, &trust)?;
    let Some((target, offer)) = selected_offer(cohort, &history) else {
        println!("No update is available for this miner.");
        return Ok(());
    };
    if !io::stdin().is_terminal() {
        return Err("Run update from an interactive terminal to confirm installation".into());
    }
    eprint!("Install miner {} for {target}? [y/N] ", offer.version());
    io::stderr()
        .flush()
        .map_err(|_| "Cannot display the installation prompt")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| "Cannot read the installation confirmation")?;
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
        println!("Installation cancelled.");
        return Ok(());
    }

    let _lock = acquire(path)?;
    let (cohort, current) =
        open_state(path, &trust, ORIGIN)?.ok_or("Update policy is unavailable")?;
    let Some((selected, artifact)) = selected_offer(cohort, &current) else {
        return Err("The confirmed update is no longer available".into());
    };
    if (selected, artifact) != (target, offer) || current.revision() != history.revision() {
        return Err("The update policy changed. Review the new offer before installing.".into());
    }

    let transfer = agent(Duration::from_secs(300));
    update_install::apply(path, artifact.version(), |staged| {
        let signature = bounded(
            open_response(&transfer, &format!("{}.minisig", artifact.url()))?.as_reader(),
            SIGNATURE_LIMIT,
        )?;
        let mut archive = open_response(&transfer, artifact.url())?;
        update_archive::stage_verified(&trust, artifact, &signature, archive.as_reader(), staged)
    })
}

pub(super) fn add_status(path: &Path, status: &mut Value) {
    match trust().and_then(|trust| open_state(path, &trust, ORIGIN)) {
        Ok(Some((cohort, history))) => status["update"] = summary(cohort, &history),
        Ok(None) => {}
        Err(_) => status["update"] = json!({"error": "saved_policy_unavailable"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    pub(super) const ORIGIN: &str = "https://updates.example.invalid";
    pub(super) const PUBLIC: &[u8] =
        include_bytes!("../../../update-policy/src/fixtures/history/update.pub");
    pub(super) const MANDATORY: &[u8] =
        include_bytes!("../../../update-policy/src/fixtures/history/mandatory.json");
    pub(super) const SIG: &[u8] =
        include_bytes!("../../../update-policy/src/fixtures/history/mandatory.json.minisig");

    pub(super) struct TestRoot(pub(super) PathBuf);

    impl TestRoot {
        pub(super) fn new() -> Self {
            Self(tempfile::tempdir().unwrap().keep())
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            for name in [STATE_FILE, LOCK_FILE, cutoff::HEIGHT_FILE] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn incomplete_cpu_records_fall_back_even_when_other_cpus_support_v3() {
        let valid = "processor : 0\nflags : cx16 lahf_lm pni ssse3 sse4_1 sse4_2 popcnt avx avx2 bmi1 bmi2 f16c fma abm movbe xsave\n";
        assert!(cpuinfo_supports_v3(valid));
        assert!(!cpuinfo_supports_v3(&valid.replace("avx2 ", "")));
        assert!(!cpuinfo_supports_v3(&format!(
            "{valid}\nprocessor : 1\nflags : avx\n"
        )));
        assert!(!cpuinfo_supports_v3(""));
    }

    #[cfg(feature = "linux-update-fixture")]
    #[test]
    fn embedded_root_authenticates_the_feed_and_selected_archive() {
        const FIXTURE_ORIGIN: &str = "https://updates.example.invalid";
        const FEED: &[u8] = include_bytes!("../../../update-policy/src/fixtures/manifest.json");
        const FEED_SIG: &[u8] =
            include_bytes!("../../../update-policy/src/fixtures/manifest.json.minisig");
        const ARCHIVE: &[u8] =
            include_bytes!("../../../update-policy/src/fixtures/synthetic-linux-baseline.tar.gz");
        const ARCHIVE_SIG: &[u8] = include_bytes!(
            "../../../update-policy/src/fixtures/synthetic-linux-baseline.tar.gz.minisig"
        );

        let trust = trust().unwrap();
        let manifest = trust.manifest(FEED, FEED_SIG, FIXTURE_ORIGIN).unwrap();
        let artifact = manifest.linux_artifact("x86_64", false).unwrap();
        assert_eq!(artifact.cpu(), "x86-64");
        let mut staged = Vec::new();
        trust
            .write_package(
                artifact.version(),
                artifact,
                ARCHIVE_SIG,
                ARCHIVE,
                &mut staged,
            )
            .unwrap();
        assert_eq!(staged, ARCHIVE);

        assert!(trust.manifest(FEED, ARCHIVE_SIG, FIXTURE_ORIGIN).is_err());
        assert!(
            trust
                .write_package(artifact.version(), artifact, FEED_SIG, ARCHIVE, io::sink())
                .is_err()
        );
        staged[0] ^= 1;
        assert!(
            trust
                .write_package(
                    artifact.version(),
                    artifact,
                    ARCHIVE_SIG,
                    staged.as_slice(),
                    io::sink(),
                )
                .is_err()
        );
    }

    #[test]
    fn signed_check_preserves_state_on_invalid_feed_and_reuses_cohort() {
        use std::os::unix::fs::PermissionsExt;
        let root = TestRoot::new();
        let trust = Trust::from_minisign(PUBLIC).unwrap();
        let (cohort, history) = save_feed(&root.0, &trust, ORIGIN, MANDATORY, SIG).unwrap();
        assert_eq!(history.revision(), Some(4));
        let path = root.0.join(STATE_FILE);
        let before = fs::read(&path).unwrap();
        assert!(save_feed(&root.0, &trust, ORIGIN, b"{}", SIG).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (reopened_cohort, reopened) = open_state(&root.0, &trust, ORIGIN).unwrap().unwrap();
        assert_eq!(reopened_cohort, cohort);
        assert_eq!(reopened.revision(), Some(4));
        let lock = acquire(&root.0).unwrap();
        assert!(save_feed(&root.0, &trust, ORIGIN, MANDATORY, SIG).is_err());
        drop(lock);
    }
}
