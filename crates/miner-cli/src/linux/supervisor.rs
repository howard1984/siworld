//! One supervisor for each miner directory, and the way to stop every miner of it.
//!
//! A start holds one file lock from the request until the miner has ended, so
//! two starts never share a directory. A stop finds the processes themselves:
//! each start, supervisor and miner of this directory, also of an earlier
//! version, and waits until none is left. Nothing depends on a wall clock, on
//! a file left by another run or on the moment between two starts.
use super::{config, monitor_child, process_state, root_from_env, service};
use rustix::{
    fs::OFlags,
    io::Errno,
    process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal},
};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions, TryLockError},
    os::{
        fd::AsFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const FILE: &str = "supervisor.lock";
const POLL: Duration = Duration::from_millis(100);
/// Another command looks at a lock only for a moment.
const PROBE: Duration = Duration::from_secs(1);
/// The resident asks for a person instead of another start.
pub(super) const NEEDS_ATTENTION: i32 = 78;
const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(16);
const START: &str = "start";
const SUPERVISOR: &str = "run-supervisor";
const RESIDENT: &str = "run-resident";

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Process {
    pub(super) pid: u32,
    pub(super) start_ticks: u64,
}

impl Process {
    fn running(self) -> Result<bool, String> {
        Ok(process_state(self.pid)?
            .is_some_and(|(ticks, running)| ticks == self.start_ticks && running))
    }

    fn terminate(self) -> Result<(), String> {
        let pid = i32::try_from(self.pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or("Invalid miner process ID")?;
        let sent = match pidfd_open(pid, PidfdFlags::empty()) {
            // The descriptor names one process, so check its identity after opening.
            Ok(fd) if self.running()? => match pidfd_send_signal(&fd, Signal::TERM) {
                Err(Errno::NOSYS) => kill_process(pid, Signal::TERM),
                sent => sent,
            },
            Err(Errno::NOSYS) if self.running()? => kill_process(pid, Signal::TERM),
            Ok(_) | Err(Errno::NOSYS) => Ok(()),
            Err(error) => Err(error),
        };
        match sent {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(error) => Err(format!("Unable to request miner stop: {error}")),
        }
    }
}

fn is_miner(executable: &Path) -> bool {
    // An updated program that still runs is reported as "name (deleted)".
    let name = |path: &Path| {
        let name = path.file_name()?.as_bytes();
        Some(name.strip_suffix(b" (deleted)").unwrap_or(name).to_vec())
    };
    let Some(other) = name(executable) else {
        return false;
    };
    other == b"siworld-miner" || std::env::current_exe().is_ok_and(|own| name(&own) == Some(other))
}

fn same_directory(left: &Path, right: &Path) -> bool {
    left == right
        || matches!((left.canonicalize(), right.canonicalize()), (Ok(left), Ok(right)) if left == right)
}

/// Other processes that run one of these commands for this miner directory.
fn processes(
    path: &Path,
    commands: &[&str],
    program: fn(&Path) -> bool,
) -> Result<Vec<Process>, String> {
    let entries = std::fs::read_dir("/proc").map_err(|_| "Running miners cannot be listed")?;
    let mut found = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that ends while it is read, or belongs to somebody else,
        // is not one of these.
        let read = |name: &str| std::fs::read(entry.path().join(name)).unwrap_or_default();
        let command = read("cmdline");
        let matches = command
            .split(|byte| *byte == 0)
            .nth(1)
            .is_some_and(|argument| commands.iter().any(|name| name.as_bytes() == argument));
        if pid == std::process::id()
            || !matches
            || !std::fs::read_link(entry.path().join("exe")).is_ok_and(|exe| program(&exe))
        {
            continue;
        }
        let environment = read("environ");
        let variable = |name: &str| -> Option<OsString> {
            environment.split(|byte| *byte == 0).find_map(|row| {
                let value = row.strip_prefix(name.as_bytes())?.strip_prefix(b"=")?;
                Some(OsString::from_vec(value.to_vec()))
            })
        };
        if root_from_env(variable).is_ok_and(|root| same_directory(&root, path))
            && let Some((start_ticks, true)) = process_state(pid)?
        {
            found.push(Process { pid, start_ticks });
        }
    }
    Ok(found)
}

/// Ask these processes to end and wait until a new look finds none. A process
/// that was just started by one of them is found by the next look.
fn end(
    path: &Path,
    commands: &[&str],
    known: Option<Process>,
    program: fn(&Path) -> bool,
) -> Result<bool, String> {
    let mut asked: Vec<Process> = Vec::new();
    loop {
        let mut found = processes(path, commands, program)?;
        if let Some(known) = known
            && known.running()?
            && !found.contains(&known)
        {
            found.push(known);
        }
        if found.is_empty() {
            return Ok(!asked.is_empty());
        }
        for process in found {
            if !asked.contains(&process) {
                process.terminate()?;
                asked.push(process);
            }
        }
        thread::sleep(POLL);
    }
}

/// End every start, supervisor and miner of this directory. `known` is the
/// process of the recorded session.
pub(super) fn stop(path: &Path, known: Option<Process>) -> Result<(), String> {
    stop_with(path, known, is_miner)
}

fn stop_with(
    path: &Path,
    known: Option<Process>,
    program: fn(&Path) -> bool,
) -> Result<(), String> {
    end(path, &[START, SUPERVISOR, RESIDENT], known, program)?;
    // Never report a stop while something still uses the directory.
    if path
        .try_exists()
        .map_err(|_| "Miner data directory unavailable")?
    {
        let deadline = Instant::now() + PROBE;
        while active(path)? || service::Lease::acquire(path).is_err() {
            if Instant::now() >= deadline {
                return Err(
                    "Another program still uses this miner directory. Close it and stop again."
                        .into(),
                );
            }
            thread::sleep(POLL);
        }
    }
    Ok(())
}

/// The caller holds the lock of this directory. A supervisor that runs without
/// it belongs to an earlier version and would keep starting its own miner.
pub(super) fn replace_earlier(path: &Path) -> Result<(), String> {
    replace_with(path, is_miner)
}

fn replace_with(path: &Path, program: fn(&Path) -> bool) -> Result<(), String> {
    if !processes(path, &[SUPERVISOR], program)?.is_empty() {
        eprintln!("Ending the miner of an earlier version.");
        end(path, &[SUPERVISOR, RESIDENT], None, program)?;
    }
    Ok(())
}

fn open(path: &Path, create: bool) -> Result<Option<File>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path.join(FILE));
    match file {
        Ok(file) => {
            config::verify_file(&file, true)?;
            Ok(Some(file))
        }
        Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("Cannot open the miner supervisor lock".into()),
    }
}

/// The lock handed over by the process that started this one. It is already
/// held, because both processes share one open file.
fn inherited(path: &Path) -> Result<Option<File>, String> {
    let Ok(input) = std::io::stdin().as_fd().try_clone_to_owned() else {
        return Ok(None);
    };
    let input = File::from(input);
    let same = match (input.metadata(), std::fs::symlink_metadata(path.join(FILE))) {
        (Ok(input), Ok(file)) => input.dev() == file.dev() && input.ino() == file.ino(),
        _ => false,
    };
    if same {
        config::verify_file(&input, true)?;
    }
    Ok(same.then_some(input))
}

/// Held from the request to start until the miner has ended.
pub(super) struct Supervisor {
    lock: File,
}

impl Supervisor {
    pub(super) fn acquire(path: &Path) -> Result<Self, String> {
        config::check_root(path)?;
        let lock = match inherited(path)? {
            Some(lock) => lock,
            None => open(path, true)?.ok_or("Cannot open the miner supervisor lock")?,
        };
        let end = Instant::now() + PROBE;
        while let Err(error) = lock.try_lock() {
            if matches!(error, TryLockError::Error(_)) || Instant::now() >= end {
                return Err(ALREADY_RUNNING.into());
            }
            thread::sleep(POLL);
        }
        Ok(Self { lock })
    }

    /// Give the lock to the process that this command starts, as its standard
    /// input. The caller drops the command after the start.
    pub(super) fn hand_over(self, command: &mut Command) {
        command.stdin(Stdio::from(self.lock));
    }
}

pub(super) const ALREADY_RUNNING: &str =
    "Miner is already running. Use siworld-miner status to check it.";

/// Whether the lock is held at this moment.
pub(super) fn active(path: &Path) -> Result<bool, String> {
    let Some(file) = open(path, false)? else {
        return Ok(false);
    };
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(_)) => Err("Miner supervisor lock unavailable".into()),
    }
}

pub(super) fn restart_delay(restarts: u64) -> Duration {
    Duration::from_secs((1_u64 << restarts.min(4) as u32).min(MAX_RESTART_BACKOFF.as_secs()))
}

/// Wait before the next start. False when the miner must stay stopped.
pub(super) fn wait_to_restart(stop: &AtomicBool, delay: Duration) -> bool {
    let end = Instant::now() + delay;
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        thread::sleep(left.min(POLL));
    }
}

/// The resident succeeds only when it was asked to stop, and names a result
/// that another start must not touch.
pub(super) fn finished(exit: ExitStatus) -> Result<bool, String> {
    if exit.code() == Some(NEEDS_ATTENTION) {
        return Err(
            "The miner needs attention and was not started again; do not retry before reading the private miner.log."
                .into(),
        );
    }
    Ok(exit.success())
}

/// Run the miner again until it was asked to stop.
pub(super) fn run(
    path: &Path,
    stop: &AtomicBool,
    delay: impl Fn(u64) -> Duration,
    mut command: impl FnMut() -> Result<Command, String>,
) -> Result<(), String> {
    let _supervisor = Supervisor::acquire(path)?;
    let mut restarts = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let mut child = command()?
            .env("SIWORLD_MINER_LAUNCHER_RESTARTS", restarts.to_string())
            .process_group(0)
            .spawn()
            .map_err(|_| "Unable to start miner")?;
        let exit = monitor_child(&mut child, stop, |_| Ok(()))?;
        restarts = restarts.saturating_add(1);
        if finished(exit)? || !wait_to_restart(stop, delay(restarts)) {
            break;
        }
    }
    Ok(())
}

/// No miner of this directory is running, not even one without a supervisor. A
/// session that cannot be read is then only a leftover.
pub(super) fn check_idle(path: &Path) -> Result<(), String> {
    let _lease = service::Lease::acquire(path).map_err(|_| ALREADY_RUNNING)?;
    if super::read_session(path).is_err() {
        std::fs::remove_file(path.join(super::SESSION_FILE))
            .map_err(|_| "Cannot replace the unreadable miner session")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::Child,
        sync::{Arc, atomic::AtomicU64},
    };

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "siworld-supervisor-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            private(&path);
            Self(path)
        }

        fn miner(&self) -> PathBuf {
            self.0.join("miner")
        }

        /// A process that looks like `siworld-miner COMMAND` for this directory.
        fn spawn(&self, name: &str, script: &str, miner: &Path) -> Child {
            let directory = self.0.join(format!("bin-{name}"));
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(name), script).unwrap();
            let child = Command::new("sh")
                .arg(name)
                .current_dir(&directory)
                .env("SIWORLD_MINER_HOME", miner)
                .stdin(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            // The child must run its own program before it can be recognized.
            while !std::fs::read(format!("/proc/{}/cmdline", child.id()))
                .is_ok_and(|line| line.starts_with(b"sh\0"))
            {
                thread::sleep(Duration::from_millis(2));
            }
            child
        }

        fn starts(&self) -> usize {
            std::fs::read(self.0.join("starts")).map_or(0, |bytes| bytes.len())
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn private(path: &Path) {
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o700)).unwrap();
    }

    fn any(_: &Path) -> bool {
        true
    }

    fn sh(script: &str) -> Result<Command, String> {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        Ok(command)
    }

    #[test]
    fn a_failed_start_is_tried_again_until_the_miner_stops() {
        let root = Root::new();
        let mut starts = 0;
        run(
            &root.0,
            &AtomicBool::new(false),
            |_| Duration::ZERO,
            || {
                starts += 1;
                sh(if starts < 3 { "exit 1" } else { "exit 0" })
            },
        )
        .unwrap();
        assert_eq!(starts, 3);
        assert!(!active(&root.0).unwrap());

        let mut starts = 0;
        let result = run(
            &root.0,
            &AtomicBool::new(false),
            |_| Duration::ZERO,
            || {
                starts += 1;
                sh("exit 78")
            },
        );
        assert!(result.unwrap_err().contains("needs attention"));
        assert_eq!(starts, 1);
    }

    #[test]
    fn only_one_supervisor_uses_a_directory() {
        let root = Root::new();
        let lock = Supervisor::acquire(&root.0).unwrap();
        assert!(active(&root.0).unwrap());
        let refused = run(
            &root.0,
            &AtomicBool::new(false),
            |_| Duration::ZERO,
            || panic!("a second supervisor started a miner"),
        );
        assert_eq!(refused.unwrap_err(), ALREADY_RUNNING);
        // The lock goes to the started process without a gap.
        let mut command = sh("sleep 1").unwrap();
        lock.hand_over(&mut command);
        let mut child = command.spawn().unwrap();
        drop(command);
        assert!(active(&root.0).unwrap());
        child.wait().unwrap();
        assert!(!active(&root.0).unwrap());
    }

    /// An earlier version has no lock, and its supervisor starts a miner again
    /// whenever one ends. The directory may not even exist yet.
    #[test]
    fn a_stop_ends_every_process_of_the_directory_and_no_other() {
        const LOOP: &str =
            "trap 'exit 0' TERM\nwhile :; do echo x >> \"$PWD/../starts\"; sleep 0.05; done\n";
        const WAIT: &str = "while :; do sleep 0.05; done\n";
        for exists in [false, true] {
            let root = Root::new();
            let miner = root.miner();
            if exists {
                std::fs::create_dir(&miner).unwrap();
                private(&miner);
            }
            let mut own = [
                root.spawn(SUPERVISOR, LOOP, &miner),
                root.spawn(START, WAIT, &miner),
                root.spawn(RESIDENT, WAIT, &miner),
            ];
            // Another directory, whatever its name, and another command.
            let mut others = [
                root.spawn(RESIDENT, WAIT, &root.0.join(".miner-init-12")),
                root.spawn(SUPERVISOR, WAIT, &root.0.join("different")),
                root.spawn("status", WAIT, &miner),
            ];
            // Another program is not a miner.
            assert!(
                processes(&miner, &[START, SUPERVISOR, RESIDENT], is_miner)
                    .unwrap()
                    .is_empty()
            );
            stop_with(&miner, None, any).unwrap();
            let count = root.starts();
            for child in &mut own {
                assert!(child.try_wait().unwrap().is_some());
            }
            thread::sleep(Duration::from_millis(300));
            assert_eq!(root.starts(), count);
            for child in &mut others {
                assert!(child.try_wait().unwrap().is_none());
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
    }

    #[test]
    fn a_start_replaces_the_supervisor_of_an_earlier_version_only() {
        const WAIT: &str = "while :; do sleep 0.05; done\n";
        let root = Root::new();
        let mut plain = root.spawn(RESIDENT, WAIT, &root.0);
        replace_with(&root.0, any).unwrap();
        // A miner without a supervisor, for example a service, is left alone.
        assert!(plain.try_wait().unwrap().is_none());
        let mut supervisor = root.spawn(SUPERVISOR, WAIT, &root.0);
        replace_with(&root.0, any).unwrap();
        assert!(supervisor.try_wait().unwrap().is_some());
        assert!(plain.try_wait().unwrap().is_some());
    }

    #[test]
    fn a_stop_is_not_reported_while_the_directory_is_used() {
        let root = Root::new();
        let lease = service::Lease::acquire(&root.0).unwrap();
        assert!(
            stop_with(&root.0, None, any)
                .unwrap_err()
                .contains("still uses")
        );
        drop(lease);
        stop_with(&root.0, None, any).unwrap();
        // The process of the recorded session ends in any case.
        let mut child = sh("exec sleep 60").unwrap().spawn().unwrap();
        let (start_ticks, _) = process_state(child.id()).unwrap().unwrap();
        stop_with(
            &root.0,
            Some(Process {
                pid: child.id(),
                start_ticks,
            }),
            any,
        )
        .unwrap();
        assert!(child.try_wait().unwrap().is_some());
        // A reused process ID names another process.
        let mut child = sh("exec sleep 60").unwrap().spawn().unwrap();
        stop_with(
            &root.0,
            Some(Process {
                pid: child.id(),
                start_ticks: 1,
            }),
            any,
        )
        .unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn an_unreadable_session_is_replaced_only_when_no_miner_runs() {
        let root = Root::new();
        check_idle(&root.0).unwrap();
        let session = root.0.join("session.json");
        std::fs::write(&session, "{\"pid\":").unwrap();
        let lease = service::Lease::acquire(&root.0).unwrap();
        assert_eq!(check_idle(&root.0).unwrap_err(), ALREADY_RUNNING);
        assert!(session.exists());
        drop(lease);
        check_idle(&root.0).unwrap();
        assert!(!session.exists());
    }

    #[test]
    fn a_stop_request_ends_the_wait_before_the_next_start() {
        let stop = Arc::new(AtomicBool::new(false));
        assert!(wait_to_restart(&stop, Duration::ZERO));
        let flag = stop.clone();
        let request = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            flag.store(true, Ordering::Relaxed);
        });
        let begin = Instant::now();
        assert!(!wait_to_restart(&stop, Duration::from_secs(60)));
        assert!(begin.elapsed() < Duration::from_secs(10));
        request.join().unwrap();
        assert_eq!(
            [1, 2, 3, 4, 90].map(|count| restart_delay(count).as_secs()),
            [2, 4, 8, 16, 16]
        );
    }

    #[test]
    fn an_updated_program_that_still_runs_is_recognized() {
        for (path, miner) in [
            ("/opt/a/bin/siworld-miner", true),
            ("/opt/a/bin/siworld-miner (deleted)", true),
            ("/usr/bin/systemctl", false),
        ] {
            assert_eq!(is_miner(Path::new(path)), miner);
        }
    }
}
