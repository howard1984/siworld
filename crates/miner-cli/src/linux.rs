//! Linux miner commands and the foreground process used by systemd.

#[path = "linux/config.rs"]
mod config;
#[cfg(any(feature = "linux-update-production", test))]
#[path = "linux/live_status.rs"]
mod live_status;
#[path = "linux/mode.rs"]
mod mode;
#[path = "linux/observation.rs"]
mod observation;
#[path = "linux/panel.rs"]
mod panel;
#[path = "linux/profile.rs"]
mod profile;
#[path = "linux/receiving.rs"]
mod receiving;
#[cfg(feature = "linux-updater")]
#[path = "linux/update.rs"]
mod update;
#[cfg(feature = "linux-updater")]
#[path = "linux/update_archive.rs"]
mod update_archive;
#[cfg(feature = "linux-updater")]
#[path = "linux/update_install.rs"]
mod update_install;

use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::OwnedFd,
    io::Errno,
    process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open, pidfd_send_signal},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siworld_miner_platform::hardware::{Hardware, search_threads};
use siworld_native_node::{eng2::resident, service, state::RewardMode};
use std::{
    env, fs,
    io::{self, IsTerminal, Read, Seek, SeekFrom, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HELP: &str = "siworld-miner\n\
  start [--background | --verbose] [--address ADDRESS [--contact FILE]] [--threads auto|N]\n        [--pinned-peers FILE | --no-p2p-listen | [--p2p-listen IP:PORT]\n         [--p2p-inbound-limit 0..256] [--p2p-advertise PUBLIC_IP:PORT | --p2p-router PRIVATE_IPV4]]\n        [--no-port-mapping]\n  stop\n  status [--json | --watch]\n\
  config\n  config verify-network\n  config identity\n  config init [ADDRESS] [--reward-mode voyager|holder] [--confirm-holder] [--contact FILE] [--threads N] [--randomx-mode auto|fast|light] [--fast-memory-bytes BYTES] [--chain-source genesis|checkpoint]\n\
  config bootstrap POLICY_FILE [--resume]\n\
  config address ADDRESS [--contact FILE]\n  config threads auto|N\n  config randomx-mode auto|fast|light\n  config inbound on|off\n  config fast-memory-bytes BYTES|default\n  config reward-mode voyager|holder [--confirm-holder]\n\
  resident-status DIRECTORY\n  submit-operations DIRECTORY PUBLIC_BUNDLE RUN_ID PARENT NEXT_HEIGHT --expected-genesis ID\n  operations-result DIRECTORY RUN_ID\n  operations-template-refresh DIRECTORY enable|disable --expected-genesis ID\n  --version\n\
First start requires an explicit reward mode and receiving address. Fresh public-network directories use signed checkpoint bootstrap by default.\nSame-genesis height-zero stores use signed checkpoint bootstrap after validation.\n\
Effective available memory required at startup: Fast 12 GiB, Light 10 GiB.\n\
Interactive start displays a live panel. --verbose streams the private log instead.\n\
P2P listens on TCP 40201 by default with up to 32 inbound peers and attempts a router mapping.\nUse --no-p2p-listen for one outbound-only run or config inbound off to keep that preference.\nUse --p2p-inbound-limit 0..256 to set the cap. Zero disables inbound connections.\nUse --p2p-listen with --no-port-mapping to listen without router mapping.\nFor compatibility, --no-port-mapping alone keeps the miner outbound-only.\nFixed peers disable inbound P2P, discovery and mapping.\n\
Set SIWORLD_MINER_HOME to an absolute path to select a separate instance.\n";
const PEER_SCORING_CAPABILITY: &str = "siworld-miner peer-scoring v1\n";
const SESSION_FILE: &str = "session.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    pid: u32,
    start_ticks: u64,
    started_ms: u64,
    #[serde(default)]
    receiving_short_address: Option<String>,
    #[serde(default)]
    receiving_address: Option<String>,
    #[serde(default)]
    reward_mode: Option<String>,
    #[serde(default)]
    randomx_selection_reason: Option<String>,
    /// Number of resident children restarted by this launcher instance.
    #[serde(default)]
    launcher_restarts: u64,
    #[serde(default, rename = "reward_mode_default", skip_serializing)]
    _legacy_reward_mode_default: bool,
}

impl Session {
    fn start(
        receiving_short_address: String,
        receiving_address: String,
        reward_mode: RewardMode,
        selection_reason: &str,
    ) -> Result<Self, String> {
        let pid = std::process::id();
        Ok(Self {
            pid,
            start_ticks: process_state(pid)?
                .ok_or("Miner process identity unavailable")?
                .0,
            started_ms: wall_ms()?,
            receiving_short_address: Some(receiving_short_address),
            receiving_address: Some(receiving_address),
            reward_mode: Some(reward_mode.name().into()),
            randomx_selection_reason: Some(selection_reason.into()),
            launcher_restarts: 0,
            _legacy_reward_mode_default: false,
        })
    }

    fn running(&self) -> Result<bool, String> {
        Ok(process_state(self.pid)?
            .is_some_and(|(ticks, running)| ticks == self.start_ticks && running))
    }

    fn matches_status(&self, status: &Value) -> bool {
        status["process_id"].as_u64() == Some(u64::from(self.pid))
            && status["updated_unix_ms"]
                .as_u64()
                .is_some_and(|time| time >= self.started_ms)
    }
}

fn process_state(pid: u32) -> Result<Option<(u64, bool)>, String> {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) =>
        {
            return Ok(None);
        }
        Err(_) => return Err("Miner process identity unavailable".into()),
    };
    parse_process_state(&stat).map(Some)
}

fn parse_process_state(stat: &str) -> Result<(u64, bool), String> {
    // The parenthesized comm field may itself contain whitespace or parentheses.
    let (_, fields) = stat
        .rsplit_once(')')
        .ok_or("Miner process state unavailable")?;
    let mut fields = fields.split_whitespace();
    let state = fields.next().ok_or("Miner process state unavailable")?;
    let ticks = fields
        .nth(18)
        .and_then(|value| value.parse().ok())
        .ok_or("Miner process start time unavailable")?;
    Ok((ticks, !matches!(state, "Z" | "X" | "x")))
}

#[cfg(test)]
mod tests {
    use super::{Session, bootstrap_progress, parse_process_state, root_from_env};
    use serde_json::{Value, json};
    use std::{ffi::OsString, path::PathBuf};

    #[test]
    fn process_observation_recognizes_zombies_and_the_start_identity() {
        let fields = " 0".repeat(18);
        let live = format!("17 (miner (worker)) S{fields} 1234 0");
        assert_eq!(parse_process_state(&live).unwrap(), (1234, true));
        let exited = format!("17 (miner (worker)) Z{fields} 1234 0");
        assert_eq!(parse_process_state(&exited).unwrap(), (1234, false));
    }

    #[test]
    fn bootstrap_status_is_bound_to_the_managed_start_and_the_current_phase() {
        let session: Session = serde_json::from_value(json!({
            "pid": 12, "start_ticks": 10, "started_ms": 5_000,
        }))
        .unwrap();
        let mut frame = json!({
            "schema_version": 1, "event": "native-bootstrap-progress",
            "process_id": 12, "updated_unix_ms": 5_100, "sequence": 1,
            "run_id": "a".repeat(32), "network_id": "network", "genesis_id": "genesis",
            "active": true, "phase": "snapshot", "bundle": "b".repeat(64),
            "height": null, "target_height": 300, "percent": 25,
            "received_bytes": 25, "total_bytes": 100,
        });
        let observe = |frame: &Value, live| {
            bootstrap_progress(frame, &session, live, 120_000, "network", "genesis")
        };
        // A live process can spend minutes in one stage without updating the file.
        assert_eq!(observe(&frame, true).unwrap()["percent"], 25);
        assert!(observe(&frame, false).is_none());

        frame["process_id"] = json!(13);
        assert!(observe(&frame, true).is_none());
        frame["process_id"] = json!(12);
        frame["updated_unix_ms"] = json!(4_999);
        assert!(observe(&frame, true).is_none());
        frame["updated_unix_ms"] = json!(5_100);
        frame["genesis_id"] = json!("other");
        assert!(observe(&frame, true).is_none());
        frame["genesis_id"] = json!("genesis");

        frame["bundle"] = json!("c".repeat(64));
        frame["sequence"] = json!(2);
        frame["total_bytes"] = Value::Null;
        let changed = observe(&frame, true).unwrap();
        assert_eq!(changed["phase"], "snapshot");
        assert!(changed["percent"].is_null());

        frame["phase"] = json!("native_tail");
        frame["height"] = json!(85);
        frame["target_height"] = json!(100);
        assert!(observe(&frame, true).unwrap()["percent"].is_null());
        frame["checkpoint_height"] = json!(80);
        assert_eq!(observe(&frame, true).unwrap()["percent"], 25);
        frame["percent"] = json!(85);
        assert!(observe(&frame, true).unwrap()["percent"].is_null());

        frame["phase"] = json!("catching_up");
        frame["active"] = json!(false);
        assert!(observe(&frame, false).is_none());
        let terminal = observe(&frame, true).unwrap();
        assert_eq!(terminal["phase"], "catching_up");
        assert!(terminal["percent"].is_null());
        assert!(terminal["ready"].is_null());
    }

    #[test]
    fn miner_root_keeps_custom_home_and_explicit_instance_directories() {
        let home = format!("/home/{}", "h".repeat(120));
        let from_home =
            root_from_env(|name| (name == "HOME").then(|| OsString::from(&home))).unwrap();
        assert_eq!(
            from_home,
            PathBuf::from(&home).join(".local/share/siworld-miner")
        );
        let override_dir = PathBuf::from(&home).join("custom-miner");
        let explicit = root_from_env(|name| match name {
            "SIWORLD_MINER_HOME" => Some(override_dir.as_os_str().to_owned()),
            "HOME" => Some(OsString::from(&home)),
            _ => None,
        })
        .unwrap();
        assert_eq!(explicit, override_dir);
    }
}

fn wall_ms() -> Result<u64, String> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is before the Unix epoch")?;
    u64::try_from(duration.as_millis()).map_err(|_| "System clock is out of range".into())
}

fn root() -> Result<PathBuf, String> {
    root_from_env(|name| env::var_os(name))
}

fn root_from_env(
    environment: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    let path = match environment("SIWORLD_MINER_HOME") {
        Some(path) => PathBuf::from(path),
        None => environment("XDG_DATA_HOME")
            .filter(|value| Path::new(value).is_absolute())
            .map(PathBuf::from)
            .or_else(|| environment("HOME").map(|home| PathBuf::from(home).join(".local/share")))
            .ok_or("Set HOME or SIWORLD_MINER_HOME")?
            .join("siworld-miner"),
    };
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("Miner data directory must be an absolute path with a name".into());
    }
    Ok(path)
}

fn resident_command() -> Result<Command, String> {
    let mut command = Command::new(env::current_exe().map_err(|_| "Miner executable unavailable")?);
    command
        .arg("run-resident")
        .env("RAYON_NUM_THREADS", "4")
        .env("SIWORLD_COMPOSITION_HIDING_WORKERS", "2");
    Ok(command)
}

#[derive(Default)]
struct StartOptions<'a> {
    background: bool,
    verbose: bool,
    overrides: config::RunOverrides<'a>,
    resident_args: Vec<&'a str>,
    p2p: config::P2pOptions,
    p2p_args: Vec<&'a str>,
}

#[cfg(test)]
#[test]
fn background_start_forwards_p2p_switches_without_consuming_the_next_option() {
    let options = StartOptions::parse(&[
        "--background",
        "--no-p2p-listen",
        "--no-port-mapping",
        "--peer-scoring",
        "--threads",
        "1",
    ])
    .unwrap();
    assert!(options.background);
    assert_eq!(
        options.p2p_args,
        ["--no-p2p-listen", "--no-port-mapping", "--peer-scoring"]
    );
    assert_eq!(options.resident_args, ["--threads", "1"]);
}

impl<'a> StartOptions<'a> {
    fn parse(mut args: &'a [&'a str]) -> Result<Self, String> {
        let mut options = Self::default();
        while let Some((&flag, rest)) = args.split_first() {
            match flag {
                "--background" if !options.background => {
                    options.background = true;
                    args = rest;
                }
                "--verbose" if !options.verbose => {
                    options.verbose = true;
                    args = rest;
                }
                "--address" | "--contact" | "--threads" => {
                    let before = args;
                    options.overrides.take(&mut args)?;
                    options.resident_args.extend_from_slice(&before[..2]);
                }
                "--no-p2p-listen"
                | "--no-port-mapping"
                | "--peer-scoring"
                | "--pinned-peers"
                | "--p2p-listen"
                | "--p2p-inbound-limit"
                | "--p2p-advertise"
                | "--p2p-router"
                | "--directory-anchor" => {
                    let before = args;
                    options.p2p.take(&mut args)?;
                    options
                        .p2p_args
                        .extend_from_slice(&before[..before.len() - args.len()]);
                }
                _ => return Err("Invalid or repeated start option. Use --help.".into()),
            }
        }
        if options.background && options.verbose {
            return Err("--verbose requires a foreground start".into());
        }
        options.p2p.validate(true)?;
        Ok(options)
    }
}

fn settings_for_run(
    path: &Path,
    overrides: &config::RunOverrides,
) -> Result<config::Settings, String> {
    let mut settings = config::read(path)?;
    overrides.apply(&mut settings)?;
    Ok(settings)
}

fn stop_flag() -> Result<Arc<AtomicBool>, String> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, stop.clone())
            .map_err(|_| "Unable to install stop handler")?;
    }
    Ok(stop)
}

fn log_command(path: &Path, resident_args: &[&str], p2p_args: &[&str]) -> Result<Command, String> {
    let log = config::open_log(path)?;
    let stdout = log
        .try_clone()
        .map_err(|_| "Cannot duplicate private miner.log")?;
    let mut command = resident_command()?;
    command
        .args(resident_args)
        .args(p2p_args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(log);
    Ok(command)
}

fn live_terminal() -> bool {
    io::stdout().is_terminal() && env::var_os("TERM").is_some_and(|term| term != "dumb")
}

fn start(path: &Path, options: StartOptions) -> Result<(), String> {
    let interactive =
        !options.background && io::stdin().is_terminal() && io::stderr().is_terminal();
    if !interactive && !configured_root(path)? {
        return Err(config::FIRST_START_REQUIRED.into());
    }
    let sealed = profile::sealed()?;
    let saved = config::prepare_start(path, sealed, &options.overrides, interactive)?;
    let resident_args = if saved {
        &[][..]
    } else {
        &options.resident_args
    };
    config::read(path)?.check_start_memory(Hardware::detect().effective_available_memory_bytes)?;
    let inbound_enabled = config::inbound_enabled(path)?;
    options.p2p.validate(inbound_enabled)?;
    options.p2p.show_start(inbound_enabled);
    if !options.background && !options.verbose && !live_terminal() {
        let mut command = log_command(path, resident_args, &options.p2p_args)?;
        return Err(format!("Unable to start resident: {}", command.exec()));
    }
    #[cfg(feature = "linux-update-production")]
    if interactive && !options.verbose && live_terminal() {
        let command = log_command(path, resident_args, &options.p2p_args)?;
        return live_status::start(path, command);
    }
    if !options.background {
        return start_foreground(path, resident_args, &options.p2p_args, options.verbose);
    }
    let mut child = supervisor_command(resident_args, &options.p2p_args)?
        .process_group(0)
        .spawn()
        .map_err(|_| "Unable to start background miner")?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(exit) = child
            .try_wait()
            .map_err(|_| "Starter could not read miner exit status")?
        {
            return Err(format!(
                "Miner exited with {exit}. See the private miner.log."
            ));
        }
        let exported = service::exported_status(&path.join(config::NODE_DIR)).ok();
        if exported
            .as_ref()
            .is_some_and(|value| value["process_id"].as_u64() == Some(u64::from(child.id())))
            || Instant::now() >= deadline
        {
            println!("Miner process started. Use siworld-miner status for readiness.");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn start_foreground(
    path: &Path,
    resident_args: &[&str],
    p2p_args: &[&str],
    verbose: bool,
) -> Result<(), String> {
    let stop = stop_flag()?;
    let mut log = if verbose {
        Some(config::open_log(path)?)
    } else {
        None
    };
    if let Some(log) = &mut log {
        log.seek(SeekFrom::End(0))
            .map_err(|_| "Cannot follow private miner.log")?;
    }
    let mut screen = if verbose {
        None
    } else {
        Some(panel::Screen::open(Some(0)).map_err(|_| "Cannot open terminal panel")?)
    };
    let mut restarts = 0u64;
    let result: Result<std::process::ExitStatus, String> = loop {
        let mut command = log_command(path, resident_args, p2p_args)?;
        command.env("SIWORLD_MINER_LAUNCHER_RESTARTS", restarts.to_string());
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|_| "Unable to start miner")?;
        let result = monitor_child(&mut child, &stop, |pid| {
            if let Some(log) = &mut log {
                let mut stdout = io::stdout().lock();
                io::copy(&mut log.take(1024 * 1024), &mut stdout)
                    .and_then(|_| stdout.flush())
                    .map_err(|_| "Cannot stream private miner.log")?;
            } else if let Some(screen) = &mut screen {
                let (snapshot, now) = status_snapshot(path, true, Some(pid))?;
                screen
                    .update(
                        &snapshot,
                        Instant::now(),
                        now,
                        #[cfg(any(feature = "linux-update-production", test))]
                        None,
                    )
                    .map_err(|_| "Cannot write terminal panel")?;
            }
            Ok(())
        })?;
        let clean = service::exported_status(&path.join(config::NODE_DIR))
            .ok()
            .is_some_and(|value| value["phase"] == "stopped");
        if stop.load(Ordering::Relaxed) || clean {
            break Ok(result);
        }
        restarts = restarts.saturating_add(1);
        thread::sleep(restart_delay(restarts));
    };
    drop(screen);
    let exit = result?;
    if !exit.success() {
        return Err(format!(
            "Miner exited with {exit}. See the private miner.log."
        ));
    }
    Ok(())
}

fn supervisor_command(resident_args: &[&str], p2p_args: &[&str]) -> Result<Command, String> {
    let mut command = Command::new(env::current_exe().map_err(|_| "Miner executable unavailable")?);
    command
        .arg("run-supervisor")
        .args(resident_args)
        .args(p2p_args);
    Ok(command)
}

const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(16);

fn restart_delay(restarts: u64) -> Duration {
    Duration::from_secs((1_u64 << restarts.min(4) as u32).min(MAX_RESTART_BACKOFF.as_secs()))
}

#[cfg(test)]
mod supervisor_tests {
    use super::{restart_delay, supervisor_command};
    use std::time::Duration;

    #[test]
    fn restart_backoff_is_bounded_and_doubles() {
        assert_eq!(restart_delay(0), Duration::from_secs(1));
        assert_eq!(restart_delay(1), Duration::from_secs(2));
        assert_eq!(restart_delay(2), Duration::from_secs(4));
        assert_eq!(restart_delay(3), Duration::from_secs(8));
        assert_eq!(restart_delay(4), Duration::from_secs(16));
        assert_eq!(restart_delay(20), Duration::from_secs(16));
    }

    #[test]
    fn supervisor_command_preserves_resident_and_p2p_arguments() {
        let command = supervisor_command(
            &["--threads", "4"],
            &["--no-p2p-listen", "--pinned-peers", "peers.json"],
        )
        .unwrap();
        let args: Vec<String> = command
            .get_args()
            .map(|value| value.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "run-supervisor".to_string(),
                "--threads".to_string(),
                "4".to_string(),
                "--no-p2p-listen".to_string(),
                "--pinned-peers".to_string(),
                "peers.json".to_string(),
            ]
        );
    }
}

fn run_supervisor(path: &Path, resident_args: &[&str], p2p_args: &[&str]) -> Result<(), String> {
    let stop = stop_flag()?;
    let mut restarts = 0u64;
    loop {
        let mut child = log_command(path, resident_args, p2p_args)?
            .env("SIWORLD_MINER_LAUNCHER_RESTARTS", restarts.to_string())
            .process_group(0)
            .spawn()
            .map_err(|_| "Unable to start miner")?;
        let exit = monitor_child(&mut child, &stop, |_| Ok(()))?;
        let clean = service::exported_status(&path.join(config::NODE_DIR))
            .ok()
            .is_some_and(|value| value["phase"] == "stopped");
        if stop.load(Ordering::Relaxed) || clean {
            return Ok(());
        }
        restarts = restarts.saturating_add(1);
        thread::sleep(restart_delay(restarts));
        let _ = exit;
    }
}

fn monitor_child(
    child: &mut Child,
    stop: &AtomicBool,
    mut update: impl FnMut(u32) -> Result<(), String>,
) -> Result<ExitStatus, String> {
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(Pid::from_raw)
        .expect("Linux child PID");
    let request_stop = || match kill_process(pid, Signal::TERM) {
        Ok(()) | Err(Errno::SRCH) => Ok(()),
        Err(error) => Err(format!("Unable to request miner stop: {error}")),
    };
    let result = (|| {
        let mut stopping = false;
        loop {
            if let Some(exit) = child.try_wait().map_err(|_| "Cannot observe miner exit")? {
                // A last read drains any log records written during shutdown.
                let _ = update(child.id());
                let _ = child.wait();
                return Ok(exit);
            }
            if stop.load(Ordering::Relaxed) && !stopping {
                request_stop()?;
                stopping = true;
            }
            update(child.id())?;
            thread::sleep(Duration::from_secs(1));
        }
    })();
    if result.is_err() && request_stop().is_ok() {
        let _ = child.wait();
    }
    result
}

fn run_resident(
    path: &Path,
    overrides: &config::RunOverrides,
    p2p: &config::P2pOptions,
) -> Result<(), String> {
    config::check_root(path)?;
    let _lease = service::Lease::acquire(path)?;
    let stop = stop_flag()?;
    let settings = settings_for_run(path, overrides)?;
    let node = path.join(config::NODE_DIR);
    let sealed = profile::sealed()?;
    settings.validate(path, sealed)?;
    let hardware = Hardware::detect();
    settings.check_start_memory(hardware.effective_available_memory_bytes)?;
    let miner = settings.mining_settings()?;
    let threads = search_threads(hardware.available_cpus, settings.threads)?;
    let (mode, reason) = settings.randomx_mode.select(
        hardware.effective_available_memory_bytes,
        Some(settings.fast_memory_bytes()),
    );
    let configuration = p2p.configuration(&node, sealed, config::inbound_enabled(path)?)?;
    let mut session = Session::start(
        settings.short_address()?,
        settings.address_summary()?,
        miner.mode,
        reason,
    )?;
    session.launcher_restarts = env::var("SIWORLD_MINER_LAUNCHER_RESTARTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    service::atomic_json(
        &path.join(SESSION_FILE),
        &serde_json::to_value(&session).map_err(|_| "Miner session serialization failed")?,
    )?;
    if sealed.signed_checkpoint_default && !config::genesis_only(path)? {
        // The signed checkpoint acquisition always runs without a listener.
        let result = resident::bootstrap_linux_first_start(
            &node,
            &p2p.bootstrap_configuration(&node, &configuration),
            &settings.genesis,
            stop.clone(),
        );
        if stop.load(Ordering::Relaxed) {
            fs::remove_file(path.join(SESSION_FILE))
                .map_err(|_| "Cannot clear stopped bootstrap session")?;
            return Ok(());
        }
        if let Some(receipt) = result? {
            eprintln!("{receipt}");
        }
    }
    eprintln!("Reward mode: {}", config::reward_label(miner.mode));
    eprintln!(
        "RandomX mode: {} ({reason}); search threads: {threads}",
        mode.name()
    );
    resident::run_linux_miner(
        &node,
        &configuration,
        &settings.genesis,
        resident::LinuxMinerOptions {
            settings: miner,
            light: mode == mode::MiningMode::Light,
            threads,
            stop,
            #[cfg(feature = "linux-updater")]
            mining_policy: Some(update::mining_policy(path)),
            #[cfg(not(feature = "linux-updater"))]
            mining_policy: None,
        },
    )
}

fn read_session(path: &Path) -> Result<Option<Session>, String> {
    let session = path.join(SESSION_FILE);
    if !session
        .try_exists()
        .map_err(|_| "Miner session unavailable")?
    {
        return Ok(None);
    }
    config::read_json(&session, 4096, true).map(Some)
}

fn wait_for_exit(fd: &OwnedFd) -> Result<(), String> {
    loop {
        match poll(&mut [PollFd::new(fd, PollFlags::IN)], None) {
            Ok(_) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(error) => return Err(format!("Miner stop observation failed: {error}")),
        }
    }
}

fn stop_by_run_id(session: &Session, directory: &Path) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while session.running()? {
        if let Ok(status) = service::exported_status(directory)
            && session.matches_status(&status)
            && let Some(run) = status["run_id"].as_str()
        {
            // The request names this run even if another process starts afterward.
            service::write_stop_request(directory, run)?;
            while session.running()? {
                thread::sleep(Duration::from_millis(100));
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Miner did not export its run identity for a cooperative stop".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn stop(path: &Path) -> Result<(), String> {
    let Some(session) = read_session(path)? else {
        println!("Miner is stopped.");
        return Ok(());
    };
    if !session.running()? {
        println!("Miner is stopped.");
        return Ok(());
    }
    let pid = Pid::from_raw(i32::try_from(session.pid).map_err(|_| "Invalid miner process ID")?)
        .ok_or("Invalid miner process ID")?;
    let directory = path.join(config::NODE_DIR);
    println!("Stopping miner. Waiting for the current proof and store to close.");
    match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) if session.running()? => match pidfd_send_signal(&fd, Signal::TERM) {
            Ok(()) => wait_for_exit(&fd)?,
            Err(Errno::NOSYS) => stop_by_run_id(&session, &directory)?,
            Err(Errno::SRCH) => {}
            Err(error) => return Err(format!("Unable to request miner stop: {error}")),
        },
        Err(Errno::NOSYS) => stop_by_run_id(&session, &directory)?,
        Ok(_) | Err(Errno::SRCH) => {}
        Err(error) => return Err(format!("Unable to open miner process: {error}")),
    }
    if read_session(path)?.is_none() {
        println!("Checkpoint bootstrap stopped cleanly. The next start will resume acquisition.");
        return Ok(());
    }
    let value = service::exported_status(&directory)?;
    if !session.matches_status(&value) || value["phase"] != "stopped" {
        return Err("Miner process exited without a clean-stop report".into());
    }
    println!("Miner stopped cleanly.");
    Ok(())
}

fn rss_bytes(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = text.lines().find_map(|line| line.strip_prefix("VmRSS:"))?;
    let mut words = field.split_whitespace();
    let kib: u64 = words.next()?.parse().ok()?;
    (words.next() == Some("kB"))
        .then_some(kib)?
        .checked_mul(1024)
}

fn status_snapshot(
    path: &Path,
    configured: bool,
    expected_pid: Option<u32>,
) -> Result<(Value, u64), String> {
    observe_status(
        path,
        configured,
        expected_pid,
        #[cfg(any(feature = "linux-update-production", test))]
        |_| {},
    )
}

fn observe_status(
    path: &Path,
    configured: bool,
    expected_pid: Option<u32>,
    #[cfg(any(feature = "linux-update-production", test))] observe: impl FnOnce(&Value),
) -> Result<(Value, u64), String> {
    let session =
        read_session(path)?.filter(|session| expected_pid.is_none_or(|pid| pid == session.pid));
    let live = session
        .as_ref()
        .map(Session::running)
        .transpose()?
        .unwrap_or(expected_pid.is_some());
    let exported = service::exported_status(&path.join(config::NODE_DIR))
        .ok()
        .filter(|value| {
            session
                .as_ref()
                .is_some_and(|session| session.matches_status(value))
        });
    let settings = configured.then(|| config::read(path)).transpose()?;
    let threshold = settings.as_ref().map_or(
        config::DEFAULT_FAST_MEMORY_BYTES,
        config::Settings::fast_memory_bytes,
    );
    let active = session.as_ref().filter(|_| live);
    let configured_settings = settings
        .as_ref()
        .filter(|settings| profile::sealed().is_ok_and(|sealed| settings.genesis == sealed.id));
    let short_address = active
        .and_then(|session| session.receiving_short_address.clone())
        .or_else(|| configured_settings.and_then(|settings| settings.short_address().ok()));
    let address = active
        .and_then(|session| session.receiving_address.clone())
        .or_else(|| configured_settings.and_then(|settings| settings.address_summary().ok()));
    let now = wall_ms()?;
    let mut status = observation::project(exported.as_ref(), live, now);
    #[cfg(any(feature = "linux-update-production", test))]
    if let Some(exported) = &exported {
        observe(exported);
    }
    if configured
        && exported.is_none()
        && let Some(session) = &session
    {
        // This file is produced before the same managed process can publish resident status.
        // A long phase may have no updates, so check the process identity and start time.
        if let Ok(frame) = config::read_json::<Value>(
            &path.join(config::NODE_DIR).join("bootstrap-progress.json"),
            4096,
            true,
        ) && read_session(path).ok().flatten().is_some_and(|current| {
            current.pid == session.pid
                && current.start_ticks == session.start_ticks
                && current.started_ms == session.started_ms
        }) && session.running().ok() == Some(live)
            && let Ok(sealed) = profile::sealed()
            && let Ok(network) = profile::network_id()
            && let Some(progress) =
                bootstrap_progress(&frame, session, live, now, network, &sealed.id)
        {
            status["bootstrap_progress"] = progress;
        }
    }
    let configured_mode = settings
        .as_ref()
        .map(config::Settings::configured_reward_mode)
        .transpose()?
        .flatten();
    let active_mode =
        active.and_then(|session| RewardMode::from_name(session.reward_mode.as_deref()?).ok());
    status["randomx_selection_reason"] =
        serde_json::json!(active.and_then(|session| session.randomx_selection_reason.as_deref()));
    status["session_last_mined_reward_mode"] = serde_json::json!(active_mode.map(RewardMode::name));
    status["reward_mode"] =
        serde_json::json!(active_mode.or(configured_mode).map(RewardMode::name));
    let hardware = Hardware::detect();
    status["hardware"] = mode::hardware_status(&hardware, threshold);
    status["randomx_preference"] = serde_json::json!(
        settings
            .as_ref()
            .map_or("auto", |settings| settings.randomx_mode.name())
    );
    status["miner_rss_bytes"] = serde_json::json!(
        session
            .as_ref()
            .filter(|_| live)
            .map(|session| session.pid)
            .or(expected_pid)
            .and_then(rss_bytes)
    );
    status["launcher_restarts"] =
        serde_json::json!(session.as_ref().map(|session| session.launcher_restarts));
    let restarting = live
        && session
            .as_ref()
            .is_some_and(|value| value.launcher_restarts > 0)
        && status["sync_active"] == true;
    status["sync_restart"] = serde_json::json!(restarting);
    status["receiving_short_address"] = serde_json::json!(short_address);
    status["receiving_address"] = serde_json::json!(address);
    status["network_id"] = serde_json::json!(profile::network_id()?);
    if !configured {
        status["phase"] = "unconfigured".into();
    }
    Ok((status, now))
}

fn bootstrap_progress(
    frame: &Value,
    session: &Session,
    live: bool,
    now: u64,
    network: &str,
    genesis: &str,
) -> Option<Value> {
    let phase = frame["phase"].as_str()?;
    let terminal = matches!(phase, "catching_up" | "failed" | "stopped");
    if frame["schema_version"].as_u64() != Some(1)
        || frame["event"].as_str() != Some("native-bootstrap-progress")
        || frame["network_id"].as_str() != Some(network)
        || frame["genesis_id"].as_str() != Some(genesis)
        || !session.matches_status(frame)
        || frame["updated_unix_ms"].as_u64()? > now.saturating_add(1000)
        || frame["sequence"].as_u64()? == 0
        || siworld_native_wallet_core::hex_array::<16>(frame["run_id"].as_str()?).is_err()
        || frame["active"].as_bool()? == terminal
        || (!live && !matches!(phase, "failed" | "stopped"))
        || !matches!(
            phase,
            "discovering"
                | "headers"
                | "verifying_headers"
                | "snapshot"
                | "receipts"
                | "native_tail"
                | "verifying_checkpoint"
                | "installing_checkpoint"
                | "catching_up"
                | "failed"
                | "stopped"
        )
    {
        return None;
    }
    let height = frame["height"].as_u64();
    let target = frame["target_height"].as_u64();
    let counts = match phase {
        "headers" | "receipts" => height.zip(target),
        "native_tail" => frame["checkpoint_height"].as_u64().and_then(|checkpoint| {
            height
                .and_then(|height| height.checked_sub(checkpoint))
                .zip(target.and_then(|target| target.checked_sub(checkpoint)))
        }),
        "snapshot" => frame["received_bytes"]
            .as_u64()
            .zip(frame["total_bytes"].as_u64()),
        _ => None,
    };
    let percent = frame["bundle"]
        .as_str()
        .filter(|bundle| siworld_native_wallet_core::hex_array::<32>(bundle).is_ok())
        .and_then(|_| frame["percent"].as_u64())
        .filter(|&percent| {
            counts.is_some_and(|(done, total)| {
                total > 0
                    && done <= total
                    && u128::from(done) * 100 / u128::from(total) == u128::from(percent)
            })
        });
    Some(serde_json::json!({
        "phase": phase,
        "height": height,
        "target_height": target,
        "percent": percent,
    }))
}

fn configured_root(path: &Path) -> Result<bool, String> {
    let exists = path
        .try_exists()
        .map_err(|_| "Miner data directory unavailable")?;
    if exists {
        config::check_root(path)?;
    }
    Ok(exists)
}

fn directory_lookup(path: &Path, fingerprint: &str) -> Result<(), String> {
    use siworld_native_wallet_core::{hex, hex_array};
    use siworld_recipient_directory::wallet_lookup;

    let fingerprint_bytes =
        hex_array::<32>(fingerprint).map_err(|_| "Invalid directory fingerprint")?;
    if hex(&fingerprint_bytes) != fingerprint {
        return Err("Invalid directory fingerprint".into());
    }
    config::check_root(path)?;
    let before = read_session(path)?
        .filter(|session| session.running() == Ok(true))
        .ok_or("No managed miner session is running")?;
    let node = path.join(config::NODE_DIR);
    let status = service::exported_status(&node)?;
    let digest = status["configuration_sha256"]
        .as_str()
        .filter(|_| before.matches_status(&status) && status["phase"] != "stopped")
        .ok_or("Resident directory lookup requires an active resident configuration")?;
    let reply = match config::active_directory_socket(&node, digest)? {
        Some(socket) => wallet_lookup::query_socket(
            &socket,
            rustix::process::geteuid().as_raw(),
            fingerprint_bytes,
        ),
        None => wallet_lookup::query(&node, fingerprint_bytes),
    }
    .map_err(|error| format!("Resident directory lookup unavailable: {error}"))?;
    let same_session = read_session(path)?.is_some_and(|session| {
        session.pid == before.pid
            && session.start_ticks == before.start_ticks
            && session.running() == Ok(true)
    });
    if !same_session {
        return Err("The miner session changed during lookup".into());
    }
    io::stdout()
        .lock()
        .write_all(&reply)
        .map_err(|_| "Cannot write directory reply".into())
}

fn status(path: &Path, json: bool) -> Result<(), String> {
    #[allow(unused_mut)]
    let (mut status, _) = status_snapshot(path, configured_root(path)?, None)?;
    #[cfg(feature = "linux-updater")]
    update::add_status(path, &mut status);
    if json {
        println!("{status}");
    } else {
        print!("{}", observation::render(&status));
        #[cfg(feature = "linux-updater")]
        if let Some(offer) = status["update"]["available_version"].as_str() {
            println!(
                "Update {offer} is available. Run siworld-miner update to review the installation."
            );
        }
    }
    Ok(())
}

#[cfg(feature = "linux-update-production")]
fn watch(path: &Path) -> Result<(), String> {
    if !live_terminal() {
        return Err("status --watch needs an interactive terminal".into());
    }
    live_status::watch(path)
}

#[cfg(not(feature = "linux-update-production"))]
fn watch(path: &Path) -> Result<(), String> {
    if !live_terminal() {
        return Err("status --watch needs an interactive terminal".into());
    }
    let stop = stop_flag()?;
    let mut screen = panel::Screen::open(None).map_err(|_| "Cannot open terminal panel")?;
    while !stop.load(Ordering::Relaxed) {
        let (snapshot, now) = status_snapshot(path, configured_root(path)?, None)?;
        screen
            .update(
                &snapshot,
                Instant::now(),
                now,
                #[cfg(test)]
                None,
            )
            .map_err(|_| "Cannot write terminal panel")?;
        thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

const BUILD_COMMIT: Option<&str> = option_env!("SIWORLD_BUILD_COMMIT");

fn print_help() {
    println!(
        "{HELP}\n{}\n\n{}\n\nReward modes\n  {}\n\nSee README.md in the installation archive and siworld.io.",
        receiving::ADDRESS_HELP,
        profile::RAM_GUIDANCE,
        config::REWARD_HELP
    );
    #[cfg(feature = "linux-update-production")]
    println!(
        "\nInteractive start and status --watch refresh every 10 seconds. Press Ctrl-C to close the display. Use siworld-miner stop to stop mining."
    );
    #[cfg(feature = "linux-updater")]
    println!(
        "\n  update          Verify the stable release policy and confirm an installation.\n  update --check  Verify and cache the stable release policy."
    );
}

pub(super) fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let args: Vec<_> = args
        .iter()
        .map(|argument| argument.to_str().ok_or("Miner arguments must be UTF-8"))
        .collect::<Result<_, _>>()?;
    match args.as_slice() {
        [] | ["--help" | "-h"] | ["start" | "stop" | "status", "--help" | "-h"] => print_help(),
        ["capability", "peer-scoring-v1"] => print!("{PEER_SCORING_CAPABILITY}"),
        ["--version"] => println!(
            "siworld-miner {} ({})",
            env!("CARGO_PKG_VERSION"),
            BUILD_COMMIT.unwrap_or("source revision unavailable")
        ),
        #[cfg(feature = "linux-updater")]
        ["update", "--check"] => update::check(&root()?)?,
        #[cfg(feature = "linux-updater")]
        ["update"] => update::install(&root()?)?,
        ["config", options @ ..] => config::run(&root()?, options)?,
        ["start", options @ ..] => start(&root()?, StartOptions::parse(options)?)?,
        ["run-resident", options @ ..] => {
            let options = StartOptions::parse(options)?;
            if options.background || options.verbose {
                return Err("Invalid resident option".into());
            }
            run_resident(&root()?, &options.overrides, &options.p2p)?;
        }
        ["run-supervisor", options @ ..] => {
            let options = StartOptions::parse(options)?;
            if options.background || options.verbose {
                return Err("Invalid supervisor option".into());
            }
            run_supervisor(&root()?, &options.resident_args, &options.p2p_args)?;
        }
        ["resident-status", directory] => {
            println!("{}", service::exported_status(Path::new(directory))?);
        }
        [
            "submit-operations",
            directory,
            bundle,
            run,
            parent,
            height,
            "--expected-genesis",
            genesis,
        ] => {
            let response = resident::submit_operations(
                Path::new(directory),
                Path::new(bundle),
                run,
                parent,
                height,
                genesis,
            )?;
            println!("{response}");
        }
        ["operations-result", directory, run] => {
            println!(
                "{}",
                resident::operations_result(Path::new(directory), run)?
            );
        }
        [
            "operations-template-refresh",
            directory,
            enabled @ ("enable" | "disable"),
            "--expected-genesis",
            genesis,
        ] => {
            let response = resident::set_operations_template_refresh(
                Path::new(directory),
                genesis,
                *enabled == "enable",
            )?;
            println!("{response}");
        }
        ["stop"] => {
            let path = root()?;
            if configured_root(&path)? {
                stop(&path)?;
            } else {
                println!("Miner is stopped.");
            }
        }
        ["status"] | ["status", "--json"] => status(&root()?, args.len() == 2)?,
        ["status", "--watch"] => watch(&root()?)?,
        ["directory-lookup", fingerprint] => directory_lookup(&root()?, fingerprint)?,
        _ => return Err("Invalid command. Use siworld-miner --help.".into()),
    }
    Ok(())
}
