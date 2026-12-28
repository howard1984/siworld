//! Interactive status for the standalone Linux package.

use super::{configured_root, observation, observe_status, panel::Screen, stop_flag};
use serde_json::Value;
use std::{
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const DETACH_HINT: &str = "The miner keeps running. Use siworld-miner status to check it or siworld-miner stop to stop it.";

pub(super) fn start(path: &Path, mut command: Command) -> Result<(), String> {
    let stop = stop_flag()?;
    let mut screen = Screen::open(Some(0)).map_err(|_| "Cannot open terminal panel")?;
    // Terminal interrupts go to the controller's foreground group. The miner
    // has its own process group and the launch command redirects its I/O.
    let mut child = command
        .process_group(0)
        .spawn()
        .map_err(|_| "Unable to start miner")?;
    // Only the supervisor holds the lock of this miner now.
    drop(command);
    let result = monitor(Some(&mut child), &stop, || {
        refresh(&mut screen, path, true, true)
    });
    drop(screen);
    match result? {
        Some(exit) if !exit.success() => Err(format!(
            "Miner exited with {exit}. See the private miner.log."
        )),
        Some(_) => Ok(()),
        None => {
            println!("{DETACH_HINT}");
            Ok(())
        }
    }
}

pub(super) fn watch(path: &Path) -> Result<(), String> {
    let stop = stop_flag()?;
    let mut screen = Screen::open(None).map_err(|_| "Cannot open terminal panel")?;
    monitor(None, &stop, || {
        refresh(&mut screen, path, configured_root(path)?, false)
    })?;
    drop(screen);
    println!("Use siworld-miner status to check the miner or siworld-miner stop to stop it.");
    Ok(())
}

fn monitor(
    mut child: Option<&mut Child>,
    stop: &AtomicBool,
    mut refresh: impl FnMut() -> Result<(), String>,
) -> Result<Option<ExitStatus>, String> {
    let mut next_refresh = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if let Some(child) = child.as_deref_mut()
            && let Some(exit) = child.try_wait().map_err(|_| "Cannot observe miner exit")?
        {
            return Ok(Some(exit));
        }
        let now = Instant::now();
        if now >= next_refresh {
            refresh()?;
            next_refresh = now + REFRESH_INTERVAL;
        }
        thread::sleep(POLL_INTERVAL.min(next_refresh.saturating_duration_since(Instant::now())));
    }
    Ok(None)
}

fn refresh(
    screen: &mut Screen<'_>,
    path: &Path,
    configured: bool,
    supervised: bool,
) -> Result<(), String> {
    let mut candidate = None;
    let (status, now) = observe_status(path, configured, None, |exported| {
        candidate = candidate_gap(exported);
    })?;
    let headline = if supervised && between_runs(&status) {
        "Starting. See miner.log if this does not end.".into()
    } else {
        headline(&status, candidate)
    };
    screen
        .update(&status, Instant::now(), now, Some(&headline))
        .map_err(|_| "Cannot write terminal panel".into())
}

/// The supervisor is alive while its miner has not started or starts again.
fn between_runs(status: &Value) -> bool {
    status["running"] != true && status["phase"] != "manual_recovery_required"
}

fn candidate_gap(exported: &Value) -> Option<(u64, u64)> {
    let progress = &exported["sync_progress"];
    let local = exported["height"].as_u64()?;
    let id = exported["tip"].as_str()?;
    if progress["scope"] != "validated_header_body"
        || progress["canonical_height"].as_u64() != Some(local)
        || progress["canonical_id"].as_str() != Some(id)
    {
        return None;
    }
    let gap = progress["candidate_height"].as_u64()?.checked_sub(local)?;
    (gap > 0).then_some((local, gap))
}

fn headline(status: &Value, candidate: Option<(u64, u64)>) -> String {
    if observation::mining_hold_hint(status).is_some() {
        return "Mining paused".into();
    }
    match status["phase"].as_str() {
        Some("unconfigured") => return "Configuration required".into(),
        Some("stale") => return "Waiting for current miner status".into(),
        Some("stopping") => return "Miner is stopping".into(),
        Some("error" | "exited" | "manual_recovery_required") => return "Miner unavailable".into(),
        _ if status["running"] != true => return "Miner is stopped".into(),
        _ => {}
    }
    if status["ready"] != true
        && let Some((height, gap)) = candidate
        && status["local_height"].as_u64() == Some(height)
    {
        let unit = if gap == 1 { "block" } else { "blocks" };
        return format!("Catching up ({gap} {unit} behind)");
    }
    match status["bootstrap_progress"]["phase"].as_str() {
        Some("failed" | "stopped") => return "Synchronization unavailable. See miner.log.".into(),
        Some("discovering") => return "Connecting to the network".into(),
        Some(_) => return "Catching up".into(),
        None => {}
    }
    if status["ready"] == true && status["phase"] == "mining" {
        let [rate, _, _] = observation::search_rates(status);
        return format!("Mining ({rate})");
    }
    if status["connections"].as_u64().unwrap_or(0) == 0 {
        return "Connecting to the network".into();
    }
    "Waiting for the latest block".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn headline_uses_current_observations() {
        let mut status = json!({"running": true, "phase": "starting"});
        assert_eq!(headline(&status, None), "Connecting to the network");
        status["connections"] = json!(1);
        assert_eq!(headline(&status, None), "Waiting for the latest block");
        status["bootstrap_progress"] =
            json!({"phase": "headers", "height": 40, "target_height": 100});
        assert_eq!(headline(&status, None), "Catching up");
        status["bootstrap_progress"] = Value::Null;
        status["ready"] = json!(false);
        status["local_height"] = json!(40);
        status["phase"] = json!("awaiting_validated_parent_state");
        assert_eq!(
            headline(&status, Some((40, 3))),
            "Catching up (3 blocks behind)"
        );
        assert_eq!(
            headline(&status, Some((40, 1))),
            "Catching up (1 block behind)"
        );
        assert_eq!(
            headline(&status, Some((39, 3))),
            "Waiting for the latest block"
        );
        status["phase"] = json!("mining");
        status["ready"] = json!(true);
        status["hashrate"] = json!({"current_hps": 700});
        assert_eq!(headline(&status, None), "Mining (700 H/s)");
        status["phase"] = json!("stale");
        assert_eq!(
            headline(&status, Some((40, 3))),
            "Waiting for current miner status"
        );
        status["mining_hold_code"] = json!("mandatory_update_required");
        assert_eq!(headline(&status, None), "Mining paused");
    }

    #[test]
    fn lag_uses_the_same_canonical_height_and_id() {
        let mut exported = json!({
            "height": 40, "tip": "current",
            "sync_progress": {
                "scope": "validated_header_body", "canonical_height": 40,
                "canonical_id": "current", "candidate_height": 44,
            },
        });
        assert_eq!(candidate_gap(&exported), Some((40, 4)));
        exported["sync_progress"]["canonical_id"] = json!("older");
        assert_eq!(candidate_gap(&exported), None);
        exported["sync_progress"]["canonical_id"] = json!("current");
        exported["sync_progress"]["candidate_height"] = json!(39);
        assert_eq!(candidate_gap(&exported), None);
    }

    #[test]
    fn ending_the_display_does_not_stop_the_child() {
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = rustix::process::Pid::from_raw(child.id().try_into().unwrap()).unwrap();
        let isolated_group = rustix::process::getpgid(Some(pid)).unwrap() == pid;
        let stop = AtomicBool::new(false);
        let result = monitor(Some(&mut child), &stop, || {
            stop.store(true, Ordering::Relaxed);
            Ok(())
        });
        let alive = child.try_wait().unwrap().is_none();
        if alive {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(result.unwrap().is_none());
        assert!(isolated_group);
        assert!(alive);
    }
}
