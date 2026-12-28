//! Signed checkpoint acquisition before a managed desktop miner starts.
//!
//! The desktop launches the resident with one command. A fresh store, or a
//! store too far behind to fetch pruned blocks, has to import the latest signed
//! checkpoint first. The import publishes `bootstrap-progress.json`.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

const RUN_CONFIG: &str = "checkpoint-start-config.json";
const STOP_REQUEST: &str = "checkpoint-start.stop";
const POLL: Duration = Duration::from_millis(250);
const RETRY_DELAY: Duration = Duration::from_secs(15);
/// A store above height zero can still start with its peers. Do not keep an
/// up-to-date miner waiting when no checkpoint source answers.
const EXISTING_STORE_ATTEMPTS: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Continue,
    Stopped,
}

/// The import accepts outbound-only miner settings. Keep the selected peers and
/// drop the settings that belong to the resident run.
fn acquisition_configuration(run: &Value) -> Option<Value> {
    if run["role"] != "miner" || run["mining"] != true || !run["checkpoint_key"].is_null() {
        return None;
    }
    let mut value = json!({
        "version": 2, "engineering": true, "role": "miner", "mining": true,
        "listen": null, "checkpoint_key": null, "peers": run["peers"],
        "mesh_limits": {"inbound": 0},
    });
    if run["mesh_pinned_only"] == true {
        value["mesh_pinned_only"] = json!(true);
    }
    Some(value)
}

fn stop_requested(directory: &Path) -> bool {
    std::fs::read(directory.join(STOP_REQUEST))
        .is_ok_and(|bytes| bytes == std::process::id().to_string().as_bytes())
}

pub fn prepare(directory: &Path, configuration: &Path, expected: &str) -> Result<Outcome, String> {
    let mut bytes = Vec::new();
    crate::local::regular_read(configuration, true, 1024 * 1024)?
        .read_to_end(&mut bytes)
        .map_err(|_| "resident peer configuration read failed")?;
    let run: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid resident peer configuration")?;
    let Some(acquisition) = acquisition_configuration(&run) else {
        return Ok(Outcome::Continue);
    };
    let path = directory.join(RUN_CONFIG);
    service::atomic_json(&path, &acquisition)?;

    let stop = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let watch = {
        let (directory, stop, finished) = (directory.to_owned(), stop.clone(), finished.clone());
        std::thread::Builder::new()
            .name("checkpoint-start-stop".into())
            .spawn(move || {
                while !finished.load(Ordering::Relaxed) {
                    if stop_requested(&directory) {
                        stop.store(true, Ordering::Relaxed);
                        return;
                    }
                    std::thread::sleep(POLL);
                }
            })
            .map_err(|_| "checkpoint start observer unavailable")?
    };
    let result = attempts(directory, &path, expected, &stop);
    finished.store(true, Ordering::Relaxed);
    let _ = watch.join();
    if stop.load(Ordering::Relaxed) || stop_requested(directory) {
        let _ = std::fs::remove_file(directory.join(STOP_REQUEST));
        return Ok(Outcome::Stopped);
    }
    result.map(|()| Outcome::Continue)
}

fn attempts(
    directory: &Path,
    configuration: &Path,
    expected: &str,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut failures = 0;
    loop {
        #[cfg(target_os = "macos")]
        let files = history_files::Files::public(expected, history_files::system_download);
        #[cfg(not(target_os = "macos"))]
        let files = None;
        let error = match super::bootstrap::bootstrap_linux_first_start(
            directory,
            configuration,
            expected,
            stop.clone(),
            files,
        ) {
            Ok(receipt) => {
                if let Some(receipt) = receipt {
                    eprintln!("{receipt}");
                }
                return Ok(());
            }
            Err(error) => error,
        };
        if stop.load(Ordering::Relaxed) || error.contains("do not retry") {
            return Err(error);
        }
        eprintln!("Signed checkpoint start did not finish: {error}");
        failures += 1;
        if failures >= EXISTING_STORE_ATTEMPTS && store_height(directory, expected)? > 0 {
            return Ok(());
        }
        let retry = Instant::now() + RETRY_DELAY;
        while Instant::now() < retry && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(POLL);
        }
        if stop.load(Ordering::Relaxed) {
            return Err(error);
        }
    }
}

fn store_height(directory: &Path, expected: &str) -> Result<u64, String> {
    if !directory.join("chain.redb").try_exists().unwrap_or(false) {
        return Ok(0);
    }
    let _lease = service::Lease::acquire(directory)?;
    let store = resume_store(directory, load_genesis(directory, expected)?)?;
    Ok(store.engine().state().height())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquisition_keeps_peers_and_removes_run_settings() {
        let run = json!({
            "version": 2, "engineering": true, "role": "miner", "mining": true,
            "listen": "0.0.0.0:40201", "checkpoint_key": null, "peers": [{"dial": true}],
            "mesh_limits": {"inbound": 32, "inbound_ceiling": 32}, "mesh_port_mapping": true,
            "pow_search_threads": 6, "randomx_mode": "light", "directory_anchor": "a",
            "proof_retention": {"enabled": true},
        });
        let value = acquisition_configuration(&run).unwrap();
        assert!(value["listen"].is_null());
        assert_eq!(value["peers"], run["peers"]);
        assert_eq!(value["mesh_limits"], json!({"inbound": 0}));
        assert_eq!(value.as_object().unwrap().len(), 8);
        let mut pinned = run.clone();
        pinned["mesh_pinned_only"] = json!(true);
        assert_eq!(
            acquisition_configuration(&pinned).unwrap()["mesh_pinned_only"],
            true
        );
        for (key, other) in [
            ("role", json!("bootstrap")),
            ("mining", json!(false)),
            ("checkpoint_key", json!("key")),
        ] {
            let mut excluded = run.clone();
            excluded[key] = other;
            assert!(acquisition_configuration(&excluded).is_none());
        }
    }

    #[test]
    fn stop_request_is_bound_to_this_process() {
        let directory = std::env::temp_dir().join(format!(
            "siworld-checkpoint-start-stop-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        assert!(!stop_requested(&directory));
        std::fs::write(directory.join(STOP_REQUEST), "1").unwrap();
        assert!(!stop_requested(&directory));
        std::fs::write(directory.join(STOP_REQUEST), std::process::id().to_string()).unwrap();
        assert!(stop_requested(&directory));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
