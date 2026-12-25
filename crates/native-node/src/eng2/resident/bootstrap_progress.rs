//! Status of the private acquisition and install path, before resident READY.
use super::*;

const UPDATE_INTERVAL: Duration = Duration::from_secs(2);
const STATUS_FILE: &str = "bootstrap-progress.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Target {
    bundle: Hash,
    checkpoint: u64,
    tip: u64,
}

impl From<&Manifest> for Target {
    fn from(manifest: &Manifest) -> Self {
        Self {
            bundle: manifest.bundle(),
            checkpoint: manifest.checkpoint_height(),
            tip: manifest.tip_height,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frame {
    phase: &'static str,
    target: Option<Target>,
    height: Option<u64>,
    bytes: Option<(u64, u64)>,
    percent: Option<u64>,
    active: bool,
}

impl Frame {
    fn acquisition(target: Target, progress: Progress) -> Self {
        let (phase, height, bytes, percent) = match progress {
            Progress::Headers { next, total } => {
                let height = next.saturating_sub(1);
                ("headers", Some(height), None, percentage(height, total))
            }
            Progress::Snapshot { received, total } => (
                "snapshot",
                None,
                Some((received, total)),
                percentage(received, total),
            ),
            Progress::Receipts { next, total } => {
                let height = next.saturating_sub(1);
                ("receipts", Some(height), None, percentage(height, total))
            }
            Progress::NativeTail { next, total } => {
                let height = next.saturating_sub(1);
                (
                    "native_tail",
                    Some(height),
                    None,
                    percentage(
                        height.saturating_sub(target.checkpoint),
                        total.saturating_sub(target.checkpoint),
                    ),
                )
            }
            Progress::Downloaded => ("verifying_checkpoint", Some(target.tip), None, None),
        };
        Self {
            phase,
            target: Some(target),
            height,
            bytes,
            percent,
            active: true,
        }
    }

    fn target_height(self) -> Option<u64> {
        self.target.map(|target| match self.phase {
            "receipts" | "snapshot" => target.checkpoint,
            _ => target.tip,
        })
    }
}

fn percentage(done: u64, total: u64) -> Option<u64> {
    (total != 0).then(|| (u128::from(done.min(total)) * 100 / u128::from(total)) as u64)
}

pub(super) struct Reporter<'a> {
    directory: &'a Path,
    network: Hash,
    genesis: Hash,
    run: Option<String>,
    started: Instant,
    sequence: Cell<u64>,
    last: Cell<Option<(Instant, Frame)>>,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    migration: bool,
}

impl<'a> Reporter<'a> {
    pub(super) fn new(
        directory: &'a Path,
        genesis: &Genesis,
        started: Instant,
        stop: Option<Arc<std::sync::atomic::AtomicBool>>,
        migration: bool,
    ) -> Self {
        let mut entropy = [0; 16];
        let run = getrandom::fill(&mut entropy)
            .ok()
            .map(|()| crate::local::hex(&entropy));
        Self {
            directory,
            network: genesis.config().network,
            genesis: genesis.id(),
            run,
            started,
            sequence: Cell::new(0),
            last: Cell::new(None),
            stop,
            migration,
        }
    }

    pub(super) fn phase(
        &self,
        phase: &'static str,
        target: Option<Target>,
        height: Option<u64>,
        active: bool,
    ) {
        self.publish(Frame {
            phase,
            target,
            height,
            bytes: None,
            percent: None,
            active,
        });
    }

    pub(super) fn acquisition(&self, target: Target, progress: Progress) {
        self.publish(Frame::acquisition(target, progress));
    }

    fn publish(&self, frame: Frame) {
        let now = Instant::now();
        if let Some((last_at, last)) = self.last.get()
            && (last == frame
                || (last.phase == frame.phase
                    && last.target == frame.target
                    && last.active == frame.active
                    && frame.percent != Some(100)
                    && now.duration_since(last_at) < UPDATE_INTERVAL))
        {
            return;
        }
        self.last.set(Some((now, frame)));
        let sequence = self.sequence.get().saturating_add(1);
        self.sequence.set(sequence);
        let label = match frame.phase {
            "discovering" => "Finding a signed checkpoint",
            "headers" => "Downloading headers",
            "verifying_headers" => "Verifying header history",
            "snapshot" => "Downloading checkpoint snapshot",
            "receipts" => "Downloading checkpoint receipts",
            "native_tail" => "Downloading blocks after the checkpoint",
            "verifying_checkpoint" => "Verifying the checkpoint and chain data",
            "installing_checkpoint" => "Installing the verified checkpoint",
            "catching_up" => "Checkpoint installed; catching up with peers",
            "stopped" => "Checkpoint synchronization stopped",
            _ => "Checkpoint synchronization failed",
        };
        let position = match (frame.height, frame.target_height()) {
            (Some(height), Some(total)) => format!(" (height {height}/{total})"),
            _ => String::new(),
        };
        let percent = frame
            .percent
            .map(|value| format!(" {value}%"))
            .unwrap_or_default();
        eprintln!("{label}{position}{percent}");
        let Some(run) = &self.run else { return };
        let updated = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|ts| u64::try_from(ts.as_millis()).ok());
        let value = json!({
            "schema_version": 1,
            "event": "native-bootstrap-progress",
            "run_id": run,
            "process_id": std::process::id(),
            "sequence": sequence,
            "updated_unix_ms": updated,
            "elapsed_ms": now.saturating_duration_since(self.started).as_millis(),
            "network_id": crate::local::hex(&self.network),
            "genesis_id": crate::local::hex(&self.genesis),
            "active": frame.active,
            "phase": frame.phase,
            "sync_status": match frame.phase {
                "catching_up" => "catching_up",
                "failed" => "checkpoint_sync_failed",
                "stopped" => "checkpoint_sync_stopped",
                _ => "checkpoint_syncing",
            },
            "checkpoint_migration": self.migration,
            "checkpoint_migration_reason": self.migration.then_some("lag_above_threshold"),
            "checkpoint_source": self.migration.then_some("authenticated_network_latest"),
            "bundle": frame.target.map(|target| crate::local::hex(&target.bundle)),
            "checkpoint_height": frame.target.map(|target| target.checkpoint),
            "checkpoint_observed_height": frame.height,
            "height": frame.height,
            "target_height": frame.target_height(),
            "checkpoint_progress": frame.percent,
            "percent": frame.percent,
            "received_bytes": frame.bytes.map(|(received, _)| received),
            "total_bytes": frame.bytes.map(|(_, total)| total),
        });
        // Progress export is informational. A write error cannot change the
        // acquisition, proof, or canonical install result.
        let _ = service::atomic_json(&self.directory.join(STATUS_FILE), &value);
    }
}

impl Drop for Reporter<'_> {
    fn drop(&mut self) {
        if let Some((_, last)) = self.last.get()
            && last.active
        {
            let stopped = self
                .stop
                .as_ref()
                .is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed));
            self.phase(
                if stopped { "stopped" } else { "failed" },
                last.target,
                last.height,
                false,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_progress_counts_durable_work_against_its_own_target() {
        let target = Target {
            bundle: [4; 32],
            checkpoint: 80,
            tip: 100,
        };
        let headers = Frame::acquisition(
            target,
            Progress::Headers {
                next: 51,
                total: 100,
            },
        );
        assert_eq!(
            (headers.height, headers.target_height(), headers.percent),
            (Some(50), Some(100), Some(50))
        );
        let snapshot = Frame::acquisition(
            target,
            Progress::Snapshot {
                received: 4,
                total: 5,
            },
        );
        assert_eq!(
            (snapshot.height, snapshot.target_height(), snapshot.percent),
            (None, Some(80), Some(80))
        );
        let tail = Frame::acquisition(
            target,
            Progress::NativeTail {
                next: 86,
                total: 100,
            },
        );
        assert_eq!(
            (tail.height, tail.target_height(), tail.percent),
            (Some(85), Some(100), Some(25))
        );
        assert_eq!(
            Frame::acquisition(target, Progress::Downloaded).percent,
            None
        );
    }
}
