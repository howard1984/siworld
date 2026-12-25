use super::observation::{field, gib, reward_line, selection_reason};
use serde_json::Value;
use siworld_native_node::state::RewardMode;
use std::{
    env,
    io::{self, StdoutLock, Write},
    time::{Duration, Instant},
};

const HIGHLIGHT_FOR: Duration = Duration::from_secs(6);

#[derive(Default)]
struct RecentBlock {
    observed_count: Option<u64>,
    highlight: Option<(MinedBlock, Instant)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MinedBlock {
    height: u64,
    reward_mode: Option<RewardMode>,
}

impl RecentBlock {
    fn update(&mut self, status: &Value, now: Instant) -> Option<MinedBlock> {
        if let Some(count) = status["session_mined_blocks"].as_u64() {
            if let Some(previous) = self.observed_count {
                if count > previous {
                    self.highlight = status["session_last_mined_height"].as_u64().map(|height| {
                        let reward_mode = status["session_last_mined_reward_mode"]
                            .as_str()
                            .and_then(|mode| RewardMode::from_name(mode).ok());
                        (
                            MinedBlock {
                                height,
                                reward_mode,
                            },
                            now + HIGHLIGHT_FOR,
                        )
                    });
                } else if count < previous {
                    self.highlight = None;
                }
            }
            self.observed_count = Some(count);
        }
        self.highlight
            .filter(|&(_, until)| now < until)
            .map(|(height, _)| height)
    }
}

pub(super) struct Screen<'a> {
    out: StdoutLock<'a>,
    recent: RecentBlock,
    color: bool,
}

impl Screen<'_> {
    pub(super) fn open(observed_count: Option<u64>) -> io::Result<Self> {
        let mut screen = Self {
            out: io::stdout().lock(),
            recent: RecentBlock {
                observed_count,
                highlight: None,
            },
            color: env::var_os("NO_COLOR").is_none(),
        };
        screen.out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[?7l")?;
        Ok(screen)
    }

    pub(super) fn update(
        &mut self,
        status: &Value,
        now: Instant,
        now_ms: u64,
        #[cfg(any(feature = "linux-update-production", test))] headline: Option<&str>,
    ) -> io::Result<()> {
        let highlight = self.recent.update(status, now);
        let size = rustix::termios::tcgetwinsize(&self.out).ok();
        let dimension = |value: Option<u16>| {
            value
                .filter(|&size| size > 0)
                .map_or(usize::MAX, usize::from)
        };
        let rows = dimension(size.map(|size| size.ws_row));
        let columns = dimension(size.map(|size| size.ws_col));
        let lines = render(status, now_ms, highlight, columns);
        #[cfg(any(feature = "linux-update-production", test))]
        let lines = match headline {
            Some(headline) => with_headline(lines, headline, highlight),
            None => lines,
        };
        self.out.write_all(b"\x1b[H\x1b[J")?;
        for (index, line) in lines.iter().take(rows).enumerate() {
            if index != 0 {
                self.out.write_all(b"\r\n")?;
            }
            if index == 1 && highlight.is_some() && self.color {
                write!(self.out, "\x1b[1;32m{line}\x1b[0m")?;
            } else {
                self.out.write_all(line.as_bytes())?;
            }
        }
        self.out.flush()
    }
}

#[cfg(any(feature = "linux-update-production", test))]
fn with_headline(
    mut lines: Vec<String>,
    headline: &str,
    highlight: Option<MinedBlock>,
) -> Vec<String> {
    let banner = std::mem::replace(&mut lines[0], headline.to_owned());
    lines[1] = match highlight {
        Some(block) => match block.reward_mode {
            Some(mode) => format!(
                "Mined block #{} ({})",
                block.height,
                super::config::reward_label(mode),
            ),
            None => format!("Mined block #{}", block.height),
        },
        None => banner,
    };
    lines
}

impl Drop for Screen<'_> {
    fn drop(&mut self) {
        let _ = self.out.write_all(b"\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l");
        let _ = self.out.flush();
    }
}

fn display_state(status: &Value) -> &'static str {
    match status["phase"].as_str() {
        Some("starting") => "Starting",
        Some("stopping") => "Stopping",
        Some("stopped") => "Stopped",
        Some("unconfigured") => "Configuration required",
        Some("error" | "exited" | "manual_recovery_required") => "Miner unavailable",
        Some("stale") => "Waiting for miner status",
        _ if status["running"] != true => "Stopped",
        _ if status["connections"] == 0 => "Waiting for network",
        _ if status["ready"] == true => "Mining",
        _ => "Syncing",
    }
}

fn last_block_age(timestamp: &Value, now_ms: u64) -> String {
    let Some(timestamp) = timestamp.as_u64() else {
        return "none".into();
    };
    let seconds = now_ms.saturating_sub(timestamp) / 1000;
    match seconds {
        0..=59 => format!("{seconds}s ago"),
        60..=3599 => format!("{}m {}s ago", seconds / 60, seconds % 60),
        _ => format!("{}h {}m ago", seconds / 3600, seconds / 60 % 60),
    }
}

fn render(
    status: &Value,
    now_ms: u64,
    highlight: Option<MinedBlock>,
    columns: usize,
) -> Vec<String> {
    let h = &status["hardware"];
    let last = last_block_age(&status["last_mined_unix_ms"], now_ms);
    let [current_rate, minute_rate, ten_minute_rate] = super::observation::search_rates(status);
    let watchdog = status["stall_alarm"]
        .as_str()
        .map(|_| "Watchdog: search has stalled")
        .or_else(|| {
            status["production_failure"]
                .as_str()
                .map(|_| "Production failed. See miner.log.")
        });
    let hold = super::observation::mining_hold_hint(status);
    let warning = hold.or(watchdog);
    let state = if hold.is_some() {
        "Mining paused"
    } else {
        display_state(status)
    };
    let mut lines = vec![
        format!("SIWORLD Miner  v{}", env!("CARGO_PKG_VERSION")),
        highlight.map_or_else(
            || state.to_owned(),
            |block| {
                let height = block.height;
                match block.reward_mode {
                    Some(mode) => {
                        let name = super::config::reward_label(mode);
                        format!("Mined block #{height} ({name})  |  {state}")
                    }
                    None => format!("Mined block #{height}  |  {state}"),
                }
            },
        ),
        reward_line(status),
    ];
    lines.extend([
        String::new(),
        format!("Search now           {current_rate}"),
        format!("Search average 1m   {minute_rate}"),
        format!("Search average 10m  {ten_minute_rate}"),
        format!(
            "Threads / available  {} / {}   |   Recommended {} (max {})",
            field(&status["threads"]),
            field(&h["available_cpus"]),
            field(&h["recommended_threads"]),
            field(&h["maximum_threads"]),
        ),
        format!(
            "CPU                  {} ({} physical / {} logical)",
            field(&h["cpu_model"]),
            field(&h["physical_cores"]),
            field(&h["logical_cores"]),
        ),
        format!(
            "RandomX              {}   |   Recommended {}",
            field(&status["randomx_mode"]),
            field(&h["recommended_mode"]),
        ),
        format!(
            "RandomX selection    {}",
            selection_reason(&status["randomx_selection_reason"])
        ),
        format!(
            "Memory (RSS / free)  {} / {} available ({} total)",
            gib(&status["miner_rss_bytes"]),
            gib(&h["effective_available_memory_bytes"]),
            gib(&h["total_memory_bytes"]),
        ),
        format!(
            "Local height         {}   |   {} peers",
            field(&status["local_height"]),
            field(&status["connections"]),
        ),
        format!(
            "Blocks mined         {} this run   |   Last {last}",
            field(&status["session_mined_blocks"])
        ),
    ]);
    lines.push(super::observation::reachability_line(status).into());
    if status["p2p"]["mode"] == "pinned_only"
        && let Some(p2p) = super::observation::p2p_line(status)
    {
        lines.push(p2p);
    }
    lines.push("Recommended RAM      16/12 GiB fast/light (embedded node)".into());
    let address = field(if status["receiving_address"].is_string() {
        &status["receiving_address"]
    } else {
        &status["receiving_short_address"]
    });
    let address_line = format!("Receiving address    {address}");
    if address_line.len() <= columns {
        lines.push(address_line);
    } else {
        lines.push("Receiving address".into());
        lines.push(address);
    }
    if let Some(warning) = warning {
        lines.push(warning.into());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn live_banner_and_warnings_use_operator_text() {
        let status = json!({
            "phase": "awaiting_validated_parent_state",
            "sync_status": "awaiting_validated_parent_state",
            "stall_alarm": "mining_pow_counter_stalled",
            "running": true,
        });
        let lines = with_headline(
            render(&status, 0, None, 80),
            "Catching up (1 block behind)",
            None,
        );
        assert_eq!(lines[0], "Catching up (1 block behind)");
        assert!(
            lines
                .iter()
                .any(|line| line == "Watchdog: search has stalled")
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("awaiting_validated_parent_state")
                    || line.contains("mining_pow_counter_stalled"))
        );
    }

    #[test]
    fn new_commits_flash_once() {
        let now = Instant::now();
        let mut recent = RecentBlock::default();
        let mut status = json!({
            "running": true, "ready": true, "connections": 3, "session_mined_blocks": 0,
            "phase": "mining",
            "reward_mode": "voyager", "randomx_selection_reason": "manual_fast",
        });
        assert_eq!(recent.update(&status, now), None);
        status["session_mined_blocks"] = json!(1);
        status["session_last_mined_height"] = json!(42);
        status["session_last_mined_reward_mode"] = json!("holder");
        let block = recent.update(&status, now).unwrap();
        assert_eq!(
            block,
            MinedBlock {
                height: 42,
                reward_mode: Some(RewardMode::Holder)
            }
        );
        let address = format!("si1p{}", "a".repeat(58));
        status["receiving_short_address"] = json!(&address);
        let lines = render(&status, 0, Some(block), 80);
        assert_eq!(lines[1], "Mined block #42 (Holder)  |  Mining");
        assert_eq!(lines[2], "Reward mode: Voyager");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("fast mode was selected in configuration"))
        );
        assert!(lines.contains(&address));
        assert_eq!(recent.update(&status, now + HIGHLIGHT_FOR), None);
        status["ready"] = json!(false);
        assert_eq!(display_state(&status), "Syncing");
        status["connections"] = json!(0);
        assert_eq!(display_state(&status), "Waiting for network");
    }
}
