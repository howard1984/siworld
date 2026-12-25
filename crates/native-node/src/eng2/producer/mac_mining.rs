//! Native mining backend selection; block validation does not use this module.

use crate::wire::Hash;
use siworld_randomx_pow::{Cache, Implementation};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Fast,
    Light,
}

impl Mode {
    #[cfg(target_os = "macos")]
    pub(crate) fn parse(
        value: Option<&serde_json::Value>,
        mining: bool,
    ) -> Result<Option<Self>, String> {
        match (value, mining) {
            (None, true) => Ok(Some(Self::Fast)),
            (None, false) => Ok(None),
            (Some(value), true) if value.as_str() == Some("fast") => Ok(Some(Self::Fast)),
            (Some(value), true) if value.as_str() == Some("light") => Ok(Some(Self::Light)),
            _ => Err("randomx_mode requires mining and must be fast or light".into()),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Light => "light",
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn admit(self) -> Result<(), String> {
        let (previous, available) = effective_available()
            .ok_or("Available memory could not be measured. Mining did not start.")?;
        let (minimum, reason) = match self {
            Self::Fast => (
                12,
                "Fast mining requires at least 12 GiB of available memory. Close other applications and try again.",
            ),
            Self::Light => (
                7,
                "Light mining requires at least 7 GiB of available memory. Close other applications and try again.",
            ),
        };
        let minimum_bytes = minimum * (1 << 30);
        eprintln!(
            "Mining memory: mode={} previous_available_bytes={previous} effective_available_bytes={available} minimum_bytes={minimum_bytes}",
            self.name()
        );
        if available < minimum_bytes {
            return Err(reason.into());
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub(in crate::eng2) fn effective_available() -> Option<(u64, u64)> {
    fn read(program: &str, arguments: &[&str]) -> Option<String> {
        let output = Command::new(program)
            .args(arguments)
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        output.status.success().then_some(())?;
        String::from_utf8(output.stdout).ok()
    }
    let total: u64 = read("/usr/sbin/sysctl", &["-n", "hw.memsize"])?
        .trim()
        .parse()
        .ok()?;
    let pages = read("/usr/bin/vm_stat", &[])?;
    available_from_report(&pages, total)
}

#[cfg(target_os = "macos")]
fn available_from_report(pages: &str, total: u64) -> Option<(u64, u64)> {
    let page_size: u64 = pages
        .lines()
        .next()?
        .split_once("page size of ")?
        .1
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let count = |prefix: &str| -> Option<u64> {
        pages.lines().find_map(|line| {
            line.strip_prefix(prefix)?
                .trim()
                .trim_end_matches('.')
                .parse()
                .ok()
        })
    };
    // vm_stat subtracts speculative pages from the displayed free count.
    let base = count("Pages free:")?.checked_add(count("Pages inactive:")?)?;
    let previous = base.checked_mul(page_size)?.min(total);
    let revised = base
        .checked_add(count("Pages speculative:")?)?
        .checked_mul(page_size)?
        .min(total);
    Some((previous, revised))
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn available_memory_counts_speculative_once_and_caps_at_physical_memory() {
    let report = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 30555.\nPages inactive: 394556.\nPages speculative: 60337.\nPages purgeable: 11411.";
    assert_eq!(
        available_from_report(report, 1 << 34),
        Some((6965018624, 7953580032))
    );
    assert_eq!(
        available_from_report(report, 7000000000),
        Some((6965018624, 7000000000))
    );
    assert_eq!(available_from_report("invalid report", 1 << 34), None);
}

pub(super) fn light_cache(key: Hash) -> Result<Arc<Cache>, &'static str> {
    type Entry = (Hash, Arc<Cache>);
    static CACHE: Mutex<Option<Entry>> = Mutex::new(None);
    let mut slot = CACHE.lock().map_err(|_| "RandomX mining cache poisoned")?;
    if let Some((_, cache)) = slot.as_ref().filter(|(cached, _)| *cached == key) {
        return Ok(Arc::clone(cache));
    }
    *slot = None;
    let cache = Arc::new(Cache::new(&key, Implementation::Hardware)?);
    *slot = Some((key, Arc::clone(&cache)));
    Ok(cache)
}
