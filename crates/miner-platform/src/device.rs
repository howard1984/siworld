//! Local device observations for the mining policy.

use crate::policy::Power;
use std::num::NonZeroUsize;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cpu {
    pub model: Option<String>,
    pub physical_cores: Option<NonZeroUsize>,
    pub logical_cores: Option<NonZeroUsize>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Memory {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerSource {
    pub portable: Option<bool>,
    pub power: Power,
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::process::Command;

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let output = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        output.status.success().then_some(())?;
        String::from_utf8(output.stdout).ok()
    }

    pub fn cpu() -> Cpu {
        let sysctl = |key| output("/usr/sbin/sysctl", &["-n", key]);
        Cpu {
            model: sysctl("machdep.cpu.brand_string")
                .map(|model| model.trim().to_owned())
                .filter(|model| !model.is_empty()),
            physical_cores: sysctl("hw.physicalcpu").and_then(|value| value.trim().parse().ok()),
            logical_cores: sysctl("hw.logicalcpu").and_then(|value| value.trim().parse().ok()),
        }
    }

    pub fn memory() -> Memory {
        let total_bytes = output("/usr/sbin/sysctl", &["-n", "hw.memsize"])
            .and_then(|value| value.trim().parse().ok());
        let available_bytes = total_bytes.and_then(|total| {
            output("/usr/bin/vm_stat", &[]).and_then(|value| available_pages(&value, total))
        });
        Memory {
            total_bytes,
            available_bytes,
        }
    }

    // vm_stat subtracts speculative pages from the displayed free count.
    fn available_pages(report: &str, total: u64) -> Option<u64> {
        let mut lines = report.lines();
        let page_size: u64 = lines
            .next()?
            .split("page size of ")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        let pages = |name| -> Option<u64> {
            report.lines().find_map(|line| {
                line.strip_prefix(name)?
                    .trim()
                    .trim_end_matches('.')
                    .parse()
                    .ok()
            })
        };
        pages("Pages free:")?
            .checked_add(pages("Pages inactive:")?)?
            .checked_add(pages("Pages speculative:")?)?
            .checked_mul(page_size)
            .map(|bytes| bytes.min(total))
    }

    pub fn power() -> PowerSource {
        output("/usr/bin/pmset", &["-g", "batt"])
            .as_deref()
            .map(parse_power)
            .unwrap_or(PowerSource {
                portable: None,
                power: Power::Unknown,
            })
    }

    fn parse_power(report: &str) -> PowerSource {
        let internal_battery = report
            .lines()
            .skip(1)
            .any(|line| line.trim_start().starts_with("-InternalBattery-"));
        let source = match report.lines().next() {
            Some("Now drawing from 'AC Power'") if internal_battery => Power::External,
            Some("Now drawing from 'AC Power'") => Power::NoBattery,
            Some("Now drawing from 'Battery Power'") if internal_battery => Power::Battery,
            _ => Power::Unknown,
        };
        PowerSource {
            portable: if internal_battery {
                Some(true)
            } else if source == Power::NoBattery {
                Some(false)
            } else {
                None
            },
            power: source,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn memory_counts_speculative_once_and_caps_at_physical_memory() {
            let report = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 40.\nPages inactive: 999.\nPages speculative: 10.\nPages purgeable: 13.";
            assert_eq!(available_pages(report, u64::MAX), Some(1049 * 16384));
            assert_eq!(available_pages(report, 1048 * 16384), Some(1048 * 16384));
            assert_eq!(available_pages("invalid report", u64::MAX), None);
            assert_eq!(
                available_pages(
                    report.replace("Pages speculative:", "Unknown:").as_str(),
                    u64::MAX
                ),
                None
            );
        }

        #[test]
        fn distinguishes_internal_battery_from_ac_and_unknown_power() {
            assert_eq!(
                parse_power("Now drawing from 'Battery Power'\n -InternalBattery-0 fixture").power,
                Power::Battery
            );
            assert_eq!(
                parse_power("Now drawing from 'AC Power'\n -InternalBattery-0 fixture").power,
                Power::External
            );
            assert_eq!(
                parse_power("Now drawing from 'AC Power'").power,
                Power::NoBattery
            );
            assert_eq!(
                parse_power("Now drawing from 'UPS Power'").power,
                Power::Unknown
            );
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos::{cpu, memory, power};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{cpu, memory, power};
