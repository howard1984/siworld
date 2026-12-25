//! Shared mining recommendations, independent of OS probes and process lifecycle.

use std::num::{NonZeroU64, NonZeroUsize};

pub const MAX_SEARCH_THREADS: usize = 256;

pub const PUBLIC_FAST_MEMORY_BYTES: NonZeroU64 = NonZeroU64::new(12 * 1024 * 1024 * 1024).unwrap();
pub const PUBLIC_LIGHT_MEMORY_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MiningMemory {
    Fast,
    Light,
}

pub fn admit_memory(available: Option<u64>) -> Result<MiningMemory, &'static str> {
    match available {
        Some(bytes) if bytes >= PUBLIC_FAST_MEMORY_BYTES.get() => Ok(MiningMemory::Fast),
        Some(bytes) if bytes >= PUBLIC_LIGHT_MEMORY_BYTES => Ok(MiningMemory::Light),
        Some(_) => Err("Light mining requires at least 10 GiB of available memory."),
        None => Err("Available memory could not be measured. Mining did not start."),
    }
}

#[cfg(test)]
#[test]
fn mining_admission_fails_closed_and_uses_inclusive_limits() {
    assert!(admit_memory(None).is_err());
    assert!(admit_memory(Some(PUBLIC_LIGHT_MEMORY_BYTES - 1)).is_err());
    assert_eq!(
        admit_memory(Some(PUBLIC_LIGHT_MEMORY_BYTES)),
        Ok(MiningMemory::Light)
    );
    assert_eq!(
        admit_memory(Some(PUBLIC_FAST_MEMORY_BYTES.get() - 1)),
        Ok(MiningMemory::Light)
    );
    assert_eq!(
        admit_memory(Some(PUBLIC_FAST_MEMORY_BYTES.get())),
        Ok(MiningMemory::Fast)
    );
}

pub fn effective_available_memory(available: Option<u64>, total: Option<u64>) -> Option<u64> {
    available
        .zip(total)
        .map(|(available, total)| available.min(total))
}

pub const MAC_MINING_MEMORY_BUDGET_PERCENT: u8 = 95;

/// The macOS mining startup allowance, rounded down to a whole byte.
pub fn mac_mining_memory_budget(available: Option<u64>) -> Option<u64> {
    available.map(|bytes| {
        (u128::from(bytes) * u128::from(MAC_MINING_MEMORY_BUDGET_PERCENT) / 100) as u64
    })
}

#[cfg(test)]
#[test]
fn mac_mining_memory_budget_reserves_headroom_without_rounding_up() {
    assert_eq!(mac_mining_memory_budget(None), None);
    assert_eq!(mac_mining_memory_budget(Some(0)), Some(0));
    assert_eq!(mac_mining_memory_budget(Some(99)), Some(94));
    assert_eq!(mac_mining_memory_budget(Some(100)), Some(95));
    assert_eq!(mac_mining_memory_budget(Some(101)), Some(95));
    assert_eq!(
        mac_mining_memory_budget(Some(u64::MAX)),
        Some(17_524_406_870_024_074_034)
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadBudget {
    pub recommended: usize,
    pub maximum: usize,
}

impl ThreadBudget {
    /// Logical CPUs available to this process, after any OS affinity restrictions.
    pub fn new(available: NonZeroUsize) -> Self {
        let available = available.get();
        let maximum = available.saturating_sub(1).clamp(1, MAX_SEARCH_THREADS);
        Self {
            recommended: available.saturating_sub(2).clamp(1, maximum),
            maximum,
        }
    }

    pub fn permits(self, threads: usize) -> bool {
        (1..=self.maximum).contains(&threads)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModeAdvice {
    Fast,
    LightLowMemory,
    LightMemoryUnknown,
    ThresholdPending,
}

impl ModeAdvice {
    pub fn mode(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            _ => "light",
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Fast => "fast_mode_threshold_met",
            Self::LightLowMemory => "below_fast_mode_threshold",
            Self::LightMemoryUnknown => "available_memory_unavailable",
            Self::ThresholdPending => "fast_mode_threshold_unconfigured",
        }
    }
}

/// An unset threshold leaves the miner in light mode pending configuration.
pub fn mode_advice(available_bytes: Option<u64>, fast_minimum: Option<NonZeroU64>) -> ModeAdvice {
    match (fast_minimum, available_bytes) {
        (None, _) => ModeAdvice::ThresholdPending,
        (Some(_), None) => ModeAdvice::LightMemoryUnknown,
        (Some(minimum), Some(bytes)) if bytes >= minimum.get() => ModeAdvice::Fast,
        (Some(_), Some(_)) => ModeAdvice::LightLowMemory,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Power {
    NoBattery,
    External,
    Battery,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunAdvice {
    Stopped,
    PausedOnBattery,
    PausedPowerUnknown,
    Run,
}

/// Keep user intent separate from a temporary power pause, so connecting AC
/// resumes only a mining session the user has not explicitly stopped.
pub fn run_advice(requested: bool, battery_protection: bool, power: Power) -> RunAdvice {
    match (requested, battery_protection, power) {
        (false, _, _) => RunAdvice::Stopped,
        (true, true, Power::Battery) => RunAdvice::PausedOnBattery,
        (true, true, Power::Unknown) => RunAdvice::PausedPowerUnknown,
        (true, _, _) => RunAdvice::Run,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_budget_reserves_capacity_and_fixes_small_devices_at_one() {
        for (available, recommended, maximum) in
            [(1, 1, 1), (2, 1, 1), (3, 1, 2), (10, 8, 9), (32, 30, 31)]
        {
            let budget = ThreadBudget::new(NonZeroUsize::new(available).unwrap());
            assert_eq!(
                budget,
                ThreadBudget {
                    recommended,
                    maximum
                }
            );
            assert!(budget.permits(recommended));
            assert!(budget.permits(maximum));
            assert!(!budget.permits(maximum + 1));
            assert!(!budget.permits(0));
        }
    }

    #[test]
    fn fast_mode_requires_configured_and_sufficient_available_memory() {
        let threshold = NonZeroU64::new(10_000);
        assert_eq!(
            mode_advice(Some(u64::MAX), None),
            ModeAdvice::ThresholdPending
        );
        assert_eq!(mode_advice(None, threshold), ModeAdvice::LightMemoryUnknown);
        assert_eq!(
            mode_advice(Some(9_999), threshold),
            ModeAdvice::LightLowMemory
        );
        assert_eq!(mode_advice(Some(10_000), threshold), ModeAdvice::Fast);
    }

    #[test]
    fn public_memory_boundary_uses_effective_available_bytes() {
        let minimum = PUBLIC_FAST_MEMORY_BYTES.get();
        let advise = |available, total| {
            mode_advice(
                effective_available_memory(available, total),
                Some(PUBLIC_FAST_MEMORY_BYTES),
            )
        };
        assert_eq!(advise(Some(minimum), Some(2 * minimum)), ModeAdvice::Fast);
        assert_eq!(
            advise(Some(minimum - 1), Some(2 * minimum)),
            ModeAdvice::LightLowMemory
        );
        assert_eq!(
            advise(Some(minimum), Some(minimum - 1)),
            ModeAdvice::LightLowMemory
        );
        assert_eq!(advise(Some(minimum), None), ModeAdvice::LightMemoryUnknown);
    }

    #[test]
    fn power_pause_resumes_only_when_the_user_still_wants_to_mine() {
        assert_eq!(
            run_advice(true, true, Power::Battery),
            RunAdvice::PausedOnBattery
        );
        assert_eq!(run_advice(true, true, Power::External), RunAdvice::Run);
        assert_eq!(run_advice(false, true, Power::External), RunAdvice::Stopped);
        assert_eq!(run_advice(true, false, Power::Battery), RunAdvice::Run);
        assert_eq!(run_advice(true, true, Power::NoBattery), RunAdvice::Run);
        assert_eq!(
            run_advice(true, true, Power::Unknown),
            RunAdvice::PausedPowerUnknown
        );
    }
}
