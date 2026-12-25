//! Hardware observations and resource selection shared by miner frontends.

use crate::policy::{ModeAdvice, ThreadBudget, mode_advice};
use std::num::{NonZeroU64, NonZeroUsize};

pub use crate::policy::MAX_SEARCH_THREADS;

#[derive(Debug, Default)]
pub struct Hardware {
    pub cpu_model: Option<String>,
    pub physical_cores: Option<usize>,
    pub logical_cores: Option<usize>,
    pub available_cpus: usize,
    pub total_memory_bytes: Option<u64>,
    pub available_memory_bytes: Option<u64>,
    pub effective_available_memory_bytes: Option<u64>,
}

impl Hardware {
    pub fn detect() -> Self {
        let mut hardware = platform_hardware();
        hardware.available_cpus = available_cpus();
        hardware
    }
}

pub fn available_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn thread_budget(cpus: usize) -> ThreadBudget {
    ThreadBudget::new(NonZeroUsize::new(cpus).unwrap_or(NonZeroUsize::MIN))
}

pub fn max_search_threads(cpus: usize) -> usize {
    thread_budget(cpus).maximum
}

pub fn search_threads(cpus: usize, requested: Option<usize>) -> Result<usize, String> {
    let budget = thread_budget(cpus);
    match requested {
        None => Ok(budget.recommended),
        Some(threads) if budget.permits(threads) => Ok(threads),
        Some(_) => Err(format!(
            "Search threads must be an integer from 1 through {} on this device",
            budget.maximum
        )),
    }
}

pub fn randomx_selection(available: Option<u64>, fast_threshold: Option<u64>) -> ModeAdvice {
    mode_advice(available, fast_threshold.and_then(NonZeroU64::new))
}

#[path = "hardware/linux.rs"]
mod linux;
use linux::platform_hardware;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_and_memory_policy_matrix() {
        for (cpus, default, maximum) in [
            (0, 1, 1),
            (1, 1, 1),
            (2, 1, 1),
            (3, 1, 2),
            (4, 2, 3),
            (10, 8, 9),
            (16, 14, 15),
            (512, 256, 256),
        ] {
            assert_eq!(search_threads(cpus, None).unwrap(), default);
            assert_eq!(search_threads(cpus, Some(maximum)).unwrap(), maximum);
            assert!(search_threads(cpus, Some(0)).is_err());
            assert!(search_threads(cpus, Some(maximum + 1)).is_err());

            use ModeAdvice::*;
            for (available, mode) in [
                (None, LightMemoryUnknown),
                (Some(0), LightLowMemory),
                (Some(99), LightLowMemory),
                (Some(100), Fast),
                (Some(101), Fast),
            ] {
                assert_eq!(randomx_selection(available, Some(100)), mode);
                assert_eq!(randomx_selection(available, None), ThresholdPending);
            }
        }
    }
}
