use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use siworld_miner_platform::hardware::{
    Hardware, max_search_threads, randomx_selection, search_threads,
};
use siworld_miner_platform::policy::ModeAdvice;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum MiningMode {
    Fast,
    Light,
}

impl MiningMode {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Light => "light",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum MinerRandomxMode {
    #[default]
    Auto,
    Fast,
    Light,
}

impl MinerRandomxMode {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fast => "fast",
            Self::Light => "light",
        }
    }

    pub(super) fn select(
        self,
        available: Option<u64>,
        threshold: Option<u64>,
    ) -> (MiningMode, &'static str) {
        match self {
            Self::Auto => {
                let advice = randomx_selection(available, threshold);
                let mode = if advice == ModeAdvice::Fast {
                    MiningMode::Fast
                } else {
                    MiningMode::Light
                };
                (mode, advice.reason())
            }
            Self::Fast => (MiningMode::Fast, "manual_fast"),
            Self::Light => (MiningMode::Light, "manual_light"),
        }
    }
}

pub(super) fn hardware_status(hardware: &Hardware, threshold: u64) -> Value {
    let advice = randomx_selection(hardware.effective_available_memory_bytes, Some(threshold));
    json!({
        "cpu_model": hardware.cpu_model,
        "physical_cores": hardware.physical_cores,
        "logical_cores": hardware.logical_cores,
        "available_cpus": hardware.available_cpus,
        "total_memory_bytes": hardware.total_memory_bytes,
        "available_memory_bytes": hardware.available_memory_bytes,
        "effective_available_memory_bytes": hardware.effective_available_memory_bytes,
        "fast_memory_bytes": threshold,
        "recommended_threads": search_threads(hardware.available_cpus, None).ok(),
        "maximum_threads": max_search_threads(hardware.available_cpus),
        "recommended_mode": advice.mode(),
        "mode_reason": advice.reason(),
    })
}
