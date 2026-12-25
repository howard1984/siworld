//! An optional local production hold driven by committed canonical heights.

use std::sync::{
    Mutex,
    atomic::{AtomicU8, Ordering},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MiningHold {
    UpdateRequired = 1,
    UpdatePolicyUnavailable = 2,
}

impl MiningHold {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::UpdateRequired => "mandatory_update_required",
            Self::UpdatePolicyUnavailable => "update_policy_unavailable",
        }
    }
}

type Evaluate = dyn FnMut(u64) -> Option<MiningHold> + Send;

pub struct MiningPolicy {
    evaluate: Mutex<Box<Evaluate>>,
    hold: AtomicU8,
}

impl MiningPolicy {
    #[cfg(all(target_os = "linux", feature = "linux-miner"))]
    pub fn new(evaluate: impl FnMut(u64) -> Option<MiningHold> + Send + 'static) -> Self {
        Self {
            evaluate: Mutex::new(Box::new(evaluate)),
            hold: AtomicU8::new(0),
        }
    }

    /// The resident calls this under the canonical owner lock.
    pub(super) fn observe(&self, height: u64) -> Option<MiningHold> {
        let hold = self
            .evaluate
            .lock()
            .map_or(Some(MiningHold::UpdatePolicyUnavailable), |mut evaluate| {
                evaluate(height)
            });
        let previous = self
            .hold
            .swap(hold.map_or(0, |reason| reason as u8), Ordering::AcqRel);
        if let Some(reason) = hold
            && previous != reason as u8
        {
            eprintln!(
                "native-mining-hold reason={} height={height}",
                reason.code()
            );
        }
        hold
    }

    pub(super) fn hold(&self) -> Option<MiningHold> {
        match self.hold.load(Ordering::Acquire) {
            1 => Some(MiningHold::UpdateRequired),
            2 => Some(MiningHold::UpdatePolicyUnavailable),
            _ => None,
        }
    }
}
