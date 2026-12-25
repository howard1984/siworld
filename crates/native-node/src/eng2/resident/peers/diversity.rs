//! Local risk assessment for recently authenticated, useful full sessions.
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

// Provisional defaults. These affect diagnostics and replenishment only.
const MIN_NEIGHBORS: usize = 3;
const MIN_GROUPS: usize = 2;
// Maximum fraction of neighbors in a single address group.
const GROUP_SHARE_NUMERATOR: usize = 3;
const GROUP_SHARE_DENOMINATOR: usize = 4;
const RECOVERY_INTERVAL: Duration = Duration::from_secs(30);

pub(super) type Groups = BTreeMap<[u8; 5], usize>;

pub(super) fn redundant_route(neighbors: usize, groups: &Groups, group: [u8; 5]) -> bool {
    neighbors > 1 && groups.get(&group).is_some_and(|count| *count > 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Risk {
    FewNeighbors,
    Concentrated,
}
impl Risk {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::FewNeighbors => "few_neighbors",
            Self::Concentrated => "concentrated_network_groups",
        }
    }
}

#[derive(Default)]
pub(super) struct Diversity {
    pub(super) warning: Option<Risk>,
    next_recovery: Option<Instant>,
    pub(super) recovery_checks: u64,
}
impl Diversity {
    pub(super) fn observe(&mut self, neighbors: usize, groups: &Groups) {
        let largest = groups.values().copied().max().unwrap_or(0);
        self.warning = if neighbors < 2 {
            Some(Risk::FewNeighbors)
        } else if groups.len() < MIN_GROUPS
            || largest * GROUP_SHARE_DENOMINATOR > neighbors * GROUP_SHARE_NUMERATOR
        {
            Some(Risk::Concentrated)
        } else if neighbors < MIN_NEIGHBORS {
            Some(Risk::FewNeighbors)
        } else {
            None
        };
    }

    pub(super) fn recovery_due(&mut self, now: Instant) -> bool {
        if self.warning.is_none() || self.next_recovery.is_some_and(|next| now < next) {
            return false;
        }
        self.next_recovery = Some(now + RECOVERY_INTERVAL);
        self.recovery_checks = self.recovery_checks.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_marker_changes_immediately_and_recovery_is_bounded() {
        let start = Instant::now();
        let mut state = Diversity::default();
        let single = Groups::from([([1; 5], 1)]);
        let clustered = Groups::from([([1; 5], 3)]);
        let healthy = Groups::from([([1; 5], 2), ([2; 5], 1)]);
        state.observe(1, &single);
        assert_eq!(state.warning, Some(Risk::FewNeighbors));
        assert!(state.recovery_due(start));
        assert!(!state.recovery_due(start + RECOVERY_INTERVAL - Duration::from_secs(1)));
        assert!(state.recovery_due(start + RECOVERY_INTERVAL));
        state.observe(3, &clustered);
        assert_eq!(state.warning, Some(Risk::Concentrated));
        state.observe(3, &healthy);
        assert_eq!(state.warning, None);
        let next = start + RECOVERY_INTERVAL + Duration::from_secs(1);
        assert!(!state.recovery_due(next));
        state.observe(1, &single);
        assert!(!state.recovery_due(next));
        assert!(state.recovery_due(start + RECOVERY_INTERVAL * 2));
        assert_eq!(state.recovery_checks, 3);
    }

    #[test]
    fn warning_distinguishes_low_count_and_concentration_and_keeps_a_sole_group_route() {
        let mut state = Diversity::default();
        let group = [1; 5];
        let one = Groups::from([(group, 1)]);
        state.observe(1, &one);
        assert_eq!(state.warning, Some(Risk::FewNeighbors));
        assert!(!redundant_route(1, &one, group));

        let two = Groups::from([(group, 2)]);
        state.observe(2, &two);
        assert_eq!(state.warning, Some(Risk::Concentrated));
        assert!(redundant_route(2, &two, group));
        assert!(!redundant_route(2, &two, [2; 5]));
    }
}
