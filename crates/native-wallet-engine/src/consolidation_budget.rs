//! Fee and admission accounting for automatic SIP consolidation.

use crate::wire::Hash;

pub const DEFAULT_CONSOLIDATION_FEE_LIMIT_ATOMS: u64 = 50_000_000;
pub const CONSOLIDATION_FEE_WINDOW_SECONDS: u64 = 86_400;
pub const MAX_CONSOLIDATIONS_IN_FLIGHT: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsolidationFee {
    InFlight(u64),
    Included { atoms: u64, at: u64 },
    FinalAbsent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoordinatedConsolidationFee {
    pub statement_id: Hash,
    pub origin_device: Hash,
    pub fee: ConsolidationFee,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsolidationUsage {
    pub reserved_atoms: u128,
    pub window_spent_atoms: u128,
    pub total_spent_atoms: u128,
    pub in_flight: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsolidationFeePolicy {
    Disabled,
    Capped(u64),
    Uncapped,
}

impl Default for ConsolidationFeePolicy {
    fn default() -> Self {
        Self::Capped(DEFAULT_CONSOLIDATION_FEE_LIMIT_ATOMS)
    }
}

/// Per-device settings have their own revision, independent of wallet reservations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceConsolidationPolicy {
    pub revision: u64,
    pub fee: ConsolidationFeePolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsolidationAdmission {
    Available,
    Disabled,
    InFlightLimit,
    FeeLimit,
}

impl ConsolidationUsage {
    /// Read one current entry per transaction from the authenticated device journal.
    /// An unresolved transaction occupies capacity until its inclusion or safe invalidation.
    pub fn from_journal(now: u64, entries: impl IntoIterator<Item = ConsolidationFee>) -> Self {
        let mut usage = Self::default();
        for entry in entries {
            usage.account_fee(now, true, entry);
        }
        usage
    }

    /// Read one wallet's current rows, ordered by statement ID, from a
    /// consistent authority snapshot. Slots are wallet-wide, and fees always
    /// belong to their original device. Exact duplicate rows count once.
    pub fn from_coordinated_journal(
        now: u64,
        device: Hash,
        entries: impl IntoIterator<Item = CoordinatedConsolidationFee>,
    ) -> Result<Self, &'static str> {
        let mut usage = Self::default();
        let mut previous: Option<CoordinatedConsolidationFee> = None;
        for entry in entries {
            if let Some(last) = previous {
                if entry.statement_id < last.statement_id {
                    return Err("consolidation journal is not ordered by statement ID");
                }
                if entry.statement_id == last.statement_id {
                    if entry != last {
                        return Err("conflicting consolidation statement accounting");
                    }
                    continue;
                }
            }
            usage.account_fee(now, device == entry.origin_device, entry.fee);
            previous = Some(entry);
        }
        Ok(usage)
    }

    fn account_fee(&mut self, now: u64, own: bool, fee: ConsolidationFee) {
        match fee {
            ConsolidationFee::InFlight(atoms) => {
                self.in_flight += 1;
                if own {
                    self.reserved_atoms += u128::from(atoms);
                }
            }
            ConsolidationFee::Included { atoms, at } if own => {
                self.total_spent_atoms += u128::from(atoms);
                if now.saturating_sub(at) < CONSOLIDATION_FEE_WINDOW_SECONDS {
                    self.window_spent_atoms += u128::from(atoms);
                }
            }
            ConsolidationFee::Included { .. } | ConsolidationFee::FinalAbsent => {}
        }
    }

    /// Remaining device allowance for planning. Apply the wallet-wide slot
    /// limit separately and recheck both under the authority admission lock.
    pub fn remaining_fee_budget(self, policy: ConsolidationFeePolicy) -> u64 {
        match policy {
            ConsolidationFeePolicy::Disabled => 0,
            ConsolidationFeePolicy::Capped(limit) => {
                u128::from(limit).saturating_sub(self.committed_fee_atoms()) as u64
            }
            ConsolidationFeePolicy::Uncapped => u64::MAX,
        }
    }

    fn committed_fee_atoms(self) -> u128 {
        self.window_spent_atoms.saturating_add(self.reserved_atoms)
    }

    /// Check and reserve under the same journal lock. The coordinator separately
    /// verifies wallet readiness and ownership before authorizing any new work.
    pub fn next(
        self,
        policy: ConsolidationFeePolicy,
        next_fee_atoms: u64,
    ) -> ConsolidationAdmission {
        if policy == ConsolidationFeePolicy::Disabled {
            return ConsolidationAdmission::Disabled;
        }
        if self.in_flight >= MAX_CONSOLIDATIONS_IN_FLIGHT {
            return ConsolidationAdmission::InFlightLimit;
        }
        if let ConsolidationFeePolicy::Capped(limit_atoms) = policy {
            if self
                .committed_fee_atoms()
                .saturating_add(u128::from(next_fee_atoms))
                > u128::from(limit_atoms)
            {
                return ConsolidationAdmission::FeeLimit;
            }
        }
        ConsolidationAdmission::Available
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_fees_age_out_of_the_window() {
        let now = CONSOLIDATION_FEE_WINDOW_SECONDS + 10;
        let usage = ConsolidationUsage::from_journal(
            now,
            [
                ConsolidationFee::Included { atoms: 40, at: 10 },
                ConsolidationFee::Included { atoms: 30, at: 11 },
                ConsolidationFee::InFlight(20),
            ],
        );
        assert_eq!(usage.total_spent_atoms, 70);
        assert_eq!(usage.window_spent_atoms, 30);
        assert_eq!(usage.reserved_atoms, 20);
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Capped(60), 10),
            ConsolidationAdmission::Available
        );
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Capped(59), 10),
            ConsolidationAdmission::FeeLimit
        );
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Disabled, 10),
            ConsolidationAdmission::Disabled
        );
    }

    #[test]
    fn reorganization_restores_pending_capacity_and_fee_reservation() {
        let entries = [ConsolidationFee::InFlight(2), ConsolidationFee::InFlight(3)];
        let usage = ConsolidationUsage::from_journal(100, entries);
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Capped(20), 1),
            ConsolidationAdmission::InFlightLimit
        );
        assert_eq!(usage.total_spent_atoms, 0);
        assert_eq!(usage.reserved_atoms, 5);
    }

    #[test]
    fn unbounded_fee_policy_preserves_the_in_flight_limit() {
        let usage = ConsolidationUsage::from_journal(
            50,
            [ConsolidationFee::Included {
                atoms: DEFAULT_CONSOLIDATION_FEE_LIMIT_ATOMS,
                at: 50,
            }],
        );
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Uncapped, 1),
            ConsolidationAdmission::Available
        );
        let usage = ConsolidationUsage::from_journal(
            50,
            [ConsolidationFee::InFlight(1), ConsolidationFee::InFlight(2)],
        );
        assert_eq!(
            usage.next(ConsolidationFeePolicy::Uncapped, 1),
            ConsolidationAdmission::InFlightLimit
        );
    }

    #[test]
    fn cap_uses_fees_without_a_daily_count_limit() {
        let fee = 339_452;
        for (count, expected) in [
            (46, ConsolidationAdmission::Available),
            (146, ConsolidationAdmission::Available),
            (147, ConsolidationAdmission::FeeLimit),
        ] {
            let usage = ConsolidationUsage::from_journal(
                50,
                std::iter::repeat_n(ConsolidationFee::Included { atoms: fee, at: 50 }, count),
            );
            assert_eq!(usage.next(ConsolidationFeePolicy::default(), fee), expected);
        }
    }
}
