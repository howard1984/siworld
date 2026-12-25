use siworld_native_wallet_engine::consolidation_budget::{
    CONSOLIDATION_FEE_WINDOW_SECONDS, ConsolidationAdmission, ConsolidationFee,
    ConsolidationFeePolicy, ConsolidationUsage, CoordinatedConsolidationFee,
};

const FIRST: [u8; 32] = [1; 32];
const SECOND: [u8; 32] = [2; 32];
const NOW: u64 = CONSOLIDATION_FEE_WINDOW_SECONDS + 10;
const STANDARD_FEE: u64 = 339_452;

fn row(
    statement: u8,
    origin_device: [u8; 32],
    fee: ConsolidationFee,
) -> CoordinatedConsolidationFee {
    CoordinatedConsolidationFee {
        statement_id: [statement; 32],
        origin_device,
        fee,
    }
}

#[test]
fn taking_over_a_lease_keeps_the_wallet_slots_and_original_device_fees() {
    let entries = [
        row(1, FIRST, ConsolidationFee::InFlight(20)),
        row(2, SECOND, ConsolidationFee::InFlight(40)),
        row(3, FIRST, ConsolidationFee::Included { atoms: 80, at: 10 }),
        row(4, FIRST, ConsolidationFee::Included { atoms: 10, at: 11 }),
        row(5, SECOND, ConsolidationFee::Included { atoms: 70, at: 11 }),
        row(6, SECOND, ConsolidationFee::FinalAbsent),
    ];
    let first = ConsolidationUsage::from_coordinated_journal(NOW, FIRST, entries).unwrap();
    let second = ConsolidationUsage::from_coordinated_journal(NOW, SECOND, entries).unwrap();
    assert_eq!(first.in_flight, 2);
    assert_eq!(second.in_flight, 2);
    assert_eq!(
        (
            first.reserved_atoms,
            first.window_spent_atoms,
            first.total_spent_atoms
        ),
        (20, 10, 90)
    );
    assert_eq!(
        (
            second.reserved_atoms,
            second.window_spent_atoms,
            second.total_spent_atoms
        ),
        (40, 70, 70)
    );
    assert_eq!(
        first.remaining_fee_budget(ConsolidationFeePolicy::Capped(100)),
        70
    );
    assert_eq!(
        second.remaining_fee_budget(ConsolidationFeePolicy::Capped(100)),
        0
    );
    assert_eq!(
        second.next(ConsolidationFeePolicy::Uncapped, 1),
        ConsolidationAdmission::InFlightLimit
    );
}

#[test]
fn a_reorganized_inclusion_restores_capacity_use_without_recharging_the_successor() {
    let original = row(
        1,
        FIRST,
        ConsolidationFee::Included {
            atoms: STANDARD_FEE,
            at: NOW,
        },
    );
    let pending = [
        row(2, SECOND, ConsolidationFee::InFlight(STANDARD_FEE)),
        row(3, SECOND, ConsolidationFee::InFlight(STANDARD_FEE)),
    ];
    let included = ConsolidationUsage::from_coordinated_journal(
        NOW,
        FIRST,
        [original, pending[0], pending[1]],
    )
    .unwrap();
    assert_eq!(included.in_flight, 2);
    assert_eq!(included.window_spent_atoms, u128::from(STANDARD_FEE));

    let reverted = row(1, FIRST, ConsolidationFee::InFlight(STANDARD_FEE));
    let rows = [reverted, pending[0], pending[1]];
    let origin = ConsolidationUsage::from_coordinated_journal(NOW, FIRST, rows).unwrap();
    let successor = ConsolidationUsage::from_coordinated_journal(NOW, SECOND, rows).unwrap();
    assert_eq!(
        (
            origin.in_flight,
            origin.reserved_atoms,
            origin.window_spent_atoms
        ),
        (3, u128::from(STANDARD_FEE), 0)
    );
    assert_eq!(successor.in_flight, 3);
    assert_eq!(successor.reserved_atoms, u128::from(STANDARD_FEE) * 2);
    assert_eq!(
        successor.next(ConsolidationFeePolicy::Uncapped, STANDARD_FEE),
        ConsolidationAdmission::InFlightLimit
    );
}

#[test]
fn repeated_statement_is_charged_once_and_conflicting_rows_are_rejected() {
    let paid = ConsolidationFee::Included {
        atoms: STANDARD_FEE,
        at: NOW,
    };
    let original = row(1, FIRST, paid);
    let duplicated =
        ConsolidationUsage::from_coordinated_journal(NOW, FIRST, [original; 2]).unwrap();
    assert_eq!(duplicated.total_spent_atoms, u128::from(STANDARD_FEE));
    for changed in [
        row(1, SECOND, paid),
        row(1, FIRST, ConsolidationFee::FinalAbsent),
        row(
            1,
            FIRST,
            ConsolidationFee::Included {
                atoms: STANDARD_FEE,
                at: NOW + 1,
            },
        ),
    ] {
        assert!(
            ConsolidationUsage::from_coordinated_journal(NOW, FIRST, [original, changed]).is_err()
        );
    }
    assert!(
        ConsolidationUsage::from_coordinated_journal(NOW, FIRST, [row(2, FIRST, paid), original])
            .is_err()
    );
}

#[test]
fn default_fee_limit_allows_the_old_wallet_recovery_without_a_count_cap() {
    let usage = |settled: u8| {
        let rows = (1..=settled).map(|statement| {
            row(
                statement,
                FIRST,
                ConsolidationFee::Included {
                    atoms: STANDARD_FEE,
                    at: NOW,
                },
            )
        });
        ConsolidationUsage::from_coordinated_journal(NOW, FIRST, rows).unwrap()
    };
    let default = ConsolidationFeePolicy::default();
    assert_eq!(usage(46).remaining_fee_budget(default), 34_385_208);
    assert_eq!(
        usage(146).next(default, STANDARD_FEE),
        ConsolidationAdmission::Available
    );
    assert_eq!(
        usage(147).next(default, STANDARD_FEE),
        ConsolidationAdmission::FeeLimit
    );
    assert_eq!(
        usage(147).remaining_fee_budget(ConsolidationFeePolicy::Disabled),
        0
    );
    assert_eq!(
        usage(147).remaining_fee_budget(ConsolidationFeePolicy::Uncapped),
        u64::MAX
    );
}
