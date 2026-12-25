use super::*;
use crate::{
    pool::{MAX_ENTRIES, MIN_READY},
    state::{BlockVerifier, Config},
    wire::{PUBLIC_BYTES, PublicRecord, Sidecar, Transaction},
};
use native::{
    codec::{ProofContext, PublicTransaction, encode_digest},
    confidential_fees::FeeOpening,
    multi_asset::{Digest, F, Hasher},
};
use p3_field::PrimeCharacteristicRing;

struct FixtureVerifier;

impl BlockVerifier for FixtureVerifier {
    fn transaction(
        &self,
        _: &PublicTransaction,
        _: &ProofContext,
        _: &Digest,
        _: &Digest,
        proof: &[u8],
    ) -> Result<(), String> {
        (proof == [1])
            .then_some(())
            .ok_or("invalid fixture proof".into())
    }

    fn settlement(
        &self,
        _: &[Digest],
        _: &native::settlement::RewardPlan,
        _: Hash,
        _: Hash,
        _: &[Digest],
        _: &[u8],
    ) -> Result<(), String> {
        unreachable!("selection does not prove or verify the final block")
    }
}

fn position(state: &State, seed: u32, fee: u64) -> Padding {
    let mut body = [0; PUBLIC_BYTES];
    for (index, field) in body.chunks_exact_mut(48).take(5).enumerate() {
        let digest = core::array::from_fn(|j| F::from_u32(seed + 16 * index as u32 + j as u32));
        field.copy_from_slice(&encode_digest(&digest));
    }
    let opening = FeeOpening::dummy(core::array::from_fn(|j| F::from_u32(seed + j as u32)));
    let fee_commit = encode_digest(&Hasher::new().fee_commit(fee, &opening.blind));
    Padding {
        transaction: Transaction {
            record: PublicRecord::new(state.tip_snapshot().selector, body, fee_commit).unwrap(),
            proof: vec![1],
        },
        opening,
    }
}

fn admit(pending: &mut Mempool, state: &State, seed: u32, fee: u64) -> Hash {
    let position = position(state, seed, fee);
    let transaction = position.transaction;
    let sidecar = Sidecar {
        transaction_id: transaction.record.statement_id(&state.config.network),
        fee,
        blind: core::array::from_fn(|j| seed + j as u32),
    };
    pending
        .submit_encoded(
            state,
            PeerId([7; 32]),
            &transaction.encode_envelope(&state.config.network).unwrap(),
            Some(&sidecar.encode().unwrap()),
            &FixtureVerifier,
        )
        .unwrap()
}

fn stock(state: &State, count: usize) -> Pool {
    let mut padding = Pool::new(state.config.network);
    for index in 0..count {
        padding
            .insert(
                state,
                position(state, 1000 + index as u32 * 100, 0),
                &FixtureVerifier,
            )
            .unwrap();
    }
    padding
}

fn assert_selected(pending: &mut Mempool, padding: &mut Pool, state: &State, real: &[Hash]) {
    let selected = select_template_positions(pending, padding, state, MIN_READY, true).unwrap();
    let actual: Vec<_> = selected
        .iter()
        .filter(|entry| !entry.opening.dummy)
        .map(|entry| entry.transaction.record.statement_id(&state.config.network))
        .collect();
    assert_eq!(selected.len(), MIN_READY);
    assert_eq!(actual, real);
}

#[test]
fn real_transactions_keep_priority_with_exact_and_full_padding_stock() {
    let state = State::new(Config::development([73; 32], 0).unwrap()).unwrap();
    let mut pending = pending_pool(state.config.network).unwrap();
    let low = admit(&mut pending, &state, 20_000, 7);
    let high = admit(&mut pending, &state, 20_100, 19);

    // An exact supply fills only the remaining positions, with real order intact.
    let mut exact_stock = stock(&state, MIN_READY - 2);
    assert_selected(&mut pending, &mut exact_stock, &state, &[high, low]);
    assert!(exact_stock.is_empty());

    // The same parent gets a new real input while the old template is owned.
    let mut full_stock = stock(&state, MAX_ENTRIES);
    assert_selected(&mut pending, &mut full_stock, &state, &[high, low]);
    let draft_selection = pending.selected_ids(&state, MIN_READY).unwrap();
    let arrival = admit(&mut pending, &state, 20_200, 30);
    assert_eq!(draft_selection, [high, low]);
    assert_eq!(
        pending.selected_ids(&state, MIN_READY).unwrap(),
        [arrival, high, low]
    );
    full_stock.discard_unpublished_template();
    assert_selected(&mut pending, &mut full_stock, &state, &[arrival, high, low]);
    assert_eq!(
        full_stock.len(),
        MAX_ENTRIES - (MIN_READY - 2) - (MIN_READY - 3)
    );
}

#[test]
fn staged_template_keeps_real_order_and_reserves_only_used_stock() {
    let state = State::new(Config::development([74; 32], 0).unwrap()).unwrap();
    let mut pending = pending_pool(state.config.network).unwrap();
    let low = admit(&mut pending, &state, 20_000, 7);
    let high = admit(&mut pending, &state, 20_100, 19);
    let count = crate::wire::GROUP;
    let mut padding = stock(&state, 2 * count);
    let budget = crate::pool::MAX_BYTES;

    let first = preview_template_positions(&pending, &padding, &state, count, budget).unwrap();
    assert_eq!(first.real, [high, low]);
    assert_eq!(first.padding.len(), count - 2);
    assert_eq!(padding.len(), 2 * count);

    let arrival = admit(&mut pending, &state, 20_200, 30);
    assert_eq!(
        pending.selected_ids(&state, count).unwrap(),
        [arrival, high, low]
    );
    assert_ne!(pending.selected_ids(&state, count).unwrap(), first.real);
    let next = preview_template_positions(&pending, &padding, &state, count, budget).unwrap();
    let actual: Vec<_> = next
        .positions
        .iter()
        .filter(|position| !position.opening.dummy)
        .map(|position| {
            position
                .transaction
                .record
                .statement_id(&state.config.network)
        })
        .collect();
    assert_eq!(actual, [arrival, high, low]);
    assert_eq!(next.real, actual);
    assert_eq!(next.positions.len(), count);
    assert_eq!(next.padding.len(), count - actual.len());

    assert!(padding.reserve_preview(&state, &next.padding));
    let remaining_count = 2 * count - next.padding.len();
    assert_eq!(padding.len(), remaining_count);
    let mut remaining_bytes = budget;
    let (remaining, _) = padding
        .preview_positions(
            &state,
            remaining_count,
            &SelectionKeys::from_positions(&[]).unwrap(),
            &mut remaining_bytes,
        )
        .unwrap();
    assert!(remaining.iter().all(|id| !next.padding.contains(id)));
    assert_eq!(pending.selected_ids(&state, count).unwrap(), actual);
}

#[test]
fn rejected_same_parent_staged_work_allows_fresh_selection_without_reusing_stock() {
    let initial = crate::eng2::snapshot::tests::bootstrap();
    let genesis = crate::eng2::genesis::Genesis::seal(
        initial.chain.config.clone(),
        initial.governance.clone(),
        crate::eng2::genesis::FeeMode::LegacyMiner,
    )
    .unwrap();
    let imports = ImportLimits {
        chain: crate::eng2::state_components::Limits {
            max_leaves: 10_000,
            max_nullifiers: 10_000,
            max_component_bytes: 16 * 1024 * 1024,
        },
        max_snapshot_bytes: 32 * 1024 * 1024,
    };
    let directory = std::env::temp_dir().join(format!("staged-fallback-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let store = Store::create(&directory.join("chain.redb"), genesis, imports.chain).unwrap();
    let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();
    let mut owner = Driver::new(store, verifier, imports).unwrap();
    let head = owner.head().unwrap();
    let state = owner.engine().state().chain();
    let mut padding = stock(state, 2 * MIN_READY);
    let mut remaining = crate::pool::MAX_BYTES;
    let excluded = SelectionKeys::from_positions(&[]).unwrap();
    let (reserved, _) = padding
        .preview_positions(state, MIN_READY, &excluded, &mut remaining)
        .unwrap();
    assert!(padding.reserve_preview(state, &reserved));
    owner.padding = padding;
    let mut invalid = crate::eng2::body::tests::body();
    invalid.height = head.height + 1;
    invalid.network = head.network;
    invalid.profile = owner.engine().body_policy().profile;
    invalid.settlement_proof.clear();
    let timestamp = owner.engine().genesis().config().genesis_timestamp + 300;
    assert!(
        owner
            .prepare_staged_work(producer::proved_fixture(head.id, timestamp, invalid))
            .is_none()
    );
    assert_eq!(owner.head().unwrap(), head);
    assert!(owner.private_template_reservations().is_empty());
    let state = owner.store.engine().state().chain();
    assert!(!owner.padding.reserve_preview(state, &reserved));
    assert_selected(&mut owner.pending, &mut owner.padding, state, &[]);
    assert!(owner.padding.is_empty());
    drop(owner);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn deferred_reservations_cannot_be_reused_after_publication() {
    let state = State::new(Config::development([11; 32], 0).unwrap()).unwrap();
    let mut pool = Pool::new(state.config.network);
    let prepared = crate::producer::prepare_deferred_padding(&state, 2).unwrap();
    pool.reserve_private_padding(&prepared).unwrap();
    let reservations = pool.private_template_reservations().to_vec();
    assert_eq!(reservations.len(), 2);
    assert!(pool.private_template_is_valid(&state, &reservations));
    assert!(pool.reserve_private_padding(&prepared).is_err());
    pool.discard_unpublished_template();
    assert!(!pool.private_template_is_valid(&state, &reservations));
    pool.reserve_private_padding(&prepared).unwrap();
    pool.mark_template_published();
    pool.discard_unpublished_template();
    assert!(pool.reserve_private_padding(&prepared).is_err());
}

#[test]
fn stocked_template_excludes_padding_conflicts_without_displacing_real_transactions() {
    let state = State::new(Config::development([73; 32], 0).unwrap()).unwrap();
    let mut pending = pending_pool(state.config.network).unwrap();
    let real = admit(&mut pending, &state, 20_000, 11);
    let mut padding = stock(&state, MIN_READY - 1);
    padding
        .insert(&state, position(&state, 20_000, 0), &FixtureVerifier)
        .unwrap();
    assert_selected(&mut pending, &mut padding, &state, &[real]);
    assert_eq!(padding.len(), 1);
}
