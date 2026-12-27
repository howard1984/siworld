//! Synthetic chain receipts and separate native transaction-proof tests.
mod common;
use native::codec::encode_digest;
use sha2::{Digest, Sha256};
use siworld_core::pow;
use siworld_native_wallet_engine::local::hex;
pub use siworld_native_wallet_engine::wire;
use siworld_native_wallet_engine::{
    SipBatchConfirmation,
    consolidation_auth::{ConsolidationAuthority, ConsolidationSigner},
    consolidation_budget::{
        ConsolidationFee, ConsolidationFeePolicy, ConsolidationUsage, CoordinatedConsolidationFee,
    },
    consolidation_reservations::{InputReservation, ReservationKind, ReservationSnapshot},
    consolidation_settlement::{ConsolidationPacket, ConsolidationSettlement},
    eng2_history::{BODY_DOMAIN, Context, Header, MAX_BODY_BYTES, ReceiptBlock},
    eng2_light::{Eng2LightState, native_profile},
    state::{Config, ORDINARY_FEE_RULES},
    wire::*,
};
use zeroize::Zeroizing;
#[allow(dead_code)]
#[path = "../src/ranges.rs"]
mod fixture_ranges;
use fixture_ranges::RangeProof;
fn genesis(config: &Config) -> (Vec<u8>, Hash) {
    genesis_with_slots(config, SlotRule::Legacy)
}
fn genesis_with_slots(config: &Config, slot_rule: SlotRule) -> (Vec<u8>, Hash) {
    encode_genesis(config, slot_rule, b"SWG2GOV2")
}
fn encode_genesis(config: &Config, slot_rule: SlotRule, governance: &[u8]) -> (Vec<u8>, Hash) {
    let profile = native_profile();
    let mut rules = blake3::Hasher::new_derive_key("siworld eng2 internal immutable rules v1");
    rules.update(&[0]);
    rules.update(&config.encode_rules());
    rules.update(&profile);
    rules.update(&(governance.len() as u64).to_le_bytes());
    rules.update(governance);
    rules.update(b"native-header:2;execution-components:2;fund:direct24-month8766x48;governance:4032-roster24;issuance-fee:public-governed-destination-v1");
    rules.update(ORDINARY_FEE_RULES);
    if slot_rule == SlotRule::PublicGenesis {
        rules.update(PUBLIC_GENESIS_RULES);
    }
    let randomx = config.pow_algorithm() == pow::Algorithm::SiworldRandomX;
    if randomx {
        rules.update(CHECKPOINT_FORK_GENESIS_RULES);
        pow::bind_randomx(&mut rules);
    }
    let id = blake3::derive_key(
        "siworld eng2 internal genesis v1",
        rules.finalize().as_bytes(),
    );
    let mut bytes = match (slot_rule, randomx) {
        (SlotRule::Legacy, _) => LEGACY_GENESIS_MAGIC,
        (SlotRule::PublicGenesis, false) => PUBLIC_GENESIS_MAGIC,
        (SlotRule::PublicGenesis, true) => RANDOMX_GENESIS_MAGIC,
    }
    .to_vec();
    bytes.push(0);
    bytes.extend(profile);
    bytes.extend(config.encode_rules());
    bytes.extend_from_slice(&(governance.len() as u32).to_le_bytes());
    bytes.extend_from_slice(governance);
    (bytes, id)
}
fn fixture() -> (Config, Vec<u8>, Hash, Block) {
    let (_, block) = common::fixture();
    let config = Config::development(block.network, 4).unwrap();
    let (genesis, id) = genesis(&config);
    (config, genesis, id, block)
}
fn qualified_block(
    config: &Config,
    context: &Context,
    block: Block,
    height: u64,
    parent: Hash,
    parent_timestamp: u64,
) -> (Header, Vec<u8>) {
    qualified_block_with_commitment(
        config,
        context,
        block,
        height,
        parent,
        parent_timestamp,
        [9; 32],
    )
}
fn qualified_block_with_commitment(
    config: &Config,
    context: &Context,
    mut block: Block,
    height: u64,
    parent: Hash,
    parent_timestamp: u64,
    execution_commitment: Hash,
) -> (Header, Vec<u8>) {
    block.height = height;
    block.parent = parent;
    block.timestamp = config.genesis_timestamp + height * config.target_interval;
    for tx in &mut block.transactions {
        tx.record.snapshot = Snapshot {
            height: height - 1,
            block_id: parent,
        };
    }
    block
        .transactions
        .sort_by_key(|tx| tx.record.statement_id(&config.network));
    let mut raw = vec![0; 8];
    let mut ranges = vec![(0, 8)];
    let mut prefix = b"SW2B\x01\x00".to_vec();
    prefix.extend(config.network);
    prefix.extend(height.to_le_bytes());
    prefix.extend(context.profile());
    prefix.extend((block.transactions.len() as u16).to_le_bytes());
    prefix.extend([1, 5, 0, 0, 0]);
    fn disclosed(raw: &mut Vec<u8>, ranges: &mut Vec<(usize, usize)>, bytes: &[u8]) {
        ranges.push((raw.len(), bytes.len()));
        raw.extend_from_slice(bytes);
    }
    disclosed(&mut raw, &mut ranges, &prefix);
    for reward in &block.rewards {
        let mut bytes = reward.commitment.to_vec();
        bytes.extend(reward.ciphertext);
        disclosed(&mut raw, &mut ranges, &bytes);
    }
    disclosed(&mut raw, &mut ranges, &[0; REWARD_RECORD_BYTES]);
    for tx in &block.transactions {
        let envelope = tx.encode_envelope(&config.network).unwrap();
        disclosed(
            &mut raw,
            &mut ranges,
            &(envelope.len() as u32).to_le_bytes(),
        );
        disclosed(&mut raw, &mut ranges, &envelope[..TX_PREFIX_BYTES]);
        raw.extend_from_slice(&envelope[TX_PREFIX_BYTES..]);
    }
    disclosed(
        &mut raw,
        &mut ranges,
        &(block.settlement_proof.len() as u32).to_le_bytes(),
    );
    raw.extend(&block.settlement_proof);
    let length = raw.len() - 8;
    raw[..8].copy_from_slice(&(length as u64).to_le_bytes());
    let mut header = Header {
        network: config.network,
        height,
        parent,
        timestamp: block.timestamp,
        target: pow::asert_target_with_half_life(
            &config.genesis_target,
            config.genesis_timestamp,
            config.target_interval,
            height - 1,
            parent_timestamp,
            config.asert_half_life(),
        ),
        execution_commitment,
        body_commitment: blake3::derive_key(BODY_DOMAIN, &raw),
        nonce: 0,
    };
    if config.pow_algorithm() == pow::Algorithm::SequentialBlake3 {
        header.nonce = (0..4096)
            .find(|nonce| {
                pow::meets_target(
                    &pow::pow_hash(&header.pow_seed().unwrap(), *nonce, config.pow_iterations),
                    &header.target,
                )
            })
            .expect("bounded minimum-difficulty synthetic work");
    }
    let mut bytes = b"SWE2WLT1".to_vec();
    for value in [
        config.network,
        context.genesis(),
        context.rules(),
        context.profile(),
    ] {
        bytes.extend(value);
    }
    bytes.push(0);
    bytes.extend(header.encode().unwrap());
    bytes.extend(RangeProof::create_bound(&raw, &ranges, BODY_DOMAIN, MAX_BODY_BYTES + 8).unwrap());
    (header, bytes)
}
#[test]
fn receives_scans_all_history_and_reopens_only_same_context_private_cache() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    wallet.check_head(1, header.id().unwrap(), None).unwrap();
    let balance: serde_json::Value = serde_json::from_str(&wallet.balance_json().unwrap()).unwrap();
    assert_eq!(balance["rows"][0]["available_atoms"], "100000000000");
    assert_eq!(balance["send_supported"], false);
    assert_eq!(balance["full_node_consensus_verified"], false);
    assert_eq!(wallet.wallet().receipts().len(), 1);
    // Sixty-four three-output transaction slots and five reward records.
    assert_eq!(wallet.output_count(), 197);
    assert_eq!(wallet.asset_count(), 0);
    assert_eq!(wallet.tip_snapshot().selector.height, 1);
    assert_eq!(wallet.tip_snapshot().selector.block_id, wallet.tip());
    assert_eq!(wallet.tip_snapshot().commitment_root, wallet.root());
    let cached = wallet.local_cache().unwrap();
    let reopened =
        Eng2LightState::open_local(&genesis, id, Zeroizing::new([42; 32]), 0, &cached).unwrap();
    assert_eq!(
        wallet.balance_json().unwrap(),
        reopened.balance_json().unwrap()
    );
    assert_eq!(wallet.history_json(), reopened.history_json());
    assert_eq!(wallet.root(), reopened.root());
    assert_eq!(
        cached.as_slice(),
        reopened.local_cache().unwrap().as_slice()
    );
    assert!(
        Eng2LightState::open_local(&genesis, id, Zeroizing::new([42; 32]), 1, &cached).is_err()
    );
    let work = wallet.local_work_binding().unwrap();
    let reopen_attested = |account, binding: &[u8]| {
        Eng2LightState::open_locally_attested_work(
            &genesis,
            id,
            Zeroizing::new([42; 32]),
            account,
            &cached,
            binding,
        )
    };
    let attested = reopen_attested(0, &work).unwrap();
    assert_eq!(
        attested.balance_json().unwrap(),
        reopened.balance_json().unwrap()
    );
    assert_eq!(attested.history_json(), reopened.history_json());
    assert!(reopen_attested(1, &work).is_err());
    let mut wrong_work = work;
    wrong_work[8] ^= 1;
    assert!(reopen_attested(0, &wrong_work).is_err());

    let mut next = block;
    next.rewards[0].commitment = common::digest(800001);
    next.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    let (second, receipt) = qualified_block(
        &config,
        &context,
        next,
        2,
        header.id().unwrap(),
        header.timestamp,
    );
    let mut extended = reopened.fork(Zeroizing::new([42; 32]), 0).unwrap();
    extended
        .append(&second.encode().unwrap(), &receipt)
        .unwrap();
    extended
        .check_head(2, second.id().unwrap(), Some(&reopened))
        .unwrap();
    assert!(extended.cumulative_work() > reopened.cumulative_work());
    assert_eq!(reopened.height(), 1);
    assert_eq!(extended.height(), 2);
    let mut missing = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(missing.append(&second.encode().unwrap(), &receipt).is_err());
    assert_eq!(missing.height(), 0);
}
#[test]
fn existing_custody_wallet_scans_authenticated_receipt_and_refuses_reused_or_wrong_network_views() {
    use siworld_native_wallet_engine::wallet::Wallet;
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let existing = Wallet::from_seed(config.network, Zeroizing::new([42; 32]), 0).unwrap();
    let address = existing.address();
    let mut light = Eng2LightState::from_existing_wallet(&genesis, id, existing).unwrap();
    assert_eq!(light.wallet().address(), address);
    light.append(&header.encode().unwrap(), &receipt).unwrap();
    light.check_head(1, header.id().unwrap(), None).unwrap();
    assert!(light.check_head(2, header.id().unwrap(), None).is_err());
    let balance: serde_json::Value = serde_json::from_str(&light.balance_json().unwrap()).unwrap();
    assert_eq!(balance["rows"][0]["available_atoms"], "100000000000");
    assert_eq!(light.wallet().receipts().len(), 1);
    assert_eq!(light.asset_registry().len(), 0);
    // A populated independent view cannot be silently relabeled as a fresh scan.
    let mut reused = Wallet::from_seed(config.network, Zeroizing::new([42; 32]), 0).unwrap();
    let state = siworld_native_wallet_engine::state::State::new(config.clone()).unwrap();
    reused.scan_light_data(&state, &[], &[], false).unwrap();
    assert!(Eng2LightState::from_existing_wallet(&genesis, id, reused).is_err());
    let wrong = Wallet::from_seed([99; 32], Zeroizing::new([42; 32]), 0).unwrap();
    assert!(Eng2LightState::from_existing_wallet(&genesis, id, wrong).is_err());
}
#[test]
fn malformed_headers_receipts_and_stale_candidate_do_not_change_accepted_state() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let original = wallet.local_cache().unwrap();
    for mutation in 0..6 {
        let mut bad = header.clone();
        match mutation {
            0 => bad.network[0] ^= 1,
            1 => bad.parent[0] ^= 1,
            2 => bad.height = 2,
            3 => bad.timestamp = config.genesis_timestamp,
            4 => bad.target[0] ^= 1,
            _ => bad.body_commitment[0] ^= 1,
        }
        assert!(wallet.append(&bad.encode().unwrap(), &receipt).is_err());
        assert_eq!(
            wallet.local_cache().unwrap().as_slice(),
            original.as_slice()
        );
    }
    let mut bad = header.clone();
    bad.nonce = (0..4096)
        .find(|nonce| {
            !pow::meets_target(
                &pow::pow_hash(&bad.pow_seed().unwrap(), *nonce, config.pow_iterations),
                &bad.target,
            )
        })
        .expect("bounded rejected synthetic work");
    assert!(
        wallet
            .append(&bad.encode().unwrap(), &receipt)
            .unwrap_err()
            .contains("work")
    );
    for offset in [8, 40, 104, receipt.len() - 1] {
        let mut bad = receipt.clone();
        bad[offset] ^= 1;
        assert!(wallet.append(&header.encode().unwrap(), &bad).is_err());
    }
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    assert!(wallet.check_head(1, [0; 32], None).is_err());
    let same = wallet.fork(Zeroizing::new([42; 32]), 0).unwrap();
    same.check_head(1, header.id().unwrap(), Some(&wallet))
        .unwrap();
    let fresh = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(fresh.check_head(0, id, Some(&wallet)).is_err());
    let (_, _, _, mut alternate_body) = fixture();
    alternate_body.rewards[4].commitment = common::digest(900003);
    let (alternate_header, alternate_receipt) = qualified_block(
        &config,
        &context,
        alternate_body,
        1,
        id,
        config.genesis_timestamp,
    );
    let mut alternate = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    alternate
        .append(&alternate_header.encode().unwrap(), &alternate_receipt)
        .unwrap();
    assert_eq!(alternate.cumulative_work(), wallet.cumulative_work());
    assert_ne!(alternate.tip(), wallet.tip());
    assert!(
        alternate
            .check_head(1, alternate.tip(), Some(&wallet))
            .is_err()
    );
    let cache = wallet.local_cache().unwrap();
    for offset in [0, 8, 40, 72, 104, 136, 137, cache.len() - 1] {
        let mut bad = cache.to_vec();
        bad[offset] ^= 1;
        if offset < cache.len() - 32 {
            let end = bad.len() - 32;
            let sum = *blake3::hash(&bad[..end]).as_bytes();
            bad[end..].copy_from_slice(&sum);
        }
        assert!(
            Eng2LightState::open_local(&genesis, id, Zeroizing::new([42; 32]), 0, &bad).is_err()
        );
    }
    assert_eq!(wallet.local_cache().unwrap().as_slice(), cache.as_slice());
}
#[test]
fn pinned_genesis_controls_wallet_receipt_slot_admission() {
    let (config, block) = common::fixture_slots(16);
    let (old_bytes, old_id) = genesis(&config);
    let (new_bytes, new_id) = genesis_with_slots(&config, SlotRule::PublicGenesis);
    assert_ne!(old_id, new_id);
    assert!(Context::from_genesis(&new_bytes, old_id).is_err());
    assert!(Context::from_genesis(&old_bytes, new_id).is_err());

    let new = Context::from_genesis(&new_bytes, new_id).unwrap();
    let old = Context::from_genesis(&old_bytes, old_id).unwrap();
    let (header, bytes) = qualified_block(
        &config,
        &new,
        block.clone(),
        1,
        new_id,
        config.genesis_timestamp,
    );
    let encoded = header.encode().unwrap();
    assert_eq!(
        ReceiptBlock::decode(&new, &encoded, &bytes)
            .unwrap()
            .transactions()
            .len(),
        16
    );
    assert!(ReceiptBlock::decode(&old, &encoded, &bytes).is_err());

    // A matching legacy envelope still cannot admit a 16-slot body.
    let (header, bytes) =
        qualified_block(&config, &old, block, 1, old_id, config.genesis_timestamp);
    assert!(ReceiptBlock::decode(&old, &header.encode().unwrap(), &bytes).is_err());
}

#[test]
fn legacy_genesis_compact_and_other_profile_are_rejected() {
    let (config, genesis, id, block) = fixture();
    assert!(
        Eng2LightState::new(
            &config.encode_rules(),
            config.genesis_id(),
            Zeroizing::new([42; 32]),
            0
        )
        .is_err()
    );
    let mut foreign = genesis.clone();
    foreign[9] ^= 1;
    assert!(Eng2LightState::new(&foreign, id, Zeroizing::new([42; 32]), 0).is_err());
    let mut fee = genesis.clone();
    fee[8] = 1;
    assert!(Eng2LightState::new(&fee, id, Zeroizing::new([42; 32]), 0).is_err());
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, _) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let compact = siworld_native_wallet_engine::compact::CompactBlock::export(&block).unwrap();
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(wallet.append(&header.encode().unwrap(), &compact).is_err());
    assert_eq!(wallet.height(), 0);
    assert_eq!(
        wallet.root(),
        encode_digest(&siworld_native_wallet_engine::state::CommitmentTree::new().root())
    );
}

#[test]
fn payments_bind_the_verified_eng2_anchor_network_and_input_reservations() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let recipient = wallet.wallet().address();
    let anchor = wallet.tip_snapshot().selector;
    let before = wallet.local_cache().unwrap();
    assert!(
        wallet
            .prepare_sip([8; 32], anchor, &recipient, 1_000_000, false, &[])
            .is_err()
    );
    assert!(
        wallet
            .prepare_sip(
                config.network,
                Snapshot {
                    height: 1,
                    block_id: id
                },
                &recipient,
                1_000_000,
                false,
                &[]
            )
            .is_err()
    );
    let reserved = [wallet.wallet().receipts()[0].commitment];
    let quote = wallet.sip_spend_quote(false, &[]).unwrap();
    let reserved_quote = wallet.sip_spend_quote(false, &reserved).unwrap();
    let priority_quote = wallet.sip_spend_quote(true, &[]).unwrap();
    assert_eq!(
        quote.available_atoms,
        u128::from(wallet.wallet().receipts()[0].note().value)
    );
    assert_eq!(
        quote.max_single_atoms,
        quote.available_atoms as u64 - quote.fee_atoms
    );
    assert_eq!(reserved_quote.available_atoms, 0);
    assert_eq!(reserved_quote.max_single_atoms, 0);
    assert_eq!(priority_quote.fee_atoms, quote.fee_atoms * 4);
    assert_eq!(
        priority_quote.max_single_atoms,
        quote.max_single_atoms - quote.fee_atoms * 3
    );
    let plan = wallet.sip_payment_plan(None, false, &[]).unwrap();
    assert_eq!(plan[0].amount_atoms, quote.max_single_atoms);
    assert_eq!(plan[0].inputs, [Some(reserved[0]), None]);
    assert!(
        wallet
            .prepare_sip(
                config.network,
                anchor,
                &recipient,
                1_000_000,
                false,
                &reserved
            )
            .is_err()
    );
    assert_eq!(wallet.local_cache().unwrap().as_slice(), before.as_slice());
    let prepared: serde_json::Value = serde_json::from_str(
        &wallet
            .prepare_sip(config.network, anchor, &recipient, 1_000_000, false, &[])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prepared["network"], hex(&config.network));
    assert_eq!(prepared["genesis"], hex(&id));
    assert_eq!(prepared["anchor_height"], 1);
    assert_eq!(prepared["anchor_tip"], hex(&header.id().unwrap()));
    assert_eq!(prepared["commitment_root"], hex(&wallet.root()));
    assert_eq!(
        prepared["fee_atoms"],
        siworld_native_wallet_engine::state::base_fee(1).to_string()
    );
    assert_eq!(prepared["inputs"][0], hex(&reserved[0]));
    assert_eq!(
        prepared["expires_at_height"],
        1 + siworld_native_wallet_engine::state::SNAPSHOT_WINDOW
    );
    assert!(
        wallet
            .prepare_sip(config.network, anchor, &recipient, 1_000_000, false, &[])
            .is_err()
    );
    wallet.clear_eng2_prepared();
    assert!(wallet.prove_sip().is_err());
    assert_eq!(wallet.local_cache().unwrap().as_slice(), before.as_slice());
}

fn fixture_wallet_rewards(
    block: &mut Block,
    address: &native::encryption::PaymentAddress,
    network: Hash,
    first_rho: u32,
    value: impl Fn(usize) -> u64,
) -> Vec<DigestBytes> {
    use native::{
        encryption::{EncryptionContext, encrypt_payment},
        multi_asset::{F, Hasher, Note, SIP_ASSET_ID},
    };
    use p3_field::PrimeCharacteristicRing;

    let encryption = EncryptionContext::new(network);
    block
        .rewards
        .iter_mut()
        .enumerate()
        .map(|(index, reward)| {
            let rho = first_rho + index as u32;
            let note = Note {
                owner: address.owner(),
                value: value(index),
                unlock_height: 0,
                rho: [F::from_u32(rho); 12],
                rseed: [F::from_u32(rho + 1000); 12],
                asset_id: SIP_ASSET_ID,
            };
            let payment = encrypt_payment(address, &note, &encryption).unwrap();
            reward.commitment = encode_digest(&Hasher::new().note_cm(&note));
            reward.ciphertext[..1088].copy_from_slice(&payment.kem_ciphertext);
            reward.ciphertext[1088..1296].copy_from_slice(&payment.body);
            reward.ciphertext[1296..1312].copy_from_slice(&payment.tag);
            reward.ciphertext[1312] = payment.view_tag;
            reward.commitment
        })
        .collect()
}

#[test]
fn coordinated_foreground_spends_only_the_merged_available_notes() {
    use siworld_native_wallet_engine::{
        consolidation_auth::consolidation_reservation_digest,
        consolidation_reservations::ReservationVersion,
    };

    let (config, genesis, id, mut block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let commitments = fixture_wallet_rewards(
        &mut block,
        &wallet.wallet().address(),
        config.network,
        91001,
        |index| 20_000_000 - index as u64 * 1_000_000,
    );
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let authority = ConsolidationAuthority {
        network: config.network,
        genesis: id,
        identity: [3; 32],
    };
    let origin = ConsolidationSigner::new(&[42; 32], &[4; 32], authority);
    let device = ConsolidationSigner::new(&[42; 32], &[5; 32], authority);
    let remote = ReservationSnapshot::new(vec![InputReservation {
        operation: [1; 32],
        kind: ReservationKind::Foreground,
        inputs: vec![commitments[0]],
    }])
    .unwrap();
    let envelope = remote.seal_next(&origin, 0).unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&envelope),
    };
    let (read, _) =
        ReservationSnapshot::open_coordinated(&device, version, &envelope, &[], None).unwrap();
    // The local consolidation lost its acknowledgement. The authority
    // has no matching operation yet, so the wallet still excludes both notes.
    let pending = [([2; 32], [commitments[1], commitments[2]])];
    let local = [commitments[3]];
    let inputs = read
        .foreground_exclusions(&device, &pending, Some(&local))
        .unwrap();
    let quote = wallet.sip_spend_quote(false, &inputs).unwrap();
    assert_eq!(quote.available_atoms, 16_000_000);
    assert_eq!(quote.max_single_atoms, 16_000_000 - quote.fee_atoms);
    let all = wallet.sip_batch_quote(None, false, &inputs).unwrap();
    assert_eq!(all.part_count, 1);
    assert_eq!(all.amount_atoms, u128::from(quote.max_single_atoms));
    assert!(
        wallet
            .sip_batch_quote(Some(all.amount_atoms + 1), false, &inputs)
            .is_err()
    );
    let plan = wallet.sip_payment_plan(None, false, &inputs).unwrap();
    let used: Vec<_> = plan
        .iter()
        .flat_map(|part| part.inputs.into_iter().flatten())
        .collect();
    assert_eq!(used, [commitments[4]]);
    let draft = read
        .stage_foreground_addition(&device, [3; 32], &used, &pending, Some(&local))
        .unwrap();
    assert!(draft.verify_committed(&device, &read).is_err());
    let committed = ReservationVersion {
        revision: 2,
        digest: consolidation_reservation_digest(draft.envelope()),
    };
    let (accepted, _) = ReservationSnapshot::open_coordinated(
        &device,
        committed,
        draft.envelope(),
        &[],
        Some(version),
    )
    .unwrap();
    assert!(draft.verify_committed(&device, &accepted).is_ok());
    let remaining = accepted
        .foreground_exclusions(&device, &pending, Some(&local))
        .unwrap();
    assert_eq!(
        wallet
            .sip_spend_quote(false, &remaining)
            .unwrap()
            .available_atoms,
        0
    );
}

#[test]
fn consolidation_plans_a_disjoint_pair_with_one_in_flight() {
    let (config, genesis, id, mut block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let address = wallet.wallet().address();
    let mut parent_time = config.genesis_timestamp;
    let mut alternate_parent = id;
    let mut alternate_time = config.genesis_timestamp;
    let export =
        std::env::var_os("SIVAULT_TWO_CONSOLIDATION_FIXTURE_DIR").map(std::path::PathBuf::from);
    for height in 1..=2 {
        fixture_wallet_rewards(
            &mut block,
            &address,
            config.network,
            91_000 + height as u32 * 10,
            |index| 20_000_000 - index as u64 * 1_000_000,
        );
        let (header, receipt) = qualified_block(
            &config,
            &context,
            block.clone(),
            height,
            wallet.tip(),
            parent_time,
        );
        parent_time = header.timestamp;
        let encoded_header = header.encode().unwrap();
        wallet.append(&encoded_header, &receipt).unwrap();
        if let Some(path) = &export {
            use std::io::Write;
            let (alternate, alternate_receipt) = qualified_block_with_commitment(
                &config,
                &context,
                block.clone(),
                height,
                alternate_parent,
                alternate_time,
                [10; 32],
            );
            alternate_parent = alternate.id().unwrap();
            alternate_time = alternate.timestamp;
            let alternate_header = alternate.encode().unwrap();
            for (name, bytes) in [
                ("header", encoded_header.as_slice()),
                ("receipt", receipt.as_slice()),
                ("alternate-header", alternate_header.as_slice()),
                ("alternate-receipt", alternate_receipt.as_slice()),
            ] {
                std::fs::File::create_new(path.join(format!("{name}-{height}")))
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
            }
        }
    }
    let budget = 50_000_000;
    let initial = wallet
        .sip_consolidation_plan(parent_time, budget, 0, &[])
        .unwrap();
    assert_eq!(initial.len(), 2);
    let mut reserved: Vec<_> = initial[0].inputs.into_iter().flatten().collect();
    let remaining_budget = budget - initial[0].fee_atoms;
    let second = wallet
        .sip_consolidation_plan(parent_time, remaining_budget, 1, &reserved)
        .unwrap();
    assert_eq!(second.len(), 1);
    let second_inputs = second[0].inputs.into_iter().flatten();
    assert!(
        second_inputs
            .clone()
            .all(|input| !reserved.contains(&input))
    );
    reserved.extend(second_inputs);
    assert_eq!(reserved.len(), 4);
    assert!(
        wallet
            .sip_consolidation_plan(
                parent_time,
                remaining_budget - second[0].fee_atoms,
                2,
                &reserved
            )
            .unwrap()
            .is_empty()
    );
    if let Some(path) = &export {
        use std::io::Write;
        for (name, bytes) in [
            ("genesis", genesis.as_slice()),
            ("genesis-id", id.as_slice()),
            ("network", config.network.as_slice()),
        ] {
            std::fs::File::create_new(path.join(name))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
    }
}

#[test]
fn consolidation_plans_from_verified_unreserved_wallet_notes() {
    let (config, genesis, id, mut block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(
        wallet
            .sip_consolidation_plan(0, 50_000_000, 0, &[])
            .is_err()
    );
    let address = wallet.wallet().address();
    let commitments =
        fixture_wallet_rewards(&mut block, &address, config.network, 91_001, |index| {
            20_000_000 - index as u64 * 1_000_000
        });
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let parts = wallet
        .sip_consolidation_plan(header.timestamp, 50_000_000, 0, &[])
        .unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(
        parts[0].inputs,
        [Some(commitments[3]), Some(commitments[4])]
    );
    assert_eq!(
        parts[0].fee_atoms,
        wallet.sip_spend_quote(false, &[]).unwrap().fee_atoms
    );
    assert_eq!(parts[0].amount_atoms + parts[0].fee_atoms, 33_000_000);
    let fee = parts[0].fee_atoms;
    let pending = [1, 2].map(|statement| CoordinatedConsolidationFee {
        statement_id: [statement; 32],
        origin_device: [4; 32],
        fee: ConsolidationFee::InFlight(fee),
    });
    let budget =
        ConsolidationUsage::from_coordinated_journal(header.timestamp, [5; 32], pending).unwrap();
    assert_eq!(budget.reserved_atoms, 0);
    assert!(
        wallet
            .sip_consolidation_plan(
                header.timestamp,
                budget.remaining_fee_budget(ConsolidationFeePolicy::default()),
                budget.in_flight,
                &[],
            )
            .unwrap()
            .is_empty()
    );
    let authority = ConsolidationAuthority {
        network: config.network,
        genesis: id,
        identity: [3; 32],
    };
    let first = ConsolidationSigner::new(&[42; 32], &[4; 32], authority);
    let second = ConsolidationSigner::new(&[42; 32], &[5; 32], authority);
    let snapshot = ReservationSnapshot::new(vec![InputReservation {
        operation: [6; 32],
        kind: ReservationKind::Foreground,
        inputs: vec![commitments[0]],
    }])
    .unwrap();
    let envelope = snapshot.seal_next(&first, 0).unwrap();
    let (readback, _) = ReservationSnapshot::open(&second, 1, &envelope, None).unwrap();
    let remote_inputs = readback.reserved_inputs().copied().collect::<Vec<_>>();
    let original = wallet.sip_spend_quote(false, &[]).unwrap();
    let excluding_remote = wallet.sip_spend_quote(false, &remote_inputs).unwrap();
    assert_eq!(
        excluding_remote.available_atoms,
        original.available_atoms - 20_000_000
    );
    assert!(
        wallet
            .sip_consolidation_plan(header.timestamp, 50_000_000, 0, &remote_inputs)
            .unwrap()
            .is_empty()
    );
    let anchor = wallet.tip_snapshot().selector;
    let mut invalid_part = parts[0].clone();
    invalid_part.amount_atoms -= 1;
    assert!(
        wallet
            .prepare_sip_consolidation(config.network, anchor, header.timestamp, &invalid_part, &[])
            .unwrap_err()
            .contains("full input value")
    );
    invalid_part = parts[0].clone();
    invalid_part.inputs[1] = None;
    assert!(
        wallet
            .prepare_sip_consolidation(config.network, anchor, header.timestamp, &invalid_part, &[])
            .unwrap_err()
            .contains("requires two inputs")
    );
    let mut other_reservations: Vec<_> = (330_000..330_160).map(common::digest).collect();
    other_reservations.push(commitments[4]);
    assert!(
        wallet
            .prepare_sip_consolidation(
                config.network,
                anchor,
                header.timestamp,
                &parts[0],
                &other_reservations,
            )
            .unwrap_err()
            .contains("not available")
    );
    other_reservations.pop();
    let prepared: serde_json::Value = serde_json::from_str(
        &wallet
            .prepare_sip_consolidation(
                config.network,
                anchor,
                header.timestamp,
                &parts[0],
                &other_reservations,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        prepared["inputs"],
        serde_json::json!([hex(&commitments[3]), hex(&commitments[4])])
    );
    assert_eq!(prepared["amount_atoms"], parts[0].amount_atoms.to_string());
    assert_eq!(prepared["input_atoms"], "33000000");
    assert_eq!(prepared["fee_atoms"], parts[0].fee_atoms.to_string());

    let all = wallet.sip_payment_plan(None, false, &[]).unwrap();
    let amount = all.iter().map(|part| u128::from(part.amount_atoms)).sum();
    let fees: u128 = all.iter().map(|part| u128::from(part.fee_atoms)).sum();
    let quote = wallet.sip_batch_quote(None, false, &[]).unwrap();
    assert_eq!(quote.amount_atoms, amount);
    assert_eq!(quote.fee_atoms, fees);
    assert_eq!(quote.part_count, all.len());
    assert_eq!(
        wallet
            .sip_batch_quote(Some(quote.amount_atoms), false, &[])
            .unwrap(),
        quote
    );
    assert!(
        wallet
            .sip_batch_quote(Some(quote.amount_atoms), false, &commitments[..1])
            .is_err()
    );
    let priority = wallet.sip_batch_quote(None, true, &[]).unwrap();
    assert_eq!(priority.part_count, quote.part_count);
    assert_eq!(priority.fee_atoms, 4 * quote.fee_atoms);
    assert_eq!(priority.amount_atoms + priority.fee_atoms, amount + fees);
    let idempotency_id = [77; 32];
    assert!(
        wallet
            .sip_batch_reservation(idempotency_id, &address, amount, fees - 1, false, &[])
            .err()
            .unwrap()
            .contains("fee ceiling")
    );
    assert!(
        wallet
            .sip_batch_reservation(
                idempotency_id,
                &address,
                amount,
                fees,
                false,
                &commitments[..1]
            )
            .is_err()
    );
    let reservation = wallet
        .sip_batch_reservation(idempotency_id, &address, amount, fees, false, &[])
        .unwrap();
    assert_eq!(reservation.parts(), &all);
    let record = reservation.local_record().unwrap();
    let reopened = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let decoded = reopened.open_sip_batch_reservation(&record).unwrap();
    assert_eq!(decoded.id(), idempotency_id);
    assert_eq!(decoded.anchor(), anchor);
    assert_eq!(decoded.recipient(), &address);
    assert_eq!(decoded.amount_atoms(), amount);
    assert_eq!(decoded.fee_ceiling_atoms(), fees);
    assert!(!decoded.priority());
    assert_eq!(decoded.parts(), &all);
    assert_eq!(decoded.quote(), quote);
    assert_eq!(
        decoded.local_record().unwrap().as_slice(),
        record.as_slice()
    );
    let another_account = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 1).unwrap();
    assert!(another_account.open_sip_batch_reservation(&record).is_err());
    let mut trailing = record.to_vec();
    trailing.push(0);
    assert!(reopened.open_sip_batch_reservation(&trailing).is_err());
    assert!(
        reopened
            .open_sip_batch_reservation(&record[..record.len() - 1])
            .is_err()
    );

    let index = reopened.open_sip_batch_index(None).unwrap();
    assert!(index.stage(&reservation, &commitments[..1]).is_err());
    let confirmation = SipBatchConfirmation {
        id: idempotency_id,
        recipient: &address,
        amount_atoms: amount,
        fee_ceiling_atoms: fees,
        priority: false,
    };
    assert!(
        wallet
            .confirm_sip_batch(&index, &confirmation, None)
            .is_err()
    );
    assert!(
        wallet
            .confirm_sip_batch(&index, &confirmation, Some(&commitments[..1]))
            .is_err()
    );
    let replacement = wallet
        .confirm_sip_batch(&index, &confirmation, Some(&[]))
        .unwrap()
        .unwrap();
    assert_eq!(
        replacement.as_slice(),
        index.stage(&reservation, &[]).unwrap().as_slice()
    );
    assert_eq!(index.revision(), 0);
    assert!(index.reserved_inputs().next().is_none());
    let committed = reopened.open_sip_batch_index(Some(&replacement)).unwrap();
    assert_eq!(committed.revision(), 1);
    assert_eq!(committed.reserved_inputs().count(), 5);
    assert_eq!(
        committed.reservation(&idempotency_id).unwrap().parts(),
        &all
    );
    assert!(committed.stage(&reservation, &[]).is_err());
    // Resolving the original authorization after reopening does not require a
    // new quote or a new journal entry, even if another legacy spend is unknown.
    assert!(
        reopened
            .confirm_sip_batch(&committed, &confirmation, None)
            .unwrap()
            .is_none()
    );
    assert!(
        another_account
            .confirm_sip_batch(&committed, &confirmation, None)
            .is_err()
    );
    let changed_amount = SipBatchConfirmation {
        amount_atoms: amount - 1,
        ..confirmation
    };
    let changed_fee = SipBatchConfirmation {
        fee_ceiling_atoms: fees + 1,
        ..confirmation
    };
    let changed_priority = SipBatchConfirmation {
        priority: true,
        ..confirmation
    };
    let foreign_recipient = another_account.wallet().address();
    let changed_recipient = SipBatchConfirmation {
        recipient: &foreign_recipient,
        ..confirmation
    };
    for changed in [
        changed_amount,
        changed_fee,
        changed_priority,
        changed_recipient,
    ] {
        assert!(
            reopened
                .confirm_sip_batch(&committed, &changed, Some(&[]))
                .is_err()
        );
    }
    let different_id = SipBatchConfirmation {
        id: [78; 32],
        ..confirmation
    };
    assert!(
        wallet
            .confirm_sip_batch(&committed, &different_id, Some(&[]))
            .is_err()
    );
    assert!(
        another_account
            .open_sip_batch_index(Some(&replacement))
            .is_err()
    );
    let conflicting = wallet
        .sip_batch_reservation([78; 32], &address, amount, fees, false, &[])
        .unwrap();
    assert!(committed.stage(&conflicting, &[]).is_err());
}

#[test]
fn unattempted_batch_replans_after_a_fork_without_changing_authorized_terms() {
    let (config, genesis, id, template) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let seed = || Zeroizing::new([42; 32]);
    let mut original = Eng2LightState::new(&genesis, id, seed(), 0).unwrap();
    let recipient = original.wallet().address();
    let mut common = template.clone();
    let common_note = fixture_wallet_rewards(&mut common, &recipient, config.network, 10, |i| {
        if i == 0 { 10_000_000 } else { 0 }
    })[0];
    let (header, receipt) =
        qualified_block(&config, &context, common, 1, id, config.genesis_timestamp);
    original
        .append(&header.encode().unwrap(), &receipt)
        .unwrap();
    let mut alternate = original.fork(seed(), 0).unwrap();
    let mut costly = original.fork(seed(), 0).unwrap();
    let make_branch = |wallet: &mut Eng2LightState, nonce, amounts: [u64; 5]| {
        let mut block = template.clone();
        let notes = fixture_wallet_rewards(&mut block, &recipient, config.network, nonce, |i| {
            amounts[i]
        });
        let (next, receipt) =
            qualified_block(&config, &context, block, 2, wallet.tip(), header.timestamp);
        wallet.append(&next.encode().unwrap(), &receipt).unwrap();
        notes
    };
    let old = make_branch(&mut original, 20, [200_000_000, 0, 0, 0, 0])[0];
    let alternate_notes = make_branch(
        &mut alternate,
        30,
        [80_000_000, 75_000_000, 60_000_000, 0, 0],
    );
    make_branch(
        &mut costly,
        40,
        [40_000_000, 40_000_000, 40_000_000, 40_000_000, 0],
    );
    let fee = u128::from(original.sip_spend_quote(false, &[]).unwrap().fee_atoms);
    let batch = [11; 32];
    let other = [12; 32];
    let confirm = |id, amount_atoms, index| {
        original
            .confirm_sip_batch(
                index,
                &SipBatchConfirmation {
                    id,
                    recipient: &recipient,
                    amount_atoms,
                    fee_ceiling_atoms: fee,
                    priority: false,
                },
                Some(&[]),
            )
            .unwrap()
            .unwrap()
    };
    let empty = original.open_sip_batch_index(None).unwrap();
    let journal = confirm(other, 9_000_000, &empty);
    let index = original.open_sip_batch_index(Some(&journal)).unwrap();
    let journal = confirm(batch, 99_000_000, &index);
    let index = original.open_sip_batch_index(Some(&journal)).unwrap();
    assert_eq!(
        index.reservation(&batch).unwrap().parts()[0].inputs,
        [Some(old), None]
    );
    assert_eq!(
        index.reservation(&other).unwrap().parts()[0].inputs,
        [Some(common_note), None]
    );
    assert!(
        original
            .replan_unattempted_sip_batch(&index, batch, Some(&[]))
            .unwrap()
            .is_none()
    );

    let blocked = [alternate_notes[0]];
    assert!(
        alternate
            .replan_unattempted_sip_batch(&index, batch, None)
            .is_err()
    );
    assert!(
        costly
            .replan_unattempted_sip_batch(&index, batch, Some(&[]))
            .is_err()
    );
    let updated = alternate
        .replan_unattempted_sip_batch(&index, batch, Some(&blocked))
        .unwrap()
        .unwrap();
    let reopened = alternate.open_sip_batch_index(Some(&updated)).unwrap();
    assert_eq!(reopened.revision(), index.revision() + 1);
    let replacement = reopened.reservation(&batch).unwrap();
    assert_eq!(replacement.anchor(), alternate.tip_snapshot().selector);
    assert!(replacement.recipient() == &recipient);
    assert_eq!(replacement.amount_atoms(), 99_000_000);
    assert_eq!(replacement.fee_ceiling_atoms(), fee);
    assert_eq!(
        replacement.parts()[0].inputs,
        [Some(alternate_notes[1]), Some(alternate_notes[2])]
    );
    assert_eq!(
        reopened.reservation(&other).unwrap().parts()[0].inputs,
        [Some(common_note), None]
    );

    let (_, scope, revision, rows): ([u8; 8], Hash, u64, Vec<&[u8]>) =
        postcard::from_bytes(&journal).unwrap();
    let anchor = original.tip_snapshot().selector;
    // Model a signed original that was durably staged before the fork.
    let attempts = [(
        batch,
        0u32,
        [17u8; 32],
        123u64,
        anchor.height,
        anchor.block_id,
        [19u8; 32],
    )];
    let journal =
        postcard::to_allocvec(&(*b"SW2SIX03", scope, revision + 1, rows, attempts.as_slice()))
            .unwrap();
    let attempted = alternate.open_sip_batch_index(Some(&journal)).unwrap();
    assert!(
        alternate
            .replan_unattempted_sip_batch(&attempted, batch, Some(&[]))
            .is_err()
    );
}

#[test]
fn partial_batch_replans_only_unsigned_parts_after_a_fork() {
    exercise_partial_batch_replan(false);
}

#[test]
#[ignore = "proves both the original and replanned part on synthetic branches"]
fn partial_batch_replan_preserves_the_real_original_packet() {
    exercise_partial_batch_replan(true);
}

fn exercise_partial_batch_replan(prove_packets: bool) {
    let (config, genesis, id, template) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let seed = || Zeroizing::new([42; 32]);
    let mut original = Eng2LightState::new(&genesis, id, seed(), 0).unwrap();
    let sender = original.wallet().address();
    let recipient = Eng2LightState::new(&genesis, id, Zeroizing::new([43; 32]), 0)
        .unwrap()
        .wallet()
        .address();
    let mut common = template.clone();
    let common_notes = fixture_wallet_rewards(&mut common, &sender, config.network, 10, |i| {
        if i < 2 { 100_000_000 } else { 0 }
    });
    let (header, receipt) =
        qualified_block(&config, &context, common, 1, id, config.genesis_timestamp);
    original
        .append(&header.encode().unwrap(), &receipt)
        .unwrap();
    let mut alternate = original.fork(seed(), 0).unwrap();
    let mut costly = original.fork(seed(), 0).unwrap();
    let make_branch = |wallet: &mut Eng2LightState, nonce, amounts: [u64; 5]| {
        let mut block = template.clone();
        let notes =
            fixture_wallet_rewards(&mut block, &sender, config.network, nonce, |i| amounts[i]);
        let (next, receipt) =
            qualified_block(&config, &context, block, 2, wallet.tip(), header.timestamp);
        wallet.append(&next.encode().unwrap(), &receipt).unwrap();
        notes
    };
    let old_notes = make_branch(&mut original, 20, [65_000_000, 60_000_000, 0, 0, 0]);
    let new_notes = make_branch(&mut alternate, 30, [50_000_000, 48_000_000, 0, 0, 0]);
    make_branch(&mut costly, 40, [30_000_000; 5]);
    let fee = u128::from(original.sip_spend_quote(false, &[]).unwrap().fee_atoms);
    let batch = [18; 32];
    let amount = 280_000_000;
    let empty = original.open_sip_batch_index(None).unwrap();
    let journal = original
        .confirm_sip_batch(
            &empty,
            &SipBatchConfirmation {
                id: batch,
                recipient: &recipient,
                amount_atoms: amount,
                fee_ceiling_atoms: 2 * fee,
                priority: false,
            },
            Some(&[]),
        )
        .unwrap()
        .unwrap();
    let (journal, statement, reference, original_packet) = if prove_packets {
        let index = original.open_sip_batch_index(Some(&journal)).unwrap();
        let packet = original
            .prove_sip_batch_part(&index, batch, 0, &[])
            .unwrap();
        let staged = index.stage_detached_attempt(packet, 123).unwrap();
        let reopened = original.open_sip_batch_index(Some(&staged.index)).unwrap();
        let statement = reopened.attempt(&batch, 0).unwrap().statement_id();
        (
            staged.index,
            statement,
            staged.packet_hash,
            Some(staged.packet),
        )
    } else {
        let (_, scope, revision, rows): ([u8; 8], Hash, u64, Vec<&[u8]>) =
            postcard::from_bytes(&journal).unwrap();
        let anchor = original.tip_snapshot().selector;
        let statement = [21; 32];
        let reference = [22; 32];
        let attempts = [(
            batch,
            0u32,
            statement,
            123u64,
            anchor.height,
            anchor.block_id,
            reference,
        )];
        let journal =
            postcard::to_allocvec(&(*b"SW2SIX03", scope, revision + 1, rows, attempts.as_slice()))
                .unwrap();
        (Zeroizing::new(journal), statement, reference, None)
    };
    let before = original.open_sip_batch_index(Some(&journal)).unwrap();
    let prior = before.reservation(&batch).unwrap();
    assert_eq!(prior.recipient(), &recipient);
    assert!(
        original
            .confirm_sip_batch(
                &before,
                &SipBatchConfirmation {
                    id: batch,
                    recipient: &sender,
                    amount_atoms: amount,
                    fee_ceiling_atoms: 2 * fee,
                    priority: false,
                },
                Some(&[]),
            )
            .is_err()
    );
    assert_eq!(prior.parts().len(), 2);
    assert!(
        prior.parts()[0]
            .inputs
            .iter()
            .flatten()
            .all(|input| common_notes[..2].contains(input))
    );
    assert!(
        prior.parts()[1]
            .inputs
            .iter()
            .flatten()
            .all(|input| old_notes[..2].contains(input))
    );
    assert!(
        original
            .replan_sip_batch(&before, batch, Some(&[]))
            .unwrap()
            .is_none()
    );
    assert!(alternate.replan_sip_batch(&before, batch, None).is_err());
    assert!(
        alternate
            .replan_sip_batch(&before, batch, Some(&new_notes[..1]))
            .is_err()
    );
    let error = costly
        .replan_sip_batch(&before, batch, Some(&[]))
        .unwrap_err();
    assert!(error.contains("confirmed fee ceiling"), "{error}");
    let updated = alternate
        .replan_sip_batch(&before, batch, Some(&[]))
        .unwrap()
        .unwrap();
    let after = alternate.open_sip_batch_index(Some(&updated)).unwrap();
    let replacement = after.reservation(&batch).unwrap();

    use siworld_native_wallet_engine::{
        consolidation_auth::{
            ConsolidationAuthority, ConsolidationSigner, consolidation_reservation_digest,
        },
        consolidation_reservations::{
            ForegroundReservationDraft, InputReservation, ReservationKind, ReservationSnapshot,
            ReservationVersion,
        },
    };
    let authority = ConsolidationAuthority {
        network: config.network,
        genesis: id,
        identity: [4; 32],
    };
    let device = ConsolidationSigner::new(&[42; 32], &[5; 32], authority);
    let other = ConsolidationSigner::new(&[42; 32], &[6; 32], authority);
    let version = |revision, envelope: &[u8]| ReservationVersion {
        revision,
        digest: consolidation_reservation_digest(envelope),
    };
    let reserved_inputs = |reservation: &siworld_native_wallet_engine::SipBatchReservation| {
        reservation
            .parts()
            .iter()
            .flat_map(|part| part.inputs.iter().flatten())
            .copied()
            .collect::<Vec<_>>()
    };
    let entry = InputReservation {
        operation: batch,
        kind: ReservationKind::Foreground,
        inputs: reserved_inputs(prior),
    };
    let other_payment = InputReservation {
        operation: [19; 32],
        kind: ReservationKind::Foreground,
        inputs: vec![old_notes[4]],
    };
    let prior_snapshot =
        ReservationSnapshot::new(vec![entry.clone(), other_payment.clone()]).unwrap();
    let envelope = prior_snapshot.seal_next(&other, 2).unwrap();
    let (current, _) =
        ReservationSnapshot::open_coordinated(&device, version(3, &envelope), &envelope, &[], None)
            .unwrap();
    let mut wrong_entry = entry.clone();
    wrong_entry.inputs.pop();
    let wrong_snapshot = ReservationSnapshot::new(vec![wrong_entry]).unwrap();
    let wrong_envelope = wrong_snapshot.seal_next(&other, 2).unwrap();
    let (wrong, _) = ReservationSnapshot::open_coordinated(
        &device,
        version(3, &wrong_envelope),
        &wrong_envelope,
        &[],
        None,
    )
    .unwrap();
    assert!(
        alternate
            .replan_coordinated_sip_batch(&before, batch, &device, &wrong, &[], Some(&[]))
            .is_err()
    );
    assert!(
        alternate
            .replan_coordinated_sip_batch(&before, batch, &other, &current, &[], Some(&[]))
            .is_err()
    );
    assert!(
        alternate
            .replan_coordinated_sip_batch(
                &before,
                batch,
                &device,
                &current,
                &[],
                Some(&entry.inputs[..1])
            )
            .is_err()
    );
    assert!(
        alternate
            .replan_coordinated_sip_batch(
                &before,
                batch,
                &device,
                &current,
                &[],
                Some(&new_notes[..1])
            )
            .is_err()
    );
    assert!(
        original
            .replan_coordinated_sip_batch(&before, batch, &device, &current, &[], Some(&[]))
            .unwrap()
            .is_none()
    );
    let staged = alternate
        .replan_coordinated_sip_batch(&before, batch, &device, &current, &[], Some(&[]))
        .unwrap()
        .unwrap();
    assert_eq!(staged.index.as_slice(), updated.as_slice());
    assert!(
        staged
            .reservation
            .verify_committed(&device, &current)
            .is_err()
    );
    let reopened = ForegroundReservationDraft::open(
        &device,
        &staged.reservation.encode().unwrap(),
        batch,
        &reserved_inputs(replacement),
    )
    .unwrap();
    assert_eq!(
        reopened.encode().unwrap(),
        staged.reservation.encode().unwrap()
    );
    let (committed, _) = ReservationSnapshot::open_coordinated(
        &device,
        version(4, reopened.envelope()),
        reopened.envelope(),
        &[],
        None,
    )
    .unwrap();
    reopened.verify_committed(&device, &committed).unwrap();
    assert!(committed.entries().contains(&other_payment));
    assert_eq!(after.revision(), before.revision() + 1);
    assert_eq!(replacement.anchor(), prior.anchor());
    assert_eq!(replacement.amount_atoms(), amount);
    assert_eq!(replacement.fee_ceiling_atoms(), 2 * fee);
    assert!(replacement.recipient() == &recipient);
    assert_eq!(replacement.parts()[0], prior.parts()[0]);
    assert_eq!(
        replacement.parts()[1].amount_atoms,
        prior.parts()[1].amount_atoms
    );
    assert!(
        replacement.parts()[1]
            .inputs
            .iter()
            .flatten()
            .all(|input| new_notes[..2].contains(input))
    );
    assert_eq!(after.attempt(&batch, 0).unwrap().statement_id(), statement);
    assert_eq!(
        after.attempt(&batch, 0).unwrap().packet_reference(),
        Some(reference)
    );
    assert_eq!(
        alternate
            .next_sip_batch_submission(&after, 4, &[], |_| false)
            .unwrap(),
        Some((batch, 1))
    );
    assert!(
        alternate
            .replan_sip_batch(&after, batch, Some(&[]))
            .unwrap()
            .is_none()
    );
    if let Some(packet) = original_packet {
        alternate
            .check_sip_batch_detached_packet(&after, batch, 0, &packet)
            .unwrap();
        let remainder = alternate
            .prove_sip_batch_part(&after, batch, 1, &[])
            .unwrap();
        let staged = after.stage_detached_attempt(remainder, 124).unwrap();
        let reopened = alternate.open_sip_batch_index(Some(&staged.index)).unwrap();
        assert_ne!(
            reopened.attempt(&batch, 1).unwrap().statement_id(),
            statement
        );
        assert_ne!(staged.packet_hash, reference);
        assert_eq!(
            reopened.reservation(&batch).unwrap().recipient(),
            &recipient
        );
        alternate
            .check_sip_batch_detached_packet(&reopened, batch, 1, &staged.packet)
            .unwrap();
        alternate
            .check_sip_batch_detached_packet(&reopened, batch, 0, &packet)
            .unwrap();
        let retry = reopened.stage_retry(batch, 0, 125).unwrap();
        let recovered = alternate.open_sip_batch_index(Some(&retry)).unwrap();
        let attempt = recovered.attempt(&batch, 0).unwrap();
        assert_eq!(attempt.statement_id(), statement);
        assert_eq!(attempt.packet_reference(), Some(reference));
        assert_eq!(
            recovered.reservation(&batch).unwrap().recipient(),
            &recipient
        );
        alternate
            .check_sip_batch_detached_packet(&recovered, batch, 0, &packet)
            .unwrap();
        assert!(
            alternate
                .check_sip_batch_detached_packet(&recovered, batch, 0, &staged.packet)
                .is_err()
        );
    }
}

#[test]
fn sip_batch_wave_schedules_fifty_verified_notes_in_seven_waves() {
    use std::collections::BTreeSet;

    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let recipient = wallet.wallet().address();
    let mut parent = id;
    let mut parent_time = config.genesis_timestamp;
    let mut rival = None;
    for height in 1..=10 {
        let mut next = block.clone();
        fixture_wallet_rewards(
            &mut next,
            &recipient,
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        if height == 10 {
            let mut alternate = wallet.fork(Zeroizing::new([42; 32]), 0).unwrap();
            let (header, receipt) = qualified_block_with_commitment(
                &config,
                &context,
                next.clone(),
                height,
                parent,
                parent_time,
                [13; 32],
            );
            alternate
                .append(&header.encode().unwrap(), &receipt)
                .unwrap();
            rival = Some(alternate);
        }
        let (header, receipt) =
            qualified_block(&config, &context, next, height, parent, parent_time);
        wallet.append(&header.encode().unwrap(), &receipt).unwrap();
        parent = header.id().unwrap();
        parent_time = header.timestamp;
    }
    let parts = wallet.sip_payment_plan(None, false, &[]).unwrap();
    assert_eq!(parts.len(), 25);
    let amount: u128 = parts.iter().map(|part| u128::from(part.amount_atoms)).sum();
    let fee = parts.iter().map(|part| u128::from(part.fee_atoms)).sum();
    assert_eq!(amount + fee, 50 * 20_000_000);
    let batch = [17; 32];
    let reservation = wallet
        .sip_batch_reservation(batch, &recipient, amount, fee, false, &[])
        .unwrap();
    let initial = wallet
        .open_sip_batch_index(None)
        .unwrap()
        .stage(&reservation, &[])
        .unwrap();
    let index = wallet.open_sip_batch_index(Some(&initial)).unwrap();
    assert_eq!(index.reserved_inputs().count(), 50);
    assert_eq!(
        wallet
            .next_sip_batch_submission(&index, 0, &[], |_| false)
            .unwrap(),
        None
    );
    let conflict = [parts[0].inputs[0].unwrap()];
    assert_eq!(
        wallet
            .next_sip_batch_submission(&index, 16, &conflict, |_| false)
            .unwrap(),
        Some((batch, 1))
    );
    let (_, scope, revision, rows): ([u8; 8], Hash, u64, Vec<&[u8]>) =
        postcard::from_bytes(&initial).unwrap();
    let anchor = wallet.tip_snapshot().selector;

    // Model persisted attempts and receipt decisions at the journal boundary.
    // Real packet proving and chain receipt authentication are separate tests.
    let mut references = Vec::new();
    let mut included = BTreeSet::new();
    let reopen = |references: &Vec<_>| {
        let journal = postcard::to_allocvec(&(
            *b"SW2SIX03",
            scope,
            revision + references.len() as u64,
            &rows,
            references,
        ))
        .unwrap();
        wallet.open_sip_batch_index(Some(&journal)).unwrap()
    };
    let rival = rival.unwrap();
    let mut marker = id.to_vec();
    marker.extend(rival.height().to_le_bytes());
    marker.extend(rival.tip());
    let floor = rival.restore_local_checkpoint(&marker).unwrap();
    let mut waves = Vec::new();
    for wave in 0..7 {
        let mut submitted = Vec::new();
        while let Some((id, part)) = wallet
            .next_sip_batch_submission(&reopen(&references), 16, &[], |statement| {
                included.contains(&statement)
            })
            .unwrap()
        {
            assert_eq!(id, batch);
            assert_eq!(part as usize, references.len());
            let statement = [1 + part as u8; 32];
            let packet_hash = [101 + part as u8; 32];
            references.push((
                id,
                part,
                statement,
                123u64,
                anchor.height,
                anchor.block_id,
                packet_hash,
            ));
            submitted.push(statement);
            if wave == 0 && submitted.len() == 2 {
                assert_eq!(
                    wallet
                        .next_sip_batch_submission(&reopen(&references), 2, &[], |_| false)
                        .unwrap(),
                    None
                );
            }
        }
        waves.push(submitted.len());
        included.extend(submitted);
        if wave == 0 {
            // When a fork removes the earlier inclusions, all four attempts
            // occupy slots again. No already-attempted part is selected anew.
            assert_eq!(
                wallet
                    .next_sip_batch_submission(&reopen(&references), 16, &[], |_| false)
                    .unwrap(),
                None
            );
            let index = reopen(&references);
            let first_statement = references[0].2;
            let journal = rival
                .stage_sip_batch_final_absences(&index, floor, |id| id == first_statement)
                .unwrap()
                .unwrap();
            let updated = rival.open_sip_batch_index(Some(&journal)).unwrap();
            let settled = rival
                .current_sip_batch_final_absences(&updated, floor, |id| id == first_statement)
                .unwrap();
            assert_eq!(settled, BTreeSet::from([first_statement]));
            assert_eq!(updated.in_flight_attempts(|id| settled.contains(&id)), 3);
            assert_eq!(updated.reserved_inputs().count(), 50);
            assert_eq!(
                rival
                    .next_sip_batch_submission(&updated, 16, &[], |id| settled.contains(&id))
                    .unwrap(),
                Some((batch, 4))
            );
        }
    }
    assert_eq!(waves, [4, 4, 4, 4, 4, 4, 1]);
    assert_eq!(included.len(), 25);
    assert_eq!(reopen(&references).reserved_inputs().count(), 50);
}

#[test]
#[ignore = "proves every combining transaction and the payment"]
fn a_payment_larger_than_two_notes_arrives_as_one_exact_payment() {
    use siworld_native_wallet_engine::{SipPaymentRequest, SipRequestState, is_sip_combine};
    use std::collections::BTreeMap;

    let (_, template) = common::fixture_slots(16);
    let config = Config::development(template.network, 4).unwrap();
    let (genesis, id) = genesis_with_slots(&config, SlotRule::PublicGenesis);
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut sender = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let mut receiver = Eng2LightState::new(&genesis, id, Zeroizing::new([43; 32]), 0).unwrap();
    let sink = Eng2LightState::new(&genesis, id, Zeroizing::new([44; 32]), 0).unwrap();
    let mut parent_time = config.genesis_timestamp;
    let mut included = BTreeMap::new();
    for height in 1..=2 {
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sender.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        for wallet in [&mut sender, &mut receiver] {
            wallet.append(&header.encode().unwrap(), &receipt).unwrap();
        }
        parent_time = header.timestamp;
    }
    let funding = 200_000_000u128;
    let request = SipPaymentRequest {
        amount_atoms: 130_000_000,
        priority: false,
    };
    let mut index = sender.open_sip_batch_index(None).unwrap();
    let quote = sender
        .sip_combine_quote(&index, &[], &[], Some(request.amount_atoms), false)
        .unwrap();
    assert_eq!((quote.amount_atoms, quote.transactions), (130_000_000, 5));
    let fee = quote.fee_atoms / 6;
    // A second payment cannot count on the same notes.
    let left = sender
        .sip_combine_quote(&index, &[], &[request], None, false)
        .unwrap();
    assert_eq!(left.amount_atoms, 60_000_000 - 2 * fee);
    let everything = sender
        .sip_combine_quote(&index, &[], &[], None, false)
        .unwrap();
    assert_eq!(everything.amount_atoms + 9 * fee, funding);
    assert_eq!(everything.transactions, 8);

    let payment = [19; 32];
    let mut waiting = vec![request];
    let mut random = 0u8;
    let mut merged = 0;
    let mut blocks = 0;
    loop {
        if let Some(released) = sender
            .release_sip_combines(&index, None, |id| included.get(&id).copied(), |_| false)
            .unwrap()
        {
            panic!("nothing is settled yet: {}", released.packets.len());
        }
        loop {
            let plan = sender
                .sip_combine_plan(&index, &[], &waiting, None, |id| included.contains_key(&id))
                .unwrap();
            let record = match plan.requests.first() {
                Some(SipRequestState::Ready { excluded }) => {
                    waiting.clear();
                    let terms = SipBatchConfirmation {
                        id: payment,
                        recipient: &receiver.wallet().address(),
                        amount_atoms: request.amount_atoms,
                        fee_ceiling_atoms: fee,
                        priority: false,
                    };
                    sender
                        .confirm_sip_batch(&index, &terms, Some(excluded))
                        .unwrap()
                        .unwrap()
                }
                state => {
                    if let Some(state) = state {
                        assert_eq!(
                            state,
                            &SipRequestState::Combining {
                                transactions: 5 - merged,
                            }
                        );
                    }
                    let Some(part) = plan.parts.into_iter().next() else {
                        break;
                    };
                    random += 1;
                    sender
                        .stage_sip_combine(&index, [random; 24], part, &[])
                        .unwrap()
                }
            };
            index = sender.open_sip_batch_index(Some(&record)).unwrap();
        }
        let height = sender.height() + 1;
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sink.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        let mut submitted = Vec::new();
        while let Some((batch, part)) = sender
            .next_sip_batch_submission(&index, 16, &[], |id| included.contains_key(&id))
            .unwrap()
        {
            merged += usize::from(is_sip_combine(&batch));
            let proved = sender
                .prove_sip_batch_part(&index, batch, part, &[])
                .unwrap();
            let detached = index
                .stage_detached_attempt(proved, 100 + submitted.len() as u64)
                .unwrap();
            index = sender.open_sip_batch_index(Some(&detached.index)).unwrap();
            let split = detached.packet.len() - SIDECAR_BYTES;
            block.transactions[submitted.len()] =
                Transaction::decode_envelope(&detached.packet[..split], &config.network).unwrap();
            submitted.push(index.attempt(&batch, part).unwrap().statement_id());
        }
        assert!((1..=4).contains(&submitted.len()));
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        for wallet in [&mut sender, &mut receiver] {
            wallet.append(&header.encode().unwrap(), &receipt).unwrap();
        }
        for id in submitted {
            let block = sender
                .authenticated_payment_receipt(height, &receipt, id)
                .unwrap();
            included.insert(id, block);
        }
        parent_time = header.timestamp;
        blocks += 1;
        if waiting.is_empty() && included.len() == merged + 1 {
            break;
        }
    }
    assert_eq!((merged, blocks), (5, 3));
    let history: serde_json::Value = receiver.history_json().parse().unwrap();
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!(history[0]["amount_atoms"], "130000000");
    assert_eq!(
        sender.sip_spend_quote(false, &[]).unwrap().available_atoms,
        funding - quote.amount_atoms - quote.fee_atoms
    );

    // The notes that stay behind are combined without a payment.
    let reserved = index.reserved_inputs().copied().collect::<Vec<_>>();
    let notes = sender.sip_payment_plan(None, false, &reserved).unwrap();
    assert!(
        notes
            .iter()
            .flat_map(|part| part.inputs.iter().flatten())
            .count()
            > 2
    );
    assert!(
        sender
            .sip_combine_plan(&index, &[], &[], None, |_| false)
            .unwrap()
            .parts
            .is_empty()
    );
    // Notes from the first two blocks count as settled at height 8.
    for height in sender.height() + 1..=8 {
        let plan = sender
            .sip_combine_plan(&index, &[], &[], Some(u64::MAX / 2), |id| {
                included.contains_key(&id)
            })
            .unwrap();
        assert_eq!(plan.parts.len(), 0);
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sink.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        sender.append(&header.encode().unwrap(), &receipt).unwrap();
        parent_time = header.timestamp;
    }
    let plan = sender
        .sip_combine_plan(&index, &[], &[], Some(u64::MAX / 2), |id| {
            included.contains_key(&id)
        })
        .unwrap();
    assert_eq!(plan.parts.len(), 1);
    let record = sender
        .stage_sip_combine(&index, [77; 24], plan.parts[0].clone(), &[])
        .unwrap();
    let pending = sender.open_sip_batch_index(Some(&record)).unwrap();
    assert_eq!(sender.sip_combining(&pending).0, 1);
    let plan = sender
        .sip_combine_plan(&pending, &[], &[], Some(u64::MAX / 2), |id| {
            included.contains_key(&id)
        })
        .unwrap();
    assert_eq!(plan.parts.len(), 0);

    // Settled self payments leave the journal. The payment itself stays.
    let mut floor = [0; 72];
    floor[..32].copy_from_slice(&id);
    floor[32..40].copy_from_slice(&sender.height().to_le_bytes());
    floor[40..].copy_from_slice(&sender.tip());
    let floor = sender.restore_local_checkpoint(&floor).unwrap();
    let released = sender
        .release_sip_combines(
            &pending,
            Some(floor),
            |id| included.get(&id).copied(),
            |_| false,
        )
        .unwrap()
        .unwrap();
    assert_eq!(released.packets.len(), 5);
    let left = sender.open_sip_batch_index(Some(&released.index)).unwrap();
    assert_eq!(left.revision(), pending.revision() + 1);
    assert_eq!(left.reservations().count(), 2);
    assert!(left.attempt(&payment, 0).is_some());
    assert_eq!(left.attempts().count(), 1);
}

#[test]
#[ignore = "proves and separately verifies all 25 parts of a synthetic payment"]
fn sip_batch_send_all_independent_wallets_reconcile_seven_proven_waves() {
    use std::{collections::BTreeSet, time::Instant};

    let (_, template) = common::fixture_slots(16);
    let config = Config::development(template.network, 4).unwrap();
    let (genesis, id) = genesis_with_slots(&config, SlotRule::PublicGenesis);
    let context = Context::from_genesis(&genesis, id).unwrap();
    let open_sender = || Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let mut sender = open_sender();
    let mut receiver = Eng2LightState::new(&genesis, id, Zeroizing::new([43; 32]), 0).unwrap();
    let sink = Eng2LightState::new(&genesis, id, Zeroizing::new([44; 32]), 0).unwrap();
    let mut history = Vec::new();
    let mut parent_time = config.genesis_timestamp;
    for height in 1..=10 {
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sender.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        let header_bytes = header.encode().unwrap();
        sender.append(&header_bytes, &receipt).unwrap();
        receiver.append(&header_bytes, &receipt).unwrap();
        history.push((header_bytes, receipt));
        parent_time = header.timestamp;
    }

    let funding = sender.sip_spend_quote(false, &[]).unwrap().available_atoms;
    assert_eq!(funding, 50 * 20_000_000);
    assert_eq!(
        receiver
            .sip_spend_quote(false, &[])
            .unwrap()
            .available_atoms,
        0
    );
    let quote = sender.sip_batch_quote(None, false, &[]).unwrap();
    assert_eq!(quote.part_count, 25);
    assert_eq!(quote.amount_atoms + quote.fee_atoms, funding);
    let batch_id = [19; 32];
    let confirmation = SipBatchConfirmation {
        id: batch_id,
        recipient: &receiver.wallet().address(),
        amount_atoms: quote.amount_atoms,
        fee_ceiling_atoms: quote.fee_atoms,
        priority: false,
    };
    let empty = sender.open_sip_batch_index(None).unwrap();
    let mut journal = sender
        .confirm_sip_batch(&empty, &confirmation, Some(&[]))
        .unwrap()
        .unwrap();
    let mut index = sender.open_sip_batch_index(Some(&journal)).unwrap();
    assert_eq!(index.reserved_inputs().collect::<BTreeSet<_>>().len(), 50);

    let start = Instant::now();
    let mut included = BTreeSet::new();
    let mut total_fees = 0u128;
    let mut total_received = 0u128;
    for (wave, expected) in [4, 4, 4, 4, 4, 4, 1].into_iter().enumerate() {
        let started = Instant::now();
        let height = sender.height() + 1;
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sink.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 20_000_000,
        );
        let mut submitted = Vec::new();
        while let Some((id, part)) = sender
            .next_sip_batch_submission(&index, 16, &[], |statement| included.contains(&statement))
            .unwrap()
        {
            assert_eq!(id, batch_id);
            assert_eq!(part as usize, included.len() + submitted.len());
            assert!(submitted.len() < expected);
            let proved = sender.prove_sip_batch_part(&index, id, part, &[]).unwrap();
            let detached = index
                .stage_detached_attempt(proved, 100 + u64::from(part))
                .unwrap();
            journal = detached.index;
            index = sender.open_sip_batch_index(Some(&journal)).unwrap();
            sender
                .check_sip_batch_detached_packet(&index, id, part, &detached.packet)
                .unwrap();
            let attempt = index.attempt(&id, part).unwrap();
            let checked: serde_json::Value = serde_json::from_str(
                &receiver
                    .check_payment_packet_for_genesis(config.network, &detached.packet)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(checked["proof_verified"], true);
            assert_eq!(checked["statement_id"], hex(&attempt.statement_id()));
            let split = detached.packet.len() - SIDECAR_BYTES;
            let transaction =
                Transaction::decode_envelope(&detached.packet[..split], &config.network).unwrap();
            let sidecar = Sidecar::decode(&detached.packet[split..]).unwrap();
            let plan = &index.reservation(&id).unwrap().parts()[part as usize];
            assert_eq!(sidecar.fee, plan.fee_atoms);
            assert_eq!(transaction.record.snapshot, sender.tip_snapshot().selector);
            total_fees += u128::from(sidecar.fee);
            total_received += u128::from(plan.amount_atoms);
            block.transactions[submitted.len()] = transaction;
            submitted.push(attempt.statement_id());
        }
        assert_eq!(submitted.len(), expected);
        assert_eq!(
            index.in_flight_attempts(|id| included.contains(&id)),
            expected
        );
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        let header_bytes = header.encode().unwrap();
        sender.append(&header_bytes, &receipt).unwrap();
        receiver.append(&header_bytes, &receipt).unwrap();
        for statement in submitted {
            let observed = receiver
                .authenticated_payment_receipt(height, &receipt, statement)
                .unwrap();
            assert_eq!(observed.block_id, sender.tip());
            assert!(included.insert(statement));
        }
        assert_eq!(
            receiver
                .sip_spend_quote(false, &[])
                .unwrap()
                .available_atoms,
            total_received
        );
        assert_eq!(
            sender.sip_spend_quote(false, &[]).unwrap().available_atoms,
            funding - total_received - total_fees
        );
        assert_eq!(sender.tip(), receiver.tip());
        assert_eq!(index.in_flight_attempts(|id| included.contains(&id)), 0);
        eprintln!(
            "wave {}: {} receipts in {:.2}s",
            wave + 1,
            expected,
            started.elapsed().as_secs_f64()
        );
        parent_time = header.timestamp;
        history.push((header_bytes, receipt));
        if wave == 2 {
            let mut reopened = open_sender();
            for (header, receipt) in &history {
                reopened.append(header, receipt).unwrap();
            }
            assert_eq!(reopened.tip(), sender.tip());
            index = reopened.open_sip_batch_index(Some(&journal)).unwrap();
            assert!(
                reopened
                    .confirm_sip_batch(&index, &confirmation, Some(&[]))
                    .unwrap()
                    .is_none()
            );
            sender = reopened;
        }
    }
    assert_eq!(included.len(), 25);
    assert_eq!(index.revision(), 26);
    assert_eq!(total_fees, quote.fee_atoms);
    assert_eq!(total_received, quote.amount_atoms);
    assert_eq!(total_received + total_fees, funding);
    assert_eq!(
        receiver
            .history_json()
            .parse::<serde_json::Value>()
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        25
    );
    assert!(
        sender
            .next_sip_batch_submission(&index, 16, &[], |id| included.contains(&id))
            .unwrap()
            .is_none()
    );
    eprintln!(
        "25 parts: received {total_received} atoms, fees {total_fees} atoms, elapsed {:.2}s",
        start.elapsed().as_secs_f64(),
    );
}

#[test]
#[ignore = "rehearses twenty distinct withdrawals with real proofs and synthetic receipts"]
fn sip_twenty_distinct_withdrawals_rehearse_gateway_capacity() {
    use std::{
        collections::BTreeSet,
        time::{Duration, Instant},
    };

    let (config, genesis, genesis_id, template) = fixture();
    let context = Context::from_genesis(&genesis, genesis_id).unwrap();
    let mut sender =
        Eng2LightState::new(&genesis, genesis_id, Zeroizing::new([42; 32]), 0).unwrap();
    let mut payee = Eng2LightState::new(&genesis, genesis_id, Zeroizing::new([43; 32]), 0).unwrap();
    let sink = Eng2LightState::new(&genesis, genesis_id, Zeroizing::new([44; 32]), 0).unwrap();
    let mut parent_time = config.genesis_timestamp;
    for height in 1..=4 {
        let mut funding = template.clone();
        fixture_wallet_rewards(
            &mut funding,
            &sender.wallet().address(),
            config.network,
            height as u32 * 10,
            |_| 2_500_000_000,
        );
        let (header, receipt) = qualified_block(
            &config,
            &context,
            funding,
            height,
            sender.tip(),
            parent_time,
        );
        let bytes = header.encode().unwrap();
        sender.append(&bytes, &receipt).unwrap();
        payee.append(&bytes, &receipt).unwrap();
        parent_time = header.timestamp;
    }

    let destination = payee.wallet().address();
    let fee = sender.sip_spend_quote(false, &[]).unwrap().fee_atoms;
    let mut expected = Vec::new();
    let mut index = sender.open_sip_batch_index(None).unwrap();
    for id in 1..=20u8 {
        let amount_atoms = u128::from(id) * 100_000_000;
        let terms = SipBatchConfirmation {
            id: [id; 32],
            recipient: &destination,
            amount_atoms,
            fee_ceiling_atoms: u128::from(fee),
            priority: false,
        };
        let confirmed = sender
            .confirm_sip_batch(&index, &terms, Some(&[]))
            .unwrap()
            .unwrap();
        index = sender.open_sip_batch_index(Some(&confirmed)).unwrap();
        assert_eq!(index.reservation(&terms.id).unwrap().parts().len(), 1);
        expected.push(amount_atoms);
    }
    assert_eq!(index.reserved_inputs().collect::<BTreeSet<_>>().len(), 20);

    let started = Instant::now();
    let mut admitted = BTreeSet::new();
    let mut included = BTreeSet::new();
    for wave in 0..5u64 {
        let height = sender.height() + 1;
        let mut block = template.clone();
        fixture_wallet_rewards(
            &mut block,
            &sink.wallet().address(),
            config.network,
            100 + height as u32 * 10,
            |_| 10_000_000,
        );
        let mut statements = Vec::new();
        for item in 0..4 {
            assert!(started.elapsed() < Duration::from_secs(3600));
            let (payment_id, part) = sender
                .next_sip_batch_submission(&index, 4, &[], |id| included.contains(&id))
                .unwrap()
                .unwrap();
            assert_eq!(payment_id, [1 + (admitted.len() as u8); 32]);
            assert_eq!(part, 0);
            let packet = sender
                .prove_sip_batch_part(&index, payment_id, part, &[])
                .unwrap();
            let write = index
                .stage_detached_attempt(packet, 100 + wave * 4 + item as u64)
                .unwrap();
            index = sender.open_sip_batch_index(Some(&write.index)).unwrap();
            sender
                .check_sip_batch_detached_packet(&index, payment_id, part, &write.packet)
                .unwrap();
            let verified: serde_json::Value = serde_json::from_str(
                &payee
                    .check_payment_packet_for_genesis(config.network, &write.packet)
                    .unwrap(),
            )
            .unwrap();
            let end = write.packet.len() - SIDECAR_BYTES;
            let tx = Transaction::decode_envelope(&write.packet[..end], &config.network).unwrap();
            let sidecar = Sidecar::decode(&write.packet[end..]).unwrap();
            let statement = sidecar.transaction_id;
            assert_eq!(verified["proof_verified"], true);
            assert_eq!(verified["statement_id"], hex(&statement));
            assert_eq!(sidecar.fee, fee);
            assert!(admitted.insert(statement));
            statements.push(statement);
            block.transactions[item] = tx;
            eprintln!(
                "withdrawal {:02}: proof independently verified at {:.2}s",
                admitted.len(),
                started.elapsed().as_secs_f64()
            );
        }
        assert!(
            sender
                .next_sip_batch_submission(&index, 4, &[], |id| included.contains(&id))
                .unwrap()
                .is_none()
        );
        let (header, receipt) =
            qualified_block(&config, &context, block, height, sender.tip(), parent_time);
        let bytes = header.encode().unwrap();
        sender.append(&bytes, &receipt).unwrap();
        payee.append(&bytes, &receipt).unwrap();
        parent_time = header.timestamp;
        for id in statements {
            let inclusion = payee
                .authenticated_payment_receipt(height, &receipt, id)
                .unwrap();
            assert_eq!(inclusion.block_id, payee.tip());
            assert!(included.insert(id));
        }
    }
    assert!(started.elapsed() < Duration::from_secs(3600));
    assert_eq!(admitted.len(), 20);
    assert_eq!(included, admitted);
    assert_eq!(index.revision(), 40);
    let mut amounts = payee
        .wallet()
        .receipts()
        .iter()
        .filter(|row| row.output_index == 0 && row.note().value > 0)
        .map(|row| u128::from(row.note().value))
        .collect::<Vec<_>>();
    amounts.sort_unstable();
    assert_eq!(amounts, expected);
    let net = amounts.iter().sum::<u128>();
    assert_eq!(
        payee.sip_spend_quote(false, &[]).unwrap().available_atoms,
        net
    );
    assert_eq!(
        sender.sip_spend_quote(false, &[]).unwrap().available_atoms,
        20 * 2_500_000_000 - net - 20 * u128::from(fee)
    );
    eprintln!(
        "20 distinct payments, 20 proofs and 20 receipts: {net} atoms in {:.2}s",
        started.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "proves three pending payments and two subsequent self-payments"]
fn sip_three_payments_before_inclusion_and_receiver_consolidation() {
    use std::collections::BTreeSet;

    let (_, template) = common::fixture_slots(16);
    let config = Config::development(template.network, 4).unwrap();
    let (genesis, id) = genesis_with_slots(&config, SlotRule::PublicGenesis);
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut sender = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let mut receiver = Eng2LightState::new(&genesis, id, Zeroizing::new([43; 32]), 0).unwrap();
    let sink = Eng2LightState::new(&genesis, id, Zeroizing::new([44; 32]), 0).unwrap();
    let mut funding_block = template.clone();
    let funding = [
        200_000_000,
        10_100_000_000,
        25_000_000_000,
        25_200_000_000,
        0,
    ];
    let source_notes = fixture_wallet_rewards(
        &mut funding_block,
        &sender.wallet().address(),
        config.network,
        10,
        |i| funding[i],
    );
    let (funding_header, funding_receipt) = qualified_block(
        &config,
        &context,
        funding_block,
        1,
        id,
        config.genesis_timestamp,
    );
    let header_bytes = funding_header.encode().unwrap();
    sender.append(&header_bytes, &funding_receipt).unwrap();
    receiver.append(&header_bytes, &funding_receipt).unwrap();

    let payee = receiver.wallet().address();
    let mut index = sender.open_sip_batch_index(None).unwrap();
    let amounts = [150_000_000u128, 10_000_000_000, 50_155_000_000];
    let expected_inputs = [
        [Some(source_notes[0]), None],
        [Some(source_notes[1]), None],
        [Some(source_notes[3]), Some(source_notes[2])],
    ];
    let fee = sender.sip_spend_quote(false, &[]).unwrap().fee_atoms;
    for (position, amount_atoms) in amounts.into_iter().enumerate() {
        let payment = SipBatchConfirmation {
            id: [1 + position as u8; 32],
            recipient: &payee,
            amount_atoms,
            fee_ceiling_atoms: u128::from(fee),
            priority: false,
        };
        let journal = sender
            .confirm_sip_batch(&index, &payment, Some(&[]))
            .unwrap()
            .unwrap();
        index = sender.open_sip_batch_index(Some(&journal)).unwrap();
        let parts = index.reservation(&payment.id).unwrap().parts();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].inputs, expected_inputs[position]);
    }
    assert_eq!(index.reserved_inputs().collect::<BTreeSet<_>>().len(), 4);
    let verified_tx = |wallet: &Eng2LightState, packet: &[u8], standard_fee: u64| {
        let checked: serde_json::Value = serde_json::from_str(
            &wallet
                .check_payment_packet_for_genesis(config.network, packet)
                .unwrap(),
        )
        .unwrap();
        let end = packet.len() - SIDECAR_BYTES;
        let tx = Transaction::decode_envelope(&packet[..end], &config.network).unwrap();
        let sidecar = Sidecar::decode(&packet[end..]).unwrap();
        assert_eq!(checked["proof_verified"], true);
        assert_eq!(checked["statement_id"], hex(&sidecar.transaction_id));
        assert_eq!(sidecar.fee, standard_fee);
        (tx, sidecar.transaction_id)
    };
    let mut payment_block = template.clone();
    let receiver_funding = [100_000_000, 110_000_000, 120_000_000, 0, 0];
    fixture_wallet_rewards(&mut payment_block, &payee, config.network, 20, |i| {
        receiver_funding[i]
    });
    let mut payments = BTreeSet::new();
    for position in 0..3 {
        let (id, part) = sender
            .next_sip_batch_submission(&index, 4, &[], |_| false)
            .unwrap()
            .unwrap();
        assert_eq!(part, 0);
        assert_eq!(id, [1 + position as u8; 32]);
        let packet = sender.prove_sip_batch_part(&index, id, part, &[]).unwrap();
        let attempt = index
            .stage_detached_attempt(packet, 10 + position as u64)
            .unwrap();
        index = sender.open_sip_batch_index(Some(&attempt.index)).unwrap();
        sender
            .check_sip_batch_detached_packet(&index, id, part, &attempt.packet)
            .unwrap();
        let (tx, statement_id) = verified_tx(&receiver, &attempt.packet, fee);
        assert_eq!(tx.record.snapshot, sender.tip_snapshot().selector);
        assert!(payments.insert(statement_id));
        payment_block.transactions[position] = tx;
    }
    assert_eq!(sender.height(), 1);
    assert_eq!(receiver.height(), 1);
    assert_eq!(index.in_flight_attempts(|_| false), 3);
    let (paid_header, paid_receipt) = qualified_block(
        &config,
        &context,
        payment_block,
        2,
        sender.tip(),
        funding_header.timestamp,
    );
    let header_bytes = paid_header.encode().unwrap();
    sender.append(&header_bytes, &paid_receipt).unwrap();
    receiver.append(&header_bytes, &paid_receipt).unwrap();
    for statement in payments {
        assert_eq!(
            receiver
                .authenticated_payment_receipt(2, &paid_receipt, statement)
                .unwrap()
                .block_id,
            sender.tip(),
        );
    }
    let mut received = receiver
        .wallet()
        .receipts()
        .iter()
        .filter(|row| row.output_index == 0 && row.note().value > 0)
        .map(|row| u128::from(row.note().value))
        .collect::<Vec<_>>();
    received.sort_unstable();
    assert_eq!(received, amounts);
    let gross: u128 = amounts.iter().sum();
    let receiver_total = gross + u128::from(receiver_funding.iter().sum::<u64>());
    assert_eq!(
        sender.sip_spend_quote(false, &[]).unwrap().available_atoms,
        u128::from(funding.iter().sum::<u64>()) - gross - 3 * u128::from(fee)
    );
    assert_eq!(
        receiver
            .sip_spend_quote(false, &[])
            .unwrap()
            .available_atoms,
        receiver_total
    );

    let now = paid_header.timestamp;
    let receiver_fee = receiver.sip_spend_quote(false, &[]).unwrap().fee_atoms;
    assert_eq!(
        receiver
            .sip_consolidation_plan(now, receiver_fee, 0, &[])
            .unwrap()
            .len(),
        1
    );
    assert!(
        receiver
            .sip_consolidation_plan(now, 50_000_000, 2, &[])
            .unwrap()
            .is_empty()
    );
    let merge_parts = receiver
        .sip_consolidation_plan(now, 50_000_000, 0, &[])
        .unwrap();
    assert_eq!(merge_parts.len(), 2);
    let merge_inputs = merge_parts
        .iter()
        .flat_map(|part| part.inputs.iter().flatten().copied())
        .collect::<BTreeSet<_>>();
    assert_eq!(merge_inputs.len(), 4);
    let anchor = receiver.tip_snapshot().selector;
    let mut merge_block = template;
    fixture_wallet_rewards(
        &mut merge_block,
        &sink.wallet().address(),
        config.network,
        30,
        |_| 10_000_000,
    );
    let mut merges = BTreeSet::new();
    for (position, part) in merge_parts.iter().enumerate() {
        let other_inputs = merge_inputs
            .iter()
            .copied()
            .filter(|input| !part.inputs.contains(&Some(*input)))
            .collect::<Vec<_>>();
        receiver
            .prepare_sip_consolidation(config.network, anchor, now, part, &other_inputs)
            .unwrap();
        let packet = receiver.prove_sip_for_genesis().unwrap();
        let (tx, statement) = verified_tx(&sender, &packet, receiver_fee);
        merge_block.transactions[position] = tx;
        assert!(merges.insert(statement));
    }
    let (merged_header, merged_receipt) = qualified_block(
        &config,
        &context,
        merge_block,
        3,
        receiver.tip(),
        paid_header.timestamp,
    );
    let header_bytes = merged_header.encode().unwrap();
    sender.append(&header_bytes, &merged_receipt).unwrap();
    receiver.append(&header_bytes, &merged_receipt).unwrap();
    for statement in merges {
        assert_eq!(
            sender
                .authenticated_payment_receipt(3, &merged_receipt, statement)
                .unwrap()
                .block_id,
            receiver.tip(),
        );
    }
    let retained = receiver
        .wallet()
        .receipts()
        .iter()
        .filter(|row| !row.spent && row.note().value > 0)
        .count();
    assert_eq!(retained, 4);
    assert_eq!(
        receiver
            .sip_spend_quote(false, &[])
            .unwrap()
            .available_atoms,
        receiver_total - 2 * u128::from(receiver_fee)
    );
    assert!(
        receiver
            .sip_consolidation_plan(merged_header.timestamp, 50_000_000, 0, &[])
            .unwrap()
            .is_empty()
    );
    eprintln!(
        "3 payments totaling {gross} atoms before first inclusion; 2 self-payments, {retained} retained notes"
    );
}

#[test]
fn one_sip_recipient_history_survives_reopening_a_scan_prefix() {
    let (config, genesis, id, template) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut sender = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let receiver_seed = || Zeroizing::new([43; 32]);
    let mut receiver = Eng2LightState::new(&genesis, id, receiver_seed(), 0).unwrap();
    let mut funding = template.clone();
    fixture_wallet_rewards(
        &mut funding,
        &sender.wallet().address(),
        config.network,
        10,
        |i| {
            if i == 0 { 500_000_000 } else { 0 }
        },
    );
    let (first, first_receipt) =
        qualified_block(&config, &context, funding, 1, id, config.genesis_timestamp);
    let first_header = first.encode().unwrap();
    sender.append(&first_header, &first_receipt).unwrap();
    receiver.append(&first_header, &first_receipt).unwrap();
    let before_payment = receiver.local_cache().unwrap();

    // The wallet send path supplies the verified full recipient after directory resolution.
    let recipient = receiver.wallet().address();
    let part = sender
        .sip_payment_plan(Some(100_000_000), false, &[])
        .unwrap()
        .remove(0);
    sender
        .prepare_sip_part(
            config.network,
            sender.tip_snapshot().selector,
            &recipient,
            false,
            &part,
            &[],
        )
        .unwrap();
    let packet = sender.prove_sip().unwrap();
    let (envelope, sidecar) = packet.split_at(packet.len() - SIDECAR_BYTES);
    let statement = Sidecar::decode(sidecar).unwrap().transaction_id;
    let mut payment = template;
    payment.transactions[0] = Transaction::decode_envelope(envelope, &config.network).unwrap();
    let (second, second_receipt) =
        qualified_block(&config, &context, payment, 2, sender.tip(), first.timestamp);
    let second_header = second.encode().unwrap();
    receiver.append(&second_header, &second_receipt).unwrap();
    let mut resumed = Eng2LightState::open_local_sealed_prefix_reporting(
        &genesis,
        id,
        receiver_seed(),
        0,
        &before_payment,
        &mut |_, _| {},
    )
    .unwrap();
    resumed.append(&second_header, &second_receipt).unwrap();
    let after_payment = resumed.local_cache().unwrap();
    let reopened = Eng2LightState::open_local_sealed_prefix_reporting(
        &genesis,
        id,
        receiver_seed(),
        0,
        &after_payment,
        &mut |_, _| {},
    )
    .unwrap();
    for wallet in [&receiver, &resumed, &reopened] {
        let row = &wallet.wallet().receipts()[0];
        assert_eq!(wallet.wallet().receipts().len(), 1);
        assert_eq!(row.output_index, 0);
        assert_eq!(row.note().value, 100_000_000);
        let view: serde_json::Value = serde_json::from_str(&wallet.history_json()).unwrap();
        assert_eq!(view.as_array().unwrap().len(), 1);
        assert_eq!(view[0]["kind"], "received");
        assert_eq!(view[0]["amount_atoms"], "100000000");
        assert_eq!(
            wallet.sip_spend_quote(false, &[]).unwrap().available_atoms,
            100_000_000
        );
        assert_eq!(
            wallet
                .authenticated_payment_receipt(2, &second_receipt, statement)
                .unwrap()
                .block_id,
            wallet.tip()
        );
    }
    assert_eq!(receiver.history_json(), reopened.history_json());
    assert_eq!(
        receiver.balance_json().unwrap(),
        reopened.balance_json().unwrap()
    );
}

#[test]
fn offline_payment_proves_and_verifies_the_frozen_native_eng2_binding() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let recipient = wallet.wallet().address();
    let before = wallet.local_cache().unwrap();
    let anchor = wallet.tip_snapshot().selector;
    let part = wallet
        .sip_payment_plan(Some(1_000_000), false, &[])
        .unwrap()
        .remove(0);
    let input = part.inputs[0].unwrap();
    let mut invalid_part = part.clone();
    invalid_part.inputs[1] = Some(input);
    assert!(
        wallet
            .prepare_sip_part(
                config.network,
                anchor,
                &recipient,
                false,
                &invalid_part,
                &[],
            )
            .unwrap_err()
            .contains("distinct inputs")
    );
    invalid_part = part.clone();
    invalid_part.amount_atoms = wallet.wallet().receipts()[0].note().value;
    assert!(
        wallet
            .prepare_sip_part(
                config.network,
                anchor,
                &recipient,
                false,
                &invalid_part,
                &[],
            )
            .unwrap_err()
            .contains("cannot cover")
    );
    assert!(
        wallet
            .prepare_sip_part(config.network, anchor, &recipient, true, &part, &[])
            .unwrap_err()
            .contains("differs from the verified fee")
    );
    assert!(
        wallet
            .prepare_sip_part(config.network, anchor, &recipient, false, &part, &[input])
            .unwrap_err()
            .contains("not available")
    );
    assert!(
        wallet
            .prepare_sip_part(
                config.network,
                Snapshot {
                    height: 0,
                    block_id: id,
                },
                &recipient,
                false,
                &part,
                &[],
            )
            .is_err()
    );
    assert!(wallet.prove_sip().is_err());
    let prepared: serde_json::Value = serde_json::from_str(
        &wallet
            .prepare_sip_part(config.network, anchor, &recipient, false, &part, &[])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prepared["inputs"], serde_json::json!([hex(&input)]));
    assert_eq!(prepared["amount_atoms"], part.amount_atoms.to_string());
    assert_eq!(prepared["fee_atoms"], part.fee_atoms.to_string());
    let packet = wallet.prove_sip().unwrap();
    let checked: serde_json::Value = serde_json::from_str(
        &wallet
            .check_payment_packet(config.network, &packet)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(checked["statement_id"], prepared["statement_id"]);
    assert_eq!(checked["anchor_height"], 1);
    assert_eq!(checked["anchor_tip"], hex(&header.id().unwrap()));
    assert_eq!(checked["proof_verified"], true);
    assert_eq!(checked["send_supported"], false);
    assert!(wallet.check_payment_packet([8; 32], &packet).is_err());
    let mut corrupt = packet.clone();
    corrupt[TX_PREFIX_BYTES + 20] ^= 1;
    assert!(
        wallet
            .check_payment_packet(config.network, &corrupt)
            .is_err()
    );
    let mut wrong_anchor = packet.clone();
    wrong_anchor[4 + 2 + 27 + 32 + 8] ^= 1;
    assert!(
        wallet
            .check_payment_packet(config.network, &wrong_anchor)
            .is_err()
    );
    assert_eq!(wallet.local_cache().unwrap().as_slice(), before.as_slice());
}

#[test]
#[ignore = "proves and verifies a two-input consolidation for the submit IPC fixture"]
fn consolidation_outbox_fixture_uses_a_verified_self_payment() {
    use siworld_native_wallet_engine::consolidation_auth::{
        ConsolidationChallenge, ConsolidationRequest, consolidation_reservation_digest,
        verify_consolidation_request,
    };
    use siworld_native_wallet_engine::consolidation_budget::ConsolidationFee;
    use siworld_native_wallet_engine::{
        consolidation_lease::{
            ActiveConsolidationLease, ConsolidationLeaseRead, ConsolidationLeaseView,
        },
        consolidation_reservations::ReservationVersion,
        consolidation_settlement::{
            ConsolidationAdmissionRecord, ConsolidationReleaseCommitState,
            ConsolidationReleaseMutation, ConsolidationReleaseRequest,
            MAX_CONSOLIDATION_RELEASE_MUTATION_BYTES,
        },
        eng2_light::{ConsolidationPlanning, ConsolidationSubmission},
    };

    let (config, genesis, id, mut block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut sender = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let commitments = fixture_wallet_rewards(
        &mut block,
        &sender.wallet().address(),
        config.network,
        500,
        |i| 20_000_000 - i as u64 * 1_000_000,
    );
    let (header, receipt) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    sender.append(&header.encode().unwrap(), &receipt).unwrap();
    let mut plan = sender
        .sip_consolidation_plan(header.timestamp, 50_000_000, 0, &[])
        .unwrap();
    let part = plan.pop().unwrap();
    assert!(plan.is_empty());
    assert!(part.inputs.iter().all(Option::is_some));
    let anchor = sender.tip_snapshot().selector;
    let authority_key = ed25519_dalek::SigningKey::from_bytes(&[20; 32]);
    let authority = ConsolidationAuthority {
        network: config.network,
        genesis: id,
        identity: authority_key.verifying_key().to_bytes(),
    };
    let device = ConsolidationSigner::new(&[42; 32], &[5; 32], authority);
    let another = ConsolidationSigner::new(&[42; 32], &[6; 32], authority);
    let reserved = ReservationSnapshot::new(vec![InputReservation {
        operation: [1; 32],
        kind: ReservationKind::Foreground,
        inputs: vec![commitments[0]],
    }])
    .unwrap();
    let envelope = reserved.seal_next(&another, 0).unwrap();
    let version_of = |revision, envelope: &[u8]| ReservationVersion {
        revision,
        digest: consolidation_reservation_digest(envelope),
    };
    let (current, version) = ReservationSnapshot::open_coordinated(
        &device,
        version_of(1, &envelope),
        &envelope,
        &[],
        None,
    )
    .unwrap();
    let lease = |nonce, generation, usage| {
        let challenge = ConsolidationChallenge {
            authority,
            nonce: [nonce; 32],
            expires_at: 500,
        };
        let read = ConsolidationLeaseRead::new(&device, challenge).unwrap();
        let signature = device.sign(challenge, read.operation()).unwrap();
        let view = ConsolidationLeaseView {
            reservation: version,
            active: Some(ActiveConsolidationLease {
                device: device.principal().device,
                generation,
                expires_at: 500,
            }),
            usage,
        };
        let proof = view
            .sign(&read, &signature, &authority_key, header.timestamp)
            .unwrap();
        view.open(&read, &device, &proof, header.timestamp).unwrap()
    };
    let initial_lease = lease(11, 2, ConsolidationUsage::default());
    let fresh_lease = lease(12, 2, ConsolidationUsage::default());
    let acquired_after_preparation = lease(13, 3, ConsolidationUsage::default());
    let spent_atoms = u128::from(part.fee_atoms);
    let exhausted_lease = lease(
        14,
        2,
        ConsolidationUsage {
            window_spent_atoms: spent_atoms,
            total_spent_atoms: spent_atoms,
            ..ConsolidationUsage::default()
        },
    );
    let policy = ConsolidationFeePolicy::Capped(part.fee_atoms);
    let planning = ConsolidationPlanning {
        expected_tip: anchor,
        foreground_active: false,
        policy,
        local_reserved: &[],
    };
    for (signer, snapshot, operation, local) in [
        (&device, &reserved, [2; 32], Vec::new()),
        (&another, &current, [2; 32], Vec::new()),
        (&device, &current, [1; 32], Vec::new()),
        (&device, &current, [2; 32], vec![part.inputs[0].unwrap()]),
    ] {
        assert!(
            sender
                .prepare_coordinated_consolidation(
                    header.timestamp,
                    operation,
                    &part,
                    ConsolidationPlanning {
                        local_reserved: &local,
                        ..planning
                    },
                    snapshot,
                    signer,
                    &initial_lease,
                )
                .is_err()
        );
    }
    let operation = [2; 32];
    for (planning, lease) in [
        (planning, &exhausted_lease),
        (
            ConsolidationPlanning {
                foreground_active: true,
                ..planning
            },
            &initial_lease,
        ),
        (
            ConsolidationPlanning {
                expected_tip: Snapshot {
                    height: 0,
                    block_id: id,
                },
                ..planning
            },
            &initial_lease,
        ),
    ] {
        assert!(
            sender
                .prepare_coordinated_consolidation(
                    header.timestamp,
                    operation,
                    &part,
                    planning,
                    &current,
                    &device,
                    lease,
                )
                .is_err()
        );
    }
    let draft = sender
        .prepare_coordinated_consolidation(
            header.timestamp,
            operation,
            &part,
            planning,
            &current,
            &device,
            &initial_lease,
        )
        .unwrap();
    let packet = sender.prove_sip_for_genesis().unwrap();
    let digest = Sha256::digest(&packet).into();
    let terms = ConsolidationPacket::inspect(&config.network, &packet, digest).unwrap();
    assert_eq!(terms.anchor, anchor);
    assert_eq!(terms.fee_atoms, part.fee_atoms);
    assert!(
        draft
            .admission(&device, &initial_lease, &current, 498, policy, &packet)
            .is_err()
    );
    assert!(
        draft
            .admission(
                &device,
                &acquired_after_preparation,
                &current,
                498,
                policy,
                &packet
            )
            .is_err()
    );
    assert!(
        draft
            .admission(&another, &fresh_lease, &current, 498, policy, &packet)
            .is_err()
    );
    assert!(
        draft
            .admission(&device, &fresh_lease, &current, 500, policy, &packet)
            .is_err()
    );
    assert!(
        draft
            .admission(
                &device,
                &fresh_lease,
                &current,
                498,
                policy,
                &packet[..packet.len() - 1]
            )
            .is_err()
    );
    assert!(matches!(
        draft.admission(&device, &exhausted_lease, &current, 498, policy, &packet),
        Err(error) if error.contains("device budget")
    ));
    assert!(matches!(
        draft.admission(
            &device,
            &fresh_lease,
            &current,
            498,
            ConsolidationFeePolicy::Disabled,
            &packet,
        ),
        Err(error) if error.contains("device budget")
    ));
    let admission = draft
        .admission(&device, &fresh_lease, &current, 498, policy, &packet)
        .unwrap();
    let next_envelope = draft.reservation_envelope();
    let ConsolidationRequest::Admit {
        generation: 2,
        revision: 1,
        operation: pending_id,
        packet_digest,
        reservation_digest,
    } = admission
    else {
        panic!("expected consolidation admission");
    };
    assert_eq!(pending_id, operation);
    assert_eq!(packet_digest, digest);
    assert_eq!(reservation_digest, version_of(2, next_envelope).digest);
    let (next, _) = ReservationSnapshot::open_coordinated(
        &another,
        version_of(2, next_envelope),
        next_envelope,
        &[operation],
        Some(version),
    )
    .unwrap();
    assert!(next.entries()[0] == current.entries()[0]);
    let mut expected_inputs = part.inputs.into_iter().flatten().collect::<Vec<_>>();
    expected_inputs.sort_unstable();
    assert_eq!(next.entries()[1].inputs, expected_inputs);
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [7; 32],
        expires_at: 500,
    };
    let signatures = device.sign(challenge, admission).unwrap();
    verify_consolidation_request(
        authority,
        device.principal(),
        challenge,
        admission,
        &signatures,
        499,
    )
    .unwrap();
    let original_record = draft
        .submission(&device, &fresh_lease, &current, 498, policy, &packet)
        .unwrap()
        .encode()
        .unwrap();
    let reopened = ConsolidationSubmission::open(&device, &original_record).unwrap();
    assert_eq!(reopened.base_version(), version);
    assert_eq!(reopened.recorded_at(), 498);
    assert_eq!(reopened.reserved_inputs().as_slice(), expected_inputs);
    assert_eq!(reopened.reservation_envelope(), next_envelope);
    assert_eq!(reopened.packet(), packet);
    assert!(reopened.retryable_at(&sender, &device));
    assert!(!reopened.retryable_at(&sender, &another));
    let empty = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(!reopened.retryable_at(&empty, &device));
    let mut included_block = block.clone();
    let (alternate_header, alternate_receipt) = qualified_block_with_commitment(
        &config,
        &context,
        block,
        1,
        id,
        config.genesis_timestamp,
        [10; 32],
    );
    let mut alternate = empty;
    alternate
        .append(&alternate_header.encode().unwrap(), &alternate_receipt)
        .unwrap();
    assert_ne!(alternate.tip(), sender.tip());
    assert_eq!(
        alternate
            .sip_spend_quote(false, &[])
            .unwrap()
            .available_atoms,
        sender.sip_spend_quote(false, &[]).unwrap().available_atoms
    );
    assert!(!reopened.retryable_at(&alternate, &device));

    let floor_at_tip = |chain: &Eng2LightState| {
        let mut record = [0; 72];
        record[..32].copy_from_slice(&id);
        record[32..40].copy_from_slice(&chain.height().to_le_bytes());
        record[40..].copy_from_slice(&chain.tip());
        chain.restore_local_checkpoint(&record).unwrap()
    };
    let alternate_floor = floor_at_tip(&alternate);
    let original_floor = floor_at_tip(&sender);
    let (admitted, admitted_version) = ReservationSnapshot::open_coordinated(
        &device,
        version_of(2, next_envelope),
        next_envelope,
        &[operation],
        Some(version),
    )
    .unwrap();
    for (chain, floor) in [(&alternate, None), (&sender, Some(original_floor))] {
        assert!(
            reopened
                .stage_release(&device, &admitted, (chain, floor), |_| unreachable!())
                .unwrap()
                .is_none()
        );
    }
    assert!(
        reopened
            .stage_release(
                &device,
                &current,
                (&alternate, Some(alternate_floor)),
                |_| { unreachable!() }
            )
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .stage_release(
                &device,
                &admitted,
                (&alternate, Some(original_floor)),
                |_| { unreachable!() }
            )
            .is_err()
    );
    let different_envelope = admitted.seal_next(&device, 1).unwrap();
    let (different_admission, _) = ReservationSnapshot::open_coordinated(
        &device,
        version_of(2, &different_envelope),
        &different_envelope,
        &[operation],
        Some(version),
    )
    .unwrap();
    assert!(
        reopened
            .stage_release(
                &device,
                &different_admission,
                (&alternate, Some(alternate_floor)),
                |_| unreachable!(),
            )
            .is_err()
    );
    let release = reopened
        .stage_release(
            &device,
            &admitted,
            (&alternate, Some(alternate_floor)),
            |_| unreachable!(),
        )
        .unwrap()
        .unwrap();
    let (released, released_version) =
        ReservationSnapshot::open(&device, 3, release.envelope(), Some(admitted_version)).unwrap();
    assert!(released.entries() == current.entries());
    assert!(matches!(
        release.request(),
        ConsolidationRequest::ReleaseSettledReservation {
            revision: 2,
            operation: op,
            packet_digest,
            reservation_digest,
        } if op == operation && packet_digest == digest && reservation_digest == released_version.digest
    ));
    let release_challenge = ConsolidationChallenge {
        nonce: [17; 32],
        ..challenge
    };
    let signed_release = release
        .signed_request(&device, release_challenge, 499)
        .unwrap();
    assert!(
        release
            .signed_request(&another, release_challenge, 499)
            .is_err()
    );
    assert!(
        release
            .signed_request(&device, release_challenge, 500)
            .is_err()
    );
    verify_consolidation_request(
        authority,
        device.principal(),
        challenge,
        reopened.admission(),
        &signatures,
        499,
    )
    .unwrap();
    assert!(ConsolidationSubmission::open(&another, &original_record).is_err());
    assert!(
        ConsolidationSubmission::open(&device, &original_record[..original_record.len() - 1])
            .is_err()
    );
    let encode = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
    let lookup = |principal, nonce| {
        (principal == device.principal() && nonce == release_challenge.nonce)
            .then_some(release_challenge)
    };
    let signed_bytes = encode(&signed_release);
    let decoded =
        ConsolidationReleaseRequest::decode_signed(&signed_bytes, authority, 499, lookup).unwrap();
    let mut changed_envelope = release.envelope().to_vec();
    changed_envelope[0] ^= 1;
    for (field, value) in [
        ("revision", serde_json::json!(2)),
        ("revision", serde_json::json!("02")),
        ("revision", serde_json::json!("3")),
        ("envelope", serde_json::json!(hex(&changed_envelope))),
        ("envelope", serde_json::json!("ab1")),
        ("operation", serde_json::json!("13".repeat(32))),
        ("extra", serde_json::json!(true)),
    ] {
        let mut wrong = signed_release.clone();
        wrong[field] = value;
        assert!(
            ConsolidationReleaseRequest::decode_signed(&encode(&wrong), authority, 499, lookup)
                .is_err()
        );
    }
    assert!(
        ConsolidationReleaseRequest::decode_signed(&signed_bytes, authority, 499, |_, _| None)
            .is_err()
    );
    assert!(
        ConsolidationReleaseRequest::decode_signed(&signed_bytes, authority, 500, lookup).is_err()
    );
    assert!(
        ConsolidationReleaseRequest::decode_signed(
            &vec![b' '; MAX_CONSOLIDATION_RELEASE_MUTATION_BYTES + 1],
            authority,
            499,
            |_, _| unreachable!(),
        )
        .is_err()
    );
    let admitted_row = ConsolidationAdmissionRecord {
        wallet: device.principal().wallet,
        origin_device: device.principal().device,
        operation,
        packet: &packet,
        packet_digest: digest,
        fee_atoms: terms.fee_atoms,
        released: false,
    };
    let mutation = decoded.mutation();
    let confirm = |version, admitted, request, floor| {
        alternate.confirm_consolidation_release(
            (authority, 499),
            version,
            admitted,
            request,
            floor,
            |_| unreachable!(),
        )
    };
    assert!(
        confirm(admitted_version, admitted_row, mutation, None)
            .unwrap()
            .is_none()
    );
    let prepare = || {
        confirm(
            admitted_version,
            admitted_row,
            mutation,
            Some(alternate_floor),
        )
        .unwrap()
        .unwrap()
    };
    let live = ConsolidationReleaseCommitState {
        current: admitted_version,
        admitted: admitted_row,
        issued: Some((device.principal(), release_challenge)),
        tip: Snapshot {
            height: alternate.height(),
            block_id: alternate.tip(),
        },
        floor: Some(alternate_floor),
    };
    let checked = prepare().check_commit(live, 499).unwrap();
    let confirmed = checked.release;
    assert_eq!(checked.envelope, release.envelope());
    assert_eq!(confirmed.wallet, device.principal().wallet);
    assert_eq!(confirmed.operation, operation);
    assert_eq!(confirmed.packet_digest, digest);
    assert_eq!(confirmed.version, released_version);
    assert_eq!(confirmed.checkpoint, alternate_floor.anchor());
    assert_eq!(checked.settled_fee.statement_id, terms.statement_id);
    assert_eq!(
        checked.settled_fee.origin_device,
        admitted_row.origin_device
    );
    assert_eq!(checked.settled_fee.fee, ConsolidationFee::FinalAbsent);
    let takeover_challenge = ConsolidationChallenge {
        nonce: [18; 32],
        ..release_challenge
    };
    let takeover = another.sign(takeover_challenge, mutation.request).unwrap();
    let checked_by_another = confirm(
        admitted_version,
        admitted_row,
        ConsolidationReleaseMutation {
            principal: another.principal(),
            issued: takeover_challenge,
            signatures: &takeover,
            ..mutation
        },
        Some(alternate_floor),
    )
    .unwrap()
    .unwrap()
    .check_commit(
        ConsolidationReleaseCommitState {
            issued: Some((another.principal(), takeover_challenge)),
            ..live
        },
        499,
    )
    .unwrap();
    assert_eq!(checked_by_another.settled_fee, checked.settled_fee);
    for changed in [
        ConsolidationReleaseCommitState {
            issued: None,
            ..live
        },
        ConsolidationReleaseCommitState {
            issued: Some((another.principal(), release_challenge)),
            ..live
        },
        ConsolidationReleaseCommitState {
            current: ReservationVersion {
                digest: [21; 32],
                ..admitted_version
            },
            ..live
        },
        ConsolidationReleaseCommitState {
            current: released_version,
            ..live
        },
        ConsolidationReleaseCommitState {
            admitted: ConsolidationAdmissionRecord {
                released: true,
                ..admitted_row
            },
            ..live
        },
        ConsolidationReleaseCommitState {
            admitted: ConsolidationAdmissionRecord {
                packet: &[],
                ..admitted_row
            },
            ..live
        },
        ConsolidationReleaseCommitState {
            admitted: ConsolidationAdmissionRecord {
                origin_device: another.principal().device,
                ..admitted_row
            },
            ..live
        },
        ConsolidationReleaseCommitState {
            tip: Snapshot {
                block_id: [22; 32],
                ..live.tip
            },
            ..live
        },
        ConsolidationReleaseCommitState {
            floor: None,
            ..live
        },
    ] {
        assert!(prepare().check_commit(changed, 499).is_err());
    }
    assert!(
        prepare()
            .check_commit(live, release_challenge.expires_at)
            .is_err()
    );
    assert!(
        confirm(
            released_version,
            admitted_row,
            mutation,
            Some(alternate_floor)
        )
        .is_err()
    );
    assert!(
        confirm(
            admitted_version,
            ConsolidationAdmissionRecord {
                released: true,
                ..admitted_row
            },
            mutation,
            Some(alternate_floor),
        )
        .is_err()
    );
    assert!(
        confirm(
            admitted_version,
            ConsolidationAdmissionRecord {
                fee_atoms: terms.fee_atoms + 1,
                ..admitted_row
            },
            mutation,
            Some(alternate_floor),
        )
        .is_err()
    );
    assert!(
        confirm(
            admitted_version,
            admitted_row,
            ConsolidationReleaseMutation {
                envelope: next_envelope,
                ..mutation
            },
            Some(alternate_floor),
        )
        .is_err()
    );
    assert!(
        confirm(
            admitted_version,
            admitted_row,
            mutation,
            Some(original_floor)
        )
        .is_err()
    );
    let mut changed_record = original_record.to_vec();
    changed_record.push(0);
    assert!(ConsolidationSubmission::open(&device, &changed_record).is_err());
    changed_record.pop();
    *changed_record.last_mut().unwrap() ^= 1;
    assert!(ConsolidationSubmission::open(&device, &changed_record).is_err());
    let mut verifier = Eng2LightState::new(&genesis, id, Zeroizing::new([43; 32]), 0).unwrap();
    verifier
        .append(&header.encode().unwrap(), &receipt)
        .unwrap();
    assert!(!reopened.retryable_at(&verifier, &device));
    let verified: serde_json::Value = serde_json::from_str(
        &verifier
            .check_payment_packet_for_genesis(config.network, &packet)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verified["proof_verified"], true);
    assert_eq!(verified["statement_id"], hex(&terms.statement_id));
    if let Some(output) = std::env::var_os("SIVAULT_TEST_FIXTURE_DIR") {
        use std::io::Write;
        let output = std::path::PathBuf::from(output);
        let transaction_envelope = &packet[..packet.len() - SIDECAR_BYTES];
        included_block.transactions[0] =
            Transaction::decode_envelope(transaction_envelope, &config.network).unwrap();
        fixture_wallet_rewards(
            &mut included_block,
            &verifier.wallet().address(),
            config.network,
            550,
            |_| 10_000_000,
        );
        let (included_header, included_receipt) = qualified_block(
            &config,
            &context,
            included_block,
            2,
            sender.tip(),
            header.timestamp,
        );
        sender
            .append(&included_header.encode().unwrap(), &included_receipt)
            .unwrap();
        let included_floor = floor_at_tip(&sender);
        assert_eq!(
            reopened
                .checkpoint_settlement((&sender, included_floor), |height| {
                    assert_eq!(height, 2);
                    Ok(Some(included_receipt.clone()))
                })
                .unwrap(),
            ConsolidationSettlement::Included {
                block: sender.tip_snapshot().selector,
                checkpoint_covered: true,
            },
        );
        for (name, content) in [
            ("consolidation.packet", packet),
            ("network", config.network.to_vec()),
            ("statement", terms.statement_id.to_vec()),
            ("fee", terms.fee_atoms.to_le_bytes().to_vec()),
            (
                "inputs",
                part.inputs.into_iter().flatten().flatten().collect(),
            ),
            ("consolidation.admission", original_record.to_vec()),
            ("release-genesis", genesis.to_vec()),
            (
                "release-wallet-cache",
                alternate.local_cache().unwrap().to_vec(),
            ),
            (
                "release-checkpoint",
                alternate_floor.local_record().to_vec(),
            ),
            (
                "included-wallet-cache",
                sender.local_cache().unwrap().to_vec(),
            ),
            (
                "included-checkpoint",
                included_floor.local_record().to_vec(),
            ),
            ("included-receipt", included_receipt),
            ("consolidation.authority", authority.identity.to_vec()),
            ("base-reservations", envelope),
            ("genesis-id", id.to_vec()),
        ] {
            std::fs::File::create_new(output.join(name))
                .unwrap()
                .write_all(&content)
                .unwrap();
        }
    }
}

#[test]
#[ignore = "exports a synthetic chain for the desktop submission test"]
fn export_desktop_batch_submission_fixture() {
    let target = std::path::PathBuf::from(
        std::env::var_os("SIVAULT_TEST_FIXTURE_DIR").expect("set SIVAULT_TEST_FIXTURE_DIR"),
    );
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    // Keep the reward spendable while changing the payment anchor.
    let (rival_header, rival_receipt) = qualified_block_with_commitment(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
        [13; 32],
    );
    let mut branch = block;
    let wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    fixture_wallet_rewards(
        &mut branch,
        &wallet.wallet().address(),
        config.network,
        50,
        |i| {
            if i == 0 { 20_000_000 } else { 0 }
        },
    );
    let (new_funding_header, new_funding_receipt) = qualified_block(
        &config,
        &context,
        branch.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    fixture_wallet_rewards(
        &mut branch,
        &wallet.wallet().address(),
        config.network,
        70,
        |_| 20_000_000,
    );
    let (many_notes_header, many_notes_receipt) =
        qualified_block(&config, &context, branch, 1, id, config.genesis_timestamp);
    for (name, bytes) in [
        (
            "many-notes-header",
            many_notes_header.encode().unwrap().to_vec(),
        ),
        ("many-notes-receipt", many_notes_receipt),
        ("genesis", genesis),
        ("genesis-id", id.to_vec()),
        ("header", header.encode().unwrap().to_vec()),
        ("receipt", receipt),
        ("rival-header", rival_header.encode().unwrap().to_vec()),
        ("rival-receipt", rival_receipt),
        (
            "new-funding-header",
            new_funding_header.encode().unwrap().to_vec(),
        ),
        ("new-funding-receipt", new_funding_receipt),
    ] {
        use std::io::Write;
        std::fs::File::create_new(target.join(name))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }
}

#[test]
#[ignore = "runs the full salted transaction prover"]
fn sip_batch_durable_attempt_reopens_and_retries_the_same_proven_packet() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let batch_id = [98; 32];
    let fee = wallet.sip_spend_quote(false, &[]).unwrap().fee_atoms;
    let reservation = wallet
        .sip_batch_reservation(
            batch_id,
            &wallet.wallet().address(),
            1_000_000,
            u128::from(fee),
            false,
            &[],
        )
        .unwrap();

    let index = wallet.open_sip_batch_index(None).unwrap();
    let unsigned = index.stage(&reservation, &[]).unwrap();
    let committed = wallet.open_sip_batch_index(Some(&unsigned)).unwrap();
    let commitment = reservation.parts()[0].inputs[0].unwrap();
    assert!(
        wallet
            .prove_sip_batch_part(&committed, batch_id, 1, &[])
            .is_err()
    );
    assert!(
        wallet
            .prove_sip_batch_part(&committed, batch_id, 0, &[commitment])
            .is_err()
    );
    let proved = wallet
        .prove_sip_batch_part(&committed, batch_id, 0, &[])
        .unwrap();
    assert!(committed.attempt(&batch_id, 0).is_none());
    let written = committed.stage_detached_attempt(proved, 100).unwrap();
    assert!(written.index.len() < 4096);
    assert!(written.packet.len() > written.index.len());
    let reopened = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let persisted = reopened.open_sip_batch_index(Some(&written.index)).unwrap();
    assert_eq!(persisted.revision(), 2);
    assert_eq!(
        persisted.reserved_inputs().copied().collect::<Vec<_>>(),
        vec![commitment]
    );
    assert!(
        wallet
            .prove_sip_batch_part(&persisted, batch_id, 0, &[])
            .is_err()
    );
    let attempted = persisted.attempt(&batch_id, 0).unwrap();
    assert!(attempted.inline_packet().is_none());
    assert_eq!(attempted.packet_reference(), Some(written.packet_hash));
    reopened
        .check_sip_batch_detached_packet(&persisted, batch_id, 0, &written.packet)
        .unwrap();
    assert!(
        reopened
            .check_sip_batch_detached_packet(&persisted, batch_id, 0, &[])
            .is_err()
    );
    let mut changed = written.packet.clone();
    changed[0] ^= 1;
    assert!(
        reopened
            .check_sip_batch_detached_packet(&persisted, batch_id, 0, &changed)
            .is_err()
    );
    let verified: serde_json::Value = serde_json::from_str(
        &wallet
            .check_payment_packet_for_genesis(config.network, &written.packet)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verified["statement_id"], hex(&attempted.statement_id()));
    assert_eq!(attempted.attempted_at(), 100);
    assert!(persisted.stage_retry(batch_id, 0, 99).is_err());
    assert!(persisted.stage_retry(batch_id, 0, 100).is_err());
    assert!(persisted.stage_retry(batch_id, 1, 101).is_err());
    let retry = persisted.stage_retry(batch_id, 0, 101).unwrap();
    let recovered = reopened.open_sip_batch_index(Some(&retry)).unwrap();
    let original = recovered.attempt(&batch_id, 0).unwrap();
    assert_eq!(recovered.revision(), 3);
    assert_eq!(original.attempted_at(), 101);
    assert_eq!(original.statement_id(), attempted.statement_id());
    assert_eq!(original.packet_reference(), attempted.packet_reference());
    assert_eq!(original.anchor(), attempted.anchor());
    reopened
        .check_sip_batch_detached_packet(&recovered, batch_id, 0, &written.packet)
        .unwrap();
    assert_eq!(recovered.reserved_inputs().count(), 1);

    // Both branches contain the same spendable reward. A test checkpoint
    // on the alternate branch rules out the original payment anchor.
    let (rival_header, rival_receipt) = qualified_block_with_commitment(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
        [13; 32],
    );
    let mut rival = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    rival
        .append(&rival_header.encode().unwrap(), &rival_receipt)
        .unwrap();
    let mut floor_record = id.to_vec();
    floor_record.extend(rival.height().to_le_bytes());
    floor_record.extend(rival.tip());
    let floor = rival.restore_local_checkpoint(&floor_record).unwrap();
    let original_id = original.statement_id();
    let part = (batch_id, 0);
    let old_absent = |statement| statement == original_id;
    assert!(
        rival
            .prove_sip_batch_replacement(&recovered, part, Some(floor), &[], old_absent)
            .is_err()
    );
    let journal = rival
        .stage_sip_batch_final_absences(&recovered, floor, old_absent)
        .unwrap()
        .unwrap();
    let settled = rival.open_sip_batch_index(Some(&journal)).unwrap();
    for (floor, reserved, absent) in [
        (None, &[][..], true),
        (Some(floor), &[][..], false),
        (Some(floor), &[commitment][..], true),
    ] {
        assert!(
            rival
                .prove_sip_batch_replacement(&settled, part, floor, reserved, |id| {
                    absent && old_absent(id)
                })
                .is_err()
        );
    }
    assert!(
        wallet
            .prove_sip_batch_replacement(&settled, part, Some(floor), &[], old_absent)
            .is_err()
    );
    let replacement = rival
        .prove_sip_batch_replacement(&settled, part, Some(floor), &[], old_absent)
        .unwrap();
    let second = rival
        .stage_sip_batch_replacement(&settled, replacement, 200, Some(floor), &[], old_absent)
        .unwrap();
    let replaced = reopened.open_sip_batch_index(Some(&second.index)).unwrap();
    assert_eq!(replaced.revision(), settled.revision() + 1);
    let current = replaced.attempt(&batch_id, 0).unwrap();
    assert_ne!(current.statement_id(), original_id);
    assert_eq!(current.anchor(), floor.anchor());
    assert_eq!(
        replaced.reserved_inputs().copied().collect::<Vec<_>>(),
        [commitment]
    );
    let (history_part, history) = replaced.retired_attempts().next().unwrap();
    assert_eq!(history_part, part);
    assert_eq!(history.statement_id(), original_id);
    assert_eq!(history.packet_reference(), Some(written.packet_hash));
    assert_eq!(replaced.retired_attempts().count(), 1);
    assert_eq!(replaced.attempts().count(), 1);
    assert!(
        rival
            .current_sip_batch_final_absences(&replaced, floor, old_absent)
            .unwrap()
            .contains(&original_id)
    );
    assert_eq!(
        rival
            .current_sip_batch_final_absences(&replaced, floor, |_| false)
            .unwrap()
            .len(),
        0
    );
    let retry_replacement = replaced.stage_retry(batch_id, 0, 201).unwrap();
    let retry_replacement = reopened
        .open_sip_batch_index(Some(&retry_replacement))
        .unwrap();
    let retry_entry = retry_replacement.attempt(&batch_id, 0).unwrap();
    assert_eq!(retry_entry.attempted_at(), 201);
    assert_eq!(retry_entry.statement_id(), current.statement_id());
    assert_eq!(retry_entry.packet_reference(), Some(second.packet_hash));
    reopened
        .check_sip_batch_detached_packet(&retry_replacement, batch_id, 0, &second.packet)
        .unwrap();
    assert!(
        reopened
            .check_sip_batch_detached_packet(&retry_replacement, batch_id, 0, &written.packet)
            .is_err()
    );
    assert_eq!(
        retry_replacement
            .retired_attempts()
            .next()
            .unwrap()
            .1
            .statement_id(),
        original_id
    );

    let mut paid_block = block;
    paid_block.rewards[0].commitment = common::digest(821004);
    paid_block.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    let split = second.packet.len() - SIDECAR_BYTES;
    paid_block.transactions[0] =
        Transaction::decode_envelope(&second.packet[..split], &config.network).unwrap();
    let (h2, receipt2) = qualified_block(
        &config,
        &context,
        paid_block,
        2,
        rival.tip(),
        rival_header.timestamp,
    );
    rival.append(&h2.encode().unwrap(), &receipt2).unwrap();
    let mut floor_record = id.to_vec();
    floor_record.extend(rival.height().to_le_bytes());
    floor_record.extend(rival.tip());
    let paid_floor = rival.restore_local_checkpoint(&floor_record).unwrap();
    if let Some(directory) = std::env::var_os("SIVAULT_FOREGROUND_RELEASE_FIXTURE_DIR") {
        use std::io::Write;
        let directory = std::path::Path::new(&directory);
        for (name, bytes) in [
            ("genesis", genesis.as_slice()),
            ("checkpoint", floor_record.as_slice()),
            ("header-1", rival_header.encode().unwrap().as_slice()),
            ("receipt-1", rival_receipt.as_slice()),
            ("header-2", h2.encode().unwrap().as_slice()),
            ("receipt-2", receipt2.as_slice()),
            ("retired-packet", written.packet.as_slice()),
            ("active-packet", second.packet.as_slice()),
        ] {
            std::fs::File::create_new(directory.join(name))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
    }
    let inclusion = |id| rival.authenticated_payment_receipt(2, &receipt2, id).ok();
    assert!(
        rival
            .finalize_sip_batch(&replaced, batch_id, paid_floor, inclusion, |_| false)
            .unwrap()
            .is_none()
    );
    let paid = rival
        .finalize_sip_batch(&replaced, batch_id, paid_floor, inclusion, old_absent)
        .unwrap()
        .unwrap();
    assert_eq!(
        paid.inclusions(),
        &[(current.statement_id(), paid_floor.anchor())]
    );

    use siworld_native_wallet_engine::consolidation_settlement::{
        AdmittedForegroundPacket, ForegroundPaymentSlot,
    };
    let old = AdmittedForegroundPacket {
        bytes: &written.packet,
        digest: Sha256::digest(&written.packet).into(),
    };
    let latest = AdmittedForegroundPacket {
        bytes: &second.packet,
        digest: Sha256::digest(&second.packet).into(),
    };
    let slot = ForegroundPaymentSlot {
        position: 0,
        current: latest,
        retired: &[old],
    };
    let canonical = |height| {
        assert_eq!(height, 2);
        Ok(Some(receipt2.clone()))
    };
    assert_eq!(
        rival
            .foreground_release_checkpoint(1, &[slot], Some(paid_floor), canonical)
            .unwrap(),
        Some(paid_floor.anchor())
    );
    for (count, checkpoint) in [(1, None), (2, Some(paid_floor)), (1, Some(floor))] {
        assert_eq!(
            rival
                .foreground_release_checkpoint(count, &[slot], checkpoint, canonical)
                .unwrap(),
            None
        );
    }
    assert_eq!(
        rival
            .foreground_release_checkpoint(1, &[slot], Some(paid_floor), |_| Ok(None))
            .unwrap(),
        None
    );
    let repeated = ForegroundPaymentSlot {
        retired: &[latest],
        ..slot
    };
    assert!(
        rival
            .foreground_release_checkpoint(1, &[repeated], Some(paid_floor), canonical)
            .is_err()
    );
    let invalid = ForegroundPaymentSlot {
        current: AdmittedForegroundPacket {
            digest: [0; 32],
            ..latest
        },
        ..slot
    };
    assert!(
        rival
            .foreground_release_checkpoint(1, &[invalid], Some(paid_floor), canonical)
            .is_err()
    );
    let wrong_position = ForegroundPaymentSlot {
        position: 1,
        ..slot
    };
    assert!(
        rival
            .foreground_release_checkpoint(1, &[wrong_position], Some(paid_floor), canonical)
            .is_err()
    );
    assert!(
        wallet
            .foreground_release_checkpoint(1, &[slot], Some(paid_floor), |_| unreachable!())
            .is_err()
    );

    let foreign = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 1).unwrap();
    assert!(foreign.open_sip_batch_index(Some(&retry)).is_err());
    assert!(
        reopened
            .open_sip_batch_index(Some(&retry[..retry.len() - 1]))
            .is_err()
    );
}

#[test]
fn sip_batch_receipt_tracking_holds_original_packet_across_reorg() {
    use native::multi_asset::{F, Hasher};
    use p3_field::PrimeCharacteristicRing;
    use siworld_native_wallet_engine::SipBatchOriginal;

    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (h1, receipt) = qualified_block(
        &config,
        &context,
        block.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    wallet.append(&h1.encode().unwrap(), &receipt).unwrap();
    let anchor = wallet.tip_snapshot().selector;
    let batch_id = [91; 32];
    let fee = wallet.sip_spend_quote(false, &[]).unwrap().fee_atoms;
    let reservation = wallet
        .sip_batch_reservation(
            batch_id,
            &wallet.wallet().address(),
            1_000_000,
            u128::from(fee),
            false,
            &[],
        )
        .unwrap();
    let unsigned = wallet
        .open_sip_batch_index(None)
        .unwrap()
        .stage(&reservation, &[])
        .unwrap();
    let (_, scope, _, rows): ([u8; 8], Hash, u64, Vec<&[u8]>) =
        postcard::from_bytes(&unsigned).unwrap();

    // Only receipt framing and wallet tracking are tested here.
    let mut tx = block.transactions[0].clone();
    tx.record.snapshot = anchor;
    let owned_input = reservation.parts()[0].inputs[0].unwrap();
    let note = wallet
        .wallet()
        .receipts()
        .iter()
        .find(|row| row.commitment == owned_input)
        .unwrap();
    let expected_change = u128::from(note.note().value - 1_000_000 - fee);
    assert!(expected_change > 0);
    tx.record.body[..48].copy_from_slice(&note.nullifier);
    tx.record.fee_commit = encode_digest(&Hasher::new().fee_commit(fee, &[F::ZERO; 8]));
    let statement = tx.record.statement_id(&config.network);
    let sidecar = Sidecar {
        transaction_id: statement,
        fee,
        blind: [0; 8],
    };
    let mut packet = tx.encode_envelope(&config.network).unwrap();
    packet.extend_from_slice(&sidecar.encode().unwrap());
    let record = postcard::to_allocvec(&(
        *b"SW2SIX02",
        scope,
        2u64,
        &rows,
        [(batch_id, 0u32, statement, 123u64, packet.as_slice())].as_slice(),
    ))
    .unwrap();
    let index = wallet.open_sip_batch_index(Some(&record)).unwrap();
    let ((found_id, part), attempt) = index.attempts().next().unwrap();
    assert_eq!(
        (found_id, part, attempt.statement_id(), attempt.anchor()),
        (batch_id, 0, statement, anchor)
    );
    assert_eq!(
        wallet
            .sip_batch_original_status(&index, batch_id, 0)
            .unwrap(),
        SipBatchOriginal::Current
    );

    assert_eq!(
        wallet
            .sip_batch_pending_change(&index, |id| id == statement)
            .unwrap(),
        expected_change,
    );
    assert_eq!(
        wallet.sip_batch_pending_change(&index, |_| false).unwrap(),
        0
    );
    let unsigned_index = wallet.open_sip_batch_index(Some(&unsigned)).unwrap();
    assert_eq!(
        wallet
            .sip_batch_pending_change(&unsigned_index, |_| true)
            .unwrap(),
        0
    );

    let mut successor = block.clone();
    successor.rewards[0].commitment = common::digest(821001);
    successor.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    successor.transactions[0] = tx;
    let (h2, receipt2) = qualified_block(
        &config,
        &context,
        successor,
        2,
        anchor.block_id,
        h1.timestamp,
    );
    assert!(
        wallet
            .authenticated_payment_receipt(2, &receipt2, statement)
            .is_err()
    );
    wallet.append(&h2.encode().unwrap(), &receipt2).unwrap();
    let included = Snapshot {
        height: 2,
        block_id: h2.id().unwrap(),
    };
    let admitted_digest = Sha256::digest(&packet).into();
    assert_eq!(
        ConsolidationPacket::inspect(&config.network, &packet, admitted_digest).unwrap(),
        ConsolidationPacket {
            statement_id: statement,
            anchor,
            fee_atoms: fee,
        }
    );
    assert!(ConsolidationPacket::inspect(&[0; 32], &packet, admitted_digest).is_err());
    assert!(ConsolidationPacket::inspect(&config.network, &packet, [0; 32]).is_err());
    let mut changed_opening = packet.clone();
    *changed_opening.last_mut().unwrap() ^= 1;
    assert!(
        ConsolidationPacket::inspect(
            &config.network,
            &changed_opening,
            Sha256::digest(&changed_opening).into(),
        )
        .is_err()
    );
    assert_eq!(
        wallet
            .consolidation_settlement(&packet, admitted_digest, fee, None, |height| {
                assert_eq!(height, 2);
                Ok(Some(receipt2.clone()))
            })
            .unwrap(),
        (
            statement,
            ConsolidationSettlement::Included {
                block: included,
                checkpoint_covered: false,
            },
        )
    );
    assert_eq!(
        wallet
            .consolidation_settlement(&packet, admitted_digest, fee, None, |_| Ok(None))
            .unwrap(),
        (statement, ConsolidationSettlement::Pending)
    );
    assert!(
        wallet
            .consolidation_settlement(&packet, admitted_digest, fee + 1, None, |_| unreachable!())
            .is_err()
    );
    assert!(
        wallet
            .consolidation_settlement(&packet, [0; 32], fee, None, |_| unreachable!())
            .is_err()
    );
    assert_eq!(
        wallet
            .authenticated_payment_receipt(2, &receipt2, statement)
            .unwrap()
            .block_id,
        h2.id().unwrap()
    );

    assert_eq!(
        wallet
            .sip_batch_original_status(&index, batch_id, 0)
            .unwrap(),
        SipBatchOriginal::InputUnavailable,
    );
    assert_eq!(
        wallet.sip_batch_pending_change(&index, |_| true).unwrap(),
        0
    );
    let mut fork = block;
    fork.rewards[0].commitment = common::digest(821002);
    fork.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    let (alternate, receipt3) = qualified_block(
        &config,
        &context,
        fork.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let mut rewound = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    rewound
        .append(&alternate.encode().unwrap(), &receipt3)
        .unwrap();
    assert!(
        rewound
            .authenticated_payment_receipt(2, &receipt2, statement)
            .is_err()
    );
    assert_eq!(
        rewound
            .sip_batch_original_status(&index, batch_id, 0)
            .unwrap(),
        SipBatchOriginal::AnchorUnavailable
    );
    assert_eq!(
        rewound.sip_batch_pending_change(&index, |_| true).unwrap(),
        0
    );

    // Reopen assumed authenticated test floor records on the two histories.
    let floor_record = |snapshot: Snapshot| {
        let mut bytes = [0; 72];
        bytes[..32].copy_from_slice(&id);
        bytes[32..40].copy_from_slice(&snapshot.height.to_le_bytes());
        bytes[40..].copy_from_slice(&snapshot.block_id);
        bytes
    };
    let earlier_floor = wallet
        .restore_local_checkpoint(&floor_record(anchor))
        .unwrap();
    let rival_anchor = rewound.tip_snapshot().selector;
    let rival_floor = rewound
        .restore_local_checkpoint(&floor_record(rival_anchor))
        .unwrap();
    let paid_floor = wallet
        .restore_local_checkpoint(&floor_record(included))
        .unwrap();
    let inclusion = |id| wallet.authenticated_payment_receipt(2, &receipt2, id).ok();
    for (candidate, floor) in [(&index, earlier_floor), (&unsigned_index, paid_floor)] {
        assert!(
            wallet
                .finalize_sip_batch(candidate, batch_id, floor, inclusion, |_| false)
                .unwrap()
                .is_none()
        );
    }
    assert!(
        wallet
            .finalize_sip_batch(&index, batch_id, paid_floor, |_| None, |_| false)
            .unwrap()
            .is_none()
    );
    assert!(
        rewound
            .finalize_sip_batch(&index, batch_id, paid_floor, inclusion, |_| false)
            .is_err()
    );
    let paid = wallet
        .finalize_sip_batch(&index, batch_id, paid_floor, inclusion, |_| false)
        .unwrap()
        .unwrap();
    assert_eq!(paid.id(), batch_id);
    assert_eq!(paid.checkpoint(), included);
    assert_eq!(paid.inclusions(), &[(statement, included)]);

    use ed25519_dalek::SigningKey;
    use siworld_native_wallet_engine::{
        consolidation_auth::{
            ConsolidationChallenge, ConsolidationRequest, consolidation_reservation_digest,
            verify_consolidation_request,
        },
        consolidation_reservations::{ForegroundReleaseDraft, ReservationVersion},
    };
    let server = SigningKey::from_bytes(&[12; 32]);
    let authority = ConsolidationAuthority {
        network: config.network,
        genesis: id,
        identity: server.verifying_key().to_bytes(),
    };
    let sender = ConsolidationSigner::new(&[42; 32], &[5; 32], authority);
    let other_device = ConsolidationSigner::new(&[42; 32], &[6; 32], authority);
    let other = [92; 32];
    let consolidating = [93; 32];
    let initial = ReservationSnapshot::new(vec![
        InputReservation {
            operation: other,
            kind: ReservationKind::Foreground,
            inputs: vec![common::digest(900001)],
        },
        InputReservation {
            operation: consolidating,
            kind: ReservationKind::Consolidation,
            inputs: vec![common::digest(900002), common::digest(900003)],
        },
    ])
    .unwrap();
    let open = |signer, revision, bytes: &[u8]| {
        let version = ReservationVersion {
            revision,
            digest: consolidation_reservation_digest(bytes),
        };
        ReservationSnapshot::open_coordinated(signer, version, bytes, &[consolidating], None)
            .unwrap()
            .0
    };
    let initial_envelope = initial.seal_next(&sender, 0).unwrap();
    let base = open(&sender, 1, &initial_envelope);
    let admitted = base
        .stage_foreground_addition(&sender, batch_id, &[owned_input], &[], Some(&[]))
        .unwrap();
    let other_admission = base
        .stage_foreground_addition(&sender, [94; 32], &[owned_input], &[], Some(&[]))
        .unwrap();
    let wrong_inputs = base
        .stage_foreground_addition(&sender, batch_id, &[common::digest(900004)], &[], Some(&[]))
        .unwrap();
    let shared = open(&sender, 2, admitted.envelope());
    assert!(
        shared
            .after_foreground_finalization(&sender, &other_admission, &paid)
            .is_err()
    );
    assert!(
        shared
            .after_foreground_finalization(&sender, &wrong_inputs, &paid)
            .is_err()
    );
    let other_read = open(&other_device, 2, admitted.envelope());
    assert!(
        other_read
            .after_foreground_finalization(&other_device, &admitted, &paid)
            .is_err()
    );
    assert!(
        base.after_foreground_finalization(&sender, &admitted, &paid)
            .is_err()
    );
    let release = shared
        .after_foreground_finalization(&sender, &admitted, &paid)
        .unwrap();
    assert!(release.entries() == initial.entries());
    assert_eq!(shared.entries().len(), 3);
    assert_eq!(
        index.reserved_inputs().copied().collect::<Vec<_>>(),
        [owned_input]
    );
    let absent = open(&sender, 3, &release.seal_next(&sender, 2).unwrap());
    assert!(
        absent
            .after_foreground_finalization(&sender, &admitted, &paid)
            .is_err()
    );

    let draft = shared
        .stage_foreground_release(&sender, &admitted, &paid)
        .unwrap();
    let stored = draft.encode().unwrap();
    assert!(ForegroundReleaseDraft::open(&other_device, &stored, batch_id).is_err());
    assert!(ForegroundReleaseDraft::open(&sender, &stored, other).is_err());
    let mut corrupted = stored.to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(ForegroundReleaseDraft::open(&sender, &corrupted, batch_id).is_err());
    let recovered = ForegroundReleaseDraft::open(&sender, &stored, batch_id).unwrap();
    assert_eq!(recovered.envelope(), draft.envelope());
    assert_eq!(recovered.encode().unwrap(), stored);
    assert!(recovered.can_retry(&sender, &shared).unwrap());
    assert!(!recovered.can_retry(&sender, &absent).unwrap());
    let request = recovered.request();
    let ConsolidationRequest::ReleaseForeground(exact) = request else {
        unreachable!();
    };
    assert_eq!(exact.revision, 2);
    assert_eq!(exact.operation, batch_id);
    assert_eq!(
        exact.base_digest,
        consolidation_reservation_digest(admitted.envelope())
    );
    assert_eq!(
        exact.reservation_digest,
        consolidation_reservation_digest(recovered.envelope())
    );
    let challenge = ConsolidationChallenge {
        authority,
        expires_at: 120,
        nonce: [9; 32],
    };
    let signed = sender.sign(challenge, request).unwrap();
    let altered = siworld_native_wallet_engine::consolidation_auth::ForegroundRelease {
        base_digest: [7; 32],
        ..exact
    };
    for update in [
        ConsolidationRequest::ReleaseForeground(exact),
        ConsolidationRequest::ReleaseForeground(altered),
        ConsolidationRequest::UpdateForeground {
            revision: exact.revision,
            operation: exact.operation,
            reservation_digest: exact.reservation_digest,
        },
    ] {
        let expected =
            matches!(update, ConsolidationRequest::ReleaseForeground(release) if release == exact);
        assert_eq!(
            verify_consolidation_request(
                authority,
                sender.principal(),
                challenge,
                update,
                &signed,
                100
            )
            .is_ok(),
            expected,
        );
    }

    let read_challenge = ConsolidationChallenge {
        nonce: [10; 32],
        ..challenge
    };
    let read = recovered.read_request(&sender, read_challenge).unwrap();
    let read_client = sender.sign(read_challenge, read.operation()).unwrap();
    for unrelated in [
        (sender.principal(), altered),
        (other_device.principal(), exact),
    ] {
        assert!(
            read.sign_committed(&read_client, (authority, &server), 101, unrelated)
                .is_err()
        );
    }
    let acknowledged = read
        .sign_committed(
            &read_client,
            (authority, &server),
            101,
            (sender.principal(), exact),
        )
        .unwrap();
    let committed = open(&sender, 3, recovered.envelope());
    let later = open(&sender, 4, &release.seal_next(&sender, 3).unwrap());
    assert!(committed.entries() == initial.entries());
    for snapshot in [&committed, &later] {
        assert!(
            recovered
                .verify_committed(&sender, read, &acknowledged, 102, snapshot)
                .is_ok()
        );
    }
    for snapshot in [&base, &shared, &absent] {
        assert!(
            recovered
                .verify_committed(&sender, read, &acknowledged, 102, snapshot)
                .is_err()
        );
    }
    assert!(
        recovered
            .verify_committed(&sender, read, &acknowledged, 120, &committed)
            .is_err()
    );
    assert!(
        recovered
            .verify_committed(&sender, read, &[0; 64], 102, &committed)
            .is_err()
    );
    let new_challenge = ConsolidationChallenge {
        nonce: [11; 32],
        ..challenge
    };
    let recovered_read = recovered.read_request(&sender, new_challenge).unwrap();
    assert!(
        recovered
            .verify_committed(&sender, recovered_read, &acknowledged, 102, &later)
            .is_err()
    );
    let resumed_signature = recovered_read
        .sign_committed(
            &sender
                .sign(new_challenge, recovered_read.operation())
                .unwrap(),
            (authority, &server),
            103,
            (sender.principal(), exact),
        )
        .unwrap();
    assert!(
        recovered
            .verify_committed(&sender, recovered_read, &resumed_signature, 104, &later)
            .is_ok()
    );

    assert_eq!(
        rewound
            .consolidation_settlement(&packet, admitted_digest, fee, None, |_| unreachable!())
            .unwrap(),
        (statement, ConsolidationSettlement::Pending)
    );
    assert!(
        rewound
            .consolidation_settlement(&packet, admitted_digest, fee, Some(earlier_floor), |_| {
                unreachable!()
            })
            .is_err()
    );
    fork.rewards[0].commitment = common::digest(821003);
    let (fork_h2, fork_receipt2) = qualified_block(
        &config,
        &context,
        fork,
        2,
        rival_anchor.block_id,
        alternate.timestamp,
    );
    let mut later_fork = rewound.fork(Zeroizing::new([42; 32]), 0).unwrap();
    later_fork
        .append(&fork_h2.encode().unwrap(), &fork_receipt2)
        .unwrap();
    let later_anchor = later_fork.tip_snapshot().selector;
    let later_floor = later_fork
        .restore_local_checkpoint(&floor_record(later_anchor))
        .unwrap();
    assert_eq!(
        later_fork
            .consolidation_settlement(&packet, admitted_digest, fee, Some(later_floor), |_| Ok(
                None
            ))
            .unwrap(),
        (statement, ConsolidationSettlement::Pending)
    );
    assert!(
        later_fork
            .consolidation_settlement(&packet, admitted_digest, fee, Some(later_floor), |_| {
                Ok(Some(receipt2.clone()))
            })
            .is_err()
    );
    assert_eq!(
        later_fork
            .consolidation_settlement(&packet, admitted_digest, fee, Some(later_floor), |height| {
                assert_eq!(height, 2);
                Ok(Some(fork_receipt2.clone()))
            })
            .unwrap(),
        (
            statement,
            ConsolidationSettlement::FinalAbsent(later_anchor)
        )
    );
    assert!(
        wallet
            .stage_sip_batch_final_absences(&index, earlier_floor, |_| true)
            .unwrap()
            .is_none()
    );
    assert!(
        rewound
            .stage_sip_batch_final_absences(&index, earlier_floor, |_| true)
            .is_err()
    );
    assert!(
        rewound
            .stage_sip_batch_final_absences(&index, rival_floor, |_| false)
            .unwrap()
            .is_none()
    );

    let release = |chain: &Eng2LightState, floor, receipt: Option<Vec<u8>>| {
        chain.consolidation_release_checkpoint(&packet, admitted_digest, fee, floor, |_| {
            Ok(receipt.clone())
        })
    };
    assert_eq!(release(&wallet, None, None).unwrap(), None);
    assert_eq!(
        release(&wallet, Some(earlier_floor), Some(receipt2.clone())).unwrap(),
        None
    );
    assert_eq!(
        release(&wallet, Some(paid_floor), Some(receipt2.clone())).unwrap(),
        Some(paid_floor.anchor())
    );
    assert!(release(&rewound, Some(earlier_floor), None).is_err());
    assert_eq!(release(&later_fork, Some(later_floor), None).unwrap(), None);
    assert!(release(&later_fork, Some(later_floor), Some(receipt2.clone())).is_err());
    assert_eq!(
        release(&later_fork, Some(later_floor), Some(fork_receipt2.clone())).unwrap(),
        Some(later_floor.anchor())
    );
    {
        use siworld_native_wallet_engine::{
            consolidation_budget::{ConsolidationFee, ConsolidationUsage},
            consolidation_settlement::ConsolidationAdmissionRecord,
        };
        let admitted = ConsolidationAdmissionRecord {
            wallet: [61; 32],
            origin_device: [62; 32],
            operation: batch_id,
            packet: &packet,
            packet_digest: admitted_digest,
            fee_atoms: fee,
            released: false,
        };
        assert_eq!(
            wallet
                .consolidation_release_fee(admitted, earlier_floor, |_| Ok(Some(receipt2.clone())))
                .unwrap(),
            None,
        );
        let paid = wallet
            .consolidation_release_fee(admitted, paid_floor, |_| Ok(Some(receipt2.clone())))
            .unwrap()
            .unwrap();
        assert_eq!(paid.statement_id, statement);
        assert_eq!(paid.origin_device, admitted.origin_device);
        assert_eq!(
            paid.fee,
            ConsolidationFee::Included {
                atoms: fee,
                at: h2.timestamp
            }
        );
        let own = ConsolidationUsage::from_coordinated_journal(
            h2.timestamp,
            admitted.origin_device,
            [paid, paid],
        )
        .unwrap();
        assert_eq!(own.window_spent_atoms, u128::from(fee));
        assert_eq!(own.total_spent_atoms, u128::from(fee));
        assert_eq!(own.in_flight, 0);
        assert_eq!(
            ConsolidationUsage::from_coordinated_journal(h2.timestamp, [63; 32], [paid]).unwrap(),
            ConsolidationUsage::default(),
        );
        let absent = later_fork
            .consolidation_release_fee(admitted, later_floor, |_| Ok(Some(fork_receipt2.clone())))
            .unwrap()
            .unwrap();
        assert_eq!(absent.fee, ConsolidationFee::FinalAbsent);
        assert_eq!(absent.statement_id, statement);
        assert_eq!(absent.origin_device, admitted.origin_device);
    }

    let packet_hash = *blake3::hash(&packet).as_bytes();
    let detached = postcard::to_allocvec(&(
        *b"SW2SIX03",
        scope,
        2u64,
        &rows,
        [(
            batch_id,
            0u32,
            statement,
            123u64,
            anchor.height,
            anchor.block_id,
            packet_hash,
        )]
        .as_slice(),
    ))
    .unwrap();
    let detached_index = rewound.open_sip_batch_index(Some(&detached)).unwrap();
    for (original, is_detached) in [(&index, false), (&detached_index, true)] {
        let updated = rewound
            .stage_sip_batch_final_absences(original, rival_floor, |id| id == statement)
            .unwrap()
            .unwrap();
        let saved = rewound.open_sip_batch_index(Some(&updated)).unwrap();
        assert_eq!(saved.revision(), 3);
        assert_eq!(
            saved.final_absence_checkpoint(statement),
            Some(rival_anchor)
        );
        assert_eq!(
            saved.reserved_inputs().copied().collect::<Vec<_>>(),
            vec![owned_input]
        );
        assert_eq!(saved.in_flight_attempts(|_| false), 1);
        assert!(
            rewound
                .current_sip_batch_final_absences(&saved, rival_floor, |_| false)
                .unwrap()
                .is_empty()
        );
        assert!(
            wallet
                .current_sip_batch_final_absences(&saved, earlier_floor, |_| true)
                .unwrap()
                .is_empty()
        );
        let attempt = saved.attempt(&batch_id, 0).unwrap();
        assert_eq!(attempt.statement_id(), statement);
        if is_detached {
            assert_eq!(attempt.packet_reference(), Some(packet_hash));
            rewound
                .check_sip_batch_detached_packet(&saved, batch_id, 0, &packet)
                .unwrap();
        } else {
            assert_eq!(attempt.inline_packet(), Some(packet.as_slice()));
        }
        assert!(
            rewound
                .stage_sip_batch_final_absences(&saved, rival_floor, |_| true)
                .unwrap()
                .is_none()
        );
        let again = saved.stage_retry(batch_id, 0, 124).unwrap();
        let persisted = rewound.open_sip_batch_index(Some(&again)).unwrap();
        assert_eq!(
            persisted.final_absence_checkpoint(statement),
            Some(rival_anchor)
        );
        assert_eq!(persisted.attempt(&batch_id, 0).unwrap().attempted_at(), 124);
    }
    assert_eq!(index.reserved_inputs().count(), 1);
    assert_eq!(
        index.attempt(&batch_id, 0).unwrap().inline_packet(),
        Some(packet.as_slice())
    );
}

#[test]
fn payment_anchor_lifetime_rejects_the_exact_expiry_and_future_boundaries() {
    use siworld_native_wallet_engine::{eng2_light::PaymentAnchor, state::SNAPSHOT_WINDOW};
    let anchor = PaymentAnchor {
        network: [3; 32],
        snapshot: Snapshot {
            height: 9,
            block_id: [4; 32],
        },
    };
    assert_eq!(
        anchor.last_possible_inclusion(),
        Some(9 + SNAPSHOT_WINDOW as u64)
    );
    assert_eq!(
        PaymentAnchor {
            snapshot: Snapshot {
                height: u64::MAX,
                ..anchor.snapshot
            },
            ..anchor
        }
        .last_possible_inclusion(),
        None
    );
    assert!(anchor.check_lifetime([3; 32], 9).is_ok());
    assert!(
        anchor
            .check_lifetime([3; 32], 9 + SNAPSHOT_WINDOW as u64 - 1)
            .is_ok()
    );
    assert!(
        anchor
            .check_lifetime([3; 32], 9 + SNAPSHOT_WINDOW as u64)
            .is_err()
    );
    assert!(anchor.check_lifetime([3; 32], 8).is_err());
    assert!(anchor.check_lifetime([8; 32], 9).is_err());
    assert!(anchor.check_lifetime([3; 32], u64::MAX).is_err());
}

#[test]
fn payment_inclusion_requires_a_committed_header_and_body_authenticated_statement() {
    let (config, genesis, id, block) = fixture();
    let statement = block.transactions[0].record.clone();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let mut wallet = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    assert!(wallet.payment_receipt(1, &receipt, [0; 32]).is_err());
    wallet.append(&header.encode().unwrap(), &receipt).unwrap();
    let mut statement = statement;
    statement.snapshot = Snapshot {
        height: 0,
        block_id: id,
    };
    let transaction = statement.statement_id(&config.network);
    let included: serde_json::Value =
        serde_json::from_str(&wallet.payment_receipt(1, &receipt, transaction).unwrap()).unwrap();
    assert_eq!(included["statement_id"], hex(&transaction));
    assert_eq!(included["block_id"], hex(&wallet.tip()));
    assert_eq!(included["receipt_authenticated"], true);
    assert_eq!(included["full_node_consensus_verified"], false);
    assert!(wallet.payment_inclusion_valid(1, wallet.tip()));
    assert!(!wallet.payment_inclusion_valid(1, id));
    assert!(!wallet.payment_inclusion_valid(2, wallet.tip()));
    assert!(wallet.payment_receipt(1, &receipt, [8; 32]).is_err());
    let mut corrupt = receipt;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(wallet.payment_receipt(1, &corrupt, transaction).is_err());
}

#[test]
fn another_address_reuses_only_headers_that_were_checked_before() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let (header, receipt) =
        qualified_block(&config, &context, block, 1, id, config.genesis_timestamp);
    let raw = header.encode().unwrap();
    let new =
        |account| Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), account).unwrap();
    let mut first = new(0);
    assert_eq!(first.verified_headers().unwrap().height(), 0);
    let none = first.verified_headers().unwrap();
    first.append(&raw, &receipt).unwrap();
    let known = first.verified_headers().unwrap();
    assert_eq!(known.height(), 1);
    // The same nonce rule holds for a header that is not in the list, even
    // when everything else is the same.
    let mut weak = header.clone();
    weak.nonce = (0..4096)
        .find(|nonce| {
            !pow::meets_target(
                &pow::pow_hash(&weak.pow_seed().unwrap(), *nonce, config.pow_iterations),
                &weak.target,
            )
        })
        .unwrap();
    let mut second = new(1);
    let before = second.local_cache().unwrap();
    for list in [&none, &known] {
        let error = second
            .append_with_known_headers(&weak.encode().unwrap(), &receipt, list, |_| ())
            .unwrap_err();
        assert!(error.contains("work"));
    }
    // A known header does not excuse a damaged receipt.
    let mut damaged = receipt.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(
        second
            .append_with_known_headers(&raw, &damaged, &known, |_| ())
            .is_err()
    );
    assert_eq!(second.local_cache().unwrap().as_slice(), before.as_slice());
    second
        .append_with_known_headers(&raw, &receipt, &known, |_| ())
        .unwrap();
    assert!(
        second
            .append_with_known_headers(&raw, &receipt, &known, |_| ())
            .is_err()
    );
    let mut full = new(1);
    full.append(&raw, &receipt).unwrap();
    assert_eq!(
        second.local_cache().unwrap().as_slice(),
        full.local_cache().unwrap().as_slice()
    );
    // An unknown header is computed as usual.
    let mut third = new(2);
    third
        .append_with_known_headers(&raw, &receipt, &none, |_| ())
        .unwrap();
    assert_eq!(third.tip(), first.tip());
}
#[test]
fn isolated_cached_prefix_replays_a_branch_without_mutating_the_accepted_wallet() {
    let (config, genesis, id, block) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut empty = block.clone();
    empty.rewards[0].commitment = common::digest(810001);
    empty.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    let (first, first_receipt) = qualified_block(
        &config,
        &context,
        empty.clone(),
        1,
        id,
        config.genesis_timestamp,
    );
    let mut accepted = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    accepted
        .append(&first.encode().unwrap(), &first_receipt)
        .unwrap();
    let checkpoint = accepted.tip_snapshot().selector;
    let cached = accepted.local_cache().unwrap();
    let (original, original_receipt) = qualified_block(
        &config,
        &context,
        block,
        2,
        first.id().unwrap(),
        first.timestamp,
    );
    accepted
        .append(&original.encode().unwrap(), &original_receipt)
        .unwrap();
    let before = accepted.local_cache().unwrap();
    let balance: serde_json::Value =
        serde_json::from_str(&accepted.balance_json().unwrap()).unwrap();
    assert_eq!(balance["rows"][0]["available_atoms"], "100000000000");
    for wrong in [
        Snapshot {
            height: 0,
            block_id: id,
        },
        Snapshot {
            height: 1,
            block_id: [8; 32],
        },
        Snapshot {
            height: 3,
            block_id: original.id().unwrap(),
        },
    ] {
        assert!(
            accepted
                .fork_local_cache(&genesis, id, Zeroizing::new([42; 32]), 0, &cached, wrong)
                .is_err()
        );
    }
    assert!(
        accepted
            .fork_local_cache(
                &genesis,
                id,
                Zeroizing::new([42; 32]),
                1,
                &cached,
                checkpoint
            )
            .is_err()
    );
    assert!(
        accepted
            .fork_local_cache(
                &genesis,
                id,
                Zeroizing::new([43; 32]),
                0,
                &cached,
                checkpoint
            )
            .is_err()
    );
    let mut foreign_config = config.clone();
    foreign_config.target_interval += 1;
    let (foreign_genesis, foreign_id) = self::genesis(&foreign_config);
    assert!(
        accepted
            .fork_local_cache(
                &foreign_genesis,
                foreign_id,
                Zeroizing::new([42; 32]),
                0,
                &cached,
                checkpoint
            )
            .is_err()
    );
    let mut corrupted = cached.to_vec();
    corrupted[0] ^= 1;
    assert!(
        accepted
            .fork_local_cache(
                &genesis,
                id,
                Zeroizing::new([42; 32]),
                0,
                &corrupted,
                checkpoint
            )
            .is_err()
    );
    let mut candidate = accepted
        .fork_local_cache(
            &genesis,
            id,
            Zeroizing::new([42; 32]),
            0,
            &cached,
            checkpoint,
        )
        .unwrap();
    assert_eq!(candidate.height(), 1);
    assert_eq!(candidate.wallet().receipts().len(), 0);
    assert!(
        candidate
            .check_head(1, candidate.tip(), Some(&accepted))
            .is_err()
    );
    empty.rewards[4].commitment = common::digest(820004);
    let (alternate, alternate_receipt) = qualified_block(
        &config,
        &context,
        empty.clone(),
        2,
        first.id().unwrap(),
        first.timestamp,
    );
    let mut bad = alternate_receipt.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(
        candidate
            .append(&alternate.encode().unwrap(), &bad)
            .is_err()
    );
    assert_eq!(
        candidate.local_cache().unwrap().as_slice(),
        cached.as_slice()
    );
    candidate
        .append(&alternate.encode().unwrap(), &alternate_receipt)
        .unwrap();
    assert_eq!(candidate.cumulative_work(), accepted.cumulative_work());
    assert!(
        candidate
            .check_head(2, candidate.tip(), Some(&accepted))
            .is_err()
    );
    let (third, third_receipt) = qualified_block(
        &config,
        &context,
        empty,
        3,
        alternate.id().unwrap(),
        alternate.timestamp,
    );
    candidate
        .append(&third.encode().unwrap(), &third_receipt)
        .unwrap();
    candidate
        .check_head(3, third.id().unwrap(), Some(&accepted))
        .unwrap();
    assert!(candidate.cumulative_work() > accepted.cumulative_work());
    assert_ne!(candidate.root(), accepted.root());
    assert!(candidate.wallet().receipts().is_empty());
    // Dropping/reopening this synthetic candidate models private cache lifetime;
    // it does not model a real browser's five-minute automatic lock timer.
    let saved_candidate = candidate.local_cache().unwrap();
    drop(candidate);
    let reopened =
        Eng2LightState::open_local(&genesis, id, Zeroizing::new([42; 32]), 0, &saved_candidate)
            .unwrap();
    reopened
        .check_head(3, third.id().unwrap(), Some(&accepted))
        .unwrap();
    assert!(reopened.wallet().receipts().is_empty());
    assert_eq!(
        accepted.local_cache().unwrap().as_slice(),
        before.as_slice()
    );
    assert_eq!(accepted.wallet().receipts().len(), 1);
}

#[test]
fn cached_candidate_bounds_include_24_blocks_plus_seven_prefix_replay_blocks() {
    let (config, genesis, id, mut block) = fixture();
    block.rewards[0].commitment = common::digest(830001);
    block.rewards[0].ciphertext = [0; REWARD_CIPHERTEXT_BYTES];
    let context = Context::from_genesis(&genesis, id).unwrap();
    let mut accepted = Eng2LightState::new(&genesis, id, Zeroizing::new([42; 32]), 0).unwrap();
    let genesis_cache = accepted.local_cache().unwrap();
    let mut first_cache = None;
    let mut first_tip = id;
    let mut parent = id;
    let mut timestamp = config.genesis_timestamp;
    for height in 1..=32 {
        let (header, receipt) =
            qualified_block(&config, &context, block.clone(), height, parent, timestamp);
        accepted
            .append(&header.encode().unwrap(), &receipt)
            .unwrap();
        parent = header.id().unwrap();
        timestamp = header.timestamp;
        if height == 1 {
            first_cache = Some(accepted.local_cache().unwrap());
            first_tip = parent;
        }
        if height == 31 {
            assert!(
                accepted
                    .fork_local_cache(
                        &genesis,
                        id,
                        Zeroizing::new([42; 32]),
                        0,
                        &genesis_cache,
                        Snapshot {
                            height: 0,
                            block_id: id
                        }
                    )
                    .is_ok()
            );
        }
    }
    let before = accepted.local_cache().unwrap();
    assert!(
        accepted
            .fork_local_cache(
                &genesis,
                id,
                Zeroizing::new([42; 32]),
                0,
                &genesis_cache,
                Snapshot {
                    height: 0,
                    block_id: id
                }
            )
            .is_err()
    );
    let prefix = accepted
        .fork_local_cache(
            &genesis,
            id,
            Zeroizing::new([42; 32]),
            0,
            first_cache.as_ref().unwrap(),
            Snapshot {
                height: 1,
                block_id: first_tip,
            },
        )
        .unwrap();
    assert_eq!(prefix.height(), 1);
    assert_eq!(
        accepted.local_cache().unwrap().as_slice(),
        before.as_slice()
    );
}

#[test]
fn receipt_scanned_checkpoint_requires_current_quorum_and_survives_suffix_rollback() {
    verify_checkpoint_history(false);
}

#[test]
fn browser_randomx_authenticates_checkpoint_and_receipts_without_crediting_work() {
    verify_checkpoint_history(true);
}

fn verify_checkpoint_history(browser_randomx: bool) {
    use libcrux_ml_dsa::ml_dsa_65;
    use native::multi_asset::{F, Hasher};
    use p3_field::PrimeCharacteristicRing;
    use siworld_native_wallet_engine::{
        eng2_certificate::{Certificate, Statement, Vote},
        eng2_governance::GovernanceState,
        wallet::Wallet,
    };
    let (config, block) = common::fixture_slots(16);
    let config = if browser_randomx {
        let mut target = [0xff; 32];
        target[..3].fill(0);
        Config::asert_development(config.network, config.genesis_timestamp, target, 1)
            .unwrap()
            .with_siworld_randomx()
            .unwrap()
    } else {
        config
    };
    let seed = || Zeroizing::new([41; 32]);
    let destination = Wallet::from_seed(config.network, seed(), 0)
        .unwrap()
        .address();
    let signers = [1, 2, 3].map(|n| ml_dsa_65::generate_key_pair([n; 32]));
    let roster_keys = core::array::from_fn(|slot| *signers[slot].verification_key.as_ref());
    let governance = GovernanceState::new(
        config.network,
        [9; 1952],
        [10; 1952],
        roster_keys,
        destination.clone(),
        vec![destination],
    )
    .unwrap();
    let (genesis, id) = encode_genesis(
        &config,
        SlotRule::PublicGenesis,
        &governance.canonical_component_bytes().unwrap(),
    );
    let context = Context::from_genesis(&genesis, id).unwrap();
    let new = if browser_randomx {
        Eng2LightState::new_for_browser
    } else {
        Eng2LightState::new
    };
    let open = if browser_randomx {
        Eng2LightState::open_local_for_browser
    } else {
        Eng2LightState::open_local
    };
    let mut wallet = new(&genesis, id, seed(), 0).unwrap();
    let mut provisional_receipts = Vec::new();
    let mut parent_stamp = config.genesis_timestamp;
    let mut prefix = None;
    for height in 1..=36 {
        let mut candidate = block.clone();
        let settlement_packet = if browser_randomx && matches!(height, 12 | 13) {
            let fee = 339_452;
            let tx = &mut candidate.transactions[0];
            tx.record.snapshot = Snapshot {
                height: height - 1,
                block_id: wallet.tip(),
            };
            tx.record.fee_commit = encode_digest(&Hasher::new().fee_commit(fee, &[F::ZERO; 8]));
            let statement = tx.record.statement_id(&config.network);
            let sidecar = Sidecar {
                transaction_id: statement,
                fee,
                blind: [0; 8],
            };
            let mut packet = tx.encode_envelope(&config.network).unwrap();
            packet.extend_from_slice(&sidecar.encode().unwrap());
            Some((packet, fee, statement))
        } else {
            None
        };
        let (header, receipt) = qualified_block(
            &config,
            &context,
            candidate,
            height,
            wallet.tip(),
            parent_stamp,
        );
        if browser_randomx && height == 1 {
            let mut desktop = Eng2LightState::new(&genesis, id, seed(), 0).unwrap();
            assert_eq!(
                desktop
                    .append(&header.encode().unwrap(), &receipt)
                    .unwrap_err(),
                "eng2 wallet header work rejected"
            );
            let mut broken = header.clone();
            broken.parent = [42; 32];
            assert!(wallet.append(&broken.encode().unwrap(), &receipt).is_err());
            let mut broken = header.clone();
            broken.target = [0xff; 32];
            assert!(wallet.append(&broken.encode().unwrap(), &receipt).is_err());
        }
        if let Some(packet) = settlement_packet {
            provisional_receipts.push((header.clone(), receipt.clone(), packet));
        }
        wallet.append(&header.encode().unwrap(), &receipt).unwrap();
        parent_stamp = header.timestamp;
        if height == 12 {
            prefix = Some(wallet.fork(seed(), 0).unwrap());
        }
    }
    let block_at = |height| wallet.header(height).unwrap().id().unwrap();
    let signed = |statement: Statement| {
        let frame = statement.encode().unwrap();
        let votes = [0, 2].map(|slot: u8| Vote {
            slot,
            signature: *ml_dsa_65::sign(
                &signers[slot as usize].signing_key,
                &frame,
                Statement::signing_context(),
                [11 + slot; 32],
            )
            .unwrap()
            .as_ref(),
        });
        Certificate { statement, votes }
    };
    let statement = Statement {
        network: config.network,
        checkpoint_height: 12,
        checkpoint_block: block_at(12),
        authorization_height: 36,
        authorization_block: block_at(36),
        roster_sequence: 0,
        roster_digest: governance.active_roster().digest(config.network),
    };
    let proof = signed(statement.clone()).encode().unwrap();
    let floor = wallet.verify_checkpoint(&proof).unwrap();
    let orphaned = Snapshot {
        block_id: [99; 32],
        ..floor.anchor()
    };
    assert!(wallet.checkpoint_rules_out_payment_anchor(floor, orphaned));
    assert!(!wallet.checkpoint_rules_out_payment_anchor(floor, floor.anchor()));
    assert!(!wallet.checkpoint_rules_out_payment_anchor(
        floor,
        Snapshot {
            height: floor.anchor().height + 1,
            ..orphaned
        }
    ));
    if browser_randomx {
        let prefix = prefix.as_ref().unwrap();
        let cached_prefix = prefix.local_cache().unwrap();
        let rolled_back = wallet
            .fork_local_cache(&genesis, id, seed(), 0, &cached_prefix, floor.anchor())
            .unwrap();
        assert!(!rolled_back.header_pow_verified());
        assert!(rolled_back.preserves_checkpoint(floor));
        assert!(
            rolled_back
                .check_head(rolled_back.height(), rolled_back.tip(), Some(&wallet))
                .is_ok()
        );
    }
    assert_eq!(
        floor.anchor(),
        Snapshot {
            height: 12,
            block_id: block_at(12)
        }
    );
    let cached = wallet.local_cache().unwrap();
    let reopened = open(&genesis, id, seed(), 0, &cached).unwrap();
    assert_eq!(reopened.verify_checkpoint(&proof).unwrap(), floor);
    if browser_randomx {
        use serde_json::Value;
        let metadata: Value = serde_json::from_str(&reopened.balance_json().unwrap()).unwrap();
        assert_eq!(metadata["header_pow_verified"], false);
        assert_eq!(
            reopened.cumulative_work(),
            wallet.fresh(seed(), 0).unwrap().cumulative_work()
        );
        assert!(Eng2LightState::open_local(&genesis, id, seed(), 0, &cached).is_err());
        for (header, mut bytes, (packet, fee, statement)) in provisional_receipts {
            let inclusion = reopened
                .authenticated_payment_receipt(header.height, &bytes, statement)
                .unwrap();
            assert_eq!(
                reopened.checkpoint_covers_inclusion(floor, inclusion),
                header.height == 12
            );
            let digest = Sha256::digest(&packet).into();
            let receipt = |height| {
                assert_eq!(height, header.height);
                Ok(Some(bytes.clone()))
            };
            assert_eq!(
                reopened
                    .consolidation_settlement(&packet, digest, fee, None, receipt)
                    .unwrap(),
                (statement, ConsolidationSettlement::Provisional(inclusion))
            );
            let expected = if header.height == 12 {
                ConsolidationSettlement::Included {
                    block: inclusion,
                    checkpoint_covered: true,
                }
            } else {
                ConsolidationSettlement::Provisional(inclusion)
            };
            assert_eq!(
                reopened
                    .consolidation_settlement(&packet, digest, fee, Some(floor), receipt)
                    .unwrap(),
                (statement, expected)
            );
            assert!(
                reopened
                    .authenticated_payment_receipt(header.height, &bytes, [7; 32])
                    .is_err()
            );
            *bytes.last_mut().unwrap() ^= 1;
            assert!(
                reopened
                    .authenticated_payment_receipt(header.height, &bytes, statement)
                    .is_err()
            );
        }
    }
    let mut rival = new(&genesis, id, seed(), 0).unwrap();
    let mut rival_stamp = config.genesis_timestamp;
    for height in 1..=36 {
        let (header, receipt) = qualified_block_with_commitment(
            &config,
            &context,
            block.clone(),
            height,
            rival.tip(),
            rival_stamp,
            [10; 32],
        );
        rival.append(&header.encode().unwrap(), &receipt).unwrap();
        rival_stamp = header.timestamp;
    }
    let conflict = signed(Statement {
        checkpoint_block: rival.header(12).unwrap().id().unwrap(),
        authorization_block: rival.header(36).unwrap().id().unwrap(),
        ..statement.clone()
    })
    .encode()
    .unwrap();
    assert!(
        !wallet
            .checkpoint_conflicts(floor, &reopened, &proof)
            .unwrap()
    );
    assert!(
        wallet
            .checkpoint_conflicts(floor, &rival, &conflict)
            .unwrap()
    );
    assert!(wallet.checkpoint_conflicts(floor, &rival, &proof).is_err());
    assert!(wallet.verify_checkpoint(&conflict).is_err());
    assert!(!rival.preserves_checkpoint(floor));
    assert!(!rival.checkpoint_rules_out_payment_anchor(floor, orphaned));
    let rival_floor = rival.verify_checkpoint(&conflict).unwrap();
    assert!(rival.checkpoint_rules_out_payment_anchor(rival_floor, floor.anchor()));
    let mut unable_to_verify = proof;
    unable_to_verify[159] ^= 1;
    assert!(wallet.verify_checkpoint(&unable_to_verify).is_err());
    for altered in [
        Statement {
            authorization_block: [5; 32],
            ..statement.clone()
        },
        Statement {
            checkpoint_block: [5; 32],
            ..statement.clone()
        },
        Statement {
            roster_sequence: 1,
            ..statement.clone()
        },
        Statement {
            authorization_height: 35,
            authorization_block: block_at(35),
            ..statement
        },
    ] {
        assert!(
            wallet
                .verify_checkpoint(&signed(altered).encode().unwrap())
                .is_err()
        );
    }
    // The origin certificate no longer has a local authorization header in
    // this view; a previously verified, locally authenticated floor survives.
    let prefix = prefix.unwrap();
    assert!(prefix.verify_checkpoint(&proof).is_err());
    assert!(prefix.preserves_checkpoint(floor));
    assert_eq!(
        prefix
            .restore_local_checkpoint(&floor.local_record())
            .unwrap(),
        floor
    );
    let fresh = Eng2LightState::new(&genesis, id, seed(), 0).unwrap();
    assert!(!fresh.preserves_checkpoint(floor));
    assert!(
        fresh
            .restore_local_checkpoint(&floor.local_record())
            .is_err()
    );
}

#[test]
fn address_search_finds_the_funded_addresses_of_one_phrase() {
    use siworld_native_wallet_engine::address_probe::{ADDRESSES, AddressProbe, listed};
    let (config, genesis, id, template) = fixture();
    let context = Context::from_genesis(&genesis, id).unwrap();
    let seed = || Zeroizing::new([42; 32]);
    let accounts = (0..ADDRESSES).collect::<Vec<_>>();
    let mut probe = AddressProbe::new(&genesis, id, &seed(), &accounts).unwrap();
    assert_eq!(listed(&probe.totals()), 1);
    let mut wallets = (0..3)
        .map(|account| Eng2LightState::new(&genesis, id, seed(), account).unwrap())
        .collect::<Vec<_>>();

    // The third address receives SIP. The first two hold nothing.
    let mut funding = template.clone();
    fixture_wallet_rewards(
        &mut funding,
        &wallets[2].wallet().address(),
        config.network,
        10,
        |i| {
            if i == 0 { 500_000_000 } else { 0 }
        },
    );
    let (first, first_receipt) =
        qualified_block(&config, &context, funding, 1, id, config.genesis_timestamp);
    let first_header = first.encode().unwrap();
    probe.append(&first_header, &first_receipt).unwrap();
    for wallet in &mut wallets {
        wallet.append(&first_header, &first_receipt).unwrap();
    }
    assert_eq!(listed(&probe.totals()), 3);
    let saved = probe.state();
    assert!(probe.append(&first_header, &first_receipt).is_err());
    assert_eq!(probe.state(), saved);

    // It pays the first address and keeps the change.
    let recipient = wallets[0].wallet().address();
    let sender = &mut wallets[2];
    let part = sender
        .sip_payment_plan(Some(100_000_000), false, &[])
        .unwrap()
        .remove(0);
    sender
        .prepare_sip_part(
            config.network,
            sender.tip_snapshot().selector,
            &recipient,
            false,
            &part,
            &[],
        )
        .unwrap();
    let packet = sender.prove_sip().unwrap();
    let (envelope, _) = packet.split_at(packet.len() - SIDECAR_BYTES);
    let mut payment = template;
    payment.transactions[0] = Transaction::decode_envelope(envelope, &config.network).unwrap();
    // The shared fixture pays its miner reward to the first address.
    let (second, second_receipt) = qualified_block(
        &config,
        &context,
        payment,
        2,
        wallets[2].tip(),
        first.timestamp,
    );
    let second_header = second.encode().unwrap();

    // A search resumed from its saved state gives the same result.
    let mut resumed = AddressProbe::new(&genesis, id, &seed(), &accounts).unwrap();
    resumed.restore(&saved).unwrap();
    assert_eq!((resumed.height(), resumed.tip()), (1, first.id().unwrap()));
    for search in [&mut probe, &mut resumed] {
        search.append(&second_header, &second_receipt).unwrap();
    }
    assert_eq!(probe.totals(), resumed.totals());
    for (wallet, total) in wallets.iter_mut().zip(probe.totals()) {
        wallet.append(&second_header, &second_receipt).unwrap();
        let expected = wallet
            .wallet()
            .receipts()
            .iter()
            .filter(|row| !row.spent)
            .map(|row| u128::from(row.note().value))
            .sum::<u128>();
        assert_eq!(total.atoms, expected);
        assert_eq!(total.used, expected > 0);
    }
    let totals = probe.totals();
    assert!(totals[0].atoms >= 100_000_000);
    assert_eq!(totals[1].atoms, 0);
    assert!(totals[2].atoms > 0 && totals[2].atoms < 400_000_000);
    assert_eq!(listed(&totals), 3);

    // One combined pass gives every address exactly its own complete wallet,
    // also when it is interrupted and continued.
    let mut lead = Eng2LightState::new(&genesis, id, seed(), 1).unwrap();
    lead.follow(&seed(), &[0, 2, 3, 4, 5, 6, 7, 8, 9]).unwrap();
    assert!(lead.follow(&seed(), &[3]).is_err());
    lead.append(&first_header, &first_receipt).unwrap();
    let (cache, record) = (lead.local_cache().unwrap(), lead.companion_cache().unwrap());
    let mut continued = Eng2LightState::open_local(&genesis, id, seed(), 1, &cache).unwrap();
    assert!(!continued.has_companions());
    assert!(
        continued
            .open_companions(&seed(), &record[..record.len() - 1])
            .is_err()
    );
    assert!(
        continued
            .open_companions(&Zeroizing::new([43; 32]), &record)
            .is_err()
    );
    continued.open_companions(&seed(), &record).unwrap();
    for lead in [&mut lead, &mut continued] {
        lead.append(&second_header, &second_receipt).unwrap();
        let mut adopted = AddressProbe::new(&genesis, id, &seed(), &accounts).unwrap();
        adopted.adopt(1, lead).unwrap();
        assert_eq!(adopted.state(), probe.state());
        let split = lead.take_companions();
        assert_eq!(split.len(), 9);
        assert_eq!(
            lead.local_cache().unwrap(),
            wallets[1].local_cache().unwrap()
        );
        for (account, state) in split {
            if let Some(alone) = wallets.get(account as usize) {
                assert_eq!(state.local_cache().unwrap(), alone.local_cache().unwrap());
                assert_eq!(state.balance_json().unwrap(), alone.balance_json().unwrap());
            }
            state.check_head(2, second.id().unwrap(), None).unwrap();
        }
    }
    assert!(continued.open_companions(&seed(), &record).is_err());

    // Another phrase or a damaged record is refused without changing the search.
    let mut damaged = saved.to_vec();
    damaged.pop();
    let before = resumed.state();
    assert!(resumed.restore(&damaged).is_err());
    assert_eq!(resumed.state(), before);
    assert!(
        AddressProbe::new(&genesis, id, &seed(), &[0])
            .unwrap()
            .restore(&saved)
            .is_err()
    );
}
