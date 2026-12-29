use super::*;
use crate::eng2::{
    genesis::FeeMode,
    runtime_export::tests::Directory,
    snapshot::{
        self,
        tests::{bootstrap, limits, populated},
    },
    state_components::Binding,
};
use native::codec::encode_digest;
use p3_field::PrimeCharacteristicRing;
use std::{
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

// Component-validation fixture only. It is not a native block, a checkpoint
// certificate, or evidence of admission to an executed canonical chain.
pub(super) fn fixture(budget: &Budget) -> ArchiveWork {
    sized_fixture(budget, 16, 0, limits())
}
fn sized_fixture(budget: &Budget, leaves: u64, spends: u64, limits: ImportLimits) -> ArchiveWork {
    let source = bootstrap();
    let genesis = Genesis::seal(
        source.chain.config.clone(),
        source.governance().clone(),
        FeeMode::LegacyMiner,
    )
    .unwrap();
    let initial = genesis.initial_state().unwrap();
    let mut state = populated(&initial);
    // Unordered values, so that the leaf order and the member order differ.
    let value = |i: u64| {
        std::array::from_fn(|n| {
            native::multi_asset::F::from_u64(
                (i + n as u64 * 7919).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 34,
            )
        })
    };
    for i in 1..=leaves {
        state.chain.leaves.push(value(i));
        assert!(state.chain.commitments.insert(encode_digest(&value(i))));
    }
    let added = state.chain.leaves.clone();
    state.chain.tree = crate::state::CommitmentTree::new();
    state
        .chain
        .tree
        .append_all(added.into_iter().map(Ok))
        .unwrap();
    for i in 1..=spends {
        assert!(state.chain.spent.insert(encode_digest(&value(leaves + i))));
    }
    state.nullifiers = crate::eng2::nullifiers::NullifierSet::rebuild(&state.chain.spent).unwrap();
    let mut roots = native::multi_asset::RecentRoots::new();
    let hasher = native::multi_asset::Hasher::new();
    for (height, tree) in [(0, &initial.chain.tree), (1, &state.chain.tree)] {
        roots.insert(
            &hasher,
            height,
            &tree.root(),
            genesis.fee_mode().base_fee(height).unwrap(),
        );
    }
    let latest = state.chain.snapshots.back_mut().unwrap();
    latest.commitment_root = encode_digest(&state.chain.tree.root());
    latest.recent_root = encode_digest(&roots.tree(&hasher).root());
    let binding = Binding {
        genesis: genesis.id(),
        rules_commitment: genesis.rules_commitment(),
        parent: genesis.id(),
    };
    let mut header = Header {
        network: state.network(),
        height: 1,
        parent: genesis.id(),
        timestamp: 300,
        target: [0xff; 32],
        body_commitment: [6; 32],
        nonce: 0,
        execution_commitment: state.execution_commitment(binding, limits.chain).unwrap(),
    };
    // The snapshot codec represents the current selector as SelfAtHeight,
    // avoiding a circular header-id dependency in the committed components.
    state.chain.tip = header.id().unwrap();
    state.chain.snapshots.back_mut().unwrap().selector.block_id = state.chain.tip;
    header.execution_commitment = state.execution_commitment(binding, limits.chain).unwrap();
    assert_eq!(state.tip(), header.id().unwrap());
    let bytes = snapshot::encode_components(
        &state.canonical_components(binding, limits.chain).unwrap(),
        limits,
    )
    .unwrap();
    let charge = ArchiveWork::charge(bytes.len(), false).unwrap();
    let reservation = budget.reserve(charge).unwrap();
    ArchiveWork {
        context: Context {
            network: state.network(),
            genesis: genesis.id(),
            rules: genesis.rules_commitment(),
            anchor: header.clone(),
            authorization: header.clone(),
            roster: state.governance().active_roster().digest(state.network()),
        },
        genesis: genesis.encode().unwrap(),
        archive: bytes,
        base: header,
        suffix: crate::eng2::store::CapturedSuffix::default(),
        limits,
        reservation,
        deferred: None,
        input_digest: [0; 32],
    }
}
fn complete(worker: &mut ArchiveWorker) -> Result<ValidatedArchive, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(result) = worker.try_complete()? {
            return Ok(result);
        }
        assert!(
            Instant::now() < deadline,
            "bounded component validation deadline exceeded"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}
#[test]
fn complete_native_reconstruction_preserves_exact_bytes_and_rejects_corrupt_components() {
    let budget = Budget::new(64 * 1024 * 1024);
    let work = fixture(&budget);
    let expected = work.archive.clone();
    let original = budget.available().unwrap();
    let mut worker = ArchiveWorker::default();
    worker.start(work).unwrap();
    let result = complete(&mut worker).unwrap();
    assert_eq!(result.snapshot_bytes(), expected);
    assert_eq!(result.anchor().height, 1);
    assert_eq!(budget.available().unwrap(), original);
    let dir = Directory::new();
    // A valid component reconstruction alone cannot become a canonical
    // candidate in an unrelated or earlier actual Store.
    assert!(result.check_current(&dir.store()).is_err());
    drop(result);
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
    let mut corrupt = fixture(&budget);
    let offset = corrupt.archive.len() - 1;
    corrupt.archive[offset] ^= 1;
    worker.start(corrupt).unwrap();
    assert!(complete(&mut worker).is_err());
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
}
#[test]
fn delayed_full_validation_keeps_actual_owner_projection_available_and_uses_one_slot() {
    let dir = Directory::new();
    let owner = Arc::new(Mutex::new(dir.store()));
    let budget = Budget::new(64 * 1024 * 1024);
    let work = fixture(&budget);
    let second = fixture(&budget);
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let mut worker = ArchiveWorker::default();
    worker
        .start_inner(work, move |_| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        })
        .unwrap();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(worker.is_busy());
    assert!(worker.try_complete().unwrap().is_none());
    assert!(worker.start(second).is_err());
    // This uses the real Store/export path while the independent full native
    // validator is delayed; it does not fabricate resident heartbeat evidence.
    for sequence in 1..=3 {
        let store = owner
            .try_lock()
            .expect("archive worker must not own canonical Store");
        assert_eq!(
            super::super::public_projection(&store, sequence, None).unwrap()["height"],
            0
        );
    }
    release_tx.send(()).unwrap();
    let validated = complete(&mut worker).unwrap();
    assert_eq!(validated.anchor().height, 1);
    drop(validated);
    assert!(!worker.is_busy());
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
}
#[test]
fn cancellation_and_drop_drain_owned_worker_and_release_shared_budget() {
    for explicit_stop in [true, false] {
        let budget = Budget::new(64 * 1024 * 1024);
        let work = fixture(&budget);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (exited_tx, exited_rx) = mpsc::sync_channel(1);
        let mut worker = ArchiveWorker::default();
        worker
            .start_inner(work, move |cancelled| {
                started_tx.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while !cancelled.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "worker cancellation deadline exceeded"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                exited_tx.send(()).unwrap();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if explicit_stop {
            worker.stop().unwrap();
            assert!(!worker.is_busy());
        }
        drop(worker);
        exited_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
    }
    assert!(ArchiveWork::charge(usize::MAX, false).is_err());
    assert!(ArchiveWork::charge(usize::MAX, true).is_err());
    assert!(
        Budget::new(1024)
            .reserve(ArchiveWork::charge(1, false).unwrap())
            .is_err()
    );
}

#[test]
fn retained_archive_releases_workspace_for_the_next_validation() {
    let probe_budget = Budget::new(64 * 1024 * 1024);
    let probe = fixture(&probe_budget);
    let workspace = 64 * 1024 * 1024 - probe_budget.available().unwrap();
    let mut metadata = Vec::with_capacity(8192);
    metadata.resize(4096, 0u8);
    assert!(metadata.capacity() > metadata.len());
    let retained = probe.archive.capacity() + metadata.capacity();
    drop(probe);
    let maximum = workspace + retained;
    let budget = Budget::new(maximum);
    let work = fixture(&budget);
    assert!(budget.reserve(workspace).is_err());
    let validated = work.validate(&AtomicBool::new(false)).unwrap();
    // A completed validation still owns its decoded state and full workspace.
    assert_eq!(budget.available().unwrap(), retained);
    let (snapshot, reservation) = validated.into_snapshot(metadata.capacity()).unwrap();
    assert_eq!(budget.available().unwrap(), maximum - retained);
    // Keeping the previous real encoded snapshot no longer retains its expired
    // validation workspace. A second actual native reconstruction can proceed.
    let next = fixture(&budget);
    let validated = next.validate(&AtomicBool::new(false)).unwrap();
    assert_eq!(validated.snapshot_bytes(), snapshot);
    assert_eq!(budget.available().unwrap(), 0);
    drop(validated);
    assert_eq!(budget.available().unwrap(), maximum - retained);
    assert!(budget.reserve(maximum - retained + 1).is_err());
    assert_eq!(snapshot.capacity() + metadata.capacity(), retained);
    drop((snapshot, metadata, reservation));
    assert_eq!(budget.available().unwrap(), maximum);
}

#[test]
fn retained_archive_failures_release_charges_without_borrowing_live_bytes() {
    let maximum = 64 * 1024 * 1024;
    let budget = Budget::new(maximum);
    let mut work = fixture(&budget);
    let last = work.archive.len() - 1;
    work.archive[last] ^= 1;
    assert!(work.validate(&AtomicBool::new(false)).is_err());
    assert_eq!(budget.available().unwrap(), maximum);
    let validated = fixture(&budget).validate(&AtomicBool::new(false)).unwrap();
    assert!(validated.into_snapshot(usize::MAX).is_err());
    assert_eq!(budget.available().unwrap(), maximum);
    let validated = fixture(&budget).validate(&AtomicBool::new(false)).unwrap();
    assert!(validated.into_snapshot(maximum).is_err());
    assert_eq!(budget.available().unwrap(), maximum);
    let mut metadata = Vec::with_capacity(8192);
    metadata.resize(4096, 0u8);
    assert!(metadata.capacity() > metadata.len());
    let validated = fixture(&budget).validate(&AtomicBool::new(false)).unwrap();
    let (snapshot, mut reservation) = validated.into_snapshot(metadata.capacity()).unwrap();
    let retained = snapshot.capacity() + metadata.capacity();
    assert_eq!(budget.available().unwrap(), maximum - retained);
    assert!(reservation.shrink_to(retained + 1).is_err());
    assert_eq!(budget.available().unwrap(), maximum - retained);
    // Spare allocation capacity remains charged even when it is not payload.
    assert!(budget.reserve(maximum - retained + 1).is_err());
    drop((snapshot, metadata, reservation));
    assert_eq!(budget.available().unwrap(), maximum);
}

#[test]
#[cfg(unix)]
fn cancellation_discards_both_finished_handle_and_polled_archive_reservations() {
    for polled in [false, true] {
        let maximum = 64 * 1024 * 1024;
        let budget = Budget::new(maximum);
        let validated = fixture(&budget).validate(&AtomicBool::new(false)).unwrap();
        let mut worker = ArchiveWorker::default();
        worker
            .spawn(move |_| Ok(WorkerResult::Archive(Box::new(validated))))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !worker.worker.as_ref().unwrap().is_finished() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        if polled {
            worker.poll().unwrap();
            assert!(worker.completed.is_some());
        }
        assert!(worker.is_busy());
        assert!(budget.reserve(maximum).is_err());
        worker.cancel_and_discard_finished().unwrap();
        assert!(!worker.is_busy());
        let replay = budget.reserve(maximum).unwrap();
        drop(replay);
        assert_eq!(budget.available().unwrap(), maximum);
    }
}

#[test]
#[cfg(unix)]
fn cancellation_never_joins_a_running_result_owner_and_later_poll_discards_it() {
    let maximum = 64 * 1024 * 1024;
    let budget = Budget::new(maximum);
    let validated = fixture(&budget).validate(&AtomicBool::new(false)).unwrap();
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let mut worker = ArchiveWorker::default();
    worker
        .spawn(move |_| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok(WorkerResult::Archive(Box::new(validated)))
        })
        .unwrap();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    worker.cancel_and_discard_finished().unwrap();
    assert!(worker.is_busy());
    assert!(worker.cancelled.load(Ordering::Acquire));
    assert!(budget.reserve(maximum).is_err());
    // A join above could not return successfully before this rendezvous.
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !worker.worker.as_ref().unwrap().is_finished() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    worker.cancel_and_discard_finished().unwrap();
    assert!(!worker.is_busy());
    assert_eq!(budget.available().unwrap(), maximum);
}

#[cfg(all(unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
#[test]
#[ignore = "requires an existing owner-local public native Store fixture"]
fn checkpoint_suffix_streaming_existing_store_stays_within_original_budget() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    let source = std::path::PathBuf::from(std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE").unwrap());
    let limits = crate::eng2::snapshot::ImportLimits {
        chain: crate::eng2::state_components::Limits {
            max_leaves: 1_000_000,
            max_nullifiers: 1_000_000,
            max_component_bytes: 64 * 1024 * 1024,
        },
        max_snapshot_bytes: 512 * 1024 * 1024,
    };
    const MAXIMUM: usize = 1024 * 1024 * 1024;
    let budget = Budget::new(MAXIMUM);
    let (read, base, _) =
        crate::eng2::store::CheckpointRestoreRead::existing_public_fixture_for_test(
            &source, limits, &budget,
        );
    let target = base + 11;
    assert!(target <= read.head());
    let before = budget.available().unwrap();
    let start = Instant::now();
    // Admission cannot borrow another caller's outstanding reservation.
    let pressure = budget.reserve(before - 1).unwrap();
    assert!(ArchiveWork::from_restore_read(&read, target, limits, &budget).is_err());
    assert_eq!(budget.available().unwrap(), 1);
    drop(pressure);
    assert_eq!(budget.available().unwrap(), before);
    let captured = ArchiveWork::from_restore_read(&read, target, limits, &budget)
        .expect("bounded suffix reconstruction must fit the unchanged one-GiB budget");
    assert!(
        captured.base.height < target,
        "fixture must exercise a real multi-block suffix"
    );
    let actual_base = captured.base.height;
    let workspace_charge = before - budget.available().unwrap();
    let validated = captured.validate(&AtomicBool::new(false)).unwrap();
    assert_eq!(validated.anchor().height, target);
    assert_eq!(
        validated.anchor().id().unwrap(),
        read.header(target).unwrap().id().unwrap()
    );
    let snapshot_bytes = validated.snapshot_bytes().len();
    let native = validated.identity();
    let duplicate = ArchiveWork::from_restore_read(&read, target, limits, &budget).unwrap();
    assert!(
        native
            .matches(&duplicate, validated.snapshot_bytes())
            .unwrap()
    );
    let mut changed_snapshot = validated.snapshot_bytes().to_vec();
    changed_snapshot[10] ^= 1;
    assert!(!native.matches(&duplicate, &changed_snapshot).unwrap());
    drop((changed_snapshot, duplicate, native, validated));
    assert_eq!(budget.available().unwrap(), before);
    let cancelled = ArchiveWork::from_restore_read(&read, target, limits, &budget).unwrap();
    assert_eq!(
        cancelled.validate(&AtomicBool::new(true)).err().unwrap(),
        "checkpoint archive preparation cancelled"
    );
    assert_eq!(budget.available().unwrap(), before);
    drop(read);
    assert_eq!(budget.available().unwrap(), MAXIMUM);
    println!(
        "{}",
        serde_json::json!({
            "result":"REAL_STORE_SUFFIX_RECONSTRUCTION_WITHIN_ORIGINAL_BUDGET",
            "base": actual_base, "target": target, "workspace_charge_bytes": workspace_charge,
            "snapshot_bytes": snapshot_bytes, "budget_bytes": MAXIMUM,
            "elapsed_seconds": start.elapsed().as_secs_f64(),
            "database_writes": 0, "proof_generation": false
        })
    );
    // Leave the completed process alive briefly for an external owner-local
    // sampler to read the kernel lifetime physical-footprint peak.
    std::thread::sleep(Duration::from_millis(250));
}

/// Both decisions for one archive under the same header and limits.
fn decide(work: &ArchiveWork, genesis: &Genesis, bytes: &[u8]) -> (bool, bool) {
    (
        SnapshotState::from_committed_components(genesis, &work.base, bytes, work.limits).is_ok(),
        SnapshotState::verify_committed_components(genesis, &work.base, bytes, work.limits).is_ok(),
    )
}
/// Start and length of every component inside an encoded archive.
fn parts(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut at = 8;
    let mut result = Vec::new();
    while at < bytes.len() {
        let length = u64::from_le_bytes(bytes[at + 2..at + 10].try_into().unwrap()) as usize;
        result.push(at + 10..at + 10 + length);
        at += 10 + length;
    }
    assert_eq!(result.len(), 11);
    result
}
#[test]
fn checking_in_place_decides_exactly_like_the_complete_reconstruction() {
    let budget = Budget::new(256 * 1024 * 1024);
    let work = sized_fixture(&budget, 9, 6, limits());
    let genesis = Genesis::decode(&work.genesis).unwrap();
    let valid = &work.archive;
    assert_eq!(decide(&work, &genesis, valid), (true, true));
    let same = |label: &str, bytes: &[u8]| {
        let (full, in_place) = decide(&work, &genesis, bytes);
        assert_eq!(full, in_place, "{label}");
        full
    };
    // Every byte of the parts that are now checked in place, and a sample of
    // the ledgers, whose decoders are shared. All bytes when asked for.
    let parts = parts(valid);
    let all = std::env::var_os("SIWORLD_ALL_ARCHIVE_CHANGES").is_some();
    let sampled =
        |at: usize| !all && at % 97 != 0 && (4..10).any(|n: usize| parts[n].contains(&at));
    let mut accepted = 0;
    for at in (0..valid.len()).filter(|at| !sampled(*at)) {
        for change in [1, 0x80, 0xff] {
            let mut bytes = valid.clone();
            bytes[at] ^= change;
            accepted += usize::from(same(&format!("byte {at} change {change}"), &bytes));
        }
        assert!(!same(&format!("cut at {at}"), &valid[..at]));
    }
    assert_eq!(accepted, 0, "no changed byte may be accepted");
    let mut longer = valid.clone();
    longer.push(0);
    assert!(!same("trailing byte", &longer));

    let tree = parts[1].clone();
    let count = u64::from_le_bytes(valid[tree.start..tree.start + 8].try_into().unwrap()) as usize;
    let first_leaf = tree.end - count * 96;
    let first_member = tree.end - count * 48;
    let first_spend = parts[2].start + 8;
    let spends = (parts[2].end - first_spend) / 48;
    assert_eq!((count, spends), (9, 6));
    let swap = |bytes: &mut Vec<u8>, base: usize, a: usize, b: usize| {
        for n in 0..48 {
            bytes.swap(base + a * 48 + n, base + b * 48 + n);
        }
    };
    let copy = |bytes: &mut Vec<u8>, base: usize, from: usize, to: usize| {
        bytes.copy_within(base + from * 48..base + (from + 1) * 48, base + to * 48);
    };
    for (label, base, length) in [
        ("leaf", first_leaf, count),
        ("member", first_member, count),
        ("nullifier", first_spend, spends),
    ] {
        for a in 0..length {
            for b in 0..length {
                if a == b {
                    continue;
                }
                let mut bytes = valid.clone();
                swap(&mut bytes, base, a, b);
                assert!(!same(&format!("swapped {label} {a} {b}"), &bytes));
                let mut bytes = valid.clone();
                copy(&mut bytes, base, a, b);
                assert!(!same(&format!("repeated {label} {a} {b}"), &bytes));
            }
        }
    }
    // A leaf repeated in both lists keeps the lists consistent with each other.
    let mut bytes = valid.clone();
    copy(&mut bytes, first_leaf, 0, 1);
    let mut members: Vec<[u8; 48]> = bytes[first_leaf..first_member]
        .chunks_exact(48)
        .map(|leaf| leaf.try_into().unwrap())
        .collect();
    members.sort_unstable();
    bytes[first_member..tree.end].copy_from_slice(&members.concat());
    assert!(!same("repeated leaf and member", &bytes));

    // Another selected header, height or local bound.
    for change in 0..5 {
        let mut other = sized_fixture(&budget, 9, 6, limits());
        match change {
            0 => other.base.execution_commitment[0] ^= 1,
            1 => other.base.height += 1,
            2 => other.base.parent[0] ^= 1,
            3 => other.limits.chain.max_leaves = count - 1,
            _ => other.limits.chain.max_component_bytes = tree.len() - 1,
        }
        assert_eq!(decide(&other, &genesis, valid), (false, false), "{change}");
    }
}
/// Run once to write the archive, then once per method in a fresh process.
#[cfg(all(feature = "eng2-runtime", target_os = "linux"))]
#[test]
#[ignore = "measures one checking method on a synthetic archive of the public size"]
fn archive_check_memory() {
    let limits = crate::eng2::resident::limits();
    let directory = std::path::PathBuf::from(std::env::var_os("ARCHIVE_DIRECTORY").unwrap());
    if let Ok(blocks) = std::env::var("BLOCKS") {
        let blocks: u64 = blocks.parse().unwrap();
        let budget = Budget::new(usize::MAX / 2);
        let work = sized_fixture(&budget, blocks * 52, blocks * 48, limits);
        std::fs::write(directory.join("genesis"), &work.genesis).unwrap();
        std::fs::write(directory.join("header"), work.base.encode().unwrap()).unwrap();
        std::fs::write(directory.join("archive"), &work.archive).unwrap();
        return;
    }
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    let genesis = Genesis::decode(&read("genesis")).unwrap();
    let header = Header::decode(&read("header"), &genesis.config().network).unwrap();
    let archive = read("archive");
    let status = |key: &str| {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| {
                line.strip_prefix(key)?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .unwrap()
            / 1024
    };
    let before = status("VmRSS:");
    let start = Instant::now();
    if std::env::var_os("FULL").is_some() {
        SnapshotState::from_committed_components(&genesis, &header, &archive, limits).unwrap();
    } else {
        SnapshotState::verify_committed_components(&genesis, &header, &archive, limits).unwrap();
    }
    println!(
        "archive {} MB, extra peak {} MB, {:.1} s",
        archive.len() >> 20,
        status("VmHWM:") - before,
        start.elapsed().as_secs_f64()
    );
}
