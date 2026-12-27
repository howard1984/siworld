use super::*;
use crate::eng2::{runtime_export::tests::Directory, snapshot::tests::limits};
use std::{
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

fn empty_result(host: &Host, store: &Store) -> ValidatedRetained {
    ValidatedRetained {
        revision: store.checkpoint_revision().unwrap(),
        generation: host.preparation.as_ref().unwrap().generation,
        material_generation: host.export.material_generation(),
        retired_through: host.retired_through,
        authenticated_retired_through: None,
        material: [0; 32],
        cursor: None,
        pruning_publication: None,
        latest: Restored::Absent,
        pending: Restored::Absent,
    }
}

#[test]
fn delayed_cold_restoration_releases_owner_and_keeps_exports_unavailable() {
    let directory = Directory::new();
    let owner = Mutex::new(directory.store());
    let root = directory.private("cold-retained");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host =
        Host::open_resident(&root, &owner.lock().unwrap(), limits(), None, &budget).unwrap();
    host.export
        .publish_wallet_head(&owner.lock().unwrap(), 10)
        .unwrap();
    host.wallet_requested = true;
    let wallet_cursor = std::fs::read(root.join("wallet-head.json")).unwrap();
    let material_generation = host.export.material_generation();
    let file_count = std::fs::read_dir(&root).unwrap().count();
    let work = {
        let store = owner.lock().unwrap();
        RetainedWork::capture(
            &store,
            None,
            &host.export,
            limits(),
            &budget,
            0,
            None,
            None,
            None,
        )
        .unwrap()
    };
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let preparation = host.preparation.as_mut().unwrap();
    preparation
        .worker
        .start_retained_with_test_hook(work, move |_| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        })
        .unwrap();
    preparation.retained_request = true;
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let running = Instant::now();
    host.restoration_unready_since = running.checked_sub(Duration::from_secs(299));
    assert!(!host.restoration_stalled(running));
    assert!(host.restoration_stalled(running + Duration::from_secs(1)));
    for now in 1..=3 {
        let mut store = owner
            .try_lock()
            .expect("retained reader must not retain the canonical owner");
        assert!(!host.reconcile_retained_async(&store, || Ok(None)).unwrap());
        assert_eq!(public_projection(&store, now, None).unwrap()["height"], 0);
        assert!(host.latest_checkpoint().is_none());
        assert!(host.pruning_checkpoint(&store).is_none());
        assert!(host.tick(&mut store, now, &[]).is_err());
        assert!(host.tick_wallet_export(&store, now, &budget).is_err());
        assert_eq!(
            std::fs::read(root.join("wallet-head.json")).unwrap(),
            wallet_cursor
        );
        assert_eq!(host.export.material_generation(), material_generation);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), file_count);
    }
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if host
            .reconcile_retained_async(&owner.lock().unwrap(), || Ok(None))
            .unwrap()
        {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(host.retained_ready);
    assert!(!host.restoration_stalled(running + Duration::from_secs(600)));
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
    host.stop_preparation().unwrap();
}

#[test]
fn late_restore_result_cannot_cross_same_head_barrier_or_reopened_store() {
    let directory = Directory::new();
    let store = directory.store();
    let root = directory.private("restore-generations");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let late = empty_result(&host, &store);
    let before = (
        store.engine().state().height(),
        store.engine().state().tip(),
    );
    host.export.publish_wallet_head(&store, 10).unwrap();
    assert!(root.join("wallet-head.json").is_file());
    host.pause_reorganization_exports_at(0).unwrap();
    assert!(root.join("wallet-head.json").is_file());
    // The barrier survives even when a subsequent restoration never commits.
    assert_eq!(
        before,
        (
            store.engine().state().height(),
            store.engine().state().tip()
        )
    );
    assert!(host.install_retained(&store, late).is_err());
    assert!(!host.retained_ready);
    let mut wrong_material = empty_result(&host, &store);
    wrong_material.material_generation += 1;
    assert!(host.install_retained(&store, wrong_material).is_err());
    let other_directory = Directory::new();
    let other = other_directory.store();
    let same_head_other_instance = empty_result(&host, &store);
    assert!(
        host.install_retained(&other, same_head_other_instance)
            .is_err()
    );
    let before_retirement = empty_result(&host, &store);
    host.retire_anchor(12).unwrap();
    assert!(host.install_retained(&store, before_retirement).is_err());
    assert_eq!(host.retired_through, Some(12));
    assert!(host.latest.is_none() && host.pending.is_none());
}

#[test]
fn initial_and_failed_authentication_preserve_history_without_restoring_authority() {
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
    let directory = Directory::new();
    let store = directory.store();
    let root = directory.private("failed-retained");
    let export = PublicExport::open_unrestored(&root, &store).unwrap();
    export.publish_wallet_head(&store, 10).unwrap();
    assert!(root.join("wallet-head.json").is_file());
    drop(export);
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    assert!(root.join("wallet-head.json").is_file());
    host.export.publish_wallet_head(&store, 11).unwrap();
    let before = host.preparation.as_ref().unwrap().generation;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("checkpoint-eng2.json"))
        .unwrap()
        .write_all(b"invalid")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if host.reconcile_retained_async(&store, || Ok(None)).is_err() {
            let diagnostic = host.retained_failure_diagnostic().unwrap();
            assert_eq!(diagnostic["stage"], "worker_completion");
            assert_eq!(diagnostic["code"], "cursor_malformed");
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(root.join("wallet-head.json").is_file());
    assert!(host.preparation.as_ref().unwrap().generation > before);
    assert!(!host.retained_ready);
    assert!(host.latest_checkpoint().is_none());
    host.stop_preparation().unwrap();
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
}

#[test]
fn a_record_from_before_the_imported_chain_data_is_dropped_without_a_signing_key() {
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
    let directory = Directory::new();
    let mut store = directory.store();
    let root = directory.private("record-before-import");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let cursor = root.join("checkpoint-eng2.json");
    let [network, genesis, rules] = host.export.context_for_test();
    let write = |height: u64, genesis: Hash| {
        let _ = fs::remove_file(&cursor);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cursor)
            .unwrap()
            .write_all(
                serde_json::json!({
                    "version": 2,
                    "network": crate::local::hex(&network),
                    "genesis": crate::local::hex(&genesis),
                    "rules_commitment": crate::local::hex(&rules),
                    "height": height,
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
    };
    write(1728, genesis);
    let deadline = Instant::now() + Duration::from_secs(20);
    while host.reconcile_retained_async(&store, || Ok(None)).is_ok() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    // However often it fails, it stays while the chain data may still hold it.
    assert!(!host.drop_publication_before_import(&store).unwrap());
    store.set_imported_checkpoint_height_for_test(1728);
    assert!(!host.drop_publication_before_import(&store).unwrap());
    store.set_imported_checkpoint_height_for_test(5880);
    write(5880, genesis);
    assert!(!host.drop_publication_before_import(&store).unwrap());
    write(1728, [9; 32]);
    assert!(!host.drop_publication_before_import(&store).unwrap());
    write(1728, genesis);
    assert!(host.drop_publication_before_import(&store).unwrap());
    assert!(!cursor.exists());
    assert_eq!(
        host.retained_failure_diagnostic().unwrap()["saved_record"],
        "dropped"
    );
    assert!(!host.drop_publication_before_import(&store).unwrap());
    store.set_imported_checkpoint_height_for_test(0);
    while !matches!(host.reconcile_retained_async(&store, || Ok(None)), Ok(true)) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(host.latest_checkpoint().is_none());
    host.stop_preparation().unwrap();
}

#[test]
fn warm_pending_reuse_preserves_collected_votes_and_original_snapshot_guard() {
    use crate::eng2::runtime_export::retained_work::LiveArchive;
    use std::sync::atomic::AtomicBool;
    let directory = Directory::new();
    let store = directory.store();
    let root = directory.private("warm-vote-transfer");
    let mut host = Host::open(&root, &store, limits(), None).unwrap();
    let budget = crate::p2p::Budget::new(128 * 1024 * 1024);
    let validated = archive_work::ArchiveWork::component_fixture_for_test(&budget)
        .validate(&AtomicBool::new(false))
        .unwrap();
    let identity = validated.identity();
    let (snapshot, guard) = validated
        .into_snapshot(std::mem::size_of::<CertifiedCheckpoint>())
        .unwrap();
    // This isolates an already-authenticated object's transfer and vote set.
    // It never admits this format fixture as an executed Store checkpoint.
    let mut prepared = crate::eng2::runtime_export::tests::synthetic_candidate();
    prepared.statement.checkpoint_height = 13;
    prepared.statement.authorization_height = 37;
    prepared.snapshot = snapshot;
    prepared._snapshot_reservation = Some(guard);
    prepared._native_identity = Some(identity);
    host.pending = Some(prepared);
    host.votes[0] = Some(Vote {
        slot: 0,
        signature: std::array::from_fn(|_| 5),
    });
    host.votes[2] = Some(Vote {
        slot: 2,
        signature: std::array::from_fn(|_| 7),
    });
    let original_votes = host.votes.clone();
    let pointer = host.pending.as_ref().unwrap().snapshot.as_ptr();
    let available = budget.available().unwrap();
    for _ in 0..2 {
        let live = LiveArchive::capture(host.pending.as_ref().unwrap()).unwrap();
        host.install_current_retained_pending(PreparedResult::Reuse(Box::new(live)), 37, None)
            .unwrap();
        assert_eq!(host.votes, original_votes);
        assert_eq!(host.pending.as_ref().unwrap().snapshot.as_ptr(), pointer);
        assert_eq!(budget.available().unwrap(), available);
    }
    drop(host);
    assert_eq!(budget.available().unwrap(), 128 * 1024 * 1024);
}

#[test]
fn authenticated_retirement_discards_old_pending_without_granting_new_authority() {
    let directory = Directory::new();
    let mut store = directory.store();
    let root = directory.private("installed-retirement");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    // Isolate installation of a worker-authenticated result. This format-only
    // candidate is never presented as a natively executed checkpoint.
    let mut old = crate::eng2::runtime_export::tests::synthetic_candidate();
    old.statement.checkpoint_height = 12;
    old.statement.authorization_height = 36;
    host.pending = Some(old);
    host.votes[0] = Some(Vote {
        slot: 0,
        signature: [5; crate::eng2::certificate::SIGNATURE_BYTES],
    });
    let mut result = empty_result(&host, &store);
    result.pending = Restored::Retired(12);
    result.authenticated_retired_through = Some(12);
    host.install_retained(&store, result).unwrap();
    assert!(host.pending.is_none());
    assert!(host.votes.iter().all(Option::is_none));
    assert!(host.anchor_retired(12));
    assert!(!host.anchor_retired(24));
    assert!(host.latest_checkpoint().is_none());
    assert!(host.signer.is_none());
    assert!(host.tick(&mut store, 10, &[]).is_err());
    host.stop_preparation().unwrap();
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
}

#[test]
fn captured_revision_freshness_rejects_another_store_instance() {
    let first = Directory::new();
    let store = first.store();
    let second = Directory::new();
    let other = second.store();
    let revision = store.checkpoint_revision().unwrap();
    assert!(revision.is_current_revision(&store).unwrap());
    assert!(revision.is_current_revision(&other).is_err());
}

#[test]
fn obsolete_retained_success_stays_pending_and_authentication_errors_remain_hard() {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    let mut directory = Directory::new();
    directory.0 = directory.0.canonicalize().unwrap();
    fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = directory.store();
    let identity = crate::identity::NativeIdentity::initialize(
        &directory.0,
        store.engine().genesis().peer_binding(),
    )
    .unwrap();
    store.enable_authenticated_restart(identity).unwrap();
    let revision = store.checkpoint_revision().unwrap();
    let original_head = (
        store.engine().state().height(),
        store.engine().state().tip(),
    );
    let root = directory.private("obsolete-retained-result");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let work = RetainedWork::capture(
        &store,
        None,
        &host.export,
        limits(),
        &budget,
        host.preparation.as_ref().unwrap().generation,
        None,
        None,
        None,
    )
    .unwrap();
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let preparation = host.preparation.as_mut().unwrap();
    preparation
        .worker
        .start_retained_with_test_hook(work, move |_| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        })
        .unwrap();
    preparation.retained_request = true;
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // A real authenticated same-head restoration advances the canonical
    // revision without proof generation or an externally supplied block corpus.
    store
        .restore_ancestor(original_head.0, original_head.1)
        .unwrap();
    assert_eq!(
        original_head,
        (
            store.engine().state().height(),
            store.engine().state().tip()
        )
    );
    assert!(!revision.is_current_revision(&store).unwrap());
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(!host.reconcile_retained_async(&store, || Ok(None)).unwrap());
        assert!(!host.retained_ready);
        assert!(host.latest_checkpoint().is_none());
        assert_eq!(
            host.tick(&mut store, 1, &[]).err().as_deref(),
            Some("checkpoint retained restoration unavailable")
        );
        if !host.preparation.as_ref().unwrap().retained_request {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    // An obsolete successful result must not suppress a subsequent genuine
    // artifact authentication failure or reopen any publication authority.
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("checkpoint-eng2.json"))
        .unwrap()
        .write_all(b"invalid")
        .unwrap();
    loop {
        match host.reconcile_retained_async(&store, || Ok(None)) {
            Err(_) => break,
            Ok(ready) => assert!(!ready),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!host.retained_ready && host.latest_checkpoint().is_none());
    assert_eq!(
        host.tick(&mut store, 2, &[]).err().as_deref(),
        Some("checkpoint retained restoration unavailable")
    );
    let other_directory = Directory::new();
    assert!(
        revision
            .is_current_revision(&other_directory.store())
            .is_err()
    );
    host.stop_preparation().unwrap();
    assert_eq!(budget.available().unwrap(), 64 * 1024 * 1024);
}

#[test]
fn header_capture_error_is_observed_without_granting_authority_or_exporting_text() {
    let directory = Directory::new();
    let mut store = directory.store();
    let root = directory.private("header-error-diagnostic");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let text = "synthetic-private/path synthetic-secret";
    assert_eq!(
        host.reconcile_retained_async(&store, || Err(text.into()))
            .unwrap_err(),
        text
    );
    let d = host.retained_failure_diagnostic().unwrap();
    assert_eq!(d["stage"], "header_capture");
    assert_eq!(d["code"], "unknown");
    assert!(!d.to_string().contains(text));
    assert!(!host.retained_ready);
    assert!(host.latest_checkpoint().is_none());
    assert!(host.tick(&mut store, 1, &[]).is_err());
    host.stop_preparation().unwrap();
}
#[test]
fn actual_successful_worker_with_wrong_generation_stays_hard_and_records_installation() {
    let directory = Directory::new();
    let mut store = directory.store();
    let root = directory.private("generation-error-diagnostic");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let generation = host.preparation.as_ref().unwrap().generation;
    let work = RetainedWork::capture(
        &store,
        None,
        &host.export,
        limits(),
        &budget,
        generation + 1,
        None,
        None,
        None,
    )
    .unwrap();
    host.preparation
        .as_mut()
        .unwrap()
        .worker
        .start_retained(work)
        .unwrap();
    host.preparation.as_mut().unwrap().retained_request = true;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match host.reconcile_retained_async(&store, || Ok(None)) {
            Err(error) => {
                assert_eq!(error, "checkpoint retained restoration generation changed");
                break;
            }
            Ok(ready) => assert!(!ready),
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    let d = host.retained_failure_diagnostic().unwrap();
    assert_eq!(d["stage"], "installation");
    assert_eq!(d["code"], "generation_changed");
    assert_eq!(d["worker_generation_changed"], true);
    assert_eq!(d["material_generation_changed"], false);
    assert_eq!(d["retirement_changed"], false);
    assert!(!host.retained_ready);
    assert!(host.latest_checkpoint().is_none());
    assert!(host.tick(&mut store, 1, &[]).is_err());
    host.stop_preparation().unwrap();
}

fn assert_budget_pressure(
    free: usize,
    operation: &str,
    requested: usize,
    stage: &str,
    artifact: bool,
    code: &str,
) {
    use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
    const MAXIMUM: usize = 1024 * 1024 * 1024;
    let directory = Directory::new();
    let store = directory.store();
    let root = directory.private("budget-pressure");
    let budget = crate::p2p::Budget::new(MAXIMUM);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    if artifact {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("checkpoint-eng2.json"))
            .unwrap()
            .write_all(&[b'x'; 32])
            .unwrap();
    }
    let external = budget.reserve(MAXIMUM - free).unwrap();
    assert_eq!(host.retained_budget_failures(), 0);
    let before_generation = host.preparation.as_ref().unwrap().generation;
    let deadline = Instant::now() + Duration::from_secs(5);
    let error = loop {
        if let Err(error) = host.reconcile_retained_async(&store, || Ok(None)) {
            break error;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    let diagnostic = host.retained_failure_diagnostic().unwrap();
    assert_eq!(diagnostic["stage"], stage);
    assert_eq!(diagnostic["code"], code);
    assert!(!host.retained_ready);
    assert!(host.latest_checkpoint().is_none());
    assert!(host.preparation.as_ref().unwrap().generation > before_generation);
    assert!(!error.contains("budget_requested"));
    assert_eq!(budget.available().unwrap(), free);
    // A concurrent account can change after the failing admission. The
    // diagnostic must retain the counters observed at that admission.
    drop(external);
    let context = 1024 * 1024 + std::mem::size_of::<crate::eng2::store::CheckpointRestoreRead>();
    let used = match operation {
        "restore_context" => MAXIMUM - free,
        "retained_reader_metadata" => MAXIMUM - free + context,
        "retained_artifact" => MAXIMUM - free + context + 64 * 1024,
        _ => unreachable!(),
    };
    assert_eq!(diagnostic["budget_operation"], operation);
    assert_eq!(diagnostic["budget_failure"], "exhausted");
    assert_eq!(host.retained_budget_failures(), 1);
    assert_eq!(diagnostic["budget_requested"], requested);
    assert_eq!(diagnostic["budget_used"], used);
    assert_eq!(diagnostic["budget_maximum"], MAXIMUM);
    host.stop_preparation().unwrap();
    assert_eq!(budget.available().unwrap(), MAXIMUM);
}

#[test]
fn retained_budget_diagnostic_distinguishes_restore_context_pressure() {
    let requested = 1024 * 1024 + std::mem::size_of::<crate::eng2::store::CheckpointRestoreRead>();
    assert_budget_pressure(
        1,
        "restore_context",
        requested,
        "material_capture",
        false,
        "unknown",
    );
}
#[test]
fn retained_budget_diagnostic_distinguishes_reader_metadata_pressure() {
    let context = 1024 * 1024 + std::mem::size_of::<crate::eng2::store::CheckpointRestoreRead>();
    assert_budget_pressure(
        context + 64 * 1024 - 1,
        "retained_reader_metadata",
        64 * 1024,
        "material_capture",
        false,
        "budget_unavailable",
    );
}
#[test]
fn retained_budget_diagnostic_distinguishes_artifact_pressure_on_worker() {
    let context = 1024 * 1024 + std::mem::size_of::<crate::eng2::store::CheckpointRestoreRead>();
    assert_budget_pressure(
        context + 64 * 1024 + 63,
        "retained_artifact",
        64,
        "worker_completion",
        true,
        "budget_unavailable",
    );
}

#[test]
#[ignore = "requires a disposable locally verified native history"]
fn retained_authentication_survives_a_verified_canonical_append() {
    use crate::eng2::genesis::Genesis;
    use crate::proofs::NativeVerifier;
    let fixture = std::path::PathBuf::from(
        std::env::var_os("SIWORLD_CHECKPOINT_APPEND_FIXTURE").expect("native fixture required"),
    );
    assert!(fixture.is_absolute());
    let genesis_bytes = std::fs::read(fixture.join("genesis.bin")).unwrap();
    let genesis = Genesis::decode(&genesis_bytes).unwrap();
    let verifier = NativeVerifier::for_genesis(&genesis).unwrap();
    let network = genesis.config().network;
    let directory = Directory::new();
    let mut store =
        Store::create(&directory.0.join("chain.redb"), genesis, limits().chain).unwrap();
    let frame_path = fixture.join("block-0001.frame");
    let header_size = crate::eng2::header::HEADER_BYTES;
    let policy = store.engine().body_policy();
    assert!(
        std::fs::metadata(&frame_path).unwrap().len()
            <= (header_size + policy.max_body_bytes) as u64
    );
    let frame = std::fs::read(frame_path).unwrap();
    let (header_bytes, body_bytes) = frame.split_at(header_size);
    let header = crate::eng2::header::Header::decode(header_bytes, &network).unwrap();
    let body = crate::eng2::body::Body::decode(body_bytes, network, 1, policy).unwrap();
    let root = directory.private("append-during-restoration");
    let budget = crate::p2p::Budget::new(64 * 1024 * 1024);
    let mut host = Host::open_resident(&root, &store, limits(), None, &budget).unwrap();
    let work = RetainedWork::capture(
        &store,
        None,
        &host.export,
        limits(),
        &budget,
        host.preparation.as_ref().unwrap().generation,
        None,
        None,
        None,
    )
    .unwrap();
    let (start_tx, start_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let preparation = host.preparation.as_mut().unwrap();
    preparation
        .worker
        .start_retained_with_test_hook(work, move |_| {
            start_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(60)).unwrap();
        })
        .unwrap();
    preparation.retained_request = true;
    start_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    store.append(&header, &body, &verifier).unwrap();
    release_tx.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !host.reconcile_retained_async(&store, || Ok(None)).unwrap() {
        assert!(host.preparation.as_ref().unwrap().retained_request);
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(host.retained_ready);
    assert_eq!(host.retained_head, Some((1, header.id().unwrap())));
    assert!(host.latest_checkpoint().is_none());
    host.stop_preparation().unwrap();
}
