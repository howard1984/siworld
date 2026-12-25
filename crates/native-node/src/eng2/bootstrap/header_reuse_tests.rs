use super::{
    tests::{Directory, fixture, tail_policy},
    *,
};
use crate::{eng2::bootstrap::cache, identity::NativeIdentity, p2p};
use std::{
    cell::Cell,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

fn staging_policy() -> cache::Policy {
    cache::Policy {
        max_bytes: 4 * 1024 * 1024,
        max_chunks_per_object: 16,
        max_body_bytes: 1024 * 1024,
    }
}

fn next_header(mut header: crate::eng2::header::Header) -> crate::eng2::header::Header {
    header.parent = header.id().unwrap();
    header.height += 1;
    header.timestamp += 300;
    header
}

#[test]
fn retained_fork_prefix_cannot_contaminate_recovered_headers() {
    let root = Directory::new();
    let (genesis, original) = fixture(&root, 96, 1);
    let manifest = original.manifest().clone();
    let policy = original.import_policy;
    let accepted = original.prepare(&genesis, Work::one()).unwrap();
    let staging = Directory::new();
    let owner = Directory::new();
    cache::create_directory(&owner.0).unwrap();
    let owner_path = owner.0.canonicalize().unwrap();
    let identity =
        Arc::new(NativeIdentity::initialize(&owner_path, genesis.peer_binding()).unwrap());
    let budget = p2p::Budget::new(128 * 1024 * 1024);
    let shared = || {
        HeaderCache::open_existing(
            &owner_path,
            identity.clone(),
            header_rules(&genesis, policy.max_headers),
            genesis.rules_commitment(),
            &budget,
        )
        .unwrap()
    };
    let quarantine = Quarantine::create(
        &staging.0,
        manifest.clone(),
        staging_policy(),
        budget.clone(),
    )
    .unwrap();
    for height in 1..=4 {
        quarantine
            .put_header(accepted.plan.headers().header(height).unwrap())
            .unwrap();
    }
    let mut divergent = accepted.plan.headers().header(5).unwrap().clone();
    divergent.execution_commitment[0] ^= 1;
    quarantine.put_header(&divergent).unwrap();
    for _height in 6..=manifest.tip_height {
        divergent = next_header(divergent);
        quarantine.put_header(&divergent).unwrap();
    }
    let stale = Candidate::new(quarantine, &genesis, policy, tail_policy()).unwrap();
    assert!(stale.prepare(&genesis, Work::one()).is_err());
    assert!(shared().is_none());

    let original_rows = Quarantine::reopen(
        &staging.0,
        manifest.clone(),
        staging_policy(),
        budget.clone(),
    )
    .unwrap();
    let mut candidate = Candidate::new(original_rows, &genesis, policy, tail_policy()).unwrap();
    candidate.retain_header_prefixes(&[], || true).unwrap();
    candidate
        .begin_header_reuse(shared().as_ref(), &[], || true)
        .unwrap();
    let mut cursor = candidate.reverse.unwrap();
    while cursor.height > 4 {
        assert!(candidate.retained_parent(cursor).is_none());
        let height = cursor.height;
        cursor = candidate
            .cache
            .put_reverse_headers(
                cursor,
                std::slice::from_ref(accepted.plan.headers().header(height).unwrap()),
            )
            .unwrap();
    }
    assert!(candidate.retained_parent(cursor).is_some());
    drop(candidate);
    let reopened =
        Quarantine::reopen(&staging.0, manifest, staging_policy(), budget.clone()).unwrap();
    let mut recovered = Candidate::new(reopened, &genesis, policy, tail_policy()).unwrap();
    assert_eq!(recovered.next_header, 5);
    recovered.retain_header_prefixes(&[], || true).unwrap();
    recovered
        .begin_header_reuse(shared().as_ref(), &[], || true)
        .unwrap();
    assert_eq!(recovered.reverse, Some(cursor));
    let recovered = recovered
        .prepare_reusing(&genesis, Work::one(), || true)
        .unwrap();
    assert_eq!(recovered.plan.pin(), accepted.plan.pin());
    assert!(shared().is_none());
}

#[test]
fn header_reuse_keeps_candidate_work_local_and_extends_admitted_prefix() {
    let first = Directory::new();
    let second = Directory::new();
    let third = Directory::new();
    let owner = Directory::new();
    let (genesis, candidate) = fixture(&first, 96, 1);
    let import = candidate.import_policy;
    let binding = genesis.peer_binding();
    cache::create_directory(&owner.0).unwrap();
    let owner_path = owner.0.canonicalize().unwrap();
    let budget = p2p::Budget::new(128 * 1024 * 1024);
    let open = |identity| {
        HeaderCache::open(
            &owner_path,
            Arc::new(identity),
            header_rules(&genesis, import.max_headers),
            genesis.rules_commitment(),
            &budget,
        )
        .unwrap()
    };
    let shared = open(NativeIdentity::initialize(&owner_path, binding).unwrap());
    let mut offer = candidate.manifest().clone();
    assert!(!shared.has_headers().unwrap());
    let original = candidate
        .prepare_reusing(&genesis, Work::one(), || true)
        .unwrap();
    drop(shared);
    let shared = open(NativeIdentity::load(&owner_path, &binding).unwrap());

    offer.snapshot.digest[0] ^= 1;
    offer.bundle = *blake3::hash(&offer.prefix().unwrap()).as_bytes();
    let policy = staging_policy();
    let staged = Quarantine::create(&second.0, offer.clone(), policy, budget.clone()).unwrap();
    let mut same = Candidate::new(staged, &genesis, import, tail_policy()).unwrap();
    assert!(same.reuse_prepared_tip(&original).unwrap());
    assert_eq!(same.next_header, 1);
    assert_eq!(
        same.progress(),
        Progress::Headers {
            next: 97,
            total: 96
        }
    );
    assert_eq!(same.verified_prefix.as_ref().unwrap().0.height(), 96);
    let same = same
        .prepare_reusing(&genesis, Work::one(), || true)
        .unwrap();
    assert_eq!(same.plan.pin().tip_id, original.plan.pin().tip_id);
    assert_ne!(
        same.candidate.manifest().bundle(),
        original.candidate.manifest().bundle()
    );
    drop(same);
    assert!(
        Quarantine::reopen(
            &second.0,
            original.candidate.manifest().clone(),
            policy,
            budget.clone(),
        )
        .is_err()
    );

    assert!(!shared.has_headers().unwrap());
    shared
        .remember_for_test(original.plan.headers(), 0, || true)
        .unwrap();
    let h96 = original.plan.headers().header(96).unwrap();
    let h97 = next_header(h96.clone());
    let h98 = next_header(h97.clone());
    offer.tip_height = 98;
    offer.tip_id = h98.id().unwrap();
    offer.cumulative_work = Work::from(98);
    offer.bundle = *blake3::hash(&offer.prefix().unwrap()).as_bytes();
    let staged = Quarantine::create(&third.0, offer.clone(), policy, budget.clone()).unwrap();
    let cursor = staged.reverse_cursor(|| true).unwrap();
    staged.put_reverse_headers(cursor, &[h98]).unwrap();
    drop(staged);
    let staged = Quarantine::reopen(&third.0, offer, policy, budget).unwrap();
    let cursor = staged.reverse_cursor(|| true).unwrap();
    assert_eq!((cursor.height, cursor.id), (97, h97.id().unwrap()));
    assert!(
        staged
            .put_reverse_headers(cursor, std::slice::from_ref(h96))
            .is_err()
    );
    assert_eq!(staged.reverse_cursor(|| true).unwrap(), cursor);
    staged.put_reverse_headers(cursor, &[h97]).unwrap();

    let mut extension = Candidate::new(staged, &genesis, import, tail_policy()).unwrap();
    extension
        .begin_header_reuse(Some(&shared), &[], || true)
        .unwrap();
    assert!(!shared.contains(extension.manifest().tip_id).unwrap());
    extension
        .find_verified_prefix(Some(&shared), &[], || true)
        .unwrap();
    assert_eq!(extension.verified_prefix.as_ref().unwrap().0.height(), 96);
    let extension = extension
        .prepare_reusing(&genesis, Work::one(), || true)
        .unwrap();
    assert_eq!(extension.plan.pin().cumulative_work, Work::from(98));
    assert!(!shared.contains(extension.plan.pin().tip_id).unwrap());
}

#[test]
fn header_reuse_reopens_committed_work_after_process_exit_during_next_write() {
    const CHILD: &str = "SIWORLD_TEST_HEADER_CACHE_EXIT";
    const TEST: &str = "eng2::bootstrap::client::header_reuse_tests::header_reuse_reopens_committed_work_after_process_exit_during_next_write";
    let input = Directory::new();
    let (genesis, candidate) = fixture(&input, 96, 7);
    let rules = header_rules(&genesis, candidate.import_policy.max_headers);
    let verified = candidate
        .prepare(&genesis, Work::one())
        .unwrap()
        .plan
        .headers()
        .clone();
    drop(input);
    let first =
        VerifiedHeaders::verify(rules.clone(), vec![verified.header(1).unwrap().clone()]).unwrap();
    let budget = p2p::Budget::new(64 * 1024 * 1024);
    let open = |path: &Path, genesis_commitment, identity| {
        HeaderCache::open(
            path,
            Arc::new(identity),
            rules.clone(),
            genesis_commitment,
            &budget,
        )
        .unwrap()
    };
    let binding = genesis.peer_binding();
    let commitment = genesis.rules_commitment();
    if let Some(path) = std::env::var_os(CHILD) {
        let path = Path::new(&path);
        let shared = open(
            path,
            commitment,
            NativeIdentity::load(path, &binding).unwrap(),
        );
        shared.remember_for_test(&first, 0, || true).unwrap();
        let checks = Cell::new(0);
        let _ = shared.remember_for_test(&verified, 1, || {
            checks.set(checks.get() + 1);
            if checks.get() == 2 {
                std::process::exit(73);
            }
            true
        });
        panic!("the child did not exit inside the write");
    }
    let owner = Directory::new();
    cache::create_directory(&owner.0).unwrap();
    let owner_path = owner.0.canonicalize().unwrap();
    let identity = NativeIdentity::initialize(&owner_path, binding).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST])
        .env(CHILD, &owner_path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("header cache write child timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(73));
    let shared = open(&owner_path, commitment, identity);
    let first_id = first.id(1).unwrap();
    assert_eq!(
        shared.load(1, first_id, || true).unwrap().id(1),
        Ok(first_id)
    );
    assert!(!shared.contains(verified.id(2).unwrap()).unwrap());
    drop(shared);

    let mut changed = commitment;
    changed[0] ^= 1;
    let shared = open(
        &owner_path,
        changed,
        NativeIdentity::load(&owner_path, &binding).unwrap(),
    );
    assert!(shared.load(1, first_id, || true).is_err());
}

#[test]
fn invalid_checkpoint_signature_does_not_promote_persistent_headers() {
    rejection_does_not_promote(
        false,
        "checkpoint requires two distinct authorized signatures",
    );
}

#[test]
fn invalid_checkpoint_authorization_does_not_promote_persistent_headers() {
    rejection_does_not_promote(true, "checkpoint authorization roster binding rejected");
}

fn rejection_does_not_promote(bad_authorization: bool, expected_error: &str) {
    let (genesis, plan, witness, mut certificate) =
        import::tests::bootstrap_checkpoint_fixture(bad_authorization);
    if !bad_authorization {
        certificate.votes[0].signature[0] ^= 1;
    }
    let (_, limits, mut manifest) = crate::eng2::bootstrap::tests::framing_fixture();
    let snapshot = b"fixture";
    let config = genesis.config();
    manifest.network = config.network;
    manifest.genesis = genesis.id();
    manifest.rules = genesis.rules_commitment();
    manifest.tip_height = plan.pin().tip_height;
    manifest.tip_id = plan.pin().tip_id;
    manifest.cumulative_work = plan.pin().cumulative_work;
    manifest.certificate = certificate;
    manifest.witness = witness;
    manifest.snapshot = crate::eng2::bootstrap::Descriptor {
        length: snapshot.len() as u64,
        digest: *blake3::hash(snapshot).as_bytes(),
    };
    manifest.bundle = *blake3::hash(&manifest.prefix().unwrap()).as_bytes();

    let owner = Directory::new();
    cache::create_directory(&owner.0).unwrap();
    let owner_path = owner.0.canonicalize().unwrap();
    let binding = genesis.peer_binding();
    let identity = Arc::new(NativeIdentity::initialize(&owner_path, binding).unwrap());
    let budget = p2p::Budget::new(128 * 1024 * 1024);
    let policy = import::Policy {
        state: limits,
        max_headers: 1000,
        max_verification_bytes: 8 * 1024 * 1024,
    };
    let open = || {
        HeaderCache::open(
            &owner_path,
            identity.clone(),
            header_rules(&genesis, policy.max_headers),
            genesis.rules_commitment(),
            &budget,
        )
        .unwrap()
    };
    let quarantine = Directory::new();
    let staged =
        Quarantine::create(&quarantine.0, manifest, staging_policy(), budget.clone()).unwrap();
    for height in 1..=plan.pin().tip_height {
        staged
            .put_header(plan.headers().header(height).unwrap())
            .unwrap();
    }
    let candidate = Candidate::new(staged, &genesis, policy, tail_policy()).unwrap();
    let prepared = candidate
        .prepare_reusing(&genesis, Work::one(), || true)
        .unwrap();
    let mut client = select(vec![prepared], Work::one()).unwrap();
    client
        .candidate
        .cache
        .push(
            Object::Snapshot,
            0,
            &crate::eng2::bootstrap::Chunk {
                descriptor: client.manifest().snapshot,
                bytes: snapshot.to_vec(),
            },
        )
        .unwrap();
    // Complete the local framing expected by the source before import preflight.
    // The authorization checks run before any receipt or body bytes are decoded.
    let framed = crate::eng2::bootstrap::Chunk {
        descriptor: crate::eng2::bootstrap::Descriptor {
            length: snapshot.len() as u64,
            digest: *blake3::hash(snapshot).as_bytes(),
        },
        bytes: snapshot.to_vec(),
    };
    for height in 1..=plan.pin().tip_height {
        let header = plan.headers().header(height).unwrap();
        if height <= client.manifest().checkpoint_height() {
            client
                .candidate
                .cache
                .push(
                    Object::Receipt {
                        height,
                        id: header.id().unwrap(),
                    },
                    0,
                    &framed,
                )
                .unwrap();
        } else {
            client.candidate.cache.put_body(header, snapshot).unwrap();
        }
    }
    client.next_object = plan.pin().tip_height + 1;
    let target = Directory::new();
    let called = Cell::new(false);
    let result = client.admit(
        &genesis,
        &target.0,
        || false,
        || panic!("invalid authorization reached installation"),
        |admission| {
            called.set(true);
            open().remember_admitted(admission, || true).unwrap();
        },
    );
    match result {
        Err(AdmissionError::BeforeInstall(reason)) => assert_eq!(reason, expected_error),
        _ => panic!("invalid checkpoint did not fail before installation"),
    }
    assert!(!called.get());
    assert!(!target.0.exists());
    assert!(
        HeaderCache::open_existing(
            &owner_path,
            identity,
            header_rules(&genesis, policy.max_headers),
            genesis.rules_commitment(),
            &budget,
        )
        .unwrap()
        .is_none()
    );
}
