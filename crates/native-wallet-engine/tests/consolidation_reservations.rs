use ed25519_dalek::SigningKey;
use siworld_native_wallet_engine::{
    consolidation_auth::{
        ConsolidationAuthority, ConsolidationChallenge, ConsolidationRequest, ConsolidationSigner,
        consolidation_reservation_digest, verify_consolidation_request,
    },
    consolidation_reservations::{
        AuthenticatedReservationRead, CommittedConsolidationRelease,
        ConsolidationReleaseReadRequest, ConsolidationReleaseReply, ForegroundReservationDraft,
        ForegroundReservationStatus, InputReservation, MAX_CONSOLIDATION_RELEASE_READ_BYTES,
        MAX_CONSOLIDATION_RELEASE_REPLY_BYTES, ReservationKind, ReservationRead,
        ReservationReadRequest, ReservationSnapshot, ReservationVersion,
    },
    consolidation_settlement::ConsolidationSettlement,
    wire::{DigestBytes, Snapshot},
};

const AUTHORITY: ConsolidationAuthority = ConsolidationAuthority {
    network: [1; 32],
    genesis: [2; 32],
    identity: [3; 32],
};

fn input(value: u8) -> DigestBytes {
    let mut digest = [0; 48];
    digest[0] = value;
    digest
}

fn foreground() -> InputReservation {
    InputReservation {
        operation: [1; 32],
        kind: ReservationKind::Foreground,
        inputs: vec![input(2), input(1)],
    }
}

fn consolidation(operation: u8, first: u8, second: u8) -> InputReservation {
    InputReservation {
        operation: [operation; 32],
        kind: ReservationKind::Consolidation,
        inputs: vec![input(first), input(second)],
    }
}

#[test]
fn initialization_requires_current_signed_absence_and_a_fresh_write_challenge() {
    let server = SigningKey::from_bytes(&[20; 32]);
    let authority = ConsolidationAuthority {
        identity: server.verifying_key().to_bytes(),
        ..AUTHORITY
    };
    let device = ConsolidationSigner::new(&[4; 32], &[5; 32], authority);
    let other_device = ConsolidationSigner::new(&[4; 32], &[6; 32], authority);
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [8; 32],
        expires_at: 120,
    };
    let read = ReservationReadRequest::new(&device, challenge).unwrap();
    let signature = device.sign(challenge, read.operation()).unwrap();
    let absent = ReservationRead::Uninitialized
        .sign(read, &signature, (authority, &server), 100)
        .unwrap();
    let write = ConsolidationChallenge {
        nonce: [9; 32],
        expires_at: 121,
        ..challenge
    };
    let candidate = read
        .stage_initialization(&device, &absent, write, 101, None)
        .unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&candidate.envelope),
    };
    assert!(matches!(
        candidate.operation,
        ConsolidationRequest::Initialize { reservation_digest } if reservation_digest == version.digest
    ));
    let (snapshot, observed) =
        ReservationSnapshot::open(&other_device, version.revision, &candidate.envelope, None)
            .unwrap();
    assert!(snapshot.entries().is_empty());
    assert_eq!(observed, version);
    verify_consolidation_request(
        authority,
        device.principal(),
        write,
        candidate.operation,
        &candidate.signatures,
        101,
    )
    .unwrap();
    assert!(
        verify_consolidation_request(
            authority,
            device.principal(),
            write,
            ConsolidationRequest::Initialize {
                reservation_digest: [0; 32]
            },
            &candidate.signatures,
            101,
        )
        .is_err()
    );
    for (select, stamp, durable) in [
        (challenge, 101, None),
        (write, 120, None),
        (
            ConsolidationChallenge {
                expires_at: 101,
                ..write
            },
            101,
            None,
        ),
        (write, 101, Some(version)),
    ] {
        assert!(
            read.stage_initialization(&device, &absent, select, stamp, durable)
                .is_err()
        );
    }
    assert!(
        read.stage_initialization(&other_device, &absent, write, 101, None)
            .is_err()
    );
    assert!(
        read.stage_initialization(&device, &[0; 64], write, 101, None)
            .is_err()
    );
    let initialized = ReservationRead::Initialized {
        version,
        envelope: &candidate.envelope,
        protected_consolidations: &[],
    }
    .sign(read, &signature, (authority, &server), 101)
    .unwrap();
    assert!(
        read.stage_initialization(&device, &initialized, write, 101, None)
            .is_err()
    );
}

#[test]
fn foreground_read_absence_is_signed_separately_and_only_allows_initialization() {
    let key = SigningKey::from_bytes(&[20; 32]);
    let authority = ConsolidationAuthority {
        identity: key.verifying_key().to_bytes(),
        ..AUTHORITY
    };
    let signer = ConsolidationSigner::new(&[4; 32], &[5; 32], authority);
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [8; 32],
        expires_at: 120,
    };
    let request = ReservationReadRequest::new(&signer, challenge).unwrap();
    let strict = ReservationRead::UninitializedWithForeground;
    let signed_request = signer
        .sign(challenge, request.operation_with_foreground())
        .unwrap();
    let signed_absence = strict
        .sign(request, &signed_request, (authority, &key), 100)
        .unwrap();
    assert!(matches!(
        strict
            .open(request, &signer, &signed_absence, 101, None)
            .unwrap(),
        AuthenticatedReservationRead::Uninitialized
    ));
    let next = ConsolidationChallenge {
        nonce: [9; 32],
        ..challenge
    };
    let initialized = strict
        .stage_initialization(request, &signer, &signed_absence, next, 101, None)
        .unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&initialized.envelope),
    };
    assert!(
        strict
            .open(request, &signer, &signed_absence, 101, Some(version))
            .is_err()
    );
    assert!(
        strict
            .stage_initialization(request, &signer, &signed_absence, challenge, 101, None)
            .is_err()
    );
    let legacy = ReservationRead::Uninitialized;
    let old_request = signer.sign(challenge, request.operation()).unwrap();
    let old_signature = legacy
        .sign(request, &old_request, (authority, &key), 100)
        .unwrap();
    assert!(
        legacy
            .sign(request, &signed_request, (authority, &key), 100)
            .is_err()
    );
    assert!(
        strict
            .sign(request, &old_request, (authority, &key), 100)
            .is_err()
    );
    assert!(
        strict
            .open(request, &signer, &old_signature, 101, None)
            .is_err()
    );
    assert!(
        request
            .stage_initialization(&signer, &signed_absence, next, 101, None)
            .is_err()
    );
}

#[test]
fn current_read_authenticates_absence_and_binds_both_devices_to_fresh_requests() {
    let server = SigningKey::from_bytes(&[20; 32]);
    let authority = ConsolidationAuthority {
        identity: server.verifying_key().to_bytes(),
        ..AUTHORITY
    };
    let first = ConsolidationSigner::new(&[4; 32], &[5; 32], authority);
    let second = ConsolidationSigner::new(&[4; 32], &[6; 32], authority);
    let original = ReservationReadRequest {
        challenge: ConsolidationChallenge {
            authority,
            nonce: [8; 32],
            expires_at: 120,
        },
        principal: first.principal(),
        read_nonce: [21; 32],
    };
    let generated = ReservationReadRequest::new(&first, original.challenge).unwrap();
    assert_eq!(generated.principal, first.principal());
    assert_ne!(generated.read_nonce, [0; 32]);
    let sign =
        |signer: &ConsolidationSigner, request: ReservationReadRequest, state: ReservationRead| {
            let client = signer.sign(request.challenge, request.operation()).unwrap();
            state
                .sign(request, &client, (authority, &server), 100)
                .unwrap()
        };
    let absent = ReservationRead::Uninitialized;
    let absent_signature = sign(&first, original, absent);
    assert!(matches!(
        absent
            .open(original, &first, &absent_signature, 101, None)
            .unwrap(),
        AuthenticatedReservationRead::Uninitialized
    ));
    assert!(
        absent
            .open(original, &first, &absent_signature, 120, None)
            .is_err()
    );
    let refreshed = ReservationReadRequest {
        read_nonce: [22; 32],
        ..original
    };
    assert!(
        absent
            .open(refreshed, &first, &absent_signature, 101, None)
            .is_err()
    );
    let second_device = ReservationReadRequest {
        principal: second.principal(),
        ..refreshed
    };
    assert!(
        absent
            .open(second_device, &second, &absent_signature, 101, None)
            .is_err()
    );
    let legacy_signature = first
        .sign(original.challenge, ConsolidationRequest::Read)
        .unwrap();
    assert!(
        absent
            .sign(original, &legacy_signature, (authority, &server), 100)
            .is_err()
    );
    let request_signature = first
        .sign(original.challenge, original.operation())
        .unwrap();
    let other_network = ConsolidationAuthority {
        network: [31; 32],
        ..authority
    };
    assert!(
        absent
            .sign(original, &request_signature, (other_network, &server), 100)
            .is_err()
    );
    assert!(
        absent
            .sign(refreshed, &request_signature, (authority, &server), 100)
            .is_err()
    );
    assert!(
        absent
            .sign(
                original,
                &request_signature,
                (authority, &SigningKey::from_bytes(&[30; 32])),
                100
            )
            .is_err()
    );
    for invalid in [
        ReservationReadRequest {
            read_nonce: [0; 32],
            ..original
        },
        ReservationReadRequest {
            challenge: ConsolidationChallenge {
                nonce: [0; 32],
                ..original.challenge
            },
            ..original
        },
    ] {
        assert!(first.sign(invalid.challenge, invalid.operation()).is_err());
    }

    let state = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    let envelope = state.seal_next(&first, 0).unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&envelope),
    };
    let initialized = |protected_consolidations| ReservationRead::Initialized {
        version,
        envelope: &envelope,
        protected_consolidations,
    };
    let protected = [[2; 32]];
    let committed = initialized(&protected);
    let signature = sign(&second, second_device, committed);
    let AuthenticatedReservationRead::Initialized {
        snapshot,
        version: durable,
    } = committed
        .open(second_device, &second, &signature, 101, None)
        .unwrap()
    else {
        panic!("expected an authenticated reservation snapshot");
    };
    assert!(snapshot.entries() == state.entries());
    assert_eq!(durable, version);
    assert!(
        absent
            .open(original, &first, &absent_signature, 101, Some(version))
            .is_err()
    );
    assert!(
        absent
            .open(second_device, &second, &signature, 101, None)
            .is_err()
    );
    assert!(
        committed
            .open(refreshed, &first, &signature, 101, None)
            .is_err()
    );
    let failed_read = ReservationReadRequest {
        challenge: ConsolidationChallenge {
            nonce: [9; 32],
            ..second_device.challenge
        },
        ..second_device
    };
    assert!(
        committed
            .open(failed_read, &second, &signature, 101, None)
            .is_err()
    );
    let corrupt_metadata = initialized(&[]);
    assert!(
        corrupt_metadata
            .open(second_device, &second, &signature, 101, None)
            .is_err()
    );
    // Even the authority's valid signature cannot override an incomplete list.
    let corrupt_signature = sign(&second, second_device, corrupt_metadata);
    assert!(
        corrupt_metadata
            .open(second_device, &second, &corrupt_signature, 101, None)
            .is_err()
    );
    let mut altered = envelope.clone();
    *altered.last_mut().unwrap() ^= 1;
    let wrong_envelope = ReservationRead::Initialized {
        version,
        envelope: &altered,
        protected_consolidations: &protected,
    };
    assert!(
        wrong_envelope
            .open(second_device, &second, &signature, 101, None)
            .is_err()
    );
}

#[test]
fn signed_current_read_checks_foreground_operations_independently() {
    let server = SigningKey::from_bytes(&[30; 32]);
    let authority = ConsolidationAuthority {
        network: [6; 32],
        genesis: [7; 32],
        identity: server.verifying_key().to_bytes(),
    };
    let signer = ConsolidationSigner::new(&[12; 32], &[13; 32], authority);
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [14; 32],
        expires_at: 120,
    };
    let request = ReservationReadRequest::new(&signer, challenge).unwrap();
    let legacy_client = signer.sign(challenge, request.operation()).unwrap();
    let client = signer
        .sign(challenge, request.operation_with_foreground())
        .unwrap();

    let state = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    let envelope = state.seal_next(&signer, 0).unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&envelope),
    };
    let make = |consolidations, foreground| ReservationRead::InitializedWithForeground {
        version,
        envelope: &envelope,
        protected_consolidations: consolidations,
        protected_foreground: foreground,
    };
    let consolidations = [[2; 32]];
    let foreground_ids = [[1; 32]];
    let correct = make(&consolidations, &foreground_ids);
    let signature = correct
        .sign(request, &client, (authority, &server), 100)
        .unwrap();
    let AuthenticatedReservationRead::Initialized { snapshot, .. } = correct
        .open(request, &signer, &signature, 101, None)
        .unwrap()
    else {
        panic!("expected a foreground-aware reservation snapshot");
    };
    assert!(snapshot.entries() == state.entries());

    for invalid in [
        make(&consolidations, &[]),
        make(&foreground_ids, &consolidations),
    ] {
        let independently_signed = invalid
            .sign(request, &client, (authority, &server), 100)
            .unwrap();
        assert!(
            invalid
                .open(request, &signer, &independently_signed, 101, None)
                .is_err()
        );
    }
    let duplicate_ids = [[1; 32], [1; 32]];
    let unordered_ids = [[3; 32], [1; 32]];
    let zero_ids = [[0; 32]];
    for malformed in [&duplicate_ids[..], &unordered_ids[..], &zero_ids[..]] {
        assert!(
            make(&consolidations, malformed)
                .sign(request, &client, (authority, &server), 100)
                .is_err()
        );
    }
    let legacy = ReservationRead::Initialized {
        version,
        envelope: &envelope,
        protected_consolidations: &consolidations,
    };
    assert!(
        correct
            .sign(request, &legacy_client, (authority, &server), 100)
            .is_err()
    );
    assert!(
        legacy
            .sign(request, &client, (authority, &server), 100)
            .is_err()
    );
    let legacy_signature = legacy
        .sign(request, &legacy_client, (authority, &server), 100)
        .unwrap();
    assert!(
        legacy
            .open(request, &signer, &signature, 101, None)
            .is_err()
    );
    assert!(
        correct
            .open(request, &signer, &legacy_signature, 101, None)
            .is_err()
    );
}

#[test]
fn reopen_gives_both_devices_the_same_input_exclusions() {
    let first = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let second = ConsolidationSigner::new(&[4; 32], &[6; 32], AUTHORITY);
    let reservations = vec![consolidation(2, 4, 3), foreground()];
    let created = ReservationSnapshot::new(reservations).unwrap();
    let envelope = created.seal_next(&first, 0).unwrap();
    let (readback, version) = ReservationSnapshot::open(&second, 1, &envelope, None).unwrap();
    assert!(readback.entries() == created.entries());
    assert!(readback.reserved_inputs().copied().eq((1..=4).map(input)));

    let (_, unchanged) = ReservationSnapshot::open(&second, 1, &envelope, Some(version)).unwrap();
    assert_eq!(version, unchanged);
    let resealed = created.seal_next(&first, 0).unwrap();
    assert!(ReservationSnapshot::open(&second, 1, &resealed, Some(version)).is_err());

    let envelope2 = created.seal_next(&second, 1).unwrap();
    let (_, next) = ReservationSnapshot::open(&first, 2, &envelope2, Some(version)).unwrap();
    assert_eq!(next.revision, 2);
    assert!(ReservationSnapshot::open(&first, 1, &envelope, Some(next)).is_err());
    assert!(ReservationSnapshot::open(&first, 2, &envelope, Some(next)).is_err());
    assert!(created.seal_next(&first, u64::MAX).is_err());
}

#[test]
fn reject_overlaps_and_preserve_unsettled_inputs_after_a_reorg() {
    assert!(ReservationSnapshot::new(vec![foreground(), consolidation(2, 2, 3)]).is_err());
    assert!(ReservationSnapshot::new(vec![foreground(), consolidation(1, 3, 4)]).is_err());
    assert!(ReservationSnapshot::new(vec![consolidation(1, 1, 1)]).is_err());
    assert!(ReservationSnapshot::new(vec![consolidation(1, 0, 2)]).is_err());
    let mut malformed = consolidation(1, 1, 2);
    malformed.inputs.pop();
    assert!(ReservationSnapshot::new(vec![malformed]).is_err());
    let two = vec![consolidation(2, 3, 4), consolidation(3, 5, 6), foreground()];
    assert!(ReservationSnapshot::new(two.clone()).is_ok());
    let mut three = two;
    three.push(consolidation(4, 7, 8));
    // Admission enforces two slots. A reorg can reopen an older operation,
    // and its inputs must still be excluded before the next admission check.
    assert_eq!(
        ReservationSnapshot::new(three)
            .unwrap()
            .reserved_inputs()
            .count(),
        8
    );
}

#[test]
fn coordinated_readback_rejects_missing_protected_operations_and_mixed_revisions() {
    let first = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let second = ConsolidationSigner::new(&[4; 32], &[6; 32], AUTHORITY);
    let before = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    let envelope = before.seal_next(&first, 0).unwrap();
    let version = |revision, envelope: &[u8]| ReservationVersion {
        revision,
        digest: consolidation_reservation_digest(envelope),
    };
    let committed = version(1, &envelope);
    let expected = [[2; 32]];
    let (opened, durable) =
        ReservationSnapshot::open_coordinated(&second, committed, &envelope, &expected, None)
            .unwrap();
    assert!(opened.entries() == before.entries());
    assert_eq!(durable, committed);

    let unrelated_foreground = InputReservation {
        operation: [3; 32],
        inputs: vec![input(5)],
        ..foreground()
    };
    let next = opened
        .with_foreground_reservation(unrelated_foreground)
        .unwrap();
    assert!(next.entries()[1] == opened.entries()[1]);
    let next_ciphertext = next.seal_next(&second, 1).unwrap();
    let committed_next = version(2, &next_ciphertext);
    let (reopened, newer) = ReservationSnapshot::open_coordinated(
        &first,
        committed_next,
        &next_ciphertext,
        &expected,
        Some(durable),
    )
    .unwrap();
    assert!(reopened.reserved_inputs().copied().eq((1..=5).map(input)));
    for wrong in [
        [].as_slice(),
        &[[1; 32]],
        &[[2; 32], [2; 32]],
        &[[2; 32], [3; 32]],
    ] {
        assert!(
            ReservationSnapshot::open_coordinated(
                &first,
                committed_next,
                &next_ciphertext,
                wrong,
                Some(durable),
            )
            .is_err()
        );
    }
    assert!(
        ReservationSnapshot::open_coordinated(
            &first,
            ReservationVersion {
                digest: committed.digest,
                ..committed_next
            },
            &next_ciphertext,
            &expected,
            Some(durable),
        )
        .is_err()
    );
    assert!(
        ReservationSnapshot::open_coordinated(&first, committed, &envelope, &expected, Some(newer))
            .is_err()
    );

    let unsigned_removal = ReservationSnapshot::new(vec![foreground()]).unwrap();
    let bad_ciphertext = unsigned_removal.seal_next(&second, 1).unwrap();
    let bad_version = version(2, &bad_ciphertext);
    assert!(
        ReservationSnapshot::open_coordinated(
            &first,
            bad_version,
            &bad_ciphertext,
            &expected,
            Some(durable),
        )
        .is_err()
    );
}

#[test]
fn foreground_replacement_cannot_reuse_another_operations_ticket_or_id() {
    let snapshot = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    assert!(
        snapshot
            .with_foreground_reservation(InputReservation {
                operation: [2; 32],
                ..foreground()
            })
            .is_err()
    );
    assert!(
        snapshot
            .with_foreground_reservation(InputReservation {
                inputs: vec![input(3)],
                ..foreground()
            })
            .is_err()
    );
    assert!(
        snapshot
            .with_foreground_reservation(consolidation(3, 5, 6))
            .is_err()
    );
    let replaced = snapshot
        .with_foreground_reservation(InputReservation {
            inputs: vec![input(5)],
            ..foreground()
        })
        .unwrap();
    assert_eq!(replaced.entries()[0].inputs, vec![input(5)]);
    assert!(replaced.entries()[1] == snapshot.entries()[1]);
}

#[test]
fn only_terminal_settlement_removes_the_target_consolidation_exclusion() {
    let first = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let second = ConsolidationSigner::new(&[4; 32], &[6; 32], AUTHORITY);
    let snapshot = ReservationSnapshot::new(vec![
        foreground(),
        consolidation(2, 3, 4),
        consolidation(3, 5, 6),
    ])
    .unwrap();
    let block = Snapshot {
        height: 10,
        block_id: [7; 32],
    };
    for observation in [
        ConsolidationSettlement::Pending,
        ConsolidationSettlement::Provisional(block),
        ConsolidationSettlement::Included {
            block,
            checkpoint_covered: false,
        },
    ] {
        assert!(
            snapshot
                .after_consolidation_settlement([2; 32], observation)
                .is_err()
        );
    }
    for terminal in [
        ConsolidationSettlement::Included {
            block,
            checkpoint_covered: true,
        },
        ConsolidationSettlement::FinalAbsent(block),
    ] {
        assert!(
            snapshot
                .after_consolidation_settlement([1; 32], terminal)
                .is_err()
        );
        assert!(
            snapshot
                .after_consolidation_settlement([4; 32], terminal)
                .unwrap()
                .is_none()
        );
        let next = snapshot
            .after_consolidation_settlement([2; 32], terminal)
            .unwrap()
            .unwrap();
        let ciphertext = next.seal_next(&first, 2).unwrap();
        let (reopened, version) = ReservationSnapshot::open(&second, 3, &ciphertext, None).unwrap();
        assert_eq!(version.revision, 3);
        assert!(
            reopened
                .reserved_inputs()
                .copied()
                .eq([1, 2, 5, 6].map(input))
        );
        assert!(
            reopened
                .after_consolidation_settlement([2; 32], terminal)
                .unwrap()
                .is_none()
        );
        assert_eq!(snapshot.reserved_inputs().count(), 6);
    }
}

#[test]
fn origin_recovers_release_after_another_device_commits() {
    let server = SigningKey::from_bytes(&[20; 32]);
    let authority = ConsolidationAuthority {
        identity: server.verifying_key().to_bytes(),
        ..AUTHORITY
    };
    let origin = ConsolidationSigner::new(&[4; 32], &[5; 32], authority);
    let successor = ConsolidationSigner::new(&[4; 32], &[6; 32], authority);
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [9; 32],
        expires_at: 120,
    };
    let read = ConsolidationReleaseReadRequest {
        read: ReservationReadRequest::new(&origin, challenge).unwrap(),
        operation: [2; 32],
        packet_digest: [8; 32],
    };
    let current = |revision, entries, protected: &[[u8; 32]]| {
        let envelope = ReservationSnapshot::new(entries)
            .unwrap()
            .seal_next(&successor, revision - 1)
            .unwrap();
        let version = ReservationVersion {
            revision,
            digest: consolidation_reservation_digest(&envelope),
        };
        let request = ReservationReadRequest::new(
            &origin,
            ConsolidationChallenge {
                nonce: [10; 32],
                ..challenge
            },
        )
        .unwrap();
        let response = ReservationRead::InitializedWithForeground {
            version,
            envelope: &envelope,
            protected_consolidations: protected,
            protected_foreground: &[[1; 32]],
        };
        let sig = response
            .sign(
                request,
                &origin
                    .sign(request.challenge, request.operation_with_foreground())
                    .unwrap(),
                (authority, &server),
                100,
            )
            .unwrap();
        let AuthenticatedReservationRead::Initialized { snapshot, .. } =
            response.open(request, &origin, &sig, 101, None).unwrap()
        else {
            panic!("expected initialized reservation snapshot");
        };
        (snapshot, version)
    };
    let (released, version) = current(3, vec![foreground()], &[]);
    let (later, _) = current(4, vec![foreground(), consolidation(3, 5, 6)], &[[3; 32]]);
    let (wrong_digest, _) = current(3, vec![foreground()], &[]);
    let (still_reserved, _) = current(4, vec![foreground(), consolidation(2, 3, 4)], &[[2; 32]]);
    let (before, _) = current(2, vec![foreground(), consolidation(2, 3, 4)], &[[2; 32]]);
    let committed = CommittedConsolidationRelease {
        wallet: successor.principal().wallet,
        operation: read.operation,
        packet_digest: read.packet_digest,
        version,
        checkpoint: Snapshot {
            height: 10,
            block_id: [7; 32],
        },
    };
    assert_ne!(origin.principal().device, successor.principal().device);
    let request_wire = read.signed_request(&origin).unwrap();
    let encode = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
    let request_bytes = encode(&request_wire);
    let lookup = |principal, nonce| {
        (principal == origin.principal() && nonce == challenge.nonce).then_some(challenge)
    };
    let (server_read, request_signatures) =
        ConsolidationReleaseReadRequest::decode_signed(&request_bytes, authority, 101, lookup)
            .unwrap();
    let signature = server_read
        .sign_committed(&request_signatures, (authority, &server), 101, committed)
        .unwrap();
    assert!(
        ConsolidationReleaseReadRequest::decode_signed(&request_bytes, authority, 101, |_, _| None)
            .is_err()
    );
    assert!(
        ConsolidationReleaseReadRequest::decode_signed(
            &request_bytes,
            authority,
            101,
            |_, _| Some(ConsolidationChallenge {
                nonce: [42; 32],
                ..challenge
            }),
        )
        .is_err()
    );
    assert!(
        ConsolidationReleaseReadRequest::decode_signed(
            &request_bytes,
            authority,
            challenge.expires_at,
            lookup,
        )
        .is_err()
    );
    assert!(
        ConsolidationReleaseReadRequest::decode_signed(
            &vec![b' '; MAX_CONSOLIDATION_RELEASE_READ_BYTES + 1],
            authority,
            101,
            |_, _| unreachable!(),
        )
        .is_err()
    );
    for (field, value) in [
        ("read_nonce", serde_json::json!("12".repeat(32))),
        ("operation", serde_json::json!("13".repeat(32))),
        ("packet_digest", serde_json::json!("14".repeat(32))),
        ("device", serde_json::json!("15".repeat(32))),
        (
            "signatures",
            serde_json::json!(["00".repeat(64), "00".repeat(64)]),
        ),
        ("signatures", serde_json::json!(["00".repeat(64)])),
        ("extra", serde_json::json!(true)),
    ] {
        let mut invalid = request_wire.clone();
        invalid[field] = value;
        assert!(
            ConsolidationReleaseReadRequest::decode_signed(
                &encode(&invalid),
                authority,
                101,
                lookup
            )
            .is_err()
        );
    }
    assert!(read.signed_request(&successor).is_err());
    assert_eq!(
        request_wire["operation"].as_str(),
        Some("02".repeat(32).as_str())
    );
    assert_eq!(
        request_wire["packet_digest"].as_str(),
        Some("08".repeat(32).as_str())
    );
    let reply = ConsolidationReleaseReply {
        committed,
        signature,
    };
    let wire = reply.encode();
    let decoded = ConsolidationReleaseReply::decode(&encode(&wire)).unwrap();
    assert_eq!(decoded.committed, committed);
    assert_eq!(decoded.signature, signature);
    let mut wide = wire.clone();
    wide["revision"] = serde_json::json!("9007199254740993");
    assert_eq!(
        ConsolidationReleaseReply::decode(&encode(&wide))
            .unwrap()
            .committed
            .version
            .revision,
        9_007_199_254_740_993
    );
    for (field, value) in [
        ("revision", serde_json::json!(3)),
        ("revision", serde_json::json!("03")),
        ("checkpoint_height", serde_json::json!("+10")),
        ("signature", serde_json::json!("FF".repeat(64))),
        ("packet_digest", serde_json::json!("08")),
        ("extra", serde_json::json!(true)),
    ] {
        let mut invalid = wire.clone();
        invalid[field] = value;
        assert!(ConsolidationReleaseReply::decode(&encode(&invalid)).is_err());
    }
    assert!(
        ConsolidationReleaseReply::decode(&vec![b' '; MAX_CONSOLIDATION_RELEASE_REPLY_BYTES + 1])
            .is_err()
    );
    let verify = |request: ConsolidationReleaseReadRequest, record, snapshot, now| {
        request.verify_committed(&origin, record, &signature, now, 2, snapshot)
    };
    assert_eq!(
        read.verify_committed(
            &origin,
            decoded.committed,
            &decoded.signature,
            102,
            2,
            &released
        ),
        Ok(committed.checkpoint)
    );
    for snapshot in [&released, &later] {
        assert_eq!(
            verify(read, committed, snapshot, 102),
            Ok(committed.checkpoint)
        );
    }
    for rejected in [&wrong_digest, &still_reserved, &before] {
        assert!(verify(read, committed, rejected, 102).is_err());
    }
    assert!(verify(read, committed, &later, challenge.expires_at).is_err());
    let tampered = CommittedConsolidationRelease {
        checkpoint: Snapshot {
            height: 11,
            ..committed.checkpoint
        },
        ..committed
    };
    assert!(verify(read, tampered, &later, 102).is_err());
    let reopened = ConsolidationReleaseReadRequest {
        read: ReservationReadRequest {
            read_nonce: [19; 32],
            ..read.read
        },
        ..read
    };
    assert!(verify(reopened, committed, &later, 102).is_err());
    let wrong_packet = CommittedConsolidationRelease {
        packet_digest: [12; 32],
        ..committed
    };
    assert!(
        read.sign_committed(
            &origin.sign(challenge, read.operation()).unwrap(),
            (authority, &server),
            101,
            wrong_packet,
        )
        .is_err()
    );
}

#[test]
fn authenticate_and_validate_the_inner_wire_format_before_use() {
    let signer = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let empty = ReservationSnapshot::new(Vec::new()).unwrap();
    let authenticated_empty = empty.seal_next(&signer, 0).unwrap();
    let (snapshot, _) = ReservationSnapshot::open(&signer, 1, &authenticated_empty, None).unwrap();
    assert_eq!(snapshot.reserved_inputs().count(), 0);
    assert!(ReservationSnapshot::open(&signer, 0, &[], None).is_err());

    let mut record = b"SWSRPL01".to_vec();
    record.extend_from_slice(&[1; 32]);
    record.push(0);
    record.extend_from_slice(&2u32.to_be_bytes());
    record.extend_from_slice(&input(1));
    record.extend_from_slice(&input(2));
    let valid = signer.seal_reservations(1, &record).unwrap();
    assert!(ReservationSnapshot::open(&signer, 1, &valid, None).is_ok());
    let mut malformed = record.clone();
    malformed[8 + 32] = 9;
    let mut huge_count = record.clone();
    huge_count[41..45].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut noncanonical_digest = record.clone();
    noncanonical_digest[45..49].fill(255);
    let mut wrong_order = record.clone();
    wrong_order[45] = 3;
    let mut trailing = record.clone();
    trailing.push(1);
    for malformed in [
        malformed,
        huge_count,
        noncanonical_digest,
        wrong_order,
        trailing,
        record[..record.len() - 1].to_vec(),
    ] {
        let envelope = signer.seal_reservations(1, &malformed).unwrap();
        assert!(ReservationSnapshot::open(&signer, 1, &envelope, None).is_err());
    }
}

#[test]
fn foreground_exclusion_union_retains_locally_uncertain_inputs() {
    let origin = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let active = ConsolidationSigner::new(&[4; 32], &[6; 32], AUTHORITY);
    let snapshot = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    let envelope = snapshot.seal_next(&origin, 0).unwrap();
    let version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&envelope),
    };
    let protected = [[2; 32]];
    let (read, _) =
        ReservationSnapshot::open_coordinated(&active, version, &envelope, &protected, None)
            .unwrap();
    let pending = [
        ([2; 32], [input(4), input(3)]),
        ([3; 32], [input(5), input(6)]),
    ];
    assert_eq!(
        read.confirms_consolidation(&active, pending[0].0, pending[0].1),
        Ok(true)
    );
    assert_eq!(
        read.confirms_consolidation(&active, pending[1].0, pending[1].1),
        Ok(false)
    );
    assert!(
        read.confirms_consolidation(&active, pending[0].0, [input(3), input(5)])
            .is_err()
    );
    assert!(
        read.confirms_consolidation(&active, [1; 32], [input(1), input(2)])
            .is_err()
    );
    assert!(
        read.confirms_consolidation(&origin, pending[0].0, pending[0].1)
            .is_err()
    );
    assert!(
        snapshot
            .confirms_consolidation(&origin, pending[0].0, pending[0].1)
            .is_err()
    );
    let local = [input(2), input(7)];
    assert_eq!(
        read.foreground_exclusions(&active, &pending, Some(&local))
            .unwrap(),
        (1..=7).map(input).collect::<Vec<_>>()
    );
    assert!(
        snapshot
            .foreground_exclusions(&origin, &pending, Some(&local))
            .is_err()
    );
    assert!(
        read.foreground_exclusions(&origin, &pending, Some(&local))
            .is_err()
    );
    assert!(read.foreground_exclusions(&active, &pending, None).is_err());
    assert!(
        read.foreground_exclusions(&active, &pending, Some(&[[0; 48]]))
            .is_err()
    );
    for malformed in [
        [([2; 32], [input(4), input(5)])],
        [([1; 32], [input(2), input(1)])],
        [([3; 32], [input(5), input(5)])],
        [([0; 32], [input(5), input(6)])],
    ] {
        assert!(
            read.foreground_exclusions(&active, &malformed, Some(&local))
                .is_err()
        );
    }
    assert!(
        read.foreground_exclusions(&active, &[pending[0], pending[0]], Some(&local))
            .is_err()
    );
}

#[test]
fn foreground_cas_requires_exact_reservation_before_proving() {
    let origin = ConsolidationSigner::new(&[4; 32], &[5; 32], AUTHORITY);
    let device = ConsolidationSigner::new(&[4; 32], &[6; 32], AUTHORITY);
    let snapshot = ReservationSnapshot::new(vec![foreground(), consolidation(2, 3, 4)]).unwrap();
    let base_envelope = snapshot.seal_next(&origin, 0).unwrap();
    let readback = |revision, envelope: &[u8], signer: &ConsolidationSigner| {
        let version = ReservationVersion {
            revision,
            digest: consolidation_reservation_digest(envelope),
        };
        ReservationSnapshot::open_coordinated(signer, version, envelope, &[[2; 32]], None).unwrap()
    };
    let (base, version) = readback(1, &base_envelope, &device);
    let pending = [([3; 32], [input(5), input(6)])];
    let local = [input(7)];
    for (operation, selected) in [
        ([1; 32], vec![input(8)]),
        ([3; 32], vec![input(8)]),
        ([4; 32], vec![input(2)]),
        ([4; 32], vec![input(5)]),
        ([4; 32], vec![input(7)]),
        ([4; 32], vec![input(8), input(8)]),
        ([4; 32], vec![]),
    ] {
        assert!(
            base.stage_foreground_addition(&device, operation, &selected, &pending, Some(&local))
                .is_err()
        );
    }
    let draft = base
        .stage_foreground_addition(
            &device,
            [4; 32],
            &[input(9), input(8)],
            &pending,
            Some(&local),
        )
        .unwrap();
    assert_eq!(draft.base_version(), version);
    let request = draft.request();
    let ConsolidationRequest::UpdateForeground {
        revision: 1,
        operation,
        reservation_digest,
    } = request
    else {
        panic!("unexpected foreground request");
    };
    assert_eq!(operation, [4; 32]);
    assert_eq!(
        reservation_digest,
        consolidation_reservation_digest(draft.envelope())
    );
    let challenge = ConsolidationChallenge {
        authority: AUTHORITY,
        nonce: [8; 32],
        expires_at: 60,
    };
    let signatures = device.sign(challenge, request).unwrap();
    verify_consolidation_request(
        AUTHORITY,
        device.principal(),
        challenge,
        request,
        &signatures,
        50,
    )
    .unwrap();
    assert!(draft.verify_committed(&device, &base).is_err());
    assert_eq!(
        draft.reconcile(&device, &base),
        Ok(ForegroundReservationStatus::RetryOriginal)
    );
    let other_base = snapshot.seal_next(&origin, 0).unwrap();
    let (equivocated_base, _) = readback(1, &other_base, &device);
    assert!(draft.reconcile(&device, &equivocated_base).is_err());
    let (committed, _) = readback(2, draft.envelope(), &device);
    assert!(draft.verify_committed(&device, &committed).is_ok());
    assert_eq!(
        draft.reconcile(&device, &committed),
        Ok(ForegroundReservationStatus::Committed)
    );
    let (from_other_device, _) = readback(2, draft.envelope(), &origin);
    assert!(draft.verify_committed(&origin, &from_other_device).is_err());
    let retry_ciphertext = committed.seal_next(&device, 1).unwrap();
    let (different_ciphertext, _) = readback(2, &retry_ciphertext, &device);
    assert!(
        draft
            .verify_committed(&device, &different_ciphertext)
            .is_err()
    );
    assert_eq!(
        draft.reconcile(&device, &different_ciphertext),
        Ok(ForegroundReservationStatus::Conflict)
    );
    let further = committed
        .with_foreground_reservation(InputReservation {
            operation: [5; 32],
            inputs: vec![input(10)],
            ..foreground()
        })
        .unwrap();
    let (newer, _) = readback(3, &further.seal_next(&origin, 2).unwrap(), &device);
    assert!(draft.verify_committed(&device, &newer).is_ok());
    let changed = newer
        .with_foreground_reservation(InputReservation {
            operation: [4; 32],
            inputs: vec![input(8)],
            ..foreground()
        })
        .unwrap();
    let (changed, _) = readback(4, &changed.seal_next(&origin, 3).unwrap(), &device);
    assert!(draft.verify_committed(&device, &changed).is_err());
    assert_eq!(
        draft.reconcile(&device, &changed),
        Ok(ForegroundReservationStatus::Conflict)
    );
}

#[test]
fn foreground_reservation_reopens_with_the_exact_local_intent() {
    let authority = AUTHORITY;
    let device = ConsolidationSigner::new(&[4; 32], &[5; 32], authority);
    let other = ConsolidationSigner::new(&[4; 32], &[6; 32], authority);
    let initial = ReservationSnapshot::new(vec![consolidation(2, 3, 4)]).unwrap();
    let base_envelope = initial.seal_next(&device, 0).unwrap();
    let base_version = ReservationVersion {
        revision: 1,
        digest: consolidation_reservation_digest(&base_envelope),
    };
    let protected = [[2; 32]];
    let (base, _) = ReservationSnapshot::open_coordinated(
        &device,
        base_version,
        &base_envelope,
        &protected,
        None,
    )
    .unwrap();
    let operation = [3; 32];
    let planned = [input(6), input(5)];
    let draft = base
        .stage_foreground_addition(&device, operation, &planned, &[], Some(&[]))
        .unwrap();
    let record = draft.encode().unwrap();
    let reopened = ForegroundReservationDraft::open(&device, &record, operation, &planned).unwrap();
    assert_eq!(reopened.base_version(), draft.base_version());
    assert_eq!(reopened.envelope(), draft.envelope());
    let challenge = ConsolidationChallenge {
        authority,
        nonce: [9; 32],
        expires_at: 300,
    };
    let signed = device.sign(challenge, draft.request()).unwrap();
    verify_consolidation_request(
        authority,
        device.principal(),
        challenge,
        reopened.request(),
        &signed,
        200,
    )
    .unwrap();

    let next = ReservationVersion {
        revision: 2,
        digest: consolidation_reservation_digest(reopened.envelope()),
    };
    let (committed, _) = ReservationSnapshot::open_coordinated(
        &device,
        next,
        reopened.envelope(),
        &protected,
        Some(base_version),
    )
    .unwrap();
    assert!(reopened.verify_committed(&device, &committed).is_ok());
    assert!(ForegroundReservationDraft::open(&other, &record, operation, &planned).is_err());
    assert!(ForegroundReservationDraft::open(&device, &record, [4; 32], &planned).is_err());
    for changed in [&[][..], &[input(5), input(7)], &[input(5), input(5)]] {
        assert!(ForegroundReservationDraft::open(&device, &record, operation, changed).is_err());
    }
    let mut corrupted = record.to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(ForegroundReservationDraft::open(&device, &corrupted, operation, &planned).is_err());
    corrupted.push(0);
    assert!(ForegroundReservationDraft::open(&device, &corrupted, operation, &planned).is_err());
    assert!(
        ForegroundReservationDraft::open(&device, &record[..record.len() - 1], operation, &planned)
            .is_err()
    );
}
