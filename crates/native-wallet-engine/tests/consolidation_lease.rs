use ed25519_dalek::SigningKey;
use siworld_native_wallet_engine::{
    consolidation_auth::{
        ConsolidationAuthority, ConsolidationChallenge, ConsolidationRequest,
        ConsolidationSignatures, ConsolidationSigner, consolidation_reservation_digest,
        verify_consolidation_request,
    },
    consolidation_budget::{ConsolidationFee, ConsolidationUsage, CoordinatedConsolidationFee},
    consolidation_lease::{
        ActiveConsolidationLease, ConsolidationLeaseChange, ConsolidationLeaseRead,
        ConsolidationLeaseView,
    },
    consolidation_reservations::{
        InputReservation, ReservationKind, ReservationReadRequest, ReservationSnapshot,
        ReservationVersion,
    },
};

fn authority(key: &SigningKey) -> ConsolidationAuthority {
    ConsolidationAuthority {
        network: [1; 32],
        genesis: [2; 32],
        identity: key.verifying_key().to_bytes(),
    }
}

fn read(signer: &ConsolidationSigner, authority: ConsolidationAuthority) -> ConsolidationLeaseRead {
    ConsolidationLeaseRead::from_request(ReservationReadRequest {
        principal: signer.principal(),
        challenge: ConsolidationChallenge {
            authority,
            nonce: [6; 32],
            expires_at: 120,
        },
        read_nonce: [7; 32],
    })
}

#[test]
fn lease_signatures_bind_the_client_request_and_every_response_field() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let wrong_key = SigningKey::from_bytes(&[9; 32]);
    let scope = authority(&key);
    let holder = ConsolidationSigner::new(&[3; 32], &[4; 32], scope);
    let other_device = ConsolidationSigner::new(&[3; 32], &[5; 32], scope);
    let other_wallet = ConsolidationSigner::new(&[10; 32], &[4; 32], scope);
    let request = read(&holder, scope);
    let wire = request.request();
    let client = holder.sign(wire.challenge, request.operation()).unwrap();
    let active = ActiveConsolidationLease {
        device: holder.principal().device,
        generation: 2,
        expires_at: 200,
    };
    let version = ReservationVersion {
        revision: 3,
        digest: [11; 32],
    };
    let view = ConsolidationLeaseView {
        reservation: version,
        active: Some(active),
        usage: ConsolidationUsage {
            in_flight: 1,
            reserved_atoms: 10,
            window_spent_atoms: 20,
            total_spent_atoms: 30,
        },
    };
    let signed = view.sign(&request, &client, &key, 100).unwrap();
    let signed_request = request.signed_request(&holder).unwrap();
    assert_ne!(
        signed_request["signatures"][0],
        signed_request["signatures"][1]
    );
    assert!(request.signed_request(&other_device).is_err());
    let reply = view.wire_reply(&signed);
    assert_eq!(
        request
            .open_reply(&holder, &reply, 100)
            .unwrap()
            .current_usage(100),
        Some(view.usage)
    );
    for (pointer, replacement) in [
        ("/revision", serde_json::json!("03")),
        ("/usage/in_flight", serde_json::json!(1)),
        ("/usage/reserved_atoms", serde_json::json!("11")),
        ("/active/generation", serde_json::json!("3")),
    ] {
        let mut changed = reply.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert!(request.open_reply(&holder, &changed, 100).is_err());
    }
    let mut extra = reply.clone();
    extra["unknown"] = serde_json::Value::Null;
    assert!(request.open_reply(&holder, &extra, 100).is_err());
    assert_eq!(
        view.open(&request, &holder, &signed, 119)
            .unwrap()
            .active_device(119),
        Some(active.device)
    );
    assert!(view.open(&request, &holder, &signed, 120).is_err());
    assert!(view.sign(&request, &client, &key, 120).is_err());
    assert!(view.sign(&request, &client, &wrong_key, 100).is_err());
    assert!(view.open(&request, &holder, &[0; 64], 100).is_err());
    let incompatible_client = holder.sign(wire.challenge, wire.operation()).unwrap();
    assert!(
        view.sign(&request, &incompatible_client, &key, 100)
            .is_err()
    );

    for wrong_client in [&other_device, &other_wallet] {
        assert!(view.open(&request, wrong_client, &signed, 100).is_err());
        let other_request = read(wrong_client, scope);
        assert!(
            view.open(&other_request, wrong_client, &signed, 100)
                .is_err()
        );
        assert!(view.sign(&other_request, &client, &key, 100).is_err());
    }
    for changed in [
        ReservationReadRequest {
            read_nonce: [12; 32],
            ..wire
        },
        ReservationReadRequest {
            read_nonce: [0; 32],
            ..wire
        },
        ReservationReadRequest {
            challenge: ConsolidationChallenge {
                nonce: [13; 32],
                ..wire.challenge
            },
            ..wire
        },
        ReservationReadRequest {
            challenge: ConsolidationChallenge {
                expires_at: 121,
                ..wire.challenge
            },
            ..wire
        },
    ] {
        let changed = ConsolidationLeaseRead::from_request(changed);
        assert!(view.open(&changed, &holder, &signed, 100).is_err());
        assert!(view.sign(&changed, &client, &key, 100).is_err());
    }
    for changed in [
        ConsolidationLeaseView {
            active: None,
            ..view
        },
        ConsolidationLeaseView {
            active: Some(ActiveConsolidationLease {
                generation: 3,
                ..active
            }),
            ..view
        },
        ConsolidationLeaseView {
            active: Some(ActiveConsolidationLease {
                expires_at: 199,
                ..active
            }),
            ..view
        },
        ConsolidationLeaseView {
            active: Some(ActiveConsolidationLease {
                device: other_device.principal().device,
                ..active
            }),
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                in_flight: 2,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                reserved_atoms: 11,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                window_spent_atoms: 21,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                total_spent_atoms: 31,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            reservation: ReservationVersion {
                revision: 4,
                ..version
            },
            ..view
        },
        ConsolidationLeaseView {
            reservation: ReservationVersion {
                digest: [14; 32],
                ..version
            },
            ..view
        },
    ] {
        assert!(changed.open(&request, &holder, &signed, 100).is_err());
    }
    let inconsistent_fees = ConsolidationLeaseView {
        usage: ConsolidationUsage {
            window_spent_atoms: 31,
            ..view.usage
        },
        ..view
    };
    assert!(
        inconsistent_fees
            .sign(&request, &client, &key, 100)
            .is_err()
    );
}

#[test]
fn only_a_current_holder_with_matching_reservations_and_a_free_slot_can_prove() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let scope = authority(&key);
    let signer = ConsolidationSigner::new(&[3; 32], &[4; 32], scope);
    let other_device = ConsolidationSigner::new(&[3; 32], &[5; 32], scope);
    let plain = ReservationSnapshot::new(vec![]).unwrap();
    let snapshot_at = |revision| {
        let envelope = plain.seal_next(&signer, revision - 1).unwrap();
        let version = ReservationVersion {
            revision,
            digest: consolidation_reservation_digest(&envelope),
        };
        let (snapshot, _) =
            ReservationSnapshot::open_coordinated(&signer, version, &envelope, &[], None).unwrap();
        (snapshot, version)
    };
    let (snapshot, version) = snapshot_at(1);
    let (wrong_revision, _) = snapshot_at(2);
    let (wrong_digest, _) = snapshot_at(1);
    let request = read(&signer, scope);
    let client = signer
        .sign(request.request().challenge, request.operation())
        .unwrap();
    let active = ActiveConsolidationLease {
        device: signer.principal().device,
        generation: 2,
        expires_at: 110,
    };
    let view = ConsolidationLeaseView {
        reservation: version,
        active: Some(active),
        usage: ConsolidationUsage {
            in_flight: 1,
            reserved_atoms: 10,
            window_spent_atoms: 20,
            total_spent_atoms: 30,
        },
    };
    let authenticate = |view: ConsolidationLeaseView| {
        let signed = view.sign(&request, &client, &key, 100).unwrap();
        view.open(&request, &signer, &signed, 100).unwrap()
    };
    let lease = authenticate(view);
    assert_eq!(lease.status_valid_until(), 110);
    assert_eq!(
        authenticate(ConsolidationLeaseView {
            active: None,
            ..view
        })
        .status_valid_until(),
        120
    );
    assert_eq!(
        lease.proof_allowance(&signer, &snapshot, 109),
        Ok((2, view.usage))
    );
    assert_eq!(lease.active_device(110), None);
    assert_eq!(lease.current_usage(119), Some(view.usage));
    assert_eq!(lease.current_usage(120), None);
    assert!(lease.proof_allowance(&signer, &snapshot, 110).is_err());
    assert!(
        lease
            .proof_allowance(&other_device, &snapshot, 100)
            .is_err()
    );
    for bad_snapshot in [&plain, &wrong_revision, &wrong_digest] {
        assert!(lease.proof_allowance(&signer, bad_snapshot, 100).is_err());
    }
    for blocked in [
        ConsolidationLeaseView {
            active: None,
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                in_flight: 2,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            usage: ConsolidationUsage {
                in_flight: 3,
                ..view.usage
            },
            ..view
        },
        ConsolidationLeaseView {
            active: Some(ActiveConsolidationLease {
                device: other_device.principal().device,
                ..active
            }),
            ..view
        },
    ] {
        assert!(
            authenticate(blocked)
                .proof_allowance(&signer, &snapshot, 100)
                .is_err()
        );
    }
}

#[test]
fn authority_usage_is_scoped_to_the_requesting_device_and_retains_wallet_slots() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let scope = authority(&key);
    let first = ConsolidationSigner::new(&[3; 32], &[4; 32], scope);
    let second = ConsolidationSigner::new(&[3; 32], &[5; 32], scope);
    let reservation = ReservationVersion {
        revision: 1,
        digest: [12; 32],
    };
    let active = Some(ActiveConsolidationLease {
        device: first.principal().device,
        generation: 2,
        expires_at: 100,
    });
    let pending = CoordinatedConsolidationFee {
        statement_id: [1; 32],
        origin_device: first.principal().device,
        fee: ConsolidationFee::InFlight(10),
    };
    let included = CoordinatedConsolidationFee {
        statement_id: [2; 32],
        origin_device: second.principal().device,
        fee: ConsolidationFee::Included { atoms: 15, at: 97 },
    };
    let journal = [pending, pending, included];
    let owner = ConsolidationLeaseView::from_journal(
        &read(&first, scope),
        reservation,
        active,
        99,
        journal,
    )
    .unwrap();
    let peer = ConsolidationLeaseView::from_journal(
        &read(&second, scope),
        reservation,
        active,
        100,
        journal,
    )
    .unwrap();
    assert!(owner.active.is_some());
    assert!(peer.active.is_none());
    assert_eq!(owner.usage.in_flight, 1);
    assert_eq!(owner.usage.reserved_atoms, 10);
    assert_eq!(owner.usage.window_spent_atoms, 0);
    assert_eq!(peer.usage.in_flight, 1);
    assert_eq!(peer.usage.reserved_atoms, 0);
    assert_eq!(peer.usage.window_spent_atoms, 15);
    assert!(
        ConsolidationLeaseView::from_journal(
            &read(&second, scope),
            reservation,
            active,
            100,
            [included, pending],
        )
        .is_err()
    );
}

#[test]
fn lease_changes_require_a_fresh_signed_view_and_fence_unreconciled_takeover() {
    use ConsolidationLeaseChange::{Acquire, Release, Renew};

    let key = SigningKey::from_bytes(&[8; 32]);
    let scope = authority(&key);
    let signer = ConsolidationSigner::new(&[3; 32], &[4; 32], scope);
    let other = ConsolidationSigner::new(&[3; 32], &[5; 32], scope);
    let read = read(&signer, scope);
    let old = read.request().challenge;
    let fresh = ConsolidationChallenge {
        nonce: [12; 32],
        expires_at: 121,
        ..old
    };
    let client = signer.sign(old, read.operation()).unwrap();
    let prepare = |entries: Vec<InputReservation>| {
        let protected = entries
            .iter()
            .map(|entry| entry.operation)
            .collect::<Vec<_>>();
        let plain = ReservationSnapshot::new(entries).unwrap();
        let envelope = plain.seal_next(&signer, 0).unwrap();
        let reservation = ReservationVersion {
            revision: 1,
            digest: consolidation_reservation_digest(&envelope),
        };
        let (snapshot, _) = ReservationSnapshot::open_coordinated(
            &signer,
            reservation,
            &envelope,
            &protected,
            None,
        )
        .unwrap();
        (snapshot, reservation)
    };
    let (snapshot, reservation) = prepare(vec![]);
    let view = ConsolidationLeaseView {
        reservation,
        active: None,
        usage: ConsolidationUsage::default(),
    };
    let authenticate = |view: ConsolidationLeaseView| {
        let sig = view.sign(&read, &client, &key, 100).unwrap();
        view.open(&read, &signer, &sig, 100).unwrap()
    };
    let own_lease = ActiveConsolidationLease {
        device: signer.principal().device,
        generation: 42,
        expires_at: 110,
    };
    let own_view = ConsolidationLeaseView {
        active: Some(own_lease),
        ..view
    };
    for (state, change, action, generation, operation) in [
        (
            view,
            Acquire,
            "acquire",
            None,
            ConsolidationRequest::Acquire,
        ),
        (
            own_view,
            Renew,
            "renew",
            Some("42"),
            ConsolidationRequest::Renew { generation: 42 },
        ),
        (
            own_view,
            Release,
            "release",
            Some("42"),
            ConsolidationRequest::Release { generation: 42 },
        ),
    ] {
        let wire = authenticate(state)
            .sign_change(change, &signer, &snapshot, fresh, 101)
            .unwrap();
        assert_eq!(wire["action"], action);
        assert_eq!(wire["generation"].as_str(), generation);
        let expected = signer.sign(fresh, operation).unwrap();
        assert_eq!(
            wire["signatures"][0],
            siworld_native_wallet_engine::local::hex(&expected.wallet)
        );
        assert_eq!(
            wire["signatures"][1],
            siworld_native_wallet_engine::local::hex(&expected.device)
        );
        let signatures = ConsolidationSignatures {
            wallet: expected.wallet,
            device: expected.device,
        };
        assert!(
            verify_consolidation_request(
                scope,
                signer.principal(),
                fresh,
                operation,
                &signatures,
                101
            )
            .is_ok()
        );
    }

    let idle = authenticate(view);
    assert!(
        idle.sign_change(Acquire, &signer, &snapshot, old, 101)
            .is_err()
    );
    assert!(
        idle.sign_change(Acquire, &signer, &snapshot, fresh, 120)
            .is_err()
    );
    assert!(
        idle.sign_change(Acquire, &other, &snapshot, fresh, 101)
            .is_err()
    );
    assert!(
        idle.sign_change(Renew, &signer, &snapshot, fresh, 101)
            .is_err()
    );
    let mine = authenticate(own_view);
    assert!(
        mine.sign_change(Acquire, &signer, &snapshot, fresh, 110)
            .is_err()
    );
    assert!(
        mine.sign_change(Renew, &signer, &snapshot, fresh, 110)
            .is_err()
    );
    let theirs = authenticate(ConsolidationLeaseView {
        active: Some(ActiveConsolidationLease {
            device: other.principal().device,
            ..own_lease
        }),
        ..view
    });
    assert!(
        theirs
            .sign_change(Acquire, &signer, &snapshot, fresh, 101)
            .is_err()
    );
    assert!(
        theirs
            .sign_change(Release, &signer, &snapshot, fresh, 101)
            .is_err()
    );

    let in_flight = authenticate(ConsolidationLeaseView {
        usage: ConsolidationUsage {
            in_flight: 1,
            ..view.usage
        },
        ..view
    });
    assert!(
        in_flight
            .sign_change(Acquire, &signer, &snapshot, fresh, 101)
            .is_err()
    );
    let (protected, reservation) = prepare(vec![InputReservation {
        operation: [13; 32],
        kind: ReservationKind::Consolidation,
        inputs: vec![[14; 48], [15; 48]],
    }]);
    let protected_view = authenticate(ConsolidationLeaseView {
        reservation,
        ..view
    });
    assert!(
        protected_view
            .sign_change(Acquire, &signer, &protected, fresh, 101)
            .is_err()
    );
    assert!(
        idle.sign_change(Acquire, &signer, &protected, fresh, 101)
            .is_err()
    );
}
