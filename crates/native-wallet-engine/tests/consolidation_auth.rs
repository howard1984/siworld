use siworld_native_wallet_engine::consolidation_auth::{
    ConsolidationAuthority, ConsolidationChallenge, ConsolidationFeePolicyRead,
    ConsolidationRequest, ConsolidationSignatures, ConsolidationSigner,
    MAX_CONSOLIDATION_FEE_POLICY_REPLY_BYTES, MAX_CONSOLIDATION_FEE_POLICY_REQUEST_BYTES,
    MAX_RESERVATION_ENVELOPE_BYTES, MAX_RESERVATION_PAYLOAD_BYTES,
    PreparedConsolidationPolicyChange, consolidation_reservation_digest,
    verify_consolidation_request,
};
use siworld_native_wallet_engine::consolidation_budget::{
    ConsolidationFeePolicy, DeviceConsolidationPolicy,
};

const AUTHORITY: ConsolidationAuthority = ConsolidationAuthority {
    network: [1; 32],
    genesis: [2; 32],
    identity: [3; 32],
};
const CHALLENGE: ConsolidationChallenge = ConsolidationChallenge {
    authority: AUTHORITY,
    nonce: [4; 32],
    expires_at: 60,
};

#[test]
fn signed_fee_policy_read_binds_the_device_and_refuses_policy_rollback() {
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};

    let key = SigningKey::from_bytes(&[29; 32]);
    let authority = ConsolidationAuthority {
        identity: key.verifying_key().to_bytes(),
        ..AUTHORITY
    };
    let challenge = ConsolidationChallenge {
        authority,
        ..CHALLENGE
    };
    let device = ConsolidationSigner::new(&[5; 32], &[6; 32], authority);
    let another = ConsolidationSigner::new(&[5; 32], &[7; 32], authority);
    let read = ConsolidationFeePolicyRead::new(&device, challenge).unwrap();
    let body = read.signed_request(&device).unwrap();
    let encode = |body: &Value| serde_json::to_vec(body).unwrap();
    let decode = |body: &Value| {
        ConsolidationFeePolicyRead::decode_signed(&encode(body), authority, 56, |owner, nonce| {
            (owner == device.principal() && nonce == challenge.nonce).then_some(challenge)
        })
    };
    let saved = DeviceConsolidationPolicy {
        revision: 2,
        fee: ConsolidationFeePolicy::Disabled,
    };
    let sign = |row| {
        decode(&body)
            .unwrap()
            .sign_reply(row, Some(challenge), &key, 57)
            .unwrap()
    };
    let reply = sign(Some(saved));
    assert_eq!(decode(&body).unwrap().principal(), device.principal());
    assert_eq!(
        read.open_reply(&device, &encode(&reply), 58, Some(saved)),
        Ok(saved)
    );
    assert_eq!(
        read.open_reply(&device, &encode(&sign(None)), 58, None),
        Ok(DeviceConsolidationPolicy::default())
    );
    assert!(
        read.open_reply(&device, &encode(&sign(None)), 58, Some(saved))
            .is_err()
    );
    let conflict = sign(Some(DeviceConsolidationPolicy {
        fee: ConsolidationFeePolicy::Uncapped,
        ..saved
    }));
    assert!(
        read.open_reply(&device, &encode(&conflict), 58, Some(saved))
            .is_err()
    );

    for (field, value) in [
        ("mode", json!("uncapped")),
        ("revision", json!("3")),
        ("revision", json!("02")),
    ] {
        let mut tampered = reply.clone();
        tampered[field] = value;
        assert!(
            read.open_reply(&device, &encode(&tampered), 58, None)
                .is_err()
        );
    }
    let mut wrong_nonce = body.clone();
    wrong_nonce["read_nonce"] = json!("00".repeat(32));
    assert!(decode(&wrong_nonce).is_err());
    assert!(read.signed_request(&another).is_err());
    assert!(
        read.open_reply(&another, &encode(&reply), 58, None)
            .is_err()
    );
    assert!(read.open_reply(&device, &encode(&reply), 60, None).is_err());
    let new_read = ConsolidationFeePolicyRead::new(&device, challenge).unwrap();
    assert!(
        new_read
            .open_reply(&device, &encode(&reply), 58, None)
            .is_err()
    );
    assert!(
        decode(&body)
            .unwrap()
            .sign_reply(Some(saved), None, &key, 57)
            .is_err()
    );
    assert!(
        read.open_reply(
            &device,
            &vec![b' '; MAX_CONSOLIDATION_FEE_POLICY_REPLY_BYTES + 1],
            58,
            None
        )
        .is_err()
    );
}

#[test]
fn fee_policy_changes_compare_the_device_revision_and_consume_a_live_challenge() {
    use serde_json::{Value, json};

    let signer = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let another = ConsolidationSigner::new(&[5; 32], &[7; 32], AUTHORITY);
    let principal = signer.principal();
    let lookup =
        |owner, nonce| (owner == principal && nonce == CHALLENGE.nonce).then_some(CHALLENGE);
    let encode = |body: &Value| serde_json::to_vec(body).unwrap();
    let decode = |body: &Value, now| {
        PreparedConsolidationPolicyChange::decode_signed(&encode(body), AUTHORITY, now, lookup)
    };
    assert_eq!(
        DeviceConsolidationPolicy::default().fee,
        ConsolidationFeePolicy::Capped(50_000_000)
    );
    for policy in [
        ConsolidationFeePolicy::Disabled,
        ConsolidationFeePolicy::Capped(1),
        ConsolidationFeePolicy::Capped(u64::MAX),
        ConsolidationFeePolicy::Uncapped,
    ] {
        let body = signer.sign_fee_policy_change(CHALLENGE, 0, policy).unwrap();
        let prepared = decode(&body, 56).unwrap();
        assert_eq!(prepared.principal(), principal);
        let saved = prepared
            .check_commit(principal, None, Some(CHALLENGE), 57)
            .unwrap();
        assert_eq!(
            saved,
            DeviceConsolidationPolicy {
                revision: 1,
                fee: policy
            }
        );
        let prepare = || decode(&body, 56).unwrap();
        assert!(
            prepare()
                .check_commit(principal, Some(saved), Some(CHALLENGE), 57)
                .is_err()
        );
        assert!(
            prepare()
                .check_commit(another.principal(), None, Some(CHALLENGE), 57)
                .is_err()
        );
        assert!(prepare().check_commit(principal, None, None, 57).is_err());
        assert!(
            prepare()
                .check_commit(principal, None, Some(CHALLENGE), 60)
                .is_err()
        );
        let changed_challenge = ConsolidationChallenge {
            expires_at: 61,
            ..CHALLENGE
        };
        assert!(
            prepare()
                .check_commit(principal, None, Some(changed_challenge), 57)
                .is_err()
        );
    }

    let capped = signer
        .sign_fee_policy_change(CHALLENGE, 0, ConsolidationFeePolicy::Capped(52))
        .unwrap();
    for (name, value) in [
        ("revision", json!("00")),
        ("revision", json!("1")),
        ("limit_atoms", json!(52)),
        ("limit_atoms", json!("052")),
        ("limit_atoms", json!("53")),
        ("mode", json!("uncapped")),
        ("device", json!("0b".repeat(32))),
        ("unexpected", json!(false)),
    ] {
        let mut tampered = capped.clone();
        tampered[name] = value;
        assert!(decode(&tampered, 56).is_err());
    }
    assert!(decode(&capped, 60).is_err());
    assert!(
        PreparedConsolidationPolicyChange::decode_signed(
            &vec![b' '; MAX_CONSOLIDATION_FEE_POLICY_REQUEST_BYTES + 1],
            AUTHORITY,
            56,
            lookup,
        )
        .is_err()
    );
    assert!(
        signer
            .sign_fee_policy_change(CHALLENGE, u64::MAX, ConsolidationFeePolicy::Disabled)
            .is_err()
    );

    let saved = decode(&capped, 56)
        .unwrap()
        .check_commit(principal, None, Some(CHALLENGE), 57)
        .unwrap();
    let next = ConsolidationChallenge {
        nonce: [47; 32],
        ..CHALLENGE
    };
    let disabled = signer
        .sign_fee_policy_change(next, saved.revision, ConsolidationFeePolicy::Disabled)
        .unwrap();
    let disable = PreparedConsolidationPolicyChange::decode_signed(
        &encode(&disabled),
        AUTHORITY,
        57,
        |owner, nonce| (owner == principal && nonce == next.nonce).then_some(next),
    )
    .unwrap();
    assert_eq!(
        disable
            .check_commit(principal, Some(saved), Some(next), 58)
            .unwrap(),
        DeviceConsolidationPolicy {
            revision: 2,
            fee: ConsolidationFeePolicy::Disabled
        }
    );
}

#[test]
fn authorization_is_bound_to_wallet_device_and_authority() {
    let a = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let b = ConsolidationSigner::new(&[5; 32], &[7; 32], AUTHORITY);
    let other_wallet = ConsolidationSigner::new(&[8; 32], &[6; 32], AUTHORITY);
    assert_eq!(a.principal().wallet, b.principal().wallet);
    assert_ne!(a.principal().device, b.principal().device);
    assert_ne!(a.principal().wallet, other_wallet.principal().wallet);
    assert_ne!(a.principal().device, other_wallet.principal().device);
    for scope in [
        ConsolidationAuthority {
            network: [8; 32],
            ..AUTHORITY
        },
        ConsolidationAuthority {
            genesis: [8; 32],
            ..AUTHORITY
        },
        ConsolidationAuthority {
            identity: [8; 32],
            ..AUTHORITY
        },
    ] {
        let foreign = ConsolidationSigner::new(&[5; 32], &[6; 32], scope);
        assert_ne!(a.principal().wallet, foreign.principal().wallet);
        assert_ne!(a.principal().device, foreign.principal().device);
        assert!(
            foreign
                .sign(CHALLENGE, ConsolidationRequest::Acquire)
                .is_err()
        );
    }
    let request = ConsolidationRequest::Acquire;
    let a_sig = a.sign(CHALLENGE, request).unwrap();
    let b_sig = b.sign(CHALLENGE, request).unwrap();
    let swapped = ConsolidationSignatures {
        wallet: a_sig.wallet,
        device: b_sig.device,
    };
    assert!(
        verify_consolidation_request(AUTHORITY, a.principal(), CHALLENGE, request, &swapped, 59)
            .is_err()
    );
    assert!(
        verify_consolidation_request(AUTHORITY, a.principal(), CHALLENGE, request, &a_sig, 59)
            .is_ok()
    );
    assert!(
        verify_consolidation_request(AUTHORITY, a.principal(), CHALLENGE, request, &a_sig, 60)
            .is_err()
    );
}

#[test]
fn authorization_commits_to_nonce_operation_generation_revision_and_packet() {
    let signer = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let admit = |generation, revision, operation, packet_digest, reservation_digest| {
        ConsolidationRequest::Admit {
            generation,
            revision,
            operation,
            packet_digest,
            reservation_digest,
        }
    };
    let original = admit(2, 3, [9; 32], [10; 32], [12; 32]);
    let signatures = signer.sign(CHALLENGE, original).unwrap();
    let verify = |challenge, request| {
        verify_consolidation_request(
            AUTHORITY,
            signer.principal(),
            challenge,
            request,
            &signatures,
            59,
        )
    };
    assert!(verify(CHALLENGE, original).is_ok());
    assert!(
        verify(
            ConsolidationChallenge {
                nonce: [0; 32],
                ..CHALLENGE
            },
            original
        )
        .is_err()
    );
    assert!(
        verify(
            ConsolidationChallenge {
                nonce: [17; 32],
                ..CHALLENGE
            },
            original
        )
        .is_err()
    );
    assert!(
        verify(
            ConsolidationChallenge {
                expires_at: 61,
                ..CHALLENGE
            },
            original
        )
        .is_err()
    );
    for mutated in [
        ConsolidationRequest::Acquire,
        ConsolidationRequest::Read,
        ConsolidationRequest::Initialize {
            reservation_digest: [12; 32],
        },
        ConsolidationRequest::Renew { generation: 2 },
        ConsolidationRequest::Release { generation: 2 },
        admit(1, 3, [9; 32], [10; 32], [12; 32]),
        admit(2, 4, [9; 32], [10; 32], [12; 32]),
        admit(2, 3, [19; 32], [10; 32], [12; 32]),
        admit(2, 3, [9; 32], [11; 32], [12; 32]),
        admit(2, 3, [9; 32], [10; 32], [13; 32]),
        ConsolidationRequest::UpdateForeground {
            revision: 3,
            operation: [9; 32],
            reservation_digest: [12; 32],
        },
    ] {
        assert!(verify(CHALLENGE, mutated).is_err());
    }
}

#[test]
fn initialization_digest_cannot_authorize_a_read_or_a_replacement() {
    let signer = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let initialize = |reservation_digest| ConsolidationRequest::Initialize { reservation_digest };
    let envelope = signer.seal_reservations(1, b"empty snapshot").unwrap();
    let digest = consolidation_reservation_digest(&envelope);
    let signatures = signer.sign(CHALLENGE, initialize(digest)).unwrap();
    let verify = |request| {
        verify_consolidation_request(
            AUTHORITY,
            signer.principal(),
            CHALLENGE,
            request,
            &signatures,
            59,
        )
    };
    assert!(verify(initialize(digest)).is_ok());
    assert!(verify(initialize([7; 32])).is_err());
    assert!(verify(ConsolidationRequest::Read).is_err());
    assert!(
        verify(ConsolidationRequest::UpdateForeground {
            revision: 0,
            operation: [8; 32],
            reservation_digest: digest,
        })
        .is_err()
    );
}

#[test]
fn reservation_release_is_bound_to_revision_operation_packet_and_ciphertext() {
    let signer = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let release = |revision, operation, packet_digest, reservation_digest| {
        ConsolidationRequest::ReleaseSettledReservation {
            revision,
            operation,
            packet_digest,
            reservation_digest,
        }
    };
    for invalid in [
        release(0, [8; 32], [9; 32], [10; 32]),
        release(u64::MAX, [8; 32], [9; 32], [10; 32]),
        release(3, [0; 32], [9; 32], [10; 32]),
        release(3, [8; 32], [0; 32], [10; 32]),
        release(3, [8; 32], [9; 32], [0; 32]),
    ] {
        assert!(signer.sign(CHALLENGE, invalid).is_err());
    }
    let original = release(3, [8; 32], [9; 32], [10; 32]);
    let signatures = signer.sign(CHALLENGE, original).unwrap();
    let verify = |request| {
        verify_consolidation_request(
            AUTHORITY,
            signer.principal(),
            CHALLENGE,
            request,
            &signatures,
            59,
        )
    };
    assert!(verify(original).is_ok());
    for changed in [
        release(4, [8; 32], [9; 32], [10; 32]),
        release(3, [1; 32], [9; 32], [10; 32]),
        release(3, [8; 32], [1; 32], [10; 32]),
        release(3, [8; 32], [9; 32], [1; 32]),
        ConsolidationRequest::UpdateForeground {
            revision: 3,
            operation: [8; 32],
            reservation_digest: [10; 32],
        },
        ConsolidationRequest::Release { generation: 3 },
    ] {
        assert!(verify(changed).is_err());
    }
}

#[test]
fn reservation_envelope_crosses_devices_and_binds_committed_revision() {
    let first = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let second = ConsolidationSigner::new(&[5; 32], &[7; 32], AUTHORITY);
    let snapshot = b"fixture reservation snapshot";
    let envelope = first.seal_reservations(4, snapshot).unwrap();
    let resealed = first.seal_reservations(4, snapshot).unwrap();
    assert_ne!(envelope, resealed);
    assert_eq!(&*second.open_reservations(4, &envelope).unwrap(), snapshot);
    assert_eq!(&*second.open_reservations(4, &resealed).unwrap(), snapshot);
    assert!(second.open_reservations(3, &envelope).is_err());
    assert!(second.open_reservations(5, &envelope).is_err());

    let update = |envelope| ConsolidationRequest::UpdateForeground {
        revision: 3,
        operation: [9; 32],
        reservation_digest: consolidation_reservation_digest(envelope),
    };
    let signatures = first.sign(CHALLENGE, update(&envelope)).unwrap();
    let verify = |envelope| {
        verify_consolidation_request(
            AUTHORITY,
            first.principal(),
            CHALLENGE,
            update(envelope),
            &signatures,
            59,
        )
    };
    assert!(verify(&envelope).is_ok());
    assert!(verify(&resealed).is_err());
}

#[test]
fn fee_policy_signature_binds_the_device_revision_mode_and_atom_limit() {
    let first = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let second = ConsolidationSigner::new(&[5; 32], &[7; 32], AUTHORITY);
    let change = |revision, policy| ConsolidationRequest::SetFeePolicy { revision, policy };
    let set = change(3, ConsolidationFeePolicy::Capped(50_000_000));
    let signatures = first.sign(CHALLENGE, set).unwrap();
    let verify = |principal, request| {
        verify_consolidation_request(AUTHORITY, principal, CHALLENGE, request, &signatures, 59)
    };
    assert!(verify(first.principal(), set).is_ok());
    assert!(verify(second.principal(), set).is_err());
    for modified in [
        change(4, ConsolidationFeePolicy::Capped(50_000_000)),
        change(3, ConsolidationFeePolicy::Capped(49_999_999)),
        change(3, ConsolidationFeePolicy::Uncapped),
        change(3, ConsolidationFeePolicy::Disabled),
        ConsolidationRequest::Read,
    ] {
        assert!(verify(first.principal(), modified).is_err());
    }
}

#[test]
fn reservation_envelope_rejects_tampering_cross_scope_and_oversize() {
    let signer = ConsolidationSigner::new(&[5; 32], &[6; 32], AUTHORITY);
    let envelope = signer.seal_reservations(1, b"snapshot").unwrap();
    for offset in [0, 8, 32, envelope.len() - 1] {
        let mut tampered = envelope.clone();
        tampered[offset] ^= 1;
        assert!(signer.open_reservations(1, &tampered).is_err());
    }
    assert!(
        signer
            .open_reservations(1, &envelope[..envelope.len() - 1])
            .is_err()
    );
    for authority in [
        ConsolidationAuthority {
            network: [8; 32],
            ..AUTHORITY
        },
        ConsolidationAuthority {
            genesis: [8; 32],
            ..AUTHORITY
        },
        ConsolidationAuthority {
            identity: [8; 32],
            ..AUTHORITY
        },
    ] {
        let other = ConsolidationSigner::new(&[5; 32], &[6; 32], authority);
        assert!(other.open_reservations(1, &envelope).is_err());
    }
    let other_wallet = ConsolidationSigner::new(&[8; 32], &[6; 32], AUTHORITY);
    assert!(other_wallet.open_reservations(1, &envelope).is_err());

    let mut payload = vec![19; MAX_RESERVATION_PAYLOAD_BYTES];
    let max_envelope = signer.seal_reservations(1, &payload).unwrap();
    assert_eq!(max_envelope.len(), MAX_RESERVATION_ENVELOPE_BYTES);
    assert_eq!(
        *signer.open_reservations(1, &max_envelope).unwrap(),
        payload
    );
    payload.push(0);
    assert!(signer.seal_reservations(1, &payload).is_err());
    let mut oversize = max_envelope;
    oversize.push(0);
    assert!(signer.open_reservations(1, &oversize).is_err());
}
