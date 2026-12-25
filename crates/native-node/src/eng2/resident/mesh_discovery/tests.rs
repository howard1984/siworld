use super::*;
use crate::{
    eng2::{
        body::Policy,
        connector::{Connector, MeshRoute},
        genesis::{FeeMode, Genesis},
        resident::config::{Configuration, Destination, MeshLimits},
        transport::Request,
    },
    identity::{NativeIdentity, PeerPin},
};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

#[cfg(all(unix, feature = "eng2-rehearsal"))]
mod followup_compat;
#[cfg(all(unix, feature = "eng2-rehearsal"))]
use crate::eng2::resident::mesh_address_book::followup as followup_book;

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "siworld-mesh-{}",
            crate::local::hex(&nonce().unwrap()[..12])
        ));
        Self::private_directory(&path);
        Self(path.canonicalize().unwrap())
    }

    fn private_directory(path: &Path) {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).unwrap();
    }

    fn node(&self, name: &str, binding: p2p::Binding) -> (PathBuf, Arc<NativeIdentity>) {
        let path = self.0.join(name);
        Self::private_directory(&path);
        let identity = NativeIdentity::initialize(&path, binding).unwrap();
        (path, Arc::new(identity))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn configuration(
    role: p2p::Role,
    advertise: Option<SocketAddr>,
    routes: Routes,
    peers: Vec<Destination>,
) -> Configuration {
    Configuration {
        role,
        proof_retention: None,
        checkpoint_worker_budget_bytes: None,
        listen: None,
        mining: false,
        pow_search_threads: None,
        #[cfg(target_os = "macos")]
        randomx_mode: None,
        peers,
        mesh_limits: Some(MeshLimits {
            inbound: 16,
            inbound_ceiling: None,
        }),
        mesh_upload_budget: Default::default(),
        mesh_legacy_compatibility: false,
        mesh_pinned_only: false,
        mesh_advertise: advertise,
        mesh_port_mapping: false,
        mesh_port_mapping_gateway: None,
        mesh_hole_punching: false,
        mesh_peer_scoring: false,
        #[cfg(unix)]
        directory_anchor: None,
        #[cfg(unix)]
        directory_lookup_socket: None,
        mesh_routes: routes,
        fixed_relay_peers: Default::default(),
        service_relay_peers: Default::default(),
        checkpoint_key: None,
        legacy_checkpoint_peers: Default::default(),
        digest: String::new(),
    }
}

fn accept(listener: &TcpListener) -> (std::net::TcpStream, SocketAddr) {
    listener.set_nonblocking(true).unwrap();
    let expires = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok(pair) => return pair,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < expires =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("loopback mesh accept failed: {}", error.kind()),
        }
    }
}

#[test]
fn mesh_introduction_promotes_verified_callback_and_works_after_seed_is_removed() {
    check_introduction_callback(false);
}

#[test]
fn mesh_mapped_endpoint_requires_authentication_and_is_invalidated_on_expiry_or_change() {
    check_introduction_callback(true);
}

#[test]
fn mesh_private_and_shared_router_leases_never_enable_public_advertisement() {
    use crate::eng2::resident::mesh_port_mapping::Protocol;
    let workspace = Workspace::new();
    let binding = p2p::Binding {
        network: [1; 32],
        genesis: [2; 32],
        verifier: [3; 32],
    };
    let (directory, identity) = workspace.node("router-lease", binding);
    let mut config = configuration(p2p::Role::Miner, None, Routes::Public, vec![]);
    config.mesh_port_mapping = true;
    let discovery = Discovery::open(&directory, identity, &config).unwrap();
    let now = Instant::now();
    for endpoint in ["192.168.2.10:8243", "100.64.2.10:8243"] {
        discovery
            .set_mapped_endpoint(
                Some((
                    endpoint.parse().unwrap(),
                    now + Duration::from_secs(10),
                    Protocol::NatPmp,
                )),
                Some("non_public_external_address"),
            )
            .unwrap();
        let status = discovery.status(now).unwrap();
        assert_eq!(status["port_mapping_lease"], true);
        assert_eq!(status["port_mapping_reachable"], false);
        assert_eq!(
            status["port_mapping_failure_code"],
            "non_public_external_address"
        );
        assert!(!discovery.mapping_active());
    }
}

fn check_introduction_callback(mapped: bool) {
    use crate::eng2::resident::mesh_port_mapping::Protocol;
    let fixture = crate::eng2::snapshot::tests::bootstrap();
    let genesis = Arc::new(
        Genesis::seal(
            fixture.chain.config.clone(),
            fixture.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap(),
    );
    let binding = genesis.peer_binding();
    let workspace = Workspace::new();
    let (seed_dir, seed_identity) = workspace.node("seed", binding);
    let (listener_dir, listener_identity) = workspace.node("listener", binding);
    let (learner_dir, learner_identity) = workspace.node("learner", binding);
    let (_, other_network_identity) = workspace.node(
        "other-network",
        p2p::Binding {
            network: [0xff; 32],
            ..binding
        },
    );
    let seed_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let seed_address = seed_tcp.local_addr().unwrap();
    let node_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let node_address = node_tcp.local_addr().unwrap();
    let virtual_address: SocketAddr = "10.2.0.9:8243".parse().unwrap();
    let now = unix_now().unwrap();
    let invalid_referrals = [
        SignedEndpoint::issue(&other_network_identity, virtual_address, now).unwrap(),
        SignedEndpoint::issue(&listener_identity, virtual_address, now - 8 * 24 * 60 * 60).unwrap(),
        SignedEndpoint::issue(&listener_identity, "10.3.0.9:8243".parse().unwrap(), now).unwrap(),
    ];
    let routes = Routes::Loopback([(virtual_address, node_address)].into());
    let descriptor = seed_identity.descriptor().unwrap();
    let pin = PeerPin::from_trusted_descriptor(&descriptor, &binding).unwrap();
    let expected = p2p::ExpectedPeer::from_pinned_descriptor(binding, descriptor, pin).unwrap();
    let seed_target = || Destination {
        endpoint: seed_address,
        dial: true,
        checkpoint_reference: false,
        expected: expected.clone(),
        mesh_seed: true,
    };
    let connector = |identity, expected| {
        Arc::new(
            Connector::new(
                genesis.clone(),
                identity,
                expected,
                p2p::Budget::default(),
                Policy {
                    profile: crate::proofs::protocol_profile_fingerprint(),
                    max_body_bytes: 4 * 1024 * 1024,
                    slot_rule: crate::wire::SlotRule::Legacy,
                    max_settlement_proof_bytes: 4096,
                },
            )
            .unwrap(),
        )
    };

    let seed = Discovery::open(
        &seed_dir,
        seed_identity.clone(),
        &configuration(p2p::Role::Bootstrap, None, routes.clone(), vec![]),
    )
    .unwrap();
    let seed_connection = connector(seed_identity, vec![]);
    let accept_seed = std::thread::spawn(move || {
        for attempt in 0..5 {
            let (socket, address) = accept(&seed_tcp);
            let cancel = p2p::Cancellation::default();
            let (mut peer, route) = seed_connection
                .accept_routed(
                    socket,
                    Instant::now(),
                    p2p::Role::Bootstrap,
                    cancel.clone(),
                    crate::eng2::connector::RouteAdmission::Mesh,
                )
                .unwrap();
            assert!(route == Some(MeshRoute::Introduction));
            if attempt == 1 || attempt == 2 {
                // This is the pre-extension listener: an unknown request closes
                // its authenticated introduction stream.
                let deadline = p2p::Deadline::new(INTRODUCTION_TIMEOUT);
                let (id, frame, _charge) = peer.receive_application_before(&deadline, 2).unwrap();
                assert_eq!(id, REQUEST);
                assert_eq!(frame, REFERRAL_PROBE);
                if attempt == 1 {
                    peer.send_application_before(REQUEST + 1, &REFERRAL_ACK, &deadline)
                        .unwrap();
                }
                continue;
            }
            if attempt == 3 {
                let deadline = p2p::Deadline::new(INTRODUCTION_TIMEOUT);
                let (offer, include_new) = receive_offer(&mut peer, &binding, &deadline).unwrap();
                assert!(offer.is_none() && !include_new);
                respond(&mut peer, false, &invalid_referrals, &deadline).unwrap();
                continue;
            }
            seed.introduce(
                peer,
                address.ip(),
                &seed_connection,
                p2p::Role::Bootstrap,
                cancel,
            )
            .unwrap();
        }
    });

    let mut listener_config = configuration(
        p2p::Role::Wallet,
        (!mapped).then_some(virtual_address),
        Routes::Loopback(Default::default()),
        vec![seed_target()],
    );
    listener_config.mesh_port_mapping = mapped;
    let listener =
        Discovery::open(&listener_dir, listener_identity.clone(), &listener_config).unwrap();
    let lease_end = Instant::now() + Duration::from_secs(60);
    if mapped {
        listener
            .set_mapped_endpoint(Some((virtual_address, lease_end, Protocol::Pcp)), None)
            .unwrap();
        let status = listener.status(Instant::now()).unwrap();
        assert_eq!(status["port_mapping_enabled"], true);
        assert_eq!(status["port_mapping_lease"], true);
        assert_eq!(status["port_mapping_protocol"], "pcp");
        assert_eq!(status["port_mapping_reachable"], false);
        assert_eq!(status["port_mapping_failure_code"], "callback_unverified");
        assert!(
            !status
                .to_string()
                .contains(&virtual_address.ip().to_string())
        );
    }
    let listener_client = connector(listener_identity, vec![expected.clone()]);
    let listener_server = listener_client.clone();
    let genesis_id = genesis.id();
    let accept_node = std::thread::spawn(move || {
        let probes = if mapped { 2 } else { 3 };
        for index in 0..=probes {
            let (socket, _) = accept(&node_tcp);
            let (mut peer, route) = listener_server
                .accept_routed(
                    socket,
                    Instant::now(),
                    p2p::Role::Wallet,
                    p2p::Cancellation::default(),
                    crate::eng2::connector::RouteAdmission::Mesh,
                )
                .unwrap();
            if index < probes {
                assert!(route == Some(MeshRoute::Probe));
                respond_probe(&mut peer).unwrap();
            } else {
                assert!(route == Some(MeshRoute::Session));
                assert_eq!(
                    peer.receive_request().unwrap(),
                    (
                        9,
                        Request::Tip {
                            height: 0,
                            id: genesis_id
                        }
                    )
                );
            }
        }
    });

    assert_eq!(listener.status(Instant::now()).unwrap()["reachable"], false);
    listener
        .query(
            listener
                .next_query(Instant::now(), &BTreeSet::new())
                .unwrap()
                .unwrap(),
            &listener_client,
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap();
    assert_eq!(listener.status(Instant::now()).unwrap()["reachable"], true);
    if mapped {
        let status = listener.status(Instant::now()).unwrap();
        assert_eq!(status["port_mapping_reachable"], true);
        let expired = listener.status(lease_end).unwrap();
        assert_eq!(expired["port_mapping_lease"], false);
        assert_eq!(expired["port_mapping_reachable"], false);
        assert_eq!(expired["port_mapping_failure_code"], "lease_expired");
        listener
            .set_mapped_endpoint(
                Some(("10.2.0.9:8244".parse().unwrap(), lease_end, Protocol::Pcp)),
                None,
            )
            .unwrap();
        assert_eq!(
            listener.status(Instant::now()).unwrap()["port_mapping_reachable"],
            false
        );
    }

    let learner = Discovery::open(
        &learner_dir,
        learner_identity.clone(),
        &configuration(p2p::Role::Wallet, None, routes.clone(), vec![seed_target()]),
    )
    .unwrap();
    let learner_connection = connector(learner_identity.clone(), vec![expected.clone()]);
    assert!(learner.candidates(&BTreeSet::new(), 8).unwrap().is_empty());
    let query = learner
        .next_query(Instant::now(), &BTreeSet::new())
        .unwrap()
        .unwrap();
    assert!(matches!(query, Query::Introduction { .. }));
    assert_eq!(
        learner.query(
            query,
            &learner_connection,
            p2p::Role::Wallet,
            p2p::Cancellation::default()
        ),
        Err("mesh referral acknowledgment rejected".into()),
    );
    learner.retry_seeds(Instant::now()).unwrap();
    let query = learner
        .next_query(Instant::now(), &BTreeSet::new())
        .unwrap()
        .unwrap();
    learner
        .query(
            query,
            &learner_connection,
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap();
    assert_eq!(
        learner.status(Instant::now()).unwrap()["pending_addresses"],
        0
    );
    assert!(learner.candidates(&BTreeSet::new(), 8).unwrap().is_empty());

    learner.retry_seeds(Instant::now()).unwrap();
    let query = learner
        .next_query(Instant::now(), &BTreeSet::new())
        .unwrap()
        .unwrap();
    assert!(matches!(query, Query::Introduction { .. }));
    learner
        .query(
            query,
            &learner_connection,
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap();
    accept_seed.join().unwrap();
    let observation = learner.status(Instant::now()).unwrap();
    assert_eq!(observation["single_introduction_source"], true);
    assert_eq!(observation["pending_addresses"], 1);
    assert_eq!(observation["verified_addresses"], 0);
    assert!(learner.candidates(&BTreeSet::new(), 8).unwrap().is_empty());

    if !mapped {
        let relay_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_address = relay_tcp.local_addr().unwrap();
        let relay_descriptor = learner_identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&relay_descriptor, &binding).unwrap();
        let relay =
            p2p::ExpectedPeer::from_pinned_descriptor(binding, relay_descriptor, pin).unwrap();
        let (_, legacy_identity) = workspace.node("legacy-recipient", binding);
        let legacy = connector(legacy_identity, vec![relay.clone()]);
        let (receiver_dir, receiver_identity) = workspace.node("new-referral-recipient", binding);
        let receiver_connection = connector(receiver_identity.clone(), vec![relay.clone()]);
        let receiver = Discovery::open(
            &receiver_dir,
            receiver_identity,
            &configuration(
                p2p::Role::Wallet,
                None,
                routes.clone(),
                vec![Destination {
                    endpoint: relay_address,
                    expected: relay.clone(),
                    ..seed_target()
                }],
            ),
        )
        .unwrap();
        std::thread::scope(|scope| {
            let relay_server = scope.spawn(|| {
                for _ in 0..2 {
                    let (socket, source) = accept(&relay_tcp);
                    let cancel = p2p::Cancellation::default();
                    let (peer, route) = learner_connection
                        .accept_routed(
                            socket,
                            Instant::now(),
                            p2p::Role::Bootstrap,
                            cancel.clone(),
                            crate::eng2::connector::RouteAdmission::Mesh,
                        )
                        .unwrap();
                    assert!(route == Some(MeshRoute::Introduction));
                    learner
                        .introduce(
                            peer,
                            source.ip(),
                            &learner_connection,
                            p2p::Role::Bootstrap,
                            cancel,
                        )
                        .unwrap();
                }
            });
            let mut legacy_peer = legacy
                .introduce(
                    relay_address,
                    relay,
                    p2p::Role::Wallet,
                    p2p::Cancellation::default(),
                )
                .unwrap();
            let (_, records) = request(
                &mut legacy_peer,
                None,
                &binding,
                MAX_RECORDS,
                |_| true,
                &p2p::Deadline::new(INTRODUCTION_TIMEOUT),
            )
            .unwrap();
            assert!(records.is_empty());

            let query = receiver
                .next_query(Instant::now(), &BTreeSet::new())
                .unwrap()
                .unwrap();
            receiver
                .query(
                    query,
                    &receiver_connection,
                    p2p::Role::Wallet,
                    p2p::Cancellation::default(),
                )
                .unwrap();
            relay_server.join().unwrap();
        });
        assert_eq!(
            learner.status(Instant::now()).unwrap()["verified_addresses"],
            0
        );
        assert_eq!(
            receiver.status(Instant::now()).unwrap()["pending_addresses"],
            1
        );
        assert!(receiver.candidates(&BTreeSet::new(), 8).unwrap().is_empty());
        let query = receiver
            .next_query(Instant::now(), &BTreeSet::new())
            .unwrap()
            .unwrap();
        assert!(matches!(query, Query::Probe(_)));
        receiver
            .query(
                query,
                &receiver_connection,
                p2p::Role::Wallet,
                p2p::Cancellation::default(),
            )
            .unwrap();
        let candidates = receiver.candidates(&BTreeSet::new(), 8).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address(), virtual_address);
    }

    let probe_started = Instant::now();
    learner.retry_seeds(probe_started).unwrap();
    assert_eq!(
        learner.pending_bootstrap_probe_wait(probe_started).unwrap(),
        None
    );
    let probe = learner
        .next_query(probe_started, &BTreeSet::new())
        .unwrap()
        .unwrap();
    assert!(matches!(probe, Query::Probe(_)));
    assert_eq!(
        learner.pending_bootstrap_probe_wait(probe_started).unwrap(),
        Some(Duration::from_secs(60))
    );
    learner
        .query(
            probe,
            &learner_connection,
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap();
    let observation = learner.status(Instant::now()).unwrap();
    assert_eq!(observation["pending_addresses"], 0);
    assert_eq!(observation["verified_addresses"], 1);
    assert_eq!(observation["reachable"], false);
    assert_eq!(
        learner.pending_bootstrap_probe_wait(probe_started).unwrap(),
        None
    );
    assert!(matches!(
        learner
            .next_query(Instant::now(), &BTreeSet::new())
            .unwrap(),
        Some(Query::Introduction { .. })
    ));
    learner.maintenance(Instant::now()).unwrap();
    assert_eq!(
        learner.status(Instant::now()).unwrap()["address_book_persisted"],
        true
    );
    let restarted = Discovery::open(
        &learner_dir,
        learner_identity.clone(),
        &configuration(p2p::Role::Wallet, None, routes.clone(), vec![]),
    )
    .unwrap();
    let record = restarted
        .candidates(&BTreeSet::new(), 1)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(record.address(), virtual_address);
    let mut peer = learner_connection
        .connect_mesh(
            &record,
            restarted.dial(&record).unwrap(),
            MeshRoute::Session,
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap();
    peer.advertise_tip(9, 0, genesis_id).unwrap();
    accept_node.join().unwrap();

    // A damaged snapshot restores an empty book and can be written again.
    let snapshot = learner_dir.join("mesh-addresses.bin");
    crate::service::atomic_bytes(&snapshot, b"damaged").unwrap();
    let recovered = Discovery::open(
        &learner_dir,
        learner_identity,
        &configuration(p2p::Role::Wallet, None, routes, vec![]),
    )
    .unwrap();
    assert!(
        recovered
            .candidates(&BTreeSet::new(), 1)
            .unwrap()
            .is_empty()
    );
    recovered.maintenance(Instant::now()).unwrap();
    assert_eq!(
        recovered.status(Instant::now()).unwrap()["address_book_persisted"],
        true
    );
}

#[test]
fn mesh_referrals_prefer_verified_non_seed_records() {
    let workspace = Workspace::new();
    let binding = p2p::Binding {
        network: [20; 32],
        genesis: [21; 32],
        verifier: [22; 32],
    };
    let mut book = AddressBook::new().unwrap();
    let endpoint = |label: &str, group: u8| {
        let (_, identity) = workspace.node(label, binding);
        SignedEndpoint::issue(&identity, SocketAddr::from(([10, group, 0, 1], 8243)), 100).unwrap()
    };
    let seed = endpoint("seed", 1);
    let ordinary = endpoint("ordinary", 2);
    let pending = endpoint("pending", 3);
    for record in [&seed, &ordinary] {
        assert!(book.learn(record.clone()));
        assert!(book.confirmed(record.clone()));
    }
    let pending_id = pending.descriptor().fingerprint();
    assert!(book.learn(pending));
    let seed_id = seed.descriptor().fingerprint();
    let ordinary_id = ordinary.descriptor().fingerprint();
    let seeds = BTreeSet::from([seed_id]);

    let result = sample(&book, [0; 32], &seeds, 1, false).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].descriptor().fingerprint(), ordinary_id);
    let result = sample(&book, ordinary_id, &seeds, 250, false).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].descriptor().fingerprint(), seed_id);
    assert!(book.verified_record(&pending_id).is_none());
}

#[test]
fn mesh_address_book_bounds_and_preserves_referral_source_groups() {
    let workspace = Workspace::new();
    let binding = p2p::Binding {
        network: [30; 32],
        genesis: [31; 32],
        verifier: [32; 32],
    };
    let endpoint = |group: u8| {
        let (_, identity) = workspace.node(&format!("destination-{group}"), binding);
        SignedEndpoint::issue(&identity, SocketAddr::from(([10, group, 0, 1], 8243)), 100).unwrap()
    };
    let mut book = AddressBook::new().unwrap();
    let shared_source = "11.1.0.1".parse().unwrap();
    let same_group = "::ffff:11.1.1.2".parse().unwrap();
    let other_source = "11.2.0.1".parse().unwrap();
    let first = endpoint(0);
    assert!(book.learn_from(first.clone(), shared_source));
    for group in 1..128 {
        assert!(book.learn_from(endpoint(group), shared_source));
    }
    let next = endpoint(128);
    assert!(!book.learn_from(next.clone(), same_group));
    let snapshot = workspace.0.join("source-quotas.bin");
    book.save(&snapshot).unwrap();
    let mut restored = AddressBook::load(&snapshot, &binding, 100, |_| true).unwrap();
    assert_eq!(restored.counts(), (0, 128));
    assert!(!restored.learn_from(next.clone(), same_group));
    assert!(restored.learn_from(next, other_source));
    assert!(restored.confirmed(first));
    assert!(restored.learn_from(endpoint(129), same_group));
}

#[test]
fn mesh_feelers_prefer_untried_records_and_bound_repeated_attempts() {
    let workspace = Workspace::new();
    let binding = p2p::Binding {
        network: [33; 32],
        genesis: [34; 32],
        verifier: [35; 32],
    };
    let (_, first_identity) = workspace.node("first-feeler", binding);
    let (_, second_identity) = workspace.node("second-feeler", binding);
    let first =
        SignedEndpoint::issue(&first_identity, "10.1.0.1:8243".parse().unwrap(), 100).unwrap();
    let second =
        SignedEndpoint::issue(&second_identity, "10.2.0.1:8243".parse().unwrap(), 100).unwrap();
    let mut book = AddressBook::new().unwrap();
    let now = Instant::now();
    let excluded = BTreeSet::new();
    let draw = [9; 32];
    assert!(book.learn(first.clone()));
    assert_eq!(
        book.probe(&draw, &excluded, now).unwrap().address(),
        first.address()
    );
    let refresh = SignedEndpoint::issue(&first_identity, first.address(), 101).unwrap();
    assert!(book.learn(refresh));
    assert!(
        book.probe(&draw, &excluded, now + Duration::from_secs(60))
            .is_none()
    );
    assert!(book.learn(second.clone()));
    assert_eq!(
        book.probe(&draw, &excluded, now + Duration::from_secs(60))
            .unwrap()
            .address(),
        second.address(),
    );
    assert_eq!(
        book.probe(&draw, &excluded, now + Duration::from_secs(300))
            .unwrap()
            .timestamp(),
        101,
    );
}

#[test]
fn mesh_address_book_preserves_capacity_for_other_network_groups() {
    let workspace = Workspace::new();
    let binding = p2p::Binding {
        network: [17; 32],
        genesis: [18; 32],
        verifier: [19; 32],
    };
    let endpoint = |index: u8, group: u8| {
        let (_, identity) = workspace.node(&format!("endpoint-{index}"), binding);
        let address = SocketAddr::from(([10, group, 0, index + 1], 8243));
        SignedEndpoint::issue(&identity, address, 100).unwrap()
    };
    let mut book = AddressBook::new().unwrap();
    let same_group: Vec<_> = (0..24).map(|index| endpoint(index, 1)).collect();
    for record in &same_group {
        assert!(book.learn(record.clone()));
    }
    assert!(!book.learn(endpoint(24, 1)));
    for (index, record) in same_group.into_iter().enumerate() {
        assert_eq!(book.confirmed(record), index < 8);
    }
    assert_eq!(book.counts(), (8, 16));

    let distinct = endpoint(25, 2);
    let fingerprint = distinct.descriptor().fingerprint();
    assert!(book.learn(distinct.clone()));
    assert!(book.confirmed(distinct));
    let snapshot = workspace.0.join("addresses.bin");
    book.save(&snapshot).unwrap();
    let restored = AddressBook::load(&snapshot, &binding, 100, |_| true).unwrap();
    assert_eq!(restored.counts(), (9, 16));
    assert!(restored.verified_record(&fingerprint).is_some());

    // Version one has the same header followed by records without source groups.
    let current = std::fs::read(&snapshot).unwrap();
    let mut legacy = current[..40].to_vec();
    legacy[..4].copy_from_slice(b"SWB1");
    for record in current[40..current.len() - 32].chunks_exact(RECORD_BYTES + 5) {
        legacy.extend_from_slice(&record[5..]);
    }
    legacy.extend_from_slice(blake3::hash(&legacy).as_bytes());
    crate::service::atomic_bytes(&snapshot, &legacy).unwrap();
    let migrated = AddressBook::load(&snapshot, &binding, 100, |_| true).unwrap();
    assert_eq!(migrated.counts(), (9, 16));
    assert!(migrated.verified_record(&fingerprint).is_some());
}

#[test]
fn mesh_rehearsal_routes_are_explicit_and_stay_on_loopback() {
    let sample = serde_json::json!({"10.12.0.1:8243": 24566});
    assert!(
        Routes::configured(Some(&sample), Some("0.0.0.0:8243".parse().unwrap()), true).is_err()
    );
    assert!(Routes::configured(Some(&sample), None, false).is_err());
    assert!(
        Routes::configured(
            Some(&serde_json::json!({"127.0.0.2:8243": 24566})),
            None,
            true
        )
        .is_err()
    );
    let routes = Routes::configured(Some(&sample), None, true).unwrap();
    assert_eq!(
        routes.dial("10.12.0.1:8243".parse().unwrap()),
        Some("127.0.0.1:24566".parse().unwrap())
    );
    assert!(routes.dial("10.12.0.2:8243".parse().unwrap()).is_none());
    assert!(!routes.accepts_pin("10.12.0.1:8243".parse().unwrap()));
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local test starts four resident nodes on isolated loopback sockets"]
fn native_mesh_residents_keep_block_lanes_after_both_seeds_stop() {
    std::thread::Builder::new()
        .name("mesh-loopback-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(2, 2, Scenario::Anchors))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local test starts 33 resident nodes on isolated loopback sockets"]
fn native_mesh_thirty_residents_keep_block_lanes_after_three_seeds_stop() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 30, Scenario::ShapedPopulation))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local acceptance with synthetic proof-of-work and loopback residents"]
fn native_mesh_mines_twelve_blocks_with_all_seeds_offline() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 10, Scenario::Blocks))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local 288-block mesh endurance and 24-block late join with synthetic proof-of-work"]
fn native_mesh_thirty_residents_relay_288_blocks_for_at_least_two_hours() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-endurance".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 27, Scenario::Endurance))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local test uses isolated loopback nodes and synthetic policy signatures"]
fn native_mesh_policy_propagates_without_bootstraps_and_survives_restart() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-policy".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(2, 4, Scenario::Policy))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local signed bootstrap rotation on explicit loopback routes"]
fn native_mesh_policy_replaces_bootstrap_and_admits_fresh_node() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-bootstrap-rotation".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(2, 4, Scenario::Rotation))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local block relay using two minimum-difficulty synthetic miners"]
fn outbound_only_miner_receives_and_sends_blocks_over_ordinary_sessions() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("outbound-only-mesh-miner".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(1, 3, Scenario::OutboundOnlyMiner))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local authenticated reconnect on isolated loopback"]
fn miner_keeps_other_authenticated_seeds_when_one_restarts() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-seed-refill".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            for pinned in [false, true] {
                run_resident_mesh(3, 1, Scenario::SeedRefill { pinned });
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
enum Scenario {
    SeedRefill {
        pinned: bool,
    },
    Anchors,
    ShapedPopulation,
    Blocks,
    #[cfg(feature = "eng2-rehearsal")]
    OutboundOnlyMiner,
    Endurance,
    SlowMiner,
    SlowMinerControl,
    CheckpointRelay,
    CheckpointOutage,
    Partition,
    CompetingBlocks,
    Policy,
    Rotation,
}

#[cfg(unix)]
impl Scenario {
    fn uplink(&self, index: usize, count: usize) -> (u32, u32, u32) {
        match self {
            Self::Endurance => {
                let (bits_per_second, one_way_ms) =
                    [(20_000_000, 150), (35_000_000, 200), (50_000_000, 250)][index % 3];
                (bits_per_second, one_way_ms, 10_000)
            }
            Self::SlowMiner if index + 1 == count => (2_000_000, 8, 0),
            _ => (100_000_000, 8, 0),
        }
    }
}

#[cfg(unix)]
#[test]
fn endurance_shapes_inbound_and_outbound_only_nodes_across_regions() {
    for group in [0..15, 15..30] {
        let profiles: Vec<_> = group
            .map(|index| Scenario::Endurance.uplink(index, 30))
            .collect();
        for profile in [
            (20_000_000, 150, 10_000),
            (35_000_000, 200, 10_000),
            (50_000_000, 250, 10_000),
        ] {
            assert_eq!(
                profiles.iter().filter(|value| **value == profile).count(),
                5
            );
        }
    }
    assert_eq!(Scenario::SlowMiner.uplink(6, 7), (2_000_000, 8, 0));
    assert_eq!(Scenario::SlowMinerControl.uplink(6, 7), (100_000_000, 8, 0));
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local acceptance with a shaped loopback uplink and synthetic proof-of-work"]
fn native_mesh_fast_miner_progress_with_two_megabit_neighbor() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-slow-miner".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 4, Scenario::SlowMiner))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local propagation control on isolated loopback"]
fn native_mesh_fast_miner_progress_without_slow_neighbor() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-slow-miner-control".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 4, Scenario::SlowMinerControl))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local checkpoint relay with synthetic signers on isolated loopback"]
fn native_mesh_relays_checkpoint_between_outbound_only_signers() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-checkpoint".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 6, Scenario::CheckpointRelay))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local 48-block bootstrap outage and fresh synchronization test"]
fn native_mesh_checkpoints_during_forty_eight_block_seed_outage_and_admits_fresh_node() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-seed-outage".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_resident_mesh(3, 6, Scenario::CheckpointOutage))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local valid two-branch production and recovery on isolated loopback"]
fn native_mesh_both_sides_mine_during_a_thirty_minute_partition() {
    run_fork_rehearsal(Scenario::Partition);
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
#[test]
#[ignore = "owner-local two-miner competition on isolated loopback"]
fn native_mesh_advertises_both_valid_blocks_before_the_next_block() {
    run_fork_rehearsal(Scenario::CompetingBlocks);
}

#[cfg(all(unix, feature = "eng2-rehearsal"))]
fn run_fork_rehearsal(scenario: Scenario) {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("1") | Ok("true")
    ));
    std::thread::Builder::new()
        .name("mesh-loopback-fork".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_resident_mesh(3, 4, scenario))
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(unix)]
struct Fabric {
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

#[cfg(unix)]
impl Drop for Fabric {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
impl Fabric {
    fn start(
        directory: &Path,
        count: usize,
        listeners: &[SocketAddr],
        scenario: &Scenario,
        partition_duration: Option<Duration>,
        lifetime_seconds: u64,
        wait_for_miners: bool,
    ) -> (Self, Vec<serde_json::Map<String, serde_json::Value>>) {
        use serde_json::{Value, json};
        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };

        let nodes = (0..count)
            .map(|index| {
                let (uplink_bps, latency_ms, loss_ppm) = scenario.uplink(index, count);
                json!({
                    "name": format!("node-{index}"),
                    "virtual_ip": format!("10.{}.0.1", index + 1),
                    "listener_port": listeners.get(index).map(SocketAddr::port),
                    "uplink_bps": uplink_bps,
                    "latency_ms": latency_ms,
                    "loss_ppm": loss_ppm,
                })
            })
            .collect::<Vec<_>>();
        let schedule = partition_duration.map_or_else(Vec::new, |duration| {
            vec![
                json!({
                    "at_ms": 0,
                    "offline": [],
                    "partitions": [["node-3", "node-5"], ["node-4", "node-6"]],
                }),
                json!({
                    "at_ms": duration.as_millis(),
                    "offline": [],
                    "partitions": [],
                }),
            ]
        });
        if matches!(scenario, Scenario::Endurance) {
            eprintln!("endurance_topology={}", Value::Array(nodes.clone()));
        }
        let topology = directory.join("mesh-topology.json");
        std::fs::write(
            &topology,
            json!({
                "version": 1,
                "seed": 1205,
                "nodes": nodes,
                "schedule": schedule,
            })
            .to_string(),
        )
        .unwrap();
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/mesh_local_network.py");
        let mut command = Command::new("python3");
        command.arg(script);
        if wait_for_miners {
            command.arg("--wait-for-start").stdin(Stdio::piped());
        }
        let mut child = command
            .arg(topology)
            .arg("--seconds")
            .arg(lifetime_seconds.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut fabric = Self { child, output };
        let mut line = String::new();
        fabric.output.read_line(&mut line).unwrap();
        let ready: Value =
            serde_json::from_str(&line).expect("mesh fabric must return a route map");
        assert_eq!(ready["scope"], "mesh-loopback-fabric");
        let mut routes = vec![serde_json::Map::new(); count];
        for route in ready["routes"].as_array().unwrap() {
            let source: usize = route["source"]
                .as_str()
                .unwrap()
                .strip_prefix("node-")
                .unwrap()
                .parse()
                .unwrap();
            let destination = route["destination"].as_str().unwrap();
            routes[source].insert(destination.to_owned(), route["dial_port"].clone());
        }
        assert_eq!(
            routes.iter().map(serde_json::Map::len).sum::<usize>(),
            (count - 1) * listeners.len()
        );
        (fabric, routes)
    }

    #[cfg(feature = "eng2-rehearsal")]
    fn start_measurement(&mut self) {
        use std::io::{BufRead, Write};
        self.child
            .stdin
            .take()
            .unwrap()
            .write_all(b"start\n")
            .unwrap();
        let mut ack = String::new();
        self.output.read_line(&mut ack).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&ack).unwrap();
        assert_eq!(reply["scope"], "mesh-measurement-started");
    }
}

#[cfg(unix)]
fn run_resident_mesh(seeds_count: usize, surviving_count: usize, scenario: Scenario) {
    use crate::{eng2::resident, service};
    use serde_json::{Value, json};

    struct Node {
        path: PathBuf,
        expected: String,
        config: PathBuf,
        run: Option<std::thread::JoinHandle<Result<(), String>>>,
    }
    impl Node {
        fn start(&mut self) {
            let path = self.path.clone();
            let expected = self.expected.clone();
            let cfg = self.config.clone();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            self.run = Some(
                std::thread::Builder::new()
                    .name("mesh-loopback-resident".into())
                    .stack_size(16 * 1024 * 1024)
                    .spawn(move || {
                        let result = resident::run(&path, &cfg, &expected);
                        if let Err(error) = &result {
                            eprintln!("{name} resident run failed: {error}");
                        }
                        result
                    })
                    .unwrap(),
            );
        }

        fn status(&self) -> Option<Value> {
            serde_json::from_slice(&std::fs::read(self.path.join(service::STATUS_FILE)).ok()?).ok()
        }

        #[cfg(feature = "eng2-rehearsal")]
        fn find_block_event_ms(&self, sample: &Value, kind: &str) -> Option<u64> {
            use std::io::{BufRead, BufReader};

            for index in 0..4 {
                let path = self.path.join(format!("native-block-events-{index}.jsonl"));
                let Ok(file) = std::fs::File::open(path) else {
                    continue;
                };
                for line in BufReader::new(file).lines().map_while(Result::ok) {
                    let Ok(event) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    if event["kind"] == kind
                        && event["run_id"] == sample["run_id"]
                        && event["block_id"] == sample["tip"]
                        && event["height"] == sample["height"]
                    {
                        return event["event_unix_ms"].as_u64();
                    }
                }
            }
            None
        }

        #[cfg(feature = "eng2-rehearsal")]
        fn block_event_ms(&self, sample: &Value, kind: &str) -> u64 {
            self.find_block_event_ms(sample, kind)
                .unwrap_or_else(|| panic!("missing native {kind} at height {}", sample["height"]))
        }

        fn wait(&self, condition: impl Fn(&Value) -> bool) -> Value {
            self.wait_for(Duration::from_secs(120), condition)
        }

        fn wait_for(&self, duration: Duration, condition: impl Fn(&Value) -> bool) -> Value {
            let deadline = Instant::now() + duration;
            while Instant::now() < deadline {
                if let Some(status) = self.status().filter(&condition) {
                    return status;
                }
                if self
                    .run
                    .as_ref()
                    .is_some_and(std::thread::JoinHandle::is_finished)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let status = self.status().unwrap_or(Value::Null);
            panic!(
                "{} did not reach isolation test condition: height={}, peers={}, header_lanes={}, body_lanes={}, phase={}, padding={}, error={}, discovery={}",
                self.path.file_name().unwrap().to_string_lossy(),
                status["height"],
                status["connections"],
                status["header_lanes"],
                status["body_lanes"],
                status["phase"],
                status["padding_ready"],
                status["production_deferred_preparation_code"],
                status["peer_round_observation"]["mesh_discovery"]
            );
        }

        fn stop(&mut self) {
            let Some(run) = self.run.take() else {
                return;
            };
            if !run.is_finished()
                && let Some(id) = self
                    .status()
                    .and_then(|status| status["run_id"].as_str().map(str::to_owned))
            {
                service::request_stop_expected(&self.path, &id).unwrap();
                run.join().unwrap().unwrap();
            } else if run.is_finished() {
                run.join().unwrap().unwrap();
            }
        }
    }
    impl Drop for Node {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                self.stop();
            } else if let Some(id) = self
                .status()
                .and_then(|status| status["run_id"].as_str().map(str::to_owned))
            {
                let _ = service::request_stop_expected(&self.path, &id);
            }
        }
    }

    let seed_refill = match scenario {
        Scenario::SeedRefill { pinned } => Some(pinned),
        _ => None,
    };
    let policy_acceptance = matches!(scenario, Scenario::Policy);
    let rotation = matches!(scenario, Scenario::Rotation);
    let slow_miner = matches!(scenario, Scenario::SlowMiner);
    let propagation_control = slow_miner || matches!(scenario, Scenario::SlowMinerControl);
    let checkpoint_outage = matches!(scenario, Scenario::CheckpointOutage);
    let checkpoint_relay = checkpoint_outage || matches!(scenario, Scenario::CheckpointRelay);
    let endurance = matches!(scenario, Scenario::Endurance);
    let partition_duration = match scenario {
        Scenario::CompetingBlocks => Some(Duration::from_secs(300)),
        Scenario::Partition => Some(Duration::from_secs(1800)),
        _ => None,
    };
    let forks = partition_duration.is_some();
    #[cfg(feature = "eng2-rehearsal")]
    let outbound_miner = matches!(scenario, Scenario::OutboundOnlyMiner);
    #[cfg(not(feature = "eng2-rehearsal"))]
    let outbound_miner = false;
    let produces = outbound_miner
        || propagation_control
        || checkpoint_relay
        || endurance
        || forks
        || matches!(scenario, Scenario::Blocks);
    let shaping =
        propagation_control || endurance || forks || matches!(scenario, Scenario::ShapedPopulation);
    let workspace = Workspace::new();
    let fixture = if produces {
        crate::eng2::snapshot::tests::bootstrap_for(nonce().unwrap())
    } else {
        crate::eng2::snapshot::tests::bootstrap()
    };
    let config = fixture.chain.config.clone();
    let genesis = if produces {
        Genesis::seal_with_rule(
            config.with_one_hour_asert().unwrap(),
            fixture.governance,
            FeeMode::LegacyMiner,
            crate::wire::SlotRule::PublicGenesis,
        )
        .unwrap()
    } else {
        Genesis::seal(config, fixture.governance, FeeMode::LegacyMiner).unwrap()
    };
    if seed_refill.is_some() {
        let started = Instant::now();
        crate::proofs::NativeVerifier::for_genesis(&genesis).expect("prewarm loopback verifier");
        eprintln!(
            "loopback_verifier_prewarm_ms={}",
            started.elapsed().as_millis()
        );
    }
    let expected = crate::local::hex(&genesis.id());
    let genesis_bytes = genesis.encode().unwrap();
    let binding = genesis.peer_binding();
    let miner_index = produces.then_some(seeds_count);
    let existing = seeds_count + surviving_count;
    let slow_index = (slow_miner || outbound_miner).then_some(existing - 1);
    let total = existing + usize::from(checkpoint_outage || endurance);
    let listeners_count = if endurance {
        let count = existing / 2;
        assert!(count > 4, "endurance node-4 must have an inbound listener");
        count
    } else if surviving_count > 2 {
        seeds_count + surviving_count / 2
    } else {
        total - 1
    };

    let sockets: Vec<_> = (0..listeners_count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let listeners: Vec<_> = sockets
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let virtual_addresses: Vec<_> = listeners
        .iter()
        .enumerate()
        .map(|(index, address)| {
            if rotation && index <= seeds_count {
                format!("11.253.{index}.1:{}", address.port())
            } else {
                format!("10.{}.0.1:{}", index + 1, address.port())
            }
        })
        .collect();
    let (mut _fabric, shaped_routes) = if shaping {
        let (fabric, routes) = Fabric::start(
            &workspace.0,
            total,
            &listeners,
            &scenario,
            partition_duration,
            if endurance { 3 * 86_400 } else { 7_200 },
            produces,
        );
        (Some(fabric), routes)
    } else {
        (None, Vec::new())
    };
    let mut nodes = Vec::new();
    let mut bootstrap_entries = Vec::new();
    for i in 0..total {
        let mining =
            miner_index == Some(i) || slow_index == Some(i) || (forks && i == seeds_count + 1);
        let name = format!("node-{i}");
        let (path, identity) = workspace.node(&name, binding);
        let descriptor = identity.descriptor().unwrap();
        service::atomic_bytes(&path.join("genesis.bin"), &genesis_bytes).unwrap();
        resident::initialize_store(&path, &expected).unwrap();
        #[cfg(feature = "eng2-rehearsal")]
        if mining {
            use crate::{producer::MiningSettings, wallet::WalletKeys, wire::RewardMode};
            crate::eng2::rehearsal::partition::initialize_mesh_production_marker(
                &path, &genesis, endurance,
            )
            .unwrap();
            let mut seed = zeroize::Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).unwrap();
            let recipient = WalletKeys::from_seed(binding.network, seed, 0)
                .unwrap()
                .address();
            crate::mining::save(
                &path,
                binding.network,
                &MiningSettings {
                    mode: RewardMode::Voyager,
                    recipient,
                },
            )
            .unwrap();
        }
        let slot = if (endurance || checkpoint_relay) && (existing - 2..existing).contains(&i) {
            assert!(i >= listeners_count);
            Some(u8::try_from(i - (existing - 2)).unwrap())
        } else {
            None
        };
        let checkpoint_key = slot.map(|slot| {
            let custody = workspace.0.join(format!("test-custody-{slot}"));
            Workspace::private_directory(&custody);
            let key = custody.join("signer.bin");
            let store =
                resident::resume_store(&path, Genesis::decode(&genesis_bytes).unwrap()).unwrap();
            crate::eng2::runtime_export::host::initialize_fixture_custody(
                &key,
                &path.join("eng2-public"),
                &store,
                slot,
            );
            key
        });
        if i < seeds_count || (rotation && i == seeds_count) {
            let fingerprint = crate::local::hex(&descriptor.fingerprint());
            bootstrap_entries.push((descriptor, fingerprint));
        }
        let seeds = if i >= seeds_count {
            bootstrap_entries
                .iter()
                .enumerate()
                .filter(|(j, _)| {
                    if rotation && i + 1 == total {
                        *j == seeds_count
                    } else {
                        *j < seeds_count
                    }
                })
                .map(|(j, (descriptor, fingerprint))| {
                    let descriptor_path = path.join(format!("seed-{j}.json"));
                    service::atomic_json(
                        &descriptor_path,
                        &json!({
                            "version": crate::identity::VERSION,
                            "fingerprint": fingerprint,
                            "descriptor": crate::local::hex(&descriptor.encode()),
                        }),
                    )
                    .unwrap();
                    resident::pin_peer(&path, &descriptor_path, fingerprint, &expected).unwrap();
                    let endpoint = if shaping {
                        let port = shaped_routes[i][&virtual_addresses[j]].as_u64().unwrap();
                        SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap()))
                    } else {
                        listeners[j]
                    };
                    json!({
                        "endpoint": endpoint,
                        "dial": true,
                        "fingerprint": fingerprint,
                        "descriptor": crate::local::hex(&descriptor.encode()),
                        "checkpoint_reference": false,
                        "mesh_seed": true,
                    })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let routes: serde_json::Map<String, Value> = if shaping {
            shaped_routes[i].clone()
        } else {
            virtual_addresses
                .iter()
                .enumerate()
                .filter(|(j, _)| i != *j)
                .map(|(j, endpoint)| (endpoint.to_string(), json!(listeners[j].port())))
                .collect()
        };
        let role = if i < seeds_count || (rotation && i == seeds_count) {
            "bootstrap"
        } else if mining || seed_refill.is_some() {
            "miner"
        } else if checkpoint_key.is_some() {
            "validator"
        } else {
            "ordinary"
        };
        let mut config = json!({
            "version": 2, "engineering": true, "role": role,
            "listen": listeners.get(i), "mining": mining, "peers": seeds,
            "checkpoint_key": checkpoint_key,
            "mesh_limits": { "inbound": if outbound_miner && i == existing - 1 {
                0
            } else if policy_acceptance || (endurance && i < seeds_count) {
                128
            } else {
                16
            } },
            "mesh_simulation_routes": routes,
        });
        if mining {
            config["pow_search_threads"] = json!(1);
        }
        if let Some(endpoint) = virtual_addresses.get(i) {
            config["mesh_advertise"] = json!(endpoint);
        }
        if seed_refill == Some(true) && i >= seeds_count {
            config["mesh_pinned_only"] = json!(true);
            config["mesh_limits"]["inbound"] = json!(0);
            config
                .as_object_mut()
                .unwrap()
                .remove("mesh_simulation_routes");
            for route in config["peers"].as_array_mut().unwrap() {
                route
                    .as_object_mut()
                    .unwrap()
                    .remove("checkpoint_reference");
            }
        }
        let config_path = path.join("resident.json");
        service::atomic_json(&config_path, &config).unwrap();
        nodes.push(Node {
            path,
            expected: expected.clone(),
            config: config_path,
            run: None,
        });
    }

    drop(sockets);
    let mut fresh = if rotation || checkpoint_outage || endurance {
        nodes.pop()
    } else {
        None
    };
    let (seeds, peers) = nodes.split_at_mut(seeds_count);
    for seed in seeds.iter_mut() {
        seed.start();
    }
    for seed in seeds.iter() {
        seed.wait(|sample| sample["height"] == 0);
    }
    if let Some(pinned) = seed_refill {
        let client = &mut peers[0];
        client.start();
        let authenticated = |sample: &Value| {
            let observation = &sample["peer_round_observation"];
            let count = if pinned {
                observation["pinned_only"]["connected"].as_u64()
            } else {
                observation["automatic_bootstrap_sessions"].as_u64()
            };
            count.unwrap_or(0)
        };
        let ordinals = |sample: &Value| {
            sample["peer_round_observation"]["connections"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["ordinal"].as_u64().unwrap())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = client.wait(|sample| authenticated(sample) == 3 && sample["ready"] == true);
        let original = ordinals(&before);
        assert_eq!(original.len(), 3);
        seeds[1].stop();
        let during = client.wait(|sample| authenticated(sample) == 2 && sample["ready"] == true);
        let survivors = ordinals(&during);
        assert_eq!(survivors.len(), 2);
        assert!(survivors.is_subset(&original));
        assert!(!during["peer_round_observation"]["last_disconnect"]["phase"].is_null());
        let public = during["peer_round_observation"].to_string();
        assert!(!public.contains("127.0.0.1"));
        assert!(!public.contains("endpoint"));
        if pinned {
            assert!(during["peer_round_observation"]["mesh_discovery"].is_null());
        }
        seeds[1].start();
        let after = client.wait(|sample| authenticated(sample) == 3 && sample["ready"] == true);
        let recovered = ordinals(&after);
        assert!(survivors.is_subset(&recovered));
        assert_eq!(recovered.difference(&original).count(), 1);
        eprintln!("seed_refill pinned={pinned} before=3 during=2 after=3 preserved=2");
        return;
    }
    let discovery = |sample: &Value| sample["peer_round_observation"]["mesh_discovery"].clone();
    for peer in &mut peers[..listeners_count - seeds_count] {
        peer.start();
        peer.wait(|sample| {
            let state = discovery(sample);
            state["introduction_sources"] == seeds_count && state["reachable"] == true
        });
    }
    for peer in &mut peers[listeners_count - seeds_count..] {
        peer.start();
    }
    let connected = |sample: &Value| {
        sample["body_lanes"]
            .as_u64()
            .is_some_and(|count| count >= 1)
            && sample["header_lanes"]
                .as_u64()
                .is_some_and(|count| count >= 1)
            && sample["ready"] == true
    };
    for peer in peers.iter() {
        peer.wait(|sample| {
            discovery(sample)["introduction_sources"] == seeds_count
                && sample["connections"]
                    .as_u64()
                    .is_some_and(|count| count >= 2)
                && connected(sample)
        });
    }
    if let Some(fresh) = fresh.as_mut().filter(|_| rotation) {
        use crate::eng2::mesh_policy::{Bootstrap, Limits, Values, tests::sign};

        let fixture = crate::eng2::snapshot::tests::bootstrap();
        let roster = fixture.governance.active_roster().digest(binding.network);
        let bootstraps = [0, seeds_count]
            .into_iter()
            .map(|index| Bootstrap {
                address: virtual_addresses[index].parse().unwrap(),
                descriptor: crate::local::hex(&bootstrap_entries[index].0.encode()),
            })
            .collect();
        let values = Values {
            version: 1,
            network: binding.network,
            genesis: binding.genesis,
            roster,
            sequence: 4,
            effective_height: 0,
            limits: Limits::default(),
            bootstrap: Some(bootstraps),
            upgrade_hint: String::new(),
        };
        service::atomic_json(
            &peers[1].path.join("mesh-network-policy-inbox.json"),
            &serde_json::to_value(sign(values, [0, 1])).unwrap(),
        )
        .unwrap();
        let active =
            |sample: &Value| discovery(sample)["policy_sequence"] == 4 && connected(sample);
        for peer in peers.iter() {
            peer.wait(active);
        }
        seeds[1].stop();
        fresh.start();
        fresh.wait(|sample| {
            active(sample)
                && discovery(sample)["introduction_sources"]
                    .as_u64()
                    .is_some_and(|sources| sources >= 1)
        });
        for peer in peers.iter() {
            peer.wait(active);
        }
        return;
    }

    let mut baseline_height = 0_u64;
    let mut baseline_tip = expected.clone();
    #[cfg(feature = "eng2-rehearsal")]
    if produces {
        use crate::eng2::rehearsal::partition::set_production_ceiling;
        let miner_indexes: Vec<usize> = (0..peers.len())
            .filter(|index| {
                let index = seeds_count + *index;
                miner_index == Some(index)
                    || slow_index == Some(index)
                    || (forks && index == seeds_count + 1)
            })
            .collect();
        let mut gate = std::process::Command::new("python3");
        gate.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/mesh_miner_gate.py"))
            .args(["--genesis", &expected]);
        for &index in &miner_indexes {
            let miner = &peers[index];
            let status = miner.wait(|frame| connected(frame) && frame["mining_enabled"] == true);
            gate.arg("--miner")
                .arg(&miner.path)
                .arg(status["run_id"].as_str().unwrap());
        }
        // Give each miner a turn on a common prefix. Match the control height to the slow pair.
        let mut turns = miner_indexes;
        if matches!(scenario, Scenario::SlowMinerControl) {
            turns.push(0);
        }
        for index in turns {
            let miner = &peers[index];
            baseline_height += 1;
            set_production_ceiling(&miner.path, baseline_height).unwrap();
            let sample = miner.wait_for(Duration::from_secs(900), |frame| {
                frame["height"] == baseline_height
                    && miner
                        .find_block_event_ms(frame, "native-block-produced")
                        .is_some()
            });
            baseline_tip = sample["tip"].as_str().unwrap().to_owned();
            for node in peers.iter().chain(seeds.iter()) {
                node.wait_for(Duration::from_secs(300), |frame| {
                    frame["height"] == baseline_height
                        && frame["tip"] == baseline_tip
                        && node
                            .find_block_event_ms(frame, "native-block-durably-accepted")
                            .is_some()
                });
            }
        }
        let result = gate.output().expect("run the shared miner readiness check");
        assert!(
            result.status.success(),
            "miner warm-up failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let receipt: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(receipt["baseline_height"], baseline_height);
        assert_eq!(receipt["baseline_tip"], baseline_tip);
        eprintln!("miner_warmup_complete={receipt}");
    }

    if !endurance {
        for seed in seeds.iter_mut() {
            seed.stop();
        }
    }
    for peer in peers.iter() {
        let status = peer.wait(&connected);
        assert_eq!(status["height"], baseline_height);
        assert_eq!(status["tip"], baseline_tip);
    }

    #[cfg(feature = "eng2-rehearsal")]
    if outbound_miner {
        use crate::eng2::rehearsal::partition::set_production_ceiling;

        let outbound = peers.last().unwrap();
        let status = outbound.wait(|frame| {
            let observations = &frame["peer_round_observation"];
            let discovery = &observations["mesh_discovery"];
            observations["mesh_sessions"]["outbound"] == 1
                && observations["mesh_sessions"]["reserved"] == 0
                && discovery["reachable"] == false
                && discovery["listen_port"].is_null()
        });
        eprintln!(
            "outbound_miner_ordinary_session={}",
            status["peer_round_observation"]["mesh_sessions"]
        );
        for (producer, receiver, height) in [
            (&peers[0], outbound, baseline_height + 1),
            (outbound, &peers[0], baseline_height + 2),
        ] {
            set_production_ceiling(&producer.path, height).unwrap();
            let produced = producer.wait_for(Duration::from_secs(120), |frame| {
                frame["height"] == height
                    && producer
                        .find_block_event_ms(frame, "native-block-produced")
                        .is_some()
            });
            let received = receiver.wait_for(Duration::from_secs(120), |frame| {
                frame["height"] == height
                    && frame["tip"] == produced["tip"]
                    && receiver
                        .find_block_event_ms(frame, "native-block-durably-accepted")
                        .is_some()
            });
            eprintln!(
                "outbound_miner_durable_relay height={height} tip={}",
                received["tip"]
            );
        }
        for peer in peers.iter_mut() {
            peer.stop();
        }
        return;
    }

    if policy_acceptance {
        use crate::eng2::mesh_policy::{Limits, Values, tests::sign};
        let fixture = crate::eng2::snapshot::tests::bootstrap();
        let roster = fixture.governance.active_roster().digest(binding.network);
        for peer in peers.iter() {
            peer.wait(|sample| discovery(sample)["inbound_limit"] == 128 && connected(sample));
        }
        let values = Values {
            version: 1,
            network: binding.network,
            genesis: binding.genesis,
            roster,
            sequence: 2,
            effective_height: 0,
            limits: Limits {
                inbound: 64,
                ..Limits::default()
            },
            bootstrap: None,
            upgrade_hint: String::new(),
        };
        let write_policy = |node: &Node, values, slots| {
            service::atomic_json(
                &node.path.join("mesh-network-policy-inbox.json"),
                &serde_json::to_value(sign(values, slots)).unwrap(),
            )
            .unwrap();
        };
        write_policy(&peers[0], values.clone(), [0, 1]);
        let active = |sample: &Value| {
            let view = discovery(sample);
            view["policy_sequence"] == 2 && view["inbound_limit"] == 64 && connected(sample)
        };
        for peer in peers.iter() {
            peer.wait_for(Duration::from_secs(120), active);
        }

        let mut outside = values.clone();
        outside.sequence += 1;
        outside.limits.inbound = 513;
        write_policy(&peers[0], outside, [0, 1]);

        let mut insufficient = values.clone();
        insufficient.sequence += 2;
        write_policy(&peers[1], insufficient, [0, 0]);

        let mut old = values;
        old.sequence -= 1;
        write_policy(&peers[2], old, [0, 1]);
        for (peer, expected) in peers.iter().zip(["rejected", "rejected", "already_seen"]) {
            peer.wait(|sample| active(sample) && discovery(sample)["policy_inbox"] == expected);
        }

        let peer = peers.last_mut().unwrap();
        peer.stop();
        peer.start();
        peer.wait(active);
        return;
    }

    if !produces && surviving_count == 2 {
        let peer = &mut peers[1];
        peer.wait(|sample| sample["connections"] == 1 && connected(sample));
        peer.stop();
        assert_eq!(
            std::fs::metadata(peer.path.join("mesh-anchors.bin"))
                .unwrap()
                .len(),
            32
        );
        peer.start();
        peer.wait(connected);
        return;
    }
    if !produces {
        for peer in peers.iter_mut() {
            peer.stop();
        }
        return;
    }

    #[cfg(feature = "eng2-rehearsal")]
    let measurement_start = {
        if let Some(fabric) = _fabric.as_mut() {
            fabric.start_measurement();
        }
        let start = Instant::now();
        eprintln!(
            "measurement_started baseline_height={baseline_height} baseline_tip={baseline_tip}"
        );
        start
    };

    #[cfg(feature = "eng2-rehearsal")]
    if let Some(duration) = partition_duration {
        use crate::eng2::rehearsal::partition::set_production_ceiling;
        use siworld_core::pow::Work;

        let competing_blocks = matches!(scenario, Scenario::CompetingBlocks);
        let heal = measurement_start + duration;
        let advances = if competing_blocks { [1, 1] } else { [14, 13] };
        let ceilings = advances.map(|advance| baseline_height + advance);
        for (miner, ceiling) in peers[..2].iter().zip(ceilings) {
            set_production_ceiling(&miner.path, ceiling).unwrap();
        }
        let branch = |side: usize| {
            let sample = peers[side]
                .wait_for(heal.saturating_duration_since(Instant::now()), |frame| {
                    frame["height"] == ceilings[side]
                });
            let tip = sample["tip"].as_str().unwrap().to_owned();
            let work = Work::from_dec_str(
                sample["peer_round_observation"]["inputs"]["cumulative_work"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            let produced = peers[side].block_event_ms(&sample, "native-block-produced");
            peers[side + 2].wait_for(heal.saturating_duration_since(Instant::now()), |frame| {
                frame["height"] == ceilings[side] && frame["tip"] == tip
            });
            eprintln!(
                "side={side} height={} work={work} produced_unix_ms={produced}",
                ceilings[side]
            );
            (tip, work, produced)
        };
        let branches = [branch(0), branch(1)];
        assert_ne!(branches[0].0, branches[1].0);
        assert!(
            Instant::now() < heal,
            "neither side may depend on restored routes"
        );
        std::thread::sleep(
            (heal + Duration::from_secs(2)).saturating_duration_since(Instant::now()),
        );

        let winner = if competing_blocks {
            eprintln!(
                "competing_blocks=2 production_delta_ms={}",
                branches[0].2.abs_diff(branches[1].2)
            );
            for peer in peers.iter() {
                peer.wait_for(Duration::from_secs(240), |frame| {
                    branches.iter().all(|(tip, _, _)| {
                        let sample = json!({ "tip": tip, "height": baseline_height + 1, "run_id": frame["run_id"] });
                        [
                            "native-header-qualified",
                            "native-block-produced",
                            "native-block-durably-accepted",
                        ]
                        .into_iter()
                        .any(|kind| peer.find_block_event_ms(&sample, kind).is_some())
                    })
                });
            }
            set_production_ceiling(&peers[0].path, baseline_height + 2).unwrap();
            0
        } else {
            assert_ne!(branches[0].1, branches[1].1);
            usize::from(branches[1].1 > branches[0].1)
        };
        let final_height = ceilings[winner] + u64::from(competing_blocks);
        let final_sample = peers[winner].wait_for(Duration::from_secs(900), |frame| {
            frame["height"] == final_height
        });
        let final_tip = final_sample["tip"].as_str().unwrap().to_owned();
        for peer in peers.iter() {
            peer.wait_for(Duration::from_secs(900), |frame| {
                frame["height"] == final_height && frame["tip"] == final_tip
            });
        }
        let losing = 1 - winner;
        let switch = peers[losing].status().unwrap();
        let depth = switch["reorganization_depth"].as_u64().unwrap();
        assert_eq!(depth, advances[losing]);
        assert_eq!(switch["reorganization_ancestor_height"], baseline_height);
        eprintln!(
            "partition_seconds={} converged_height={final_height} losing_depth={depth}",
            duration.as_secs()
        );
        if competing_blocks {
            eprintln!("competing_height_orphans=1 of 2; total_orphans=1 of 3");
        }
        for peer in peers {
            peer.stop();
            let store =
                resident::resume_store(&peer.path, Genesis::decode(&genesis_bytes).unwrap())
                    .unwrap();
            assert_eq!(store.engine().state().height(), final_height);
            assert_eq!(crate::local::hex(&store.engine().state().tip()), final_tip);
        }
        return;
    }

    #[cfg(feature = "eng2-rehearsal")]
    {
        let mut accepted = Vec::<String>::new();
        let mut propagation_ms = Vec::new();
        let start = measurement_start;
        let measured_blocks = if endurance {
            crate::eng2::rehearsal::partition::MESH_ENDURANCE_HEIGHT
        } else if propagation_control {
            3
        } else if checkpoint_outage {
            48
        } else if checkpoint_relay {
            36
        } else {
            12
        };
        let minimum_endurance = Duration::from_secs(7_200);
        let production_interval = minimum_endurance / u32::try_from(measured_blocks).unwrap();
        let measured_nodes: Vec<&Node> = peers
            .iter()
            .chain(seeds.iter().filter(|_| endurance))
            .collect();
        let disconnections = |node: &Node| {
            node.status().unwrap()["peer_round_observation"]["disconnections"]
                .as_u64()
                .unwrap()
        };
        let before: Vec<_> = measured_nodes
            .iter()
            .map(|node| disconnections(node))
            .collect();
        let run_ids: Vec<_> = measured_nodes
            .iter()
            .map(|node| {
                node.status().unwrap()["run_id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        let observe_stable_head = |until: Instant, height: u64, tip: &str, require_zero: bool| {
            while let Some(remaining) = until.checked_duration_since(Instant::now()) {
                for (index, peer) in measured_nodes.iter().enumerate() {
                    assert!(!peer.run.as_ref().unwrap().is_finished());
                    let sample = peer.status().expect("endurance resident status available");
                    assert_eq!(sample["run_id"], run_ids[index]);
                    if require_zero {
                        assert_eq!(
                            sample["peer_round_observation"]["disconnections"], before[index],
                            "resident {index} lost a neighbor"
                        );
                    }
                    assert_eq!(sample["height"], height);
                    assert_eq!(sample["tip"], tip);
                    assert_eq!(sample["checkpoint_conflict"], false);
                }
                std::thread::sleep(remaining.min(Duration::from_secs(5)));
            }
        };
        let producer = &peers[0];
        let baseline_end = baseline_height + measured_blocks;
        let followup_blocks = if endurance {
            crate::eng2::rehearsal::partition::MESH_FOLLOWUP_BLOCKS
        } else {
            0
        };
        let last_height = baseline_end + followup_blocks;
        let mut followup_start = None;
        let slow_tip = if slow_miner {
            let slow = peers.last().unwrap();
            crate::eng2::rehearsal::partition::set_production_ceiling(
                &slow.path,
                baseline_height + 1,
            )
            .unwrap();
            let sample = slow.wait_for(Duration::from_secs(900), |frame| {
                frame["height"] == baseline_height + 1
            });
            eprintln!(
                "slow candidate produced_ms={} already_seen_by_fast_miner={}",
                slow.block_event_ms(&sample, "native-block-produced"),
                producer
                    .status()
                    .is_some_and(|frame| frame["tip"] == sample["tip"])
            );
            Some(sample["tip"].as_str().unwrap().to_owned())
        } else {
            None
        };
        for height in baseline_height + 1..=last_height {
            let first_measured = height == baseline_height + 1;
            let followup = height > baseline_end;
            if followup && height == baseline_end + 1 {
                let tip = accepted.last().unwrap();
                observe_stable_head(start + minimum_endurance, baseline_end, tip, true);
                for (index, peer) in measured_nodes.iter().enumerate() {
                    assert_eq!(
                        disconnections(peer),
                        before[index],
                        "baseline disconnect at boundary"
                    );
                }
                eprintln!(
                    "endurance_baseline_finished height={baseline_end} blocks={measured_blocks} duration_seconds={} residents={} outbound_only={} endpoint_disconnects=0",
                    start.elapsed().as_secs(),
                    measured_nodes.len(),
                    existing - listeners_count
                );
                let joiner = fresh.as_mut().unwrap();
                assert!(joiner.run.is_none() && joiner.status().is_none());
                {
                    let unopened = resident::resume_store(
                        &joiner.path,
                        Genesis::decode(&genesis_bytes).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(unopened.engine().state().height(), 0);
                    assert_eq!(
                        crate::local::hex(&unopened.engine().state().tip()),
                        expected
                    );
                }
                let boundary = json!({
                    "version": 1, "genesis": expected, "producer_run": run_ids[0],
                    "baseline_height": baseline_end, "baseline_tip": tip,
                    "through_height": last_height, "new_node": joiner.path.file_name().unwrap().to_str().unwrap(),
                });
                service::atomic_json(
                    &workspace.0.join("endurance-followup-ready.json"),
                    &boundary,
                )
                .unwrap();
                eprintln!("endurance_followup_ready={boundary}");
                followup_start = Some(Instant::now());
                followup_book::before(&joiner.path, &binding);
                joiner.start();
                followup_compat::record_http_misdial(listeners[4], &workspace.0);
            } else if endurance && !first_measured {
                let until = if let Some(followup_start) = followup_start {
                    followup_start
                        + production_interval * u32::try_from(height - baseline_end - 1).unwrap()
                } else {
                    start
                        + production_interval * u32::try_from(height - baseline_height - 1).unwrap()
                };
                observe_stable_head(until, height - 1, accepted.last().unwrap(), !followup);
            }
            crate::eng2::rehearsal::partition::set_production_ceiling(&producer.path, height)
                .unwrap();
            let latest = producer.wait_for(Duration::from_secs(900), |sample| {
                sample["height"] == height
            });
            let tip = latest["tip"].as_str().unwrap().to_owned();
            let produced = Instant::now();
            let measured = endurance || checkpoint_outage || propagation_control;
            let own_block = !first_measured || slow_tip.as_ref() != Some(&tip);
            if first_measured && slow_miner {
                eprintln!("fast miner selected own initial block={own_block}");
            }
            let produced_ms = (measured && own_block)
                .then(|| producer.block_event_ms(&latest, "native-block-produced"));
            let mut durable_latencies = Vec::new();
            for (index, peer) in measured_nodes.iter().enumerate() {
                let remaining = Duration::from_secs(if propagation_control { 300 } else { 120 })
                    .saturating_sub(produced.elapsed());
                if slow_miner && first_measured {
                    // Competing tips are permitted until the fast producer extends one.
                    continue;
                }
                let status = peer.wait_for(remaining, |sample| {
                    sample["height"] == height && sample["tip"] == tip
                });
                if endurance {
                    let report = &status["peer_round_observation"];
                    let book = &report["mesh_discovery"];
                    assert_eq!(status["run_id"], run_ids[index]);
                    assert_eq!(status["checkpoint_conflict"], false);
                    let disconnects = report["disconnections"]
                        .as_u64()
                        .unwrap()
                        .checked_sub(before[index])
                        .expect("monotonic disconnect counter");
                    if !followup {
                        assert_eq!(
                            disconnects, 0,
                            "resident {index} lost a neighbor at H{height}"
                        );
                    }
                    eprintln!(
                        "height={height} resident={index} name={} run={} tip={tip} followup={followup} endpoint_disconnects={disconnects} connections={} verified={} pending={} renewal={}",
                        peer.path.file_name().unwrap().to_str().unwrap(),
                        run_ids[index],
                        status["connections"].as_u64().expect("connections"),
                        book["verified_addresses"]
                            .as_u64()
                            .expect("verified addresses"),
                        book["pending_addresses"]
                            .as_u64()
                            .expect("pending addresses"),
                        report["planned_renewals"]
                            .as_u64()
                            .expect("planned renewals")
                    );
                }
                if let Some(produced_ms) = produced_ms
                    && (endurance || index != 0)
                {
                    let accepted_ms = peer.block_event_ms(&status, "native-block-durably-accepted");
                    let delay = accepted_ms
                        .checked_sub(produced_ms)
                        .expect("shared host clock");
                    if index != 0 {
                        durable_latencies.push(delay);
                    }
                    eprintln!("height={height} resident={index} produced_to_durable_ms={delay}");
                }
            }
            let propagation = if durable_latencies.is_empty() {
                produced.elapsed().as_millis()
            } else {
                durable_latencies.sort_unstable();
                let middle = durable_latencies.len() / 2;
                let median = (durable_latencies[(durable_latencies.len() - 1) / 2]
                    + durable_latencies[middle])
                    / 2;
                let longest = *durable_latencies.last().unwrap();
                eprintln!(
                    "height={height} propagation_median_ms={median} propagation_max_ms={longest}"
                );
                u128::from(longest)
            };
            propagation_ms.push(propagation);
            accepted.push(tip);
            if followup && let Some(sample) = fresh.as_ref().unwrap().status() {
                eprintln!(
                    "followup_new_node_sample normal_height={height} new_height={} tip={} run={} endpoint_disconnects={}",
                    sample["height"],
                    sample["tip"],
                    sample["run_id"],
                    sample["peer_round_observation"]["disconnections"]
                );
            }
            if checkpoint_outage && matches!(height, 36 | 48) {
                let checkpoint = height - 24;
                for peer in peers.iter() {
                    peer.wait_for(Duration::from_secs(900), |frame| {
                        frame["checkpoint_effective_height"] == checkpoint
                            && frame["checkpoint_conflict"] == false
                    });
                }
                eprintln!(
                    "CP{checkpoint} effective on all {surviving_count} residents at H{height}"
                );
            }
            if endurance {
                let output = std::process::Command::new("ps")
                    .args(["-o", "rss=", "-p", &std::process::id().to_string()])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                let rss: u64 = std::str::from_utf8(&output.stdout)
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                eprintln!(
                    "height={height} measured_residents={} shared_process_rss_kib={rss}",
                    measured_nodes.len()
                );
            } else if !slow_miner || !first_measured {
                eprintln!(
                    "height {height} accepted by {surviving_count} residents with all seeds offline; observed propagation {propagation}ms"
                );
            }
        }
        if propagation_control {
            let mut most_disconnections = 0;
            for (index, (peer, before)) in peers.iter().zip(&before).enumerate() {
                let sample = peer.status().unwrap();
                let report = &sample["peer_round_observation"];
                let delta = disconnections(peer).checked_sub(*before).unwrap();
                most_disconnections = most_disconnections.max(delta);
                eprintln!(
                    "resident={index} slow_miner={} disconnections={delta} last_exit={}",
                    slow_miner && index + 1 == peers.len(),
                    report["last_worker_exit"]["code"]
                );
            }
            assert!(
                most_disconnections <= 1,
                "repeated main-session disconnections"
            );
        }
        if endurance {
            let (baseline, followup) =
                propagation_ms.split_at_mut(measured_blocks.try_into().unwrap());
            for (phase, delays) in [("baseline", baseline), ("followup", followup)] {
                delays.sort_unstable();
                let median = (delays[(delays.len() - 1) / 2] + delays[delays.len() / 2]) / 2;
                eprintln!(
                    "endurance_delivery phase={phase} normal_residents={} blocks={} median_block_last_receiver_ms={median} maximum_block_last_receiver_ms={}",
                    measured_nodes.len(),
                    delays.len(),
                    delays.last().unwrap()
                );
            }
            let joiner = fresh.as_ref().unwrap();
            let final_tip = accepted.last().unwrap();
            let join_time = followup_start.unwrap();
            let tail_counters: Vec<_> = measured_nodes
                .iter()
                .map(|node| disconnections(node))
                .collect();
            for (index, &end) in tail_counters.iter().enumerate() {
                let delta = end.checked_sub(before[index]).unwrap();
                eprintln!("endurance_disconnects resident={index} baseline=0 followup={delta}");
            }
            let sample = joiner.wait_for(Duration::from_secs(7_200), |frame| {
                frame["height"] == last_height
                    && frame["tip"].as_str() == Some(final_tip.as_str())
                    && frame["genesis_id"] == expected
                    && frame["checkpoint_conflict"] == false
                    && connected(frame)
                    && discovery(frame)["introduction_sources"]
                        .as_u64()
                        .is_some_and(|n| n > 0)
            });
            let durable = joiner.block_event_ms(&sample, "native-block-durably-accepted");
            eprintln!(
                "endurance_followup_new_node height={last_height} tip={final_tip} durable_unix_ms={durable} join_to_final_ready_observed_seconds={} run={} endpoint_disconnects={}",
                join_time.elapsed().as_secs(),
                sample["run_id"],
                sample["peer_round_observation"]["disconnections"]
            );
            for (index, peer) in measured_nodes.iter().enumerate() {
                let sample = peer.status().unwrap();
                assert_eq!(sample["run_id"], run_ids[index]);
                assert_eq!(sample["height"], last_height);
                assert_eq!(sample["tip"].as_str(), Some(final_tip.as_str()));
                let delta = disconnections(peer)
                    .checked_sub(tail_counters[index])
                    .unwrap();
                eprintln!("endurance_final_catchup_disconnects resident={index} delta={delta}");
            }
            let joiner = fresh.as_mut().unwrap();
            joiner.stop();
            followup_book::after(&joiner.path, &binding);
            let reopened =
                resident::resume_store(&joiner.path, Genesis::decode(&genesis_bytes).unwrap())
                    .unwrap();
            assert_eq!(reopened.engine().state().height(), last_height);
            assert_eq!(
                crate::local::hex(&reopened.engine().state().tip()),
                *final_tip
            );
            eprintln!("endurance_followup_new_node_reopened height={last_height} tip={final_tip}");
        }
        if checkpoint_relay && !checkpoint_outage {
            for peer in peers.iter() {
                peer.wait_for(Duration::from_secs(900), |sample| {
                    sample["checkpoint_effective_height"] == 12
                });
            }
            eprintln!("CP12 reached each resident while both signers were outbound-only");
        }
        if checkpoint_outage {
            let final_tip = accepted.last().unwrap();
            assert!(seeds.iter().all(|seed| seed.run.is_none()));
            eprintln!(
                "all three seeds stayed offline through H{last_height} for {} seconds",
                start.elapsed().as_secs()
            );
            for seed in seeds.iter_mut() {
                seed.start();
            }
            let fresh = fresh.as_mut().unwrap();
            fresh.start();
            let sample = fresh.wait_for(Duration::from_secs(900), |sample| {
                sample["height"] == last_height
                    && sample["tip"].as_str() == Some(final_tip.as_str())
                    && sample["checkpoint_effective_height"]
                        .as_u64()
                        .is_some_and(|height| height >= 24)
                    && discovery(sample)["introduction_sources"]
                        .as_u64()
                        .is_some_and(|count| count >= 1)
            });
            assert_eq!(sample["checkpoint_conflict"], false);
            fresh.stop();
            let reopened =
                resident::resume_store(&fresh.path, Genesis::decode(&genesis_bytes).unwrap())
                    .unwrap();
            assert_eq!(
                crate::local::hex(&reopened.engine().state().tip()),
                *final_tip
            );
            let certificate = reopened.finalized_checkpoint().unwrap().unwrap();
            certificate
                .check_signatures(genesis.initial_governance().active_roster().keys())
                .unwrap();
            eprintln!(
                "fresh resident reopened at H{last_height} with an independently checked certificate"
            );
        }
        for peer in peers
            .iter_mut()
            .chain(seeds.iter_mut().filter(|_| endurance))
        {
            peer.stop();
            let store =
                resident::resume_store(&peer.path, Genesis::decode(&genesis_bytes).unwrap())
                    .unwrap();
            assert_eq!(store.engine().state().height(), last_height);
            if checkpoint_relay {
                let checkpoint = store.finalized_checkpoint().unwrap().unwrap();
                checkpoint
                    .check_signatures(genesis.initial_governance().active_roster().keys())
                    .unwrap();
                let statement = checkpoint.statement;
                assert_eq!(statement.checkpoint_height, (last_height - 24) / 12 * 12);
                assert_eq!(
                    statement.checkpoint_block,
                    store
                        .header(statement.checkpoint_height)
                        .unwrap()
                        .id()
                        .unwrap()
                );
            }
            for (offset, expected) in accepted.iter().enumerate() {
                let header = store.header(baseline_height + (offset + 1) as u64).unwrap();
                assert_eq!(crate::local::hex(&header.id().unwrap()), *expected);
            }
        }
    }
}

#[cfg(unix)]
#[test]
#[ignore = "owner-local admission acceptance on an isolated loopback listener"]
fn native_mesh_full_listener_evicts_one_peer_and_preserves_reserved_session() {
    use crate::{eng2::resident, service};
    use serde_json::{Value, json};

    let workspace = Workspace::new();
    let fixture = crate::eng2::snapshot::tests::bootstrap();
    let genesis = Arc::new(
        Genesis::seal(
            fixture.chain.config.clone(),
            fixture.governance,
            FeeMode::LegacyMiner,
        )
        .unwrap(),
    );
    // Initialize the immutable proof tables before timing network admission.
    crate::proofs::NativeVerifier::for_genesis(&genesis).unwrap();
    let binding = genesis.peer_binding();
    let expected_genesis = crate::local::hex(&genesis.id());
    let (seed_dir, seed_identity) = workspace.node("capacity-seed", binding);
    let (_, reserved_identity) = workspace.node("capacity-reserved", binding);
    let descriptor = reserved_identity.descriptor().unwrap();
    let fingerprint = crate::local::hex(&descriptor.fingerprint());
    service::atomic_bytes(&seed_dir.join("genesis.bin"), &genesis.encode().unwrap()).unwrap();
    resident::initialize_store(&seed_dir, &expected_genesis).unwrap();
    let descriptor_path = seed_dir.join("reserved.json");
    service::atomic_json(
        &descriptor_path,
        &json!({
            "version": crate::identity::VERSION,
            "fingerprint": fingerprint,
            "descriptor": crate::local::hex(&descriptor.encode()),
        }),
    )
    .unwrap();
    resident::pin_peer(&seed_dir, &descriptor_path, &fingerprint, &expected_genesis).unwrap();

    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = socket.local_addr().unwrap();
    let config = seed_dir.join("resident.json");
    service::atomic_json(
        &config,
        &json!({
            "version": 2,
            "engineering": true,
            "role": "bootstrap",
            "listen": endpoint,
            "mining": false,
            "checkpoint_key": null,
            "mesh_limits": { "inbound": 4 },
            "peers": [{
                "endpoint": endpoint,
                "dial": false,
                "fingerprint": crate::local::hex(&descriptor.fingerprint()),
                "descriptor": crate::local::hex(&descriptor.encode()),
                "checkpoint_reference": false,
            }],
        }),
    )
    .unwrap();

    let read_status = || {
        std::fs::read(seed_dir.join(service::STATUS_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    };
    let wait = |check: &dyn Fn(&Value) -> bool| {
        let until = Instant::now() + Duration::from_secs(15);
        while Instant::now() < until {
            if let Some(status) = read_status().filter(|frame| check(frame)) {
                return status;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "capacity seed did not reach expected counters: {:?}",
            read_status().map(|frame| frame["peer_round_observation"]["mesh_sessions"].clone())
        );
    };
    let wait_counts = |expected: usize,
                       reserved: &mut crate::eng2::transport::Peer<p2p::NativeTlsChannel>,
                       neighbors: &mut [crate::eng2::transport::Peer<p2p::NativeTlsChannel>],
                       sequence: &mut u64| {
        let until = Instant::now() + Duration::from_secs(20);
        let mut poll_at = Instant::now();
        while Instant::now() < until {
            if let Some(frame) = read_status() {
                let counts = &frame["peer_round_observation"]["mesh_sessions"];
                if counts["inbound"] == expected && counts["reserved"] == 1 {
                    eprintln!(
                        "inbound={expected} reserved=1 disconnections={}",
                        frame["peer_round_observation"]["disconnections"]
                    );
                    return frame;
                }
            }
            // Service status is published every five seconds. Continue normal
            // tip requests while waiting for the observation to be published.
            if Instant::now() >= poll_at {
                *sequence += 1;
                assert_eq!(reserved.fetch_tip(*sequence).unwrap(), (0, genesis.id()));
                for neighbor in &mut *neighbors {
                    assert_eq!(neighbor.fetch_tip(*sequence).unwrap(), (0, genesis.id()));
                }
                poll_at = Instant::now() + Duration::from_secs(3);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "listener did not publish expected inbound count {expected}: {:?}",
            read_status().map(|f| f["peer_round_observation"]["mesh_sessions"].clone())
        );
    };

    let seed_descriptor = seed_identity.descriptor().unwrap();
    let pin = PeerPin::from_trusted_descriptor(&seed_descriptor, &binding).unwrap();
    let expected =
        p2p::ExpectedPeer::from_pinned_descriptor(binding, seed_descriptor, pin).unwrap();
    let budget = p2p::Budget::default();
    let policy = Policy {
        profile: crate::proofs::protocol_profile_fingerprint(),
        max_body_bytes: 4 * 1024 * 1024,
        slot_rule: crate::wire::SlotRule::Legacy,
        max_settlement_proof_bytes: 4096,
    };
    let dial = |identity| {
        Connector::new(
            genesis.clone(),
            identity,
            Vec::new(),
            budget.clone(),
            policy,
        )
        .unwrap()
        .connect_seed(
            endpoint,
            expected.clone(),
            p2p::Role::Wallet,
            p2p::Cancellation::default(),
        )
        .unwrap()
    };
    let identities = (0..5)
        .map(|index| {
            workspace
                .node(&format!("capacity-neighbor-{index}"), binding)
                .1
        })
        .collect::<Vec<_>>();
    drop(socket);
    let resident_path = seed_dir.clone();
    let run = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || resident::run(&resident_path, &config, &expected_genesis))
        .unwrap();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait(&|frame| frame["height"] == 0);
        let mut reserved = dial(reserved_identity);
        assert_eq!(reserved.fetch_tip(1).unwrap(), (0, genesis.id()));
        let mut sequence = 1;
        let mut established = Vec::new();
        for identity in &identities[..4] {
            let mut neighbor = dial(identity.clone());
            assert_eq!(neighbor.fetch_tip(1).unwrap(), (0, genesis.id()));
            established.push(neighbor);
        }
        let full = wait_counts(4, &mut reserved, &mut established, &mut sequence);
        assert_eq!(full["peer_round_observation"]["disconnections"], 0);
        let mut excess = dial(identities[4].clone());
        assert!(excess.fetch_tip(1).is_err());
        let rejected = wait_counts(3, &mut reserved, &mut established[..3], &mut sequence);
        assert_eq!(rejected["peer_round_observation"]["disconnections"], 1);
        sequence += 1;
        for neighbor in &mut established[..3] {
            assert_eq!(neighbor.fetch_tip(sequence).unwrap(), (0, genesis.id()));
        }
        assert!(established[3].fetch_tip(sequence).is_err());
        assert_eq!(reserved.fetch_tip(sequence).unwrap(), (0, genesis.id()));
        let mut retry = dial(identities[4].clone());
        assert_eq!(retry.fetch_tip(1).unwrap(), (0, genesis.id()));
        let final_frame = wait_counts(4, &mut reserved, &mut established[..3], &mut sequence);
        assert_eq!(final_frame["peer_round_observation"]["disconnections"], 1);
    }));
    if let Some(frame) = read_status()
        && let Some(run_id) = frame["run_id"].as_str()
    {
        service::request_stop_expected(&seed_dir, run_id).unwrap();
    }
    run.join().unwrap().unwrap();
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}
