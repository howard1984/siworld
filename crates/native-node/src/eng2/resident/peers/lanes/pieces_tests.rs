use super::*;
use std::{os::unix::net::UnixStream, path::PathBuf, thread};
struct Fixture {
    shared: Arc<Shared>,
    genesis: Genesis,
    remote: Hash,
    directory: PathBuf,
    _connection: super::super::Connected,
}
fn fixture(role: p2p::Role, remote_role: p2p::Role, seed: u8) -> Fixture {
    fixture_with_expected(role, remote_role, seed, None)
}
fn fixture_with_expected(
    role: p2p::Role,
    remote_role: p2p::Role,
    seed: u8,
    trusted: Option<p2p::ExpectedPeer>,
) -> Fixture {
    fixture_with_sources(role, remote_role, seed, trusted, &[])
}
fn fixture_with_sources(
    role: p2p::Role,
    remote_role: p2p::Role,
    seed: u8,
    trusted: Option<p2p::ExpectedPeer>,
    additional_seeds: &[u8],
) -> Fixture {
    fixture_with_profile(role, remote_role, seed, trusted, additional_seeds, false)
}
fn fixture_with_profile(
    role: p2p::Role,
    remote_role: p2p::Role,
    seed: u8,
    trusted: Option<p2p::ExpectedPeer>,
    additional_seeds: &[u8],
    streaming: bool,
) -> Fixture {
    let state = crate::eng2::snapshot::tests::bootstrap();

    let genesis = Genesis::seal_with_rule(
        state.chain.config,
        state.governance,
        crate::eng2::genesis::FeeMode::LegacyMiner,
        if streaming {
            crate::wire::SlotRule::PublicGenesis
        } else {
            crate::wire::SlotRule::Legacy
        },
    )
    .unwrap();
    let expected =
        trusted.unwrap_or_else(|| p2p::test_support::expected(genesis.peer_binding(), [seed; 32]));
    let remote = expected.fingerprint();
    let mut entropy = [0; 16];
    getrandom::fill(&mut entropy).unwrap();
    let directory = std::env::temp_dir().join(format!(
        "eng2-piece-adapter-{}",
        crate::local::hex(&entropy)
    ));
    std::fs::create_dir(&directory).unwrap();
    let limits = crate::eng2::snapshot::tests::limits();
    let store = Store::create(
        &directory.join("chain.redb"),
        Genesis::decode(&genesis.encode().unwrap()).unwrap(),
        limits.chain,
    )
    .unwrap();

    let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();

    let mut driver = Driver::new(store, verifier, limits).unwrap();
    let budget = p2p::Budget::new(MEMORY_BYTES);
    let rules = crate::eng2::selection::HeaderRules {
        network: genesis.config().network,
        genesis: genesis.id(),
        genesis_timestamp: genesis.config().genesis_timestamp,
        genesis_target: genesis.config().genesis_target,
        target_interval: genesis.config().target_interval,
        asert_half_life: genesis.config().asert_half_life(),
        pow_iterations: genesis.config().pow_iterations,
        pow_algorithm: genesis.config().pow_algorithm(),
        max_headers: 128,
    };
    let branches = crate::eng2::branches::BranchStore::create(
        &directory.join("branches.redb"),
        rules,
        crate::eng2::branches::Limits {
            maximum_headers: 128,
            maximum_body_bytes: 64 * 1024 * 1024,
        },
    )
    .unwrap();
    driver
        .enable_reorganization_with_budget(branches, budget.clone())
        .unwrap();
    let mut peers = vec![expected];
    peers.extend(
        additional_seeds
            .iter()
            .map(|&value| p2p::test_support::expected(genesis.peer_binding(), [value; 32])),
    );
    let selected = if streaming {
        peers.iter().map(|peer| peer.fingerprint()).collect()
    } else {
        std::collections::BTreeSet::from([remote])
    };
    let service_selected = if streaming
        && matches!(role, p2p::Role::Bootstrap | p2p::Role::Validator)
    {
        peers
            .iter()
            .map(|peer| peer.fingerprint())
            .filter(|&peer| {
                peer != remote || matches!(remote_role, p2p::Role::Bootstrap | p2p::Role::Validator)
            })
            .collect()
    } else {
        Default::default()
    };
    let config = config::Configuration {
        mesh_limits: None,
        mesh_upload_budget: Default::default(),
        mesh_legacy_compatibility: false,
        mesh_pinned_only: false,
        mesh_advertise: None,
        mesh_port_mapping: false,
        mesh_port_mapping_gateway: None,
        mesh_hole_punching: false,
        mesh_peer_scoring: false,
        #[cfg(unix)]
        directory_anchor: None,
        #[cfg(unix)]
        directory_lookup_socket: None,
        mesh_routes: Default::default(),
        role,
        proof_retention: None,
        checkpoint_worker_budget_bytes: None,
        listen: None,
        mining: false,
        pow_search_threads: None,
        #[cfg(target_os = "macos")]
        randomx_mode: None,
        peers: peers
            .into_iter()
            .map(|expected| config::Destination {
                endpoint: "127.0.0.1:1".parse().unwrap(),
                dial: false,
                mesh_seed: false,
                checkpoint_reference: false,
                expected,
            })
            .collect(),
        fixed_relay_peers: selected,
        service_relay_peers: service_selected,
        checkpoint_key: None,
        legacy_checkpoint_peers: Default::default(),
        digest: String::new(),
    };

    let headers = Arc::new(header_lane::Hub::new(&driver, &budget, [99; 32]).unwrap());
    driver.observe_headers(headers.clone());
    let network = Arc::new(NetworkStatus::with_pinned_peers(
        config
            .peers
            .iter()
            .map(|peer| (peer.expected.fingerprint(), false)),
    ));
    let connection = network.connected(remote).unwrap();
    network.admit_lane(remote, Lane::Bodies).unwrap();
    let shared = Arc::new(Shared {
        staged_mining: Default::default(),
        transfers: transfers::Transfers::new(&config, &budget).unwrap(),
        relay: relay::Relay::new(&config, driver.engine().body_policy(), &budget).unwrap(),
        bodies: body_admission::Queue::default(),
        headers,
        owner: Arc::new(Mutex::new(driver)),
        #[cfg(feature = "eng2-rehearsal")]
        isolated_production: Mutex::new(None),
        block_events: Arc::new(block_events::Recorder::new(
            &directory,
            genesis.config().network,
            genesis.id(),
            None,
            "",
            "",
        )),
        cancel: p2p::Cancellation::default(),
        network,
        production: Mutex::new(ProductionStatus::default()),
        mining_policy: None,
        checkpoint_observer: Mutex::new(
            crate::eng2::checkpoint_observer::Observer::new(&budget).unwrap(),
        ),
        legacy_checkpoint_peers: Default::default(),
        budget: budget.clone(),
        _pool_charge: budget.reserve(2 * crate::pool::MAX_BYTES).unwrap(),
        directory: None,
        operations: None,
        mailbox: Arc::new(CheckpointMailbox::new(budget)),
    });
    assert!(
        shared.relay.selected(remote, remote_role)
            || streaming && shared.relay.forwarding_selected(remote, remote_role)
    );

    Fixture {
        shared,
        genesis,
        remote,
        directory,
        _connection: connection,
    }
}

#[test]
fn live_tip_session_can_join_an_offer_transfer_without_an_extra_descriptor() {
    let source = fixture_with_sources(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[4]);
    let receiver = fixture_with_sources(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[3]);
    let header = produced(&source, 25);
    let id = header.id().unwrap();
    let alternate =
        p2p::test_support::expected(receiver.genesis.peer_binding(), [3; 32]).fingerprint();
    let _connection = receiver.shared.network.connected(alternate).unwrap();
    receiver
        .shared
        .network
        .admit_lane(alternate, Lane::Bodies)
        .unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
        let mut incoming = 1;
        serve_turn(&mut source_peer, &source_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut alternate_peer = Peer::new(
        p2p::Session::from_test_peer_channel(
            a,
            receiver.genesis.peer_binding(),
            receiver.shared.budget.clone(),
            alternate,
            p2p::Role::Miner,
        ),
        &receiver.genesis,
        receiver.shared.headers.body_policy(),
    )
    .unwrap();
    let other_receiver =
        p2p::test_support::expected(source.genesis.peer_binding(), [4; 32]).fingerprint();
    let _other_connection = source.shared.network.connected(other_receiver).unwrap();
    source
        .shared
        .network
        .admit_lane(other_receiver, Lane::Bodies)
        .unwrap();
    let mut alternate_server = peer_as(b, &source, other_receiver, p2p::Role::Validator);
    assert!(!pull_batch(&mut alternate_peer, &receiver.shared, 2).unwrap());
    receiver
        .shared
        .headers
        .observe_body_tip(
            alternate,
            alternate_peer.propagation_session_id(),
            header.height,
            id,
        )
        .unwrap();
    assert!(!pull_batch(&mut alternate_peer, &receiver.shared, 2).unwrap());
    let source_shared = source.shared.clone();
    let second = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut alternate_server, &source_shared, &mut incoming).unwrap();
        super::super::receive_turn(
            &mut alternate_server,
            &mut incoming,
            300,
            |peer, request, message| {
                assert!(matches!(message, crate::eng2::transport::Request::GetTip));
                peer.advertise_tip(request, header.height, id).unwrap();
                Ok(())
            },
        )
        .unwrap();
        serve_turn(&mut alternate_server, &source_shared, &mut incoming).unwrap();
    });
    assert!(alternate_peer.probe_propagation(2).unwrap());
    alternate_peer.finish_round(2).unwrap();
    super::super::refresh_body_tip(&mut alternate_peer, &receiver.shared.headers, 3).unwrap();
    alternate_peer.finish_round(3).unwrap();
    let stale_session = alternate_peer.propagation_session_id().wrapping_add(1);
    let connected = receiver.shared.network.body_sources().unwrap();
    assert!(
        !receiver
            .shared
            .headers
            .piece_sources(id, alternate, stale_session, &connected)
            .unwrap()
            .contains(&alternate)
    );
    thread::scope(|scope| {
        scope.spawn(|| {
            assert!(pull_batch(&mut receiver_peer, &receiver.shared, 2).unwrap());
            receiver_peer.finish_round(2).unwrap();
        });
        assert!(pull_batch(&mut alternate_peer, &receiver.shared, 4).unwrap());
        alternate_peer.finish_round(4).unwrap();
    });
    worker.join().unwrap();
    second.join().unwrap();
    {
        let job = receiver.shared.transfers.test_job(id);
        let transfer = job.transfer.lock().unwrap();
        let from_first = transfer.source_bytes(receiver.remote).unwrap();
        let from_second = transfer.source_bytes(alternate).unwrap();
        let first = from_first.contribution.unwrap();
        let second = from_second.contribution.unwrap();
        assert!(first.count > 0 && second.count > 0);
        assert_eq!(first.count + second.count, transfer.piece_count());
        assert_eq!(
            from_first.authenticated_body_bytes + from_second.authenticated_body_bytes,
            transfer.body_bytes() as u64
        );
    }
    assert_eq!(
        receiver.shared.budget.body_registry_diagnostic()["window_queries"],
        3
    );
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    assert!(!pull_batch(&mut alternate_peer, &receiver.shared, 5).unwrap());
    receiver.shared.bodies.clear().unwrap();
    drop(alternate_peer);
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}
#[test]
fn ordinary_bodies_requalify_and_reserve_distinct_ranges_under_one_ledger() {
    use crate::eng2::resident::transfers::BodyLaneSource;

    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 25);
    let id = header.id().unwrap();
    let primary = [21; 32];
    let alternate = [22; 32];
    let replacement = [23; 32];
    let network = &receiver.shared.network;
    let headers = &receiver.shared.headers;
    let transfers = &receiver.shared.transfers;
    let register_lane = |lane: BodyLaneSource, generation| {
        let connection = network.admit_session(lane.peer, false, true).unwrap();
        network
            .register_lane_features(lane.peer, generation, 0, true)
            .unwrap();
        assert!(
            network
                .admit_lane(lane.peer, Lane::Bodies)
                .unwrap()
                .is_some()
        );
        assert!(
            network
                .register_body_session(lane.peer, generation, lane.session)
                .unwrap()
        );
        connection
    };
    let snapshot = || {
        let sessions = network.ordinary_body_sessions().unwrap();
        let connected = sessions
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        (sessions, connected)
    };

    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut input = Peer::new(
        p2p::Session::from_test_peer_channel(
            a,
            receiver.genesis.peer_binding(),
            receiver.shared.budget.clone(),
            primary,
            p2p::Role::Miner,
        ),
        &receiver.genesis,
        headers.body_policy(),
    )
    .unwrap();
    let mut output = peer(b, &source, p2p::Role::Validator);
    let source_shared = source.shared.clone();
    let server = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut output, &source_shared, &mut incoming).unwrap();
        serve_turn(&mut output, &source_shared, &mut incoming).unwrap();
    });
    assert!(input.probe_propagation(2).unwrap());
    input.finish_round(2).unwrap();
    let first = BodyLaneSource {
        peer: primary,
        session: input.propagation_session_id(),
        ordinary_generation: Some(1),
    };
    let second = BodyLaneSource {
        peer: alternate,
        session: u64::MAX - 3,
        ordinary_generation: Some(2),
    };
    let new_session = BodyLaneSource {
        session: second.session + 1,
        ordinary_generation: Some(3),
        ..second
    };
    let primary_connection = register_lane(first, 1);
    assert_eq!(
        network
            .current_body_source(primary, first.session, true)
            .unwrap(),
        Some(first)
    );
    assert_eq!(
        network
            .current_body_source(primary, first.session, false)
            .unwrap(),
        None
    );
    let pinned_session = 4000;
    network
        .register_lane_features(receiver.remote, 9, 0, true)
        .unwrap();
    assert!(
        network
            .register_body_session(receiver.remote, 9, pinned_session)
            .unwrap()
    );
    assert_eq!(
        network
            .current_body_source(receiver.remote, pinned_session, false)
            .unwrap(),
        Some(BodyLaneSource {
            peer: receiver.remote,
            session: pinned_session,
            ordinary_generation: None
        }),
    );
    let alternate_connection = register_lane(second, 2);
    let (_, connected) = snapshot();
    assert_eq!(
        connected,
        std::collections::BTreeSet::from([primary, alternate])
    );
    assert!(!connected.contains(&receiver.remote));

    let tip = |lane: BodyLaneSource, block| {
        headers
            .observe_body_lane_tip(
                lane.peer,
                lane.session,
                header.height,
                block,
                true,
                p2p::Role::Miner,
            )
            .unwrap();
    };
    assert!(headers.offer(header.clone(), primary).unwrap());
    tip(first, id);
    tip(second, id);
    let download = headers
        .download_preferred(primary, p2p::BodyMode::Pieces, Some(id), &connected)
        .unwrap()
        .unwrap();
    let mut ledger = transfers
        .ledger(
            &header,
            &download.deadline,
            headers.body_policy().max_body_bytes,
            first,
        )
        .unwrap();
    let metadata = input
        .fetch_propagation_metadata_at(3, &header, &mut ledger, download.ownership().unwrap())
        .unwrap();
    input.finish_round(3).unwrap();
    server.join().unwrap();
    let job = transfers
        .insert(download, metadata, ledger, None, first, &receiver.shared)
        .unwrap();

    let batch = |source| {
        let (sessions, connected) = snapshot();
        transfers
            .batch(source, headers, &connected, &sessions)
            .unwrap()
    };
    drop(alternate_connection);
    let new_connection = network.admit_session(alternate, false, true).unwrap();
    network
        .register_lane_features(alternate, 3, 0, true)
        .unwrap();
    // The old lane has not torn down yet, but its parent generation is gone.
    assert!(!snapshot().0.contains_key(&alternate));
    assert!(batch(second).is_none());
    assert_eq!(
        network
            .current_body_source(alternate, second.session, true)
            .unwrap(),
        None
    );
    assert_eq!(
        network
            .current_body_source(alternate, second.session, false)
            .unwrap(),
        None
    );
    assert!(
        network
            .register_body_session(alternate, 3, new_session.session)
            .unwrap()
    );
    assert!(batch(new_session).is_none());
    tip(new_session, [100; 32]);
    assert!(batch(new_session).is_none());
    tip(new_session, id);
    headers.forget_body_tip(alternate, second.session);
    assert!(batch(second).is_none());

    let start = std::sync::Barrier::new(2);
    let (a, b) = thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            batch(first).unwrap()
        });
        start.wait();
        let second = batch(new_session).unwrap();
        (first.join().unwrap(), second)
    });
    assert!(Arc::ptr_eq(&a.job, &b.job));
    assert!(!a.requests.is_empty() && !b.requests.is_empty());
    assert!(
        a.requests
            .iter()
            .all(|left| b.requests.iter().all(|right| left.piece != right.piece))
    );
    assert!(
        a.requests
            .iter()
            .chain(&b.requests)
            .all(|piece| piece.block == id)
    );
    job.ownership.begin_query(primary).unwrap();
    job.ownership.begin_query(alternate).unwrap();

    {
        let mut transfer = job.transfer.lock().unwrap();
        transfer
            .disconnected(alternate, 60, Instant::now())
            .unwrap();
        transfer.abandon_batch(alternate, b.requests[0].sequence, Instant::now());
        let account = transfer.source_bytes(alternate).unwrap();
        assert_eq!(
            (account.queries, account.received, account.failures),
            (1, 60, 1)
        );
    }
    let renewed = BodyLaneSource {
        session: new_session.session + 1,
        ordinary_generation: Some(4),
        ..new_session
    };
    network
        .register_lane_features(alternate, 4, 0, true)
        .unwrap();
    assert!(
        network
            .register_body_session(alternate, 4, renewed.session)
            .unwrap()
    );
    tip(renewed, id);
    assert!(batch(renewed).is_none());
    let third = BodyLaneSource {
        peer: replacement,
        session: renewed.session + 1,
        ordinary_generation: Some(5),
    };
    let replacement_connection = register_lane(third, 5);
    tip(third, id);
    let retry = batch(third).unwrap();
    assert!(retry.reassigned);
    assert_eq!(
        retry
            .requests
            .iter()
            .map(|piece| piece.piece)
            .collect::<Vec<_>>(),
        b.requests
            .iter()
            .map(|piece| piece.piece)
            .collect::<Vec<_>>(),
    );
    job.ownership.begin_query(replacement).unwrap();
    let transfer = job.transfer.lock().unwrap();
    assert_eq!(transfer.source_bytes(alternate).unwrap().received, 60);
    assert_eq!(transfer.source_bytes(replacement).unwrap().received, 0);
    assert_eq!(
        receiver.shared.budget.body_registry_diagnostic()["window_queries"],
        4
    );
    drop(transfer);
    drop((
        a,
        b,
        retry,
        job,
        input,
        primary_connection,
        new_connection,
        replacement_connection,
    ));
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

// Unit transports bypass lane_session, so bind their test channels explicitly.
fn register_fixed_test_lane<S: std::io::Read + std::io::Write>(peer: &Peer<S>, shared: &Shared) {
    let network = &shared.network;
    let fingerprint = peer.peer();
    let session = peer.propagation_session_id();
    if network
        .current_body_source(fingerprint, session, false)
        .unwrap()
        .is_some()
    {
        return;
    }
    assert!(network.lane_identities.contains(&fingerprint));
    network
        .register_lane_features(fingerprint, 1, 0, true)
        .unwrap();
    assert!(
        network
            .register_body_session(fingerprint, 1, session)
            .unwrap()
    );
}

fn serve_turn<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    sequence: &mut u64,
) -> Result<(), String> {
    register_fixed_test_lane(peer, shared);
    super::super::serve_turn(peer, shared, sequence)
}

fn pull_batch<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
) -> Result<bool, String> {
    register_fixed_test_lane(peer, shared);
    super::pull_batch(peer, shared, request)
}

#[test]
fn body_request_received_after_its_parent_expires_sends_no_payload() {
    struct DuringRead {
        channel: UnixStream,
        invalidate: Option<Box<dyn FnOnce()>>,
    }
    impl std::io::Read for DuringRead {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let count = std::io::Read::read(&mut self.channel, out)?;
            if count != 0
                && let Some(invalidate) = self.invalidate.take()
            {
                invalidate();
            }
            Ok(count)
        }
    }
    impl std::io::Write for DuringRead {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(&mut self.channel, bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            std::io::Write::flush(&mut self.channel)
        }
    }

    let fixture = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let header = produced(&fixture, 25);
    let (client, server) = UnixStream::pair().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut requester = peer(client, &fixture, p2p::Role::Miner);
    let network = fixture.shared.network.clone();
    let remote = fixture.remote;
    let socket = DuringRead {
        channel: server,
        invalidate: Some(Box::new(move || {
            network.register_lane_features(remote, 2, 0, true).unwrap()
        })),
    };
    let mut provider = Peer::new(
        p2p::Session::from_test_peer_channel(
            socket,
            fixture.genesis.peer_binding(),
            fixture.shared.budget.clone(),
            remote,
            p2p::Role::Validator,
        ),
        &fixture.genesis,
        fixture.shared.headers.body_policy(),
    )
    .unwrap();
    register_fixed_test_lane(&provider, &fixture.shared);
    assert!(super::super::body_lane_source(&provider, &fixture.shared).is_ok());
    requester.request_body_for_test(2, &header).unwrap();
    let mut sequence = 1;
    let error =
        super::super::serve_turn(&mut provider, &fixture.shared, &mut sequence).unwrap_err();
    assert_eq!(error, "body lane authentication is no longer current");
    assert_eq!(sequence, 1);
    assert!(provider.application_totals().received > 0);
    assert_eq!(provider.application_totals().sent, 0);
    drop(provider);
    drop(requester);
    drop(fixture.shared);
    std::fs::remove_dir_all(fixture.directory).unwrap();
}

fn peer(socket: UnixStream, fixture: &Fixture, role: p2p::Role) -> Peer<UnixStream> {
    peer_as(socket, fixture, fixture.remote, role)
}

fn peer_as(socket: UnixStream, fixture: &Fixture, peer: Hash, role: p2p::Role) -> Peer<UnixStream> {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    Peer::new(
        p2p::Session::from_test_peer_channel(
            socket,
            fixture.genesis.peer_binding(),
            fixture.shared.budget.clone(),
            peer,
            role,
        ),
        &fixture.genesis,
        fixture.shared.headers.body_policy(),
    )
    .unwrap()
}
fn assert_body_resources_released(fixture: &Fixture, before: usize, expected_accounts: usize) {
    let (accounts, metadata) = fixture.shared.budget.retained_body_accounting();
    assert_eq!(accounts, expected_accounts);
    assert!(metadata > 0);
    // Failed and retained candidates keep charged account and pin metadata;
    // physical I/O, decoded buffers and queue owners must all have released.
    assert_eq!(
        fixture.shared.budget.available().unwrap() + metadata,
        before
    );
}
fn produced(fixture: &Fixture, tag: u8) -> Header {
    let mut body = crate::eng2::body::tests::body();
    body.network = fixture.genesis.config().network;
    body.height = 1;
    body.profile = fixture.shared.headers.body_policy().profile;
    body.governance.clear();
    body.fund_claims.clear();
    body.issuances.clear();
    if crate::eng2::transport::propagation_profile(&fixture.genesis) {
        body.transactions.truncate(16);
    }
    body.transactions
        .sort_by_key(|tx| tx.record.statement_id(&body.network));
    body.settlement_proof = vec![tag; 32 * 4096];
    let config = fixture.genesis.config();
    let header = Header {
        network: body.network,
        height: 1,
        parent: fixture.genesis.id(),
        timestamp: config.genesis_timestamp + config.target_interval,
        target: config.genesis_target,
        execution_commitment: [tag; 32],
        body_commitment: body
            .commitment(fixture.shared.headers.body_policy())
            .unwrap(),
        nonce: 0,
    };
    fixture
        .shared
        .headers
        .produced(header.clone(), Arc::new(body))
        .unwrap();
    header
}
#[test]
fn credited_stream_decodes_without_a_followup_query() {
    let source = fixture_with_profile(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[], true);
    let receiver = fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[], true);
    let header = produced(&source, 31);
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        assert!(source_peer.propagation_streaming());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    assert!(receiver_peer.propagation_streaming());
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    assert_eq!(incoming, 3);
    worker.join().unwrap();
    {
        let job = receiver.shared.transfers.test_job(header.id().unwrap());
        let transfer = job.transfer.lock().unwrap();
        assert_eq!(transfer.verified_bytes(), transfer.body_bytes());
        assert!(!transfer.stream_active());
        let source = transfer
            .sources()
            .into_iter()
            .find(|source| source.queries > 0)
            .unwrap();
        assert_eq!(source.requested, 1);
        assert_eq!(source.queries, 1);
        assert!(source.received + source.sent <= source.reserved_wire);
    }
    assert!(!pull_batch(&mut receiver_peer, &receiver.shared, 4).unwrap());
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    let ready = body_admission::test_take(&receiver.shared.bodies);
    let original_head = receiver.shared.owner.lock().unwrap().head().unwrap();
    assert!(body_admission::test_admit(&receiver.shared, &ready).is_err());
    assert_eq!(
        receiver.shared.owner.lock().unwrap().head().unwrap().id,
        original_head.id
    );
    drop(ready);
    assert_body_resources_released(&receiver, before, 1);
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

#[test]
fn a_produced_body_is_pushed_independently_to_three_pinned_services() {
    let source = fixture_with_profile(
        p2p::Role::Miner,
        p2p::Role::Validator,
        2,
        None,
        &[3, 4],
        true,
    );
    let receivers: Vec<_> = (0..3)
        .map(|_| fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[], true))
        .collect();
    let header = produced(&source, 39);
    let id = header.id().unwrap();
    thread::scope(|scope| {
        for (receiver, seed) in receivers.iter().zip(2..5) {
            let destination =
                p2p::test_support::expected(source.genesis.peer_binding(), [seed; 32])
                    .fingerprint();
            let (a, b) = UnixStream::pair().unwrap();
            a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut sender = Peer::new(
                p2p::Session::from_test_peer_channel(
                    a,
                    source.genesis.peer_binding(),
                    source.shared.budget.clone(),
                    destination,
                    p2p::Role::Validator,
                ),
                &source.genesis,
                source.shared.headers.body_policy(),
            )
            .unwrap();
            let mut receiver_peer = peer(b, receiver, p2p::Role::Miner);
            let source_shared = source.shared.clone();
            scope.spawn(move || {
                assert!(sender.probe_propagation(2).unwrap());
                sender.finish_round(2).unwrap();
                assert!(offer(&mut sender, &source_shared, 3).unwrap());
                sender.finish_round(3).unwrap();
                assert!(!offer(&mut sender, &source_shared, 4).unwrap());
            });
            scope.spawn(move || {
                let mut incoming = 1;
                serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
                serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
                let job = receiver.shared.transfers.test_job(id);
                let transfer = job.transfer.lock().unwrap();
                assert_eq!(transfer.verified_bytes(), transfer.body_bytes());
                assert_eq!(
                    transfer
                        .sources()
                        .iter()
                        .map(|src| src.queries)
                        .sum::<u64>(),
                    1
                );
            });
        }
    });
    for receiver in receivers {
        receiver.shared.transfers.reap(&receiver.shared).unwrap();
        assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
        receiver.shared.bodies.clear().unwrap();
        drop(receiver.shared);
        std::fs::remove_dir_all(receiver.directory).unwrap();
    }
    drop(source.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
}

struct StreamTailGate {
    socket: UnixStream,
    blocked: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
    fired: bool,
}
impl std::io::Read for StreamTailGate {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.socket, bytes)
    }
}
impl std::io::Write for StreamTailGate {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if !self.fired
            && bytes.len() > 38
            && bytes[..2] == [0x41, 1]
            && u32::from_le_bytes(bytes[34..38].try_into().unwrap()) == 2
        {
            self.fired = true;
            self.blocked
                .send(())
                .map_err(|_| std::io::ErrorKind::ConnectionReset)?;
            self.release
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| std::io::ErrorKind::TimedOut)?;
        }
        std::io::Write::write(&mut self.socket, bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}

// Mirror the native TLS channel's bounded polling slices on a local socket.
struct PollingReceiver(UnixStream);
impl std::io::Read for PollingReceiver {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(bytes).map_err(|error| match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                std::io::ErrorKind::Interrupted.into()
            }
            _ => error,
        })
    }
}
impl std::io::Write for PollingReceiver {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn qualified_alternate_completes_a_stalled_push_without_waiting_for_its_tail() {
    let source = fixture_with_profile(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[], true);
    let receiver =
        fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[3], true);
    let header = produced(&source, 37);
    let id = header.id().unwrap();
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    b.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    b.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let (blocked, reached) = std::sync::mpsc::sync_channel(1);
    let (release, resume) = std::sync::mpsc::sync_channel(1);
    let mut sender = Peer::new(
        p2p::Session::from_test_peer_channel(
            StreamTailGate {
                socket: a,
                blocked,
                release: resume,
                fired: false,
            },
            source.genesis.peer_binding(),
            source.shared.budget.clone(),
            source.remote,
            p2p::Role::Validator,
        ),
        &source.genesis,
        source.shared.headers.body_policy(),
    )
    .unwrap();
    let mut input = Peer::new(
        p2p::Session::from_test_peer_channel(
            PollingReceiver(b),
            receiver.genesis.peer_binding(),
            receiver.shared.budget.clone(),
            receiver.remote,
            p2p::Role::Miner,
        ),
        &receiver.genesis,
        receiver.shared.headers.body_policy(),
    )
    .unwrap();
    let source_shared = source.shared.clone();
    let upstream = thread::spawn(move || {
        assert!(sender.probe_propagation(2).unwrap());
        sender.finish_round(2).unwrap();
        assert!(offer(&mut sender, &source_shared, 3).is_err());
    });
    let receiver_shared = receiver.shared.clone();
    let (finished, wait_finished) = std::sync::mpsc::sync_channel(1);
    let primary = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut input, &receiver_shared, &mut incoming).unwrap();
        assert!(serve_turn(&mut input, &receiver_shared, &mut incoming).is_err());
        finished.send(()).unwrap();
    });
    reached.recv_timeout(Duration::from_secs(3)).unwrap();
    let alternate =
        p2p::test_support::expected(receiver.genesis.peer_binding(), [3; 32]).fingerprint();
    let _connection = receiver.shared.network.connected(alternate).unwrap();
    receiver
        .shared
        .network
        .admit_lane(alternate, Lane::Bodies)
        .unwrap();

    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut alternate_input = Peer::new(
        p2p::Session::from_test_peer_channel(
            a,
            receiver.genesis.peer_binding(),
            receiver.shared.budget.clone(),
            alternate,
            p2p::Role::Validator,
        ),
        &receiver.genesis,
        receiver.shared.headers.body_policy(),
    )
    .unwrap();
    let mut alternate_sender = peer(b, &source, p2p::Role::Validator);
    let source_shared = source.shared.clone();
    let alt = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut alternate_sender, &source_shared, &mut incoming).unwrap();
        serve_turn(&mut alternate_sender, &source_shared, &mut incoming).unwrap();
    });
    assert!(alternate_input.probe_propagation(2).unwrap());
    alternate_input.finish_round(2).unwrap();
    receiver
        .shared
        .headers
        .observe_body_lane_tip(
            alternate,
            alternate_input.propagation_session_id(),
            header.height,
            id,
            true,
            alternate_input.role(),
        )
        .unwrap();
    let wait = Instant::now() + Duration::from_secs(2);
    loop {
        if receiver.shared.transfers.diagnostic()["active"] == 1 {
            let job = receiver.shared.transfers.test_job(id);
            let mut transfer = job.transfer.lock().unwrap();
            if transfer.forwarding_piece(1).unwrap().is_some() {
                transfer.age_stream_progress_for_test();
                break;
            }
        }
        assert!(Instant::now() < wait);
        thread::sleep(Duration::from_millis(5));
    }
    assert!(pull_batch(&mut alternate_input, &receiver.shared, 3).unwrap());
    alternate_input.finish_round(3).unwrap();
    wait_finished.recv_timeout(Duration::from_secs(2)).unwrap();
    primary.join().unwrap();
    alt.join().unwrap();

    // The sender's artificial tail gate is still closed. Local decode can
    // proceed because the primary input released the transfer and ownership.
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    let _ = release.send(());
    upstream.join().unwrap();
    receiver.shared.bodies.clear().unwrap();
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

#[test]
fn service_forwards_verified_pieces_before_the_upstream_tail_arrives() {
    let source = fixture_with_profile(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[], true);
    let middle = fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[3], true);
    let destination = fixture_with_profile(
        p2p::Role::Validator,
        p2p::Role::Validator,
        2,
        None,
        &[],
        true,
    );
    let header = produced(&source, 32);
    let id = header.id().unwrap();
    let destination_id =
        p2p::test_support::expected(middle.genesis.peer_binding(), [3; 32]).fingerprint();
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let (blocked, reached) = std::sync::mpsc::sync_channel(1);
    let (release, resume) = std::sync::mpsc::sync_channel(1);
    let mut source_peer = Peer::new(
        p2p::Session::from_test_peer_channel(
            StreamTailGate {
                socket: a,
                blocked,
                release: resume,
                fired: false,
            },
            source.genesis.peer_binding(),
            source.shared.budget.clone(),
            source.remote,
            p2p::Role::Validator,
        ),
        &source.genesis,
        source.shared.headers.body_policy(),
    )
    .unwrap();
    let mut middle_input = peer(b, &middle, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let upstream = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
    });
    let middle_shared = middle.shared.clone();
    let middle_worker = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut middle_input, &middle_shared, &mut incoming).unwrap();
        serve_turn(&mut middle_input, &middle_shared, &mut incoming).unwrap();
    });
    reached.recv_timeout(Duration::from_secs(3)).unwrap();
    let wait = Instant::now() + Duration::from_secs(2);
    while middle.shared.transfers.diagnostic()["active"] != 1 {
        assert!(Instant::now() < wait);
        thread::sleep(Duration::from_millis(5));
    }
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut middle_output = Peer::new(
        p2p::Session::from_test_peer_channel(
            a,
            middle.genesis.peer_binding(),
            middle.shared.budget.clone(),
            destination_id,
            p2p::Role::Validator,
        ),
        &middle.genesis,
        middle.shared.headers.body_policy(),
    )
    .unwrap();
    let mut destination_peer = peer(b, &destination, p2p::Role::Validator);
    let middle_shared = middle.shared.clone();
    let forward = thread::spawn(move || {
        assert!(middle_output.probe_propagation(2).unwrap());
        middle_output.finish_round(2).unwrap();
        assert!(offer(&mut middle_output, &middle_shared, 3).unwrap());
        middle_output.finish_round(3).unwrap();
        assert!(!offer(&mut middle_output, &middle_shared, 4).unwrap());
    });
    let destination_shared = destination.shared.clone();
    let downstream = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut destination_peer, &destination_shared, &mut incoming).unwrap();
        serve_turn(&mut destination_peer, &destination_shared, &mut incoming).unwrap();
    });
    let wait = Instant::now() + Duration::from_secs(2);
    while destination.shared.transfers.diagnostic()["active"] != 1 {
        assert!(Instant::now() < wait);
        thread::sleep(Duration::from_millis(5));
    }
    {
        let middle_job = middle.shared.transfers.test_job(id);
        let destination_job = destination.shared.transfers.test_job(id);
        let middle_transfer = middle_job.transfer.lock().unwrap();
        let destination_transfer = destination_job.transfer.lock().unwrap();
        assert!(destination_transfer.verified_bytes() > 0);
        assert!(middle_transfer.verified_bytes() < middle_transfer.body_bytes());
        assert!(destination_transfer.verified_bytes() < destination_transfer.body_bytes());
        assert!(destination_transfer.stream_active());
        assert_eq!(
            destination_transfer.forwarding_piece(0).unwrap(),
            middle_transfer.forwarding_piece(0).unwrap()
        );
        assert!(destination_transfer.forwarding_piece(2).unwrap().is_none());
        assert_eq!(middle.shared.transfers.diagnostic()["decoded"], 0);
        assert_eq!(destination.shared.transfers.diagnostic()["decoded"], 0);
    }
    release.send(()).unwrap();
    upstream.join().unwrap();
    middle_worker.join().unwrap();
    forward.join().unwrap();
    downstream.join().unwrap();
    middle.shared.transfers.reap(&middle.shared).unwrap();
    destination
        .shared
        .transfers
        .reap(&destination.shared)
        .unwrap();
    assert_eq!(middle.shared.transfers.diagnostic()["decoded"], 1);
    assert_eq!(destination.shared.transfers.diagnostic()["decoded"], 1);
    middle.shared.bodies.clear().unwrap();
    destination.shared.bodies.clear().unwrap();
    drop(source.shared);
    drop(middle.shared);
    drop(destination.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(middle.directory).unwrap();
    std::fs::remove_dir_all(destination.directory).unwrap();
}

#[test]
fn slow_forwarding_stops_after_local_rejection_or_queue_discard() {
    for reject in [true, false] {
        check_discarded_forwarding(reject);
    }
}

fn check_discarded_forwarding(reject: bool) {
    let source = fixture_with_profile(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[], true);
    let middle = fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[3], true);
    let destination = fixture_with_profile(
        p2p::Role::Validator,
        p2p::Role::Validator,
        2,
        None,
        &[],
        true,
    );
    let header = produced(&source, 33);
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut middle_input = peer(b, &middle, p2p::Role::Miner);
    let before = middle.shared.budget.available().unwrap();
    let source_shared = source.shared.clone();
    let upstream = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut middle_input, &middle.shared, &mut incoming).unwrap();
    serve_turn(&mut middle_input, &middle.shared, &mut incoming).unwrap();
    upstream.join().unwrap();
    let encoded = {
        let job = middle.shared.transfers.test_job(header.id().unwrap());
        Arc::downgrade(&job.transfer)
    };
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let (blocked, reached) = std::sync::mpsc::sync_channel(1);
    let (release, resume) = std::sync::mpsc::sync_channel(1);
    let destination_id =
        p2p::test_support::expected(middle.genesis.peer_binding(), [3; 32]).fingerprint();
    let mut middle_output = Peer::new(
        p2p::Session::from_test_peer_channel(
            StreamTailGate {
                socket: a,
                blocked,
                release: resume,
                fired: false,
            },
            middle.genesis.peer_binding(),
            middle.shared.budget.clone(),
            destination_id,
            p2p::Role::Validator,
        ),
        &middle.genesis,
        middle.shared.headers.body_policy(),
    )
    .unwrap();
    let mut destination_peer = peer(b, &destination, p2p::Role::Validator);
    let middle_shared = middle.shared.clone();
    let forward = thread::spawn(move || {
        assert!(middle_output.probe_propagation(2).unwrap());
        middle_output.finish_round(2).unwrap();
        assert!(offer(&mut middle_output, &middle_shared, 3).is_err());
    });
    let destination_shared = destination.shared.clone();
    let downstream = thread::spawn(move || {
        let mut incoming = 1;
        serve_turn(&mut destination_peer, &destination_shared, &mut incoming).unwrap();
        assert!(serve_turn(&mut destination_peer, &destination_shared, &mut incoming).is_err());
    });
    reached.recv_timeout(Duration::from_secs(3)).unwrap();
    let blocked_at = Instant::now();
    middle.shared.transfers.reap(&middle.shared).unwrap();
    assert_eq!(middle.shared.transfers.diagnostic()["active"], 0);
    assert_eq!(middle.shared.transfers.diagnostic()["decoded"], 1);
    // The relay owns the same encoded allocation after the local Job is gone.
    assert_eq!(Arc::strong_count(&encoded.upgrade().unwrap()), 2);
    let original_head = middle.shared.owner.lock().unwrap().head().unwrap();
    if reject {
        // The decoded synthetic proof is invalid during full native admission.
        let worker = middle.shared.clone();
        let admission = thread::spawn(move || body_admission::run(worker));
        let limit = Instant::now() + Duration::from_secs(2);
        while middle.shared.bodies.diagnostic()["rejected"] != 1 {
            assert!(Instant::now() < limit);
            thread::sleep(Duration::from_millis(2));
        }
        // Keep the resident live: shutdown itself would mask stale forwarding.
        assert!(!forward.is_finished());
        release.send(()).unwrap();
        forward.join().unwrap();
        middle.shared.cancel.cancel();
        admission.join().unwrap().unwrap();
    } else {
        middle.shared.bodies.clear().unwrap();
        assert!(!forward.is_finished());
        release.send(()).unwrap();
        forward.join().unwrap();
    }
    assert_eq!(
        middle.shared.owner.lock().unwrap().head().unwrap().id,
        original_head.id
    );
    downstream.join().unwrap();
    assert!(blocked_at.elapsed() < Duration::from_secs(5));
    assert!(encoded.upgrade().is_none());
    assert_body_resources_released(&middle, before, 1);
    assert_eq!(destination.shared.transfers.diagnostic()["decoded"], 0);
    destination.shared.transfers.cancel();
    destination
        .shared
        .transfers
        .reap(&destination.shared)
        .unwrap();
    drop(middle_input);
    drop(source.shared);
    drop(middle.shared);
    drop(destination.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(middle.directory).unwrap();
    std::fs::remove_dir_all(destination.directory).unwrap();
}

#[test]
fn miner_offer_and_service_batch_use_the_real_adapter_and_keep_outer_request() {
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 4);
    // Independent fixture pins bind different synthetic identities. Supply
    // the exact configured identity and role through the test-only channel.
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let receiver_shared = receiver.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
        let mut incoming = 1;
        serve_turn(&mut source_peer, &source_shared, &mut incoming).unwrap();
        assert_eq!(incoming, 2);
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver_shared, &mut incoming).unwrap();
    assert_eq!(incoming, 2);
    serve_turn(&mut receiver_peer, &receiver_shared, &mut incoming).unwrap();
    assert_eq!(incoming, 3);
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 1);
    assert!(pull_batch(&mut receiver_peer, &receiver_shared, 2).unwrap());
    receiver_peer.finish_round(2).unwrap();
    worker.join().unwrap();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    assert_eq!(receiver.shared.headers.active_downloads(), 1);
    receiver.shared.bodies.clear().unwrap();
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_body_resources_released(&receiver, before, 1);
    assert_eq!(header.height, 1);
    drop(receiver_peer);
    drop(receiver_shared);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}
#[test]
fn cancelled_candidate_keeps_its_claim_until_the_inflight_adapter_worker_releases() {
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 5);
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    worker.join().unwrap();
    let batch = receiver
        .shared
        .transfers
        .batch(
            crate::eng2::resident::transfers::BodyLaneSource {
                peer: receiver.remote,
                session: receiver_peer.propagation_session_id(),
                ordinary_generation: None,
            },
            &receiver.shared.headers,
            &receiver.shared.network.body_sources().unwrap(),
            &Default::default(),
        )
        .unwrap()
        .unwrap();
    let inflight = batch.job;
    assert!(!batch.requests.is_empty());
    // A qualified replacement source also announces its exact canonical tip.
    receiver
        .shared
        .headers
        .offer(header.clone(), [7; 32])
        .unwrap();
    receiver
        .shared
        .headers
        .observe_body_tip([7; 32], 71, header.height, header.id().unwrap())
        .unwrap();
    receiver.shared.transfers.cancel();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 1);
    assert!(
        receiver
            .shared
            .headers
            .download_exact([7; 32], header.id().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(inflight.ownership.deadline().check().is_err());
    drop(inflight);
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
    assert_eq!(receiver.shared.transfers.diagnostic()["failed"], 1);
    // This failed Pieces attempt must select whole-body fallback. The test
    // helper download_exact intentionally requests Pieces and remains denied.
    assert!(
        receiver
            .shared
            .headers
            .download_exact([7; 32], header.id().unwrap())
            .unwrap()
            .is_none()
    );
    let replacement = receiver
        .shared
        .headers
        .download_preferred(
            [7; 32],
            p2p::BodyMode::Legacy,
            Some(header.id().unwrap()),
            &Default::default(),
        )
        .unwrap()
        .unwrap();
    drop(replacement);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_body_resources_released(&receiver, before, 1);
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

struct FaultStream {
    socket: UnixStream,
    armed: Arc<std::sync::atomic::AtomicBool>,
    mode: u8,
    header: Vec<u8>,
    fired: bool,
    minimum_index: u32,
}
impl std::io::Read for FaultStream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.socket, bytes)
    }
}
impl std::io::Write for FaultStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.armed.load(std::sync::atomic::Ordering::Acquire) && !self.fired {
            if bytes.starts_with(b"SWPF") {
                self.header = bytes.to_vec();
            }
            if bytes.len() > 38
                && bytes[..2] == [0x41, 1]
                && u32::from_le_bytes(bytes[34..38].try_into().unwrap()) >= self.minimum_index
            {
                self.fired = true;
                if self.mode == 1 {
                    return Err(std::io::ErrorKind::ConnectionReset.into());
                }
                let mut frame = bytes.to_vec();
                if self.mode == 0 {
                    frame[38] ^= 1;
                }
                self.socket.write_all(&frame)?;
                if self.mode == 2 {
                    self.socket.write_all(&self.header)?;
                    self.socket.write_all(bytes)?;
                }
                return Ok(bytes.len());
            }
        }
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}
#[test]
fn corrupt_disconnected_and_duplicate_sources_never_reach_the_admission_queue() {
    for mode in 0..3 {
        let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
        let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
        produced(&source, 6);
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let source_stream = FaultStream {
            socket: a,
            armed: armed.clone(),
            mode,
            header: Vec::new(),
            fired: false,
            minimum_index: 0,
        };
        let mut source_peer = Peer::new(
            p2p::Session::from_test_peer_channel(
                source_stream,
                source.genesis.peer_binding(),
                source.shared.budget.clone(),
                source.remote,
                p2p::Role::Validator,
            ),
            &source.genesis,
            source.shared.headers.body_policy(),
        )
        .unwrap();
        let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
        let source_shared = source.shared.clone();
        let before = receiver.shared.budget.available().unwrap();
        let worker = thread::spawn(move || {
            assert!(source_peer.probe_propagation(2).unwrap());
            source_peer.finish_round(2).unwrap();
            assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
            source_peer.finish_round(3).unwrap();
            armed.store(true, std::sync::atomic::Ordering::Release);
            let mut incoming = 1;
            let _ = serve_turn(&mut source_peer, &source_shared, &mut incoming);
        });
        let mut incoming = 1;
        serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
        serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
        assert!(pull_batch(&mut receiver_peer, &receiver.shared, 2).is_err());
        drop(receiver_peer);
        worker.join().unwrap();
        receiver.shared.transfers.cancel();
        receiver.shared.transfers.reap(&receiver.shared).unwrap();
        assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 0);
        assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
        assert_eq!(receiver.shared.headers.active_downloads(), 0);
        assert_body_resources_released(&receiver, before, 1);
        drop(source.shared);
        drop(receiver.shared);
        std::fs::remove_dir_all(source.directory).unwrap();
        std::fs::remove_dir_all(receiver.directory).unwrap();
    }
}
#[test]
fn corrupted_disconnected_and_duplicate_stream_tails_are_never_decoded() {
    for mode in 0..3 {
        let source =
            fixture_with_profile(p2p::Role::Miner, p2p::Role::Validator, 2, None, &[], true);
        let receiver =
            fixture_with_profile(p2p::Role::Validator, p2p::Role::Miner, 1, None, &[], true);
        let header = produced(&source, 33);
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        a.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let source_stream = FaultStream {
            socket: a,
            armed: armed.clone(),
            mode,
            header: Vec::new(),
            fired: false,
            minimum_index: 1,
        };
        let mut source_peer = Peer::new(
            p2p::Session::from_test_peer_channel(
                source_stream,
                source.genesis.peer_binding(),
                source.shared.budget.clone(),
                source.remote,
                p2p::Role::Validator,
            ),
            &source.genesis,
            source.shared.headers.body_policy(),
        )
        .unwrap();
        let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
        let source_shared = source.shared.clone();
        let before = receiver.shared.budget.available().unwrap();
        let worker = thread::spawn(move || {
            assert!(source_peer.probe_propagation(2).unwrap());
            source_peer.finish_round(2).unwrap();
            armed.store(true, std::sync::atomic::Ordering::Release);
            if offer(&mut source_peer, &source_shared, 3).is_ok() {
                let _ = source_peer.finish_round(3);
            }
        });
        let mut incoming = 1;
        serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
        assert!(serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).is_err());
        drop(receiver_peer);
        worker.join().unwrap();
        {
            let job = receiver.shared.transfers.test_job(header.id().unwrap());
            let transfer = job.transfer.lock().unwrap();
            assert!(!transfer.stream_active());
            assert!(transfer.verified_bytes() < transfer.body_bytes());
            assert!(transfer.forwarding_piece(0).unwrap().is_some());
            assert!(transfer.forwarding_piece(2).unwrap().is_none());
            if mode == 0 {
                assert!(transfer.forwarding_piece(1).unwrap().is_none());
            }
            let source = transfer
                .sources()
                .into_iter()
                .find(|source| source.queries > 0)
                .unwrap();
            assert_eq!(source.queries, 1);
            assert_eq!(source.failures, 1);
            assert!(source.received > 0);
        }
        receiver.shared.transfers.cancel();
        receiver.shared.transfers.reap(&receiver.shared).unwrap();
        assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 0);
        assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
        assert_body_resources_released(&receiver, before, 1);
        drop(source.shared);
        drop(receiver.shared);
        std::fs::remove_dir_all(source.directory).unwrap();
        std::fs::remove_dir_all(receiver.directory).unwrap();
    }
}

#[test]
fn fixed_service_refuses_an_offer_from_a_role_outside_its_pinned_miner_policy() {
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    produced(&source, 7);
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Wallet);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    worker.join().unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_eq!(receiver.shared.budget.available().unwrap(), before);
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

struct SlowStream {
    socket: UnixStream,
    blocked: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
    armed: Arc<std::sync::atomic::AtomicBool>,
    fired: bool,
}
impl std::io::Read for SlowStream {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.socket, bytes)
    }
}
impl std::io::Write for SlowStream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.armed.load(std::sync::atomic::Ordering::Acquire)
            && !self.fired
            && bytes.len() > 38
            && bytes[..2] == [0x41, 1]
        {
            self.fired = true;
            self.blocked
                .send(())
                .map_err(|_| std::io::ErrorKind::ConnectionReset)?;
            self.release
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| std::io::ErrorKind::TimedOut)?;
        }
        std::io::Write::write(&mut self.socket, bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}
#[test]
fn parallel_piece_downloads_keep_sources_independent_until_each_body_is_verified() {
    let first = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let second = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    produced(&first, 8);
    produced(&second, 9);
    let (first_socket, first_receive) = UnixStream::pair().unwrap();
    first_socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    first_socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (blocked_tx, blocked_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slow = SlowStream {
        socket: first_socket,
        blocked: blocked_tx,
        release: release_rx,
        armed: armed.clone(),
        fired: false,
    };
    let mut first_peer = Peer::new(
        p2p::Session::from_test_peer_channel(
            slow,
            first.genesis.peer_binding(),
            first.shared.budget.clone(),
            first.remote,
            p2p::Role::Validator,
        ),
        &first.genesis,
        first.shared.headers.body_policy(),
    )
    .unwrap();
    let mut first_receiver = peer(first_receive, &receiver, p2p::Role::Miner);
    let (second_socket, second_receive) = UnixStream::pair().unwrap();
    let mut second_peer = peer(second_socket, &second, p2p::Role::Validator);
    let mut second_receiver = peer(second_receive, &receiver, p2p::Role::Miner);
    let before = receiver.shared.budget.available().unwrap();
    let first_shared = first.shared.clone();
    let first_worker = thread::spawn(move || {
        assert!(first_peer.probe_propagation(2).unwrap());
        first_peer.finish_round(2).unwrap();
        assert!(offer(&mut first_peer, &first_shared, 3).unwrap());
        first_peer.finish_round(3).unwrap();
        armed.store(true, std::sync::atomic::Ordering::Release);
        let mut incoming = 1;
        serve_turn(&mut first_peer, &first_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut first_receiver, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut first_receiver, &receiver.shared, &mut incoming).unwrap();
    let receiving = receiver.shared.clone();
    let first_pull = thread::spawn(move || {
        assert!(pull_batch(&mut first_receiver, &receiving, 2).unwrap());
        first_receiver.finish_round(2).unwrap();
    });
    blocked_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let second_shared = second.shared.clone();
    let second_worker = thread::spawn(move || {
        assert!(second_peer.probe_propagation(2).unwrap());
        second_peer.finish_round(2).unwrap();
        assert!(offer(&mut second_peer, &second_shared, 3).unwrap());
        second_peer.finish_round(3).unwrap();
        let mut incoming = 1;
        serve_turn(&mut second_peer, &second_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut second_receiver, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut second_receiver, &receiver.shared, &mut incoming).unwrap();
    assert!(pull_batch(&mut second_receiver, &receiver.shared, 2).unwrap());
    second_receiver.finish_round(2).unwrap();
    second_worker.join().unwrap();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 1);
    release_tx.send(()).unwrap();
    first_pull.join().unwrap();
    first_worker.join().unwrap();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 2);
    assert_eq!(receiver.shared.transfers.diagnostic()["active"], 0);
    receiver.shared.bodies.clear().unwrap();
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_body_resources_released(&receiver, before, 2);
    drop(second_receiver);
    drop(first.shared);
    drop(second.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(first.directory).unwrap();
    std::fs::remove_dir_all(second.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

struct TailGate {
    socket: UnixStream,
    armed: Arc<std::sync::atomic::AtomicBool>,
    from_piece: usize,
    blocked: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
    fired: bool,
}
impl std::io::Read for TailGate {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.socket, bytes)
    }
}
impl std::io::Write for TailGate {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.armed.load(std::sync::atomic::Ordering::Acquire)
            && !self.fired
            && bytes.len() > 38
            && bytes[..2] == [0x41, 1]
            && u32::from_le_bytes(bytes[34..38].try_into().unwrap()) as usize >= self.from_piece
        {
            self.fired = true;
            self.blocked
                .send(())
                .map_err(|_| std::io::ErrorKind::ConnectionReset)?;
            self.release
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| std::io::ErrorKind::TimedOut)?;
        }
        std::io::Write::write(&mut self.socket, bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.socket)
    }
}
fn native_body(fixture: &Fixture) -> (Header, crate::wire::Transaction, usize) {
    let path = std::env::var_os("SIWORLD_NATIVE_PIPELINE_TEST_ENVELOPE")
        .expect("public native envelope required");
    let encoded = std::fs::read(path).unwrap();
    assert!(encoded.len() <= crate::wire::MAX_ENVELOPE_BYTES);
    let valid =
        crate::wire::Transaction::decode_envelope(&encoded, &fixture.genesis.config().network)
            .unwrap();
    let mut body = crate::eng2::body::tests::body();
    body.network = fixture.genesis.config().network;
    body.height = 1;
    body.profile = fixture.shared.headers.body_policy().profile;
    body.governance.clear();
    body.fund_claims.clear();
    body.issuances.clear();
    body.fee_output = crate::eng2::execution::legacy_fee_output();
    body.settlement_proof = vec![13; 128 * 1024];
    let snapshot = fixture
        .shared
        .owner
        .lock()
        .unwrap()
        .engine()
        .state()
        .chain()
        .tip_snapshot()
        .selector;
    for transaction in &mut body.transactions {
        transaction.record.snapshot = snapshot;
    }
    body.transactions[0] = valid.clone();
    body.transactions
        .sort_by_key(|tx| tx.record.statement_id(&body.network));
    let policy = fixture.shared.headers.body_policy();
    let length = body.encoded_len(policy).unwrap();
    let settlement_piece = (length - body.settlement_proof.len() + 8)
        .div_ceil(crate::eng2::propagation::authentication::PIECE_BYTES);
    let config = fixture.genesis.config();
    let header = Header {
        network: body.network,
        height: 1,
        parent: fixture.genesis.id(),
        timestamp: config.genesis_timestamp + config.target_interval,
        target: config.genesis_target,
        execution_commitment: [13; 32],
        body_commitment: body.commitment(policy).unwrap(),
        nonce: 0,
    };
    fixture
        .shared
        .headers
        .produced(header.clone(), Arc::new(body))
        .unwrap();
    (header, valid, settlement_piece)
}
#[test]
#[ignore = "owner-operated joint native verification with an explicit public envelope"]
fn joint_native_receipt_precedes_body_completion_and_owner_failure_invalidates_it() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let (header, valid, from_piece) = native_body(&source);
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    a.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let (blocked_tx, blocked_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stream = TailGate {
        socket: a,
        armed: armed.clone(),
        from_piece,
        blocked: blocked_tx,
        release: release_rx,
        fired: false,
    };
    let mut source_peer = Peer::new(
        p2p::Session::from_test_peer_channel(
            stream,
            source.genesis.peer_binding(),
            source.shared.budget.clone(),
            source.remote,
            p2p::Role::Validator,
        ),
        &source.genesis,
        source.shared.headers.body_policy(),
    )
    .unwrap();
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let source_worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
        armed.store(true, std::sync::atomic::Ordering::Release);
        let mut incoming = 1;
        serve_turn(&mut source_peer, &source_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    let job = receiver.shared.transfers.test_job(header.id().unwrap());
    let pipeline = job.validation.as_ref().unwrap().clone();
    drop(job);
    let receiving = receiver.shared.clone();
    let receiving_worker = thread::spawn(move || {
        assert!(pull_batch(&mut receiver_peer, &receiving, 2).unwrap());
        receiver_peer.finish_round(2).unwrap();
    });
    blocked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while pipeline.test_counts().2 == 0 {
        assert!(
            Instant::now() < until,
            "real native receipt did not complete before the body tail"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let job = receiver.shared.transfers.test_job(header.id().unwrap());
    {
        let transfer = job.transfer.lock().unwrap();
        assert!(transfer.verified_bytes() < transfer.body_bytes());
    }
    drop(job);
    assert!(pipeline.test_counts().0 <= 4);
    release_tx.send(()).unwrap();
    receiving_worker.join().unwrap();
    source_worker.join().unwrap();
    let started = Instant::now();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    let ready = body_admission::test_take(&receiver.shared.bodies);
    let receipts = ready.received.receipts.as_ref().unwrap();
    {
        let owner = receiver.shared.owner.lock().unwrap();
        let engine = owner.engine();
        assert!(receipts.matches_engine(engine, &header));
        let snapshot = engine
            .state()
            .chain()
            .snapshot(valid.record.snapshot)
            .unwrap();
        let proof = crate::state::TransactionProof {
            public: native::codec::PublicTransaction::decode(&valid.record.body).unwrap(),
            context: native::codec::ProofContext::for_snapshot(
                engine.state().network(),
                snapshot.selector.height,
                snapshot.selector.block_id,
            ),
            fee: native::codec::decode_digest(&valid.record.fee_commit).unwrap(),
            root: native::codec::decode_digest(&snapshot.recent_root).unwrap(),
            proof: &valid.proof,
        };
        let ordinal = ready
            .received
            .body
            .transactions
            .iter()
            .position(|tx| tx == &valid)
            .unwrap();
        assert!(receipts.matches(ordinal, &proof));
    }
    // The authentic transaction receipt grants no final state or settlement acceptance.
    let original_head = receiver.shared.owner.lock().unwrap().head().unwrap();
    let error = body_admission::test_admit(&receiver.shared, &ready).unwrap_err();
    assert!(!error.is_empty());
    {
        let owner = receiver.shared.owner.lock().unwrap();
        assert_eq!(owner.head().unwrap().id, original_head.id);
        assert!(!receipts.matches_engine(owner.engine(), &header));
        assert!(owner.capture_verification(&receiver.shared.budget).is_ok());
        assert!(!receipts.matches_engine(owner.engine(), &header));
    }
    assert!(body_admission::test_admit(&receiver.shared, &ready).is_err());
    drop(ready);
    drop(pipeline);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_body_resources_released(&receiver, before, 1);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}
#[test]
#[ignore = "owner-operated joint native executor saturation check"]
fn joint_native_busy_executor_does_not_block_reap_or_body_admission_queue() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 14);
    let held = crate::verification_executor::acquire_all_for_test();
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
        let mut incoming = 1;
        serve_turn(&mut source_peer, &source_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    let job = receiver.shared.transfers.test_job(header.id().unwrap());
    let pipeline = job.validation.as_ref().unwrap().clone();
    drop(job);
    assert!(pull_batch(&mut receiver_peer, &receiver.shared, 2).unwrap());
    receiver_peer.finish_round(2).unwrap();
    worker.join().unwrap();
    let started = Instant::now();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(pipeline.test_counts().0, 0);
    assert_eq!(pipeline.test_counts().2, 0);
    let ready = body_admission::test_take(&receiver.shared.bodies);
    assert!(ready.received.receipts.is_some());
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    drop(held);
    assert!(body_admission::test_admit(&receiver.shared, &ready).is_err());
    assert_eq!(
        receiver.shared.owner.lock().unwrap().head().unwrap().height,
        0
    );
    drop(ready);
    drop(pipeline);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_body_resources_released(&receiver, before, 1);
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

#[test]
#[ignore = "owner-operated joint native executor saturation check"]
fn queued_body_cannot_publish_after_its_original_scope_closes_while_waiting_for_owner() {
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 14);
    let held = crate::verification_executor::acquire_all_for_test();
    let (a, b) = UnixStream::pair().unwrap();
    let mut source_peer = peer(a, &source, p2p::Role::Validator);
    let mut receiver_peer = peer(b, &receiver, p2p::Role::Miner);
    let source_shared = source.shared.clone();
    let before = receiver.shared.budget.available().unwrap();
    let worker = thread::spawn(move || {
        assert!(source_peer.probe_propagation(2).unwrap());
        source_peer.finish_round(2).unwrap();
        assert!(offer(&mut source_peer, &source_shared, 3).unwrap());
        source_peer.finish_round(3).unwrap();
        let mut incoming = 1;
        serve_turn(&mut source_peer, &source_shared, &mut incoming).unwrap();
    });
    let mut incoming = 1;
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    serve_turn(&mut receiver_peer, &receiver.shared, &mut incoming).unwrap();
    let job = receiver.shared.transfers.test_job(header.id().unwrap());
    let pipeline = job.validation.as_ref().unwrap().clone();
    drop(job);
    assert!(pull_batch(&mut receiver_peer, &receiver.shared, 2).unwrap());
    receiver_peer.finish_round(2).unwrap();
    worker.join().unwrap();
    let started = Instant::now();
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(pipeline.test_counts().0, 0);
    assert_eq!(pipeline.test_counts().2, 0);
    let ready = body_admission::test_take(&receiver.shared.bodies);
    assert!(ready.received.receipts.is_some());
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    drop(held);
    let scope = receiver.shared.owner.lock().unwrap().body_scope().unwrap();
    let owner_guard = receiver.shared.owner.lock().unwrap();
    std::thread::scope(|threads| {
        let (started, waiting) = std::sync::mpsc::sync_channel(1);
        let shared = &receiver.shared;
        let ready = &ready;
        let task = threads.spawn(move || {
            started.send(()).unwrap();
            body_admission::test_admit(shared, ready)
        });
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        scope.close();
        drop(owner_guard);
        assert!(!task.join().unwrap().unwrap());
    });
    assert_eq!(
        receiver.shared.owner.lock().unwrap().head().unwrap().height,
        0
    );
    drop(ready);
    drop(pipeline);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    let (accounts, metadata) = receiver.shared.budget.retained_body_accounting();
    assert_eq!(accounts, 1);
    assert!(metadata > 0);
    assert_eq!(
        receiver.shared.budget.available().unwrap() + metadata,
        before
    );
    drop(receiver_peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

#[test]
fn header_only_unused_source_spends_no_query_and_qualified_sources_keep_retry_order() {
    let source = fixture(p2p::Role::Miner, p2p::Role::Validator, 2);
    let receiver = fixture(p2p::Role::Validator, p2p::Role::Miner, 1);
    let header = produced(&source, 7);
    let old = [5; 32];
    let unused = [6; 32];
    let connected = std::collections::BTreeSet::from([old, unused]);
    receiver.shared.headers.offer(header.clone(), old).unwrap();
    receiver
        .shared
        .headers
        .observe_body_tip(old, 51, header.height, header.id().unwrap())
        .unwrap();
    let mut original_deadline = None;
    let mut expected_wire = 0;
    for (index, fingerprint) in [old, old, unused].into_iter().enumerate() {
        if index == 1 {
            receiver
                .shared
                .headers
                .offer(header.clone(), unused)
                .unwrap();
            assert!(
                receiver
                    .shared
                    .headers
                    .download_preferred(unused, p2p::BodyMode::Legacy, None, &connected)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                receiver.shared.budget.body_registry_diagnostic()["window_queries"],
                1
            );
        }
        if index == 2 {
            receiver
                .shared
                .headers
                .observe_body_tip(unused, 61, header.height, header.id().unwrap())
                .unwrap();
            assert!(
                receiver
                    .shared
                    .headers
                    .download_preferred(old, p2p::BodyMode::Legacy, None, &connected)
                    .unwrap()
                    .is_none()
            );
        }
        let mut download = receiver
            .shared
            .headers
            .download_preferred(fingerprint, p2p::BodyMode::Legacy, None, &connected)
            .unwrap()
            .unwrap();
        let ownership = download.take_ownership().unwrap();
        let end = ownership.deadline().expires_at();
        if let Some(original) = original_deadline {
            assert_eq!(end, original);
        } else {
            original_deadline = Some(end);
        }
        assert_eq!(ownership.source_ordinal(), Some(index + 1));
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut remote = Peer::new(
            p2p::Session::from_test_peer_channel(
                a,
                source.genesis.peer_binding(),
                source.shared.budget.clone(),
                fingerprint,
                p2p::Role::Validator,
            ),
            &source.genesis,
            source.shared.headers.body_policy(),
        )
        .unwrap();
        let mut local = Peer::new(
            p2p::Session::from_test_peer_channel(
                b,
                receiver.genesis.peer_binding(),
                receiver.shared.budget.clone(),
                fingerprint,
                p2p::Role::Miner,
            ),
            &receiver.genesis,
            receiver.shared.headers.body_policy(),
        )
        .unwrap();
        let h = header.clone();
        let body = source
            .shared
            .headers
            .local_body(h.height, h.id().unwrap())
            .unwrap()
            .unwrap();
        let worker = thread::spawn(move || {
            let (request, kind) = remote.receive_request().unwrap();
            assert!(matches!(kind, crate::eng2::transport::Request::Body { .. }));
            if index < 2 {
                remote.send_unavailable(request, h.height).unwrap();
            } else {
                remote.send_body(request, &h, body.body()).unwrap();
            }
        });
        let result = local
            .fetch_body_owned(11, &header, ownership, None)
            .unwrap();
        if index < 2 {
            assert!(result.is_none());
        } else {
            assert!(result.is_some());
        }
        let io = local.application_totals();
        expected_wire += io.sent + io.received;
        drop(result);
        drop(local);
        drop(download);
        worker.join().unwrap();
    }
    assert_eq!(receiver.shared.budget.body_wire_usage().0, expected_wire);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    assert_eq!(
        receiver
            .shared
            .owner
            .lock()
            .unwrap()
            .engine()
            .state()
            .height(),
        0
    );
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
}

#[test]
fn native_tls_pull_one_waits_for_exact_tip_then_uses_real_metadata_and_batch() {
    use crate::identity::{NativeIdentity, PeerPin};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    let state = crate::eng2::snapshot::tests::bootstrap();
    let genesis = Genesis::seal(
        state.chain.config,
        state.governance,
        crate::eng2::genesis::FeeMode::LegacyMiner,
    )
    .unwrap();
    let binding = genesis.peer_binding();
    let mut entropy = [0; 16];
    getrandom::fill(&mut entropy).unwrap();
    let root =
        std::env::temp_dir().join(format!("body-source-tls-{}", crate::local::hex(&entropy)));
    std::fs::create_dir(&root).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let identity = |name: &str| {
        let path = root.join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Arc::new(NativeIdentity::initialize(&path.canonicalize().unwrap(), binding).unwrap())
    };
    let source_id = identity("source");
    let receiver_id = identity("receiver");
    let expected = |identity: &NativeIdentity| {
        let descriptor = identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&descriptor, &binding).unwrap();
        p2p::ExpectedPeer::from_pinned_descriptor(binding, descriptor, pin).unwrap()
    };
    let source_expected = expected(&source_id);
    let receiver_expected = expected(&receiver_id);
    let source = fixture_with_expected(
        p2p::Role::Miner,
        p2p::Role::Validator,
        2,
        Some(receiver_expected.clone()),
    );
    let receiver = fixture_with_expected(
        p2p::Role::Validator,
        p2p::Role::Miner,
        1,
        Some(source_expected.clone()),
    );
    let header = produced(&source, 17);
    receiver
        .shared
        .headers
        .offer(header.clone(), receiver.remote)
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    drop(listener);
    let cancellation = p2p::Cancellation::default();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let guard_cancel = cancellation.clone();
    let guard_done = done.clone();
    let watchdog = thread::spawn(move || {
        for _ in 0..160 {
            if guard_done.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        guard_cancel.cancel();
    });
    let source_shared = source.shared.clone();
    let source_genesis = Genesis::decode(&genesis.encode().unwrap()).unwrap();
    let source_header = header.clone();
    let source_cancel = cancellation.clone();
    let worker = thread::spawn(move || {
        let context = p2p::AdmissionContext::new(
            receiver_expected,
            p2p::ConnectionRole::Responder,
            source_cancel,
        );
        let mut provider =
            p2p::NativeTlsAuthenticator::new(source_id, source_shared.budget.clone());
        let session = p2p::establish_socket(
            server,
            &mut provider,
            &context,
            p2p::Role::Miner,
            source_shared.budget.clone(),
        )
        .unwrap();
        let mut peer = Peer::new(
            session,
            &source_genesis,
            source_shared.headers.body_policy(),
        )
        .unwrap();
        register_fixed_test_lane(&peer, &source_shared);
        let mut incoming = 1;
        let mut tips = 0;
        for _ in 0..7 {
            let before = peer.application_totals();
            super::super::receive_turn(&mut peer, &mut incoming, 300, |peer, request, message| {
                match message {
                    crate::eng2::transport::Request::Header {
                        height: crate::eng2::transport::propagation::CAPABILITY_HEIGHT,
                    } => peer.send_propagation_capabilities(request).unwrap(),
                    crate::eng2::transport::Request::GetTip => {
                        tips += 1;
                        let tip = if tips <= 2 {
                            (0, source_genesis.id())
                        } else {
                            (source_header.height, source_header.id().unwrap())
                        };
                        peer.advertise_tip(request, tip.0, tip.1).unwrap();
                    }
                    crate::eng2::transport::Request::Propagation(message) => {
                        let received = peer.application_totals().received - before.received;
                        let source = super::super::body_lane_source(peer, &source_shared).unwrap();
                        serve(peer, &source_shared, request, message, received, source).unwrap();
                    }
                    _ => panic!("unexpected body worker request"),
                }
                Ok(())
            })
            .unwrap();
        }
    });
    let context = p2p::AdmissionContext::new(
        source_expected,
        p2p::ConnectionRole::Initiator,
        cancellation.clone(),
    );
    let mut provider =
        p2p::NativeTlsAuthenticator::new(receiver_id, receiver.shared.budget.clone());
    let session = p2p::establish_socket(
        client,
        &mut provider,
        &context,
        p2p::Role::Validator,
        receiver.shared.budget.clone(),
    )
    .unwrap();
    let mut peer = Peer::new(session, &genesis, receiver.shared.headers.body_policy()).unwrap();
    let mut outgoing = 1;
    let mut source_announced = false;
    assert!(
        super::super::pull_one(
            &mut peer,
            &receiver.shared,
            &mut outgoing,
            &mut source_announced
        )
        .is_err()
    );
    assert_eq!(outgoing, 1);
    assert_eq!(receiver.shared.headers.active_downloads(), 0);
    register_fixed_test_lane(&peer, &receiver.shared);
    for turn in 0..7 {
        super::super::pull_one(
            &mut peer,
            &receiver.shared,
            &mut outgoing,
            &mut source_announced,
        )
        .unwrap();
        peer.finish_round(outgoing).unwrap();
        if turn <= 3 {
            assert_eq!(receiver.shared.headers.active_downloads(), 0);
            assert_eq!(receiver.shared.budget.retained_body_accounting().0, 0);
        }
    }
    worker.join().unwrap();
    done.store(true, std::sync::atomic::Ordering::Release);
    watchdog.join().unwrap();
    assert!(!cancellation.is_cancelled());
    receiver.shared.transfers.reap(&receiver.shared).unwrap();
    assert_eq!(receiver.shared.transfers.diagnostic()["decoded"], 1);
    let ready = body_admission::test_take(&receiver.shared.bodies);
    assert_eq!(ready.download.header.id().unwrap(), header.id().unwrap());
    assert_eq!(
        receiver.shared.budget.body_registry_diagnostic()["window_queries"],
        2
    );
    receiver
        .shared
        .network
        .register_lane_features(receiver.remote, 2, 0, true)
        .unwrap();
    let previous_sequence = outgoing;
    assert!(
        super::super::pull_one(
            &mut peer,
            &receiver.shared,
            &mut outgoing,
            &mut source_announced
        )
        .is_err()
    );
    assert_eq!(outgoing, previous_sequence);
    assert_eq!(
        receiver.shared.budget.body_registry_diagnostic()["window_queries"],
        2
    );
    assert_eq!(receiver.shared.headers.tip().unwrap(), (0, genesis.id()));
    assert_eq!(
        receiver.shared.owner.lock().unwrap().head().unwrap().height,
        0
    );
    drop(ready);
    drop(peer);
    drop(source.shared);
    drop(receiver.shared);
    std::fs::remove_dir_all(source.directory).unwrap();
    std::fs::remove_dir_all(receiver.directory).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
