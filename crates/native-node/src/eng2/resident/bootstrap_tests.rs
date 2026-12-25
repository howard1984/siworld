use super::*;
use crate::{
    eng2::{
        bootstrap::{Chunk, Object, Provider},
        checkpoint_exchange,
        connector::{MeshRoute, RouteAdmission},
        header::Header,
        network::{Owner, Sequence},
        resident::{mesh_policy_exchange, peers::renewal},
        transaction_exchange,
        transport::ChunkRequest,
    },
    identity::PeerPin,
};
use std::{
    net::{Ipv4Addr, TcpListener},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

struct Fixture {
    registry: crate::eng2::bootstrap::leases::Registry,
    clock: Instant,
}
impl Fixture {
    fn new(provider: Arc<Provider>) -> Self {
        let clock = Instant::now();
        let mut registry = crate::eng2::bootstrap::leases::Registry::default();
        assert!(registry.publish(provider, clock));
        Self { registry, clock }
    }
}
impl Owner for Fixture {
    fn head(&self) -> Result<(u64, Hash), String> {
        Ok(self.registry.current().map_or((0, [0; 32]), |provider| {
            (provider.manifest().tip_height, provider.manifest().tip_id)
        }))
    }
    fn header(&self, _: u64) -> Result<Option<Header>, String> {
        Ok(None)
    }
    fn block_size(&self, _: u64) -> Result<Option<usize>, String> {
        Ok(None)
    }
    fn block(&self, _: u64) -> Result<(Header, super::super::super::body::Body), String> {
        Err("synthetic transport fixture has no native bodies".into())
    }
    fn accept(&mut self, _: &Header, _: &super::super::super::body::Body) -> Result<(), String> {
        Err("synthetic transport fixture cannot accept blocks".into())
    }
    fn bootstrap_manifest(
        &mut self,
        peer: Hash,
        requested: Option<Hash>,
    ) -> Result<Option<Vec<u8>>, String> {
        self.registry.reconcile(self.clock, |_| true);
        Ok(self
            .registry
            .manifest(peer, requested, self.clock)
            .map(|provider| provider.encoded().to_vec()))
    }
    fn bootstrap_chunk(
        &mut self,
        peer: Hash,
        query: ChunkRequest,
    ) -> Result<Option<Chunk>, String> {
        self.registry.reconcile(self.clock, |_| true);
        let Some(provider) = self.registry.chunk_provider(peer, query.bundle, self.clock) else {
            return Ok(None);
        };
        if query.object != Object::Snapshot || query.offset >= 7 {
            return Ok(None);
        }
        let start = query.offset as usize;
        let end = (start + query.maximum as usize).min(7);
        let bytes = b"fixture"[start..end].to_vec();
        if !self
            .registry
            .charge_chunk(peer, query.bundle, bytes.len(), self.clock)
        {
            return Ok(None);
        }
        Ok(Some(Chunk {
            descriptor: provider.manifest().snapshot,
            bytes,
        }))
    }
}
impl transaction_exchange::Owner for Fixture {
    fn transaction_ids(&self) -> Vec<Hash> {
        Vec::new()
    }
    fn has_transaction(&self, _: &Hash) -> bool {
        true
    }
    fn transaction_packet(&self, _: &Hash) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    fn submit_transaction(
        &mut self,
        _: Hash,
        _: Hash,
        _: &[u8],
        _: &p2p::Deadline,
    ) -> Result<Hash, String> {
        Err("synthetic transport fixture has no pending state".into())
    }
}
fn directory() -> PathBuf {
    let mut entropy = [0; 16];
    getrandom::fill(&mut entropy).unwrap();
    let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "signed-bootstrap-reconnect-{}",
        crate::local::hex(&entropy)
    ));
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(&directory).unwrap();
    directory
}

#[test]
fn hybrid_rollover_reauthenticates_exact_lease_resumes_and_rejects_expired_or_foreign_bundle() {
    rollover(false, false);
}

#[test]
fn mesh_bootstrap_stays_aligned_across_policy_rounds_and_reauthenticates() {
    rollover(true, false);
}

#[test]
fn pinned_mesh_only_reauthenticates_signed_bootstrap_on_the_same_route() {
    rollover(true, true);
}

fn rollover(mesh: bool, pinned_only: bool) {
    let root = directory();
    let (genesis, limits, _) = crate::eng2::bootstrap::tests::framing_fixture();
    let genesis = Arc::new(genesis);
    let client_directory = root.join("client");
    let server_directory = root.join("server");
    let fresh_directory = root.join("fresh");
    for directory in [&client_directory, &server_directory, &fresh_directory] {
        std::fs::create_dir(directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let client_identity =
        Arc::new(NativeIdentity::initialize(&client_directory, genesis.peer_binding()).unwrap());
    let server_identity =
        Arc::new(NativeIdentity::initialize(&server_directory, genesis.peer_binding()).unwrap());
    let fresh_identity =
        Arc::new(NativeIdentity::initialize(&fresh_directory, genesis.peer_binding()).unwrap());
    let descriptor = server_identity.descriptor().unwrap();
    let pin = PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding()).unwrap();
    let expected =
        p2p::ExpectedPeer::from_pinned_descriptor(genesis.peer_binding(), descriptor, pin).unwrap();
    let budget = p2p::Budget::default();
    let body = super::super::super::body::Policy {
        profile: crate::proofs::protocol_profile_fingerprint(),
        max_body_bytes: 1024,
        slot_rule: crate::wire::SlotRule::Legacy,
        max_settlement_proof_bytes: 1024,
    };
    let server_connector = Connector::new(
        genesis.clone(),
        server_identity,
        Vec::new(),
        budget.clone(),
        body,
    )
    .unwrap();
    let client_connector = Connector::new(
        genesis.clone(),
        client_identity,
        vec![expected.clone()],
        budget.clone(),
        body,
    )
    .unwrap();
    let fresh_connector = Connector::new(
        genesis.clone(),
        fresh_identity,
        vec![expected.clone()],
        budget.clone(),
        body,
    )
    .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let destination = config::Destination {
        endpoint: listener.local_addr().unwrap(),
        dial: true,
        mesh_seed: mesh,
        checkpoint_reference: true,
        expected,
    };
    let routes = pinned_only.then(|| {
        [(destination.expected.fingerprint(), destination.endpoint)]
            .into_iter()
            .collect()
    });
    let client_connector = client_connector.with_pinned_routes(routes.clone());
    let fresh_connector = fresh_connector.with_pinned_routes(routes);
    let server_genesis = genesis.clone();
    let stopped = Arc::new(AtomicBool::new(false));
    let stop_server = stopped.clone();
    let server = std::thread::spawn(move || {
        let owner = Arc::new(Mutex::new(Fixture::new(Arc::new(
            crate::eng2::bootstrap::tests::transport_fixture(),
        ))));
        let mut observed = Vec::new();
        for connection in 0..8 {
            if connection == 2 {
                let mut owner = owner.lock().unwrap();
                let now = owner.clock;
                let replacement = Arc::new(crate::eng2::bootstrap::tests::transport_fixture_tag(8));
                assert!(owner.registry.publish(replacement, now));
            }
            if connection == 7 {
                owner.lock().unwrap().clock += Duration::from_secs(7200);
            }
            let started = Instant::now();
            let socket = loop {
                if stop_server.load(Ordering::SeqCst) || started.elapsed() > Duration::from_secs(10)
                {
                    return observed;
                }
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => panic!("synthetic local listener failed"),
                }
            };
            let (mut peer, route) = server_connector
                .accept_routed(
                    socket,
                    Instant::now(),
                    if mesh {
                        p2p::Role::Bootstrap
                    } else {
                        p2p::Role::Validator
                    },
                    p2p::Cancellation::default(),
                    if mesh {
                        RouteAdmission::Mesh
                    } else {
                        RouteAdmission::Legacy
                    },
                )
                .unwrap();
            assert!(route == mesh.then_some(MeshRoute::Session));
            let resident = Arc::new(super::super::peers::NetworkStatus::default());
            let _connected = mesh.then(|| resident.connected(peer.peer()).unwrap());
            let mut sequence = Sequence::default();
            let rounds = match connection {
                1 if mesh => 17,
                2 | 3 => 2,
                _ => 1,
            };
            for round in 0..rounds {
                if mesh {
                    peer.begin_mesh_main_round(60);
                }
                network::respond(&mut peer, &owner, &mut sequence, network::Limits::default())
                    .unwrap();
                if connection == 0 && round == 0 {
                    // Fail after artifact acquisition but before the complete
                    // checkpoint/transaction boundary. This stream is unusable.
                    break;
                }
                checkpoint_exchange::respond(&mut peer, &[], server_genesis.config().network)
                    .unwrap();
                if mesh && matches!(round, 0 | 16) {
                    assert!(
                        mesh_policy_exchange::exchange(&mut peer, false, 1, b"fixture")
                            .unwrap()
                            .is_none()
                    );
                }
                transaction_exchange::respond(&mut peer, &owner).unwrap();
                if mesh {
                    renewal::respond_to_cold_test(&mut peer, &resident);
                }
            }
            observed.push(peer.encrypted_stream_bytes());
        }
        observed
    });
    let policy = Policy::decode(&json!({"version":1,"work_floor":"1","max_headers":1000,
        "max_payload_bytes":"2147483648","max_rounds":1000,"max_seconds":60}))
    .unwrap();
    let mut operation = Operation::new(&policy).unwrap();
    let accounting = Arc::new(Mutex::new(Accounting::default()));
    let mut session = Acquisition::new(
        &client_connector,
        &destination,
        &genesis,
        accounting.clone(),
        None,
    );
    let received = session
        .round(&mut operation, |pull| pull.manifest())
        .unwrap()
        .unwrap();
    let manifest = Manifest::decode(&received.bytes, &genesis, limits).unwrap();
    drop(received);
    if mesh {
        for _ in 1..17 {
            let offer = session
                .round(&mut operation, |pull| {
                    pull.exact_manifest(Some(manifest.bundle()))
                })
                .unwrap()
                .unwrap();
            assert_eq!(offer.bytes, manifest.encode().unwrap());
        }
    }
    session.bind(&manifest).unwrap();
    session.rotation_bytes = 1;
    let cache_directory = root.join("quarantine");
    let cache_policy = cache::Policy {
        max_bytes: 1024 * 1024,
        max_chunks_per_object: 8,
        max_body_bytes: 1024,
    };
    let mut cache = cache::Quarantine::create(
        &cache_directory,
        manifest.clone(),
        cache_policy,
        budget.clone(),
    )
    .unwrap();
    for offset in [0, 4] {
        let received = session
            .round(&mut operation, |pull| {
                pull.chunk(ChunkRequest {
                    bundle: manifest.bundle(),
                    object: Object::Snapshot,
                    offset,
                    maximum: 4,
                })
            })
            .unwrap()
            .unwrap();
        cache
            .push(Object::Snapshot, offset, &received.chunk)
            .unwrap();
        drop(received);
        if offset == 0 {
            drop(cache);
            cache = cache::Quarantine::reopen(
                &cache_directory,
                manifest.clone(),
                cache_policy,
                budget.clone(),
            )
            .unwrap();
            assert_eq!(cache.progress(Object::Snapshot).unwrap(), 4);
        }
    }
    assert_eq!(cache.snapshot().unwrap().bytes, b"fixture");
    drop(session);
    let mut wrong = manifest.encode().unwrap();
    wrong[144] ^= 1;
    let end = wrong.len() - 32;
    let changed_bundle = *blake3::hash(&wrong[..end]).as_bytes();
    wrong[end..].copy_from_slice(&changed_bundle);
    let mut changed = Acquisition::new(
        &client_connector,
        &destination,
        &genesis,
        accounting.clone(),
        Some(wrong),
    );
    let mut called = false;
    assert!(
        changed
            .round(&mut operation, |pull| {
                called = true;
                pull.manifest()
            })
            .is_err()
    );
    assert!(!called);
    drop(changed);
    assert_eq!(cache.snapshot().unwrap().bytes, b"fixture");
    assert!(!client_directory.join("chain.redb").exists());
    let mut foreign = Acquisition::new(
        &fresh_connector,
        &destination,
        &genesis,
        accounting.clone(),
        Some(manifest.encode().unwrap()),
    );
    let mut called_foreign = false;
    assert!(
        foreign
            .round(&mut operation, |pull| {
                called_foreign = true;
                pull.manifest()
            })
            .is_err()
    );
    assert!(!called_foreign);
    drop(foreign);
    let mut fresh = Acquisition::new(
        &fresh_connector,
        &destination,
        &genesis,
        accounting.clone(),
        None,
    );
    let current = fresh
        .round(&mut operation, |pull| pull.manifest())
        .unwrap()
        .unwrap();
    let current = Manifest::decode(&current.bytes, &genesis, limits).unwrap();
    assert_ne!(current.bundle(), manifest.bundle());
    assert_eq!(current.tip_id, [8; 32]);
    drop(fresh);
    let mut expired = Acquisition::new(
        &client_connector,
        &destination,
        &genesis,
        accounting.clone(),
        Some(manifest.encode().unwrap()),
    );
    let mut called_after_expiry = false;
    assert!(
        expired
            .round(&mut operation, |pull| {
                called_after_expiry = true;
                pull.manifest()
            })
            .is_err()
    );
    assert!(!called_after_expiry);
    drop(expired);
    assert_eq!(cache.snapshot().unwrap().bytes, b"fixture");
    let counts = accounting.lock().unwrap();
    assert!(!counts.overflow);
    assert_eq!(counts.sessions, 8);
    assert_eq!(operation.connections, 8);
    assert_eq!(
        counts.received,
        counts.retired.iter().map(|v| v.0).sum::<u64>()
    );
    assert_eq!(counts.sent, counts.retired.iter().map(|v| v.1).sum::<u64>());
    assert!(counts.retired.iter().all(|v| v.0 > 0 && v.1 > 0));
    assert!(counts.received > counts.retired.iter().map(|v| v.0).max().unwrap());
    drop(counts);
    stopped.store(true, Ordering::SeqCst);
    assert_eq!(server.join().unwrap().len(), 8);
    drop(cache);
    std::fs::remove_dir_all(root).unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderInterruption {
    DuringBatch,
    AtRoundClose,
    RetainedSourceLost,
}

#[test]
fn header_and_object_failures_resume_at_durable_cursors_on_a_pinned_provider() {
    resume_after_header_interruption(HeaderInterruption::DuringBatch);
}

#[test]
fn completed_header_batch_survives_transport_loss_at_round_close() {
    resume_after_header_interruption(HeaderInterruption::AtRoundClose);
}

#[test]
fn retained_prefix_reauthenticates_same_offer_at_an_alternate_source() {
    resume_after_header_interruption(HeaderInterruption::RetainedSourceLost);
}

use crate::eng2::transport::Request;

type Channel = Peer<p2p::NativeTlsChannel>;
fn accept(listener: &TcpListener, connector: &Connector) -> Channel {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                return connector
                    .accept(
                        socket,
                        Instant::now(),
                        p2p::Role::Validator,
                        p2p::Cancellation::default(),
                    )
                    .unwrap();
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "loopback connect deadline");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("loopback accept failed: {error}"),
        }
    }
}
fn finish(peer: &mut Channel, owner: &Arc<Mutex<Fixture>>, network: Hash) {
    let (id, message) = peer.receive_request().unwrap();
    assert!(matches!(message, Request::Tip { height: 0, .. }));
    peer.finish_round(id).unwrap();
    checkpoint_exchange::respond(peer, &[], network).unwrap();
    transaction_exchange::respond(peer, owner).unwrap();
}
fn offer(peer: &mut Channel, bundle: Option<Hash>, bytes: Option<&[u8]>) {
    let (id, message) = peer.receive_request().unwrap();
    assert_eq!(message, Request::BootstrapManifest { bundle });
    match bytes {
        Some(bytes) => peer.send_bootstrap_manifest(id, bytes).unwrap(),
        None => peer.send_bootstrap_missing(id).unwrap(),
    }
}
fn header(peer: &mut Channel, height: u64, value: Option<&Header>) {
    let (id, message) = peer.receive_request().unwrap();
    assert_eq!(message, Request::Header { height });
    match value {
        Some(value) => peer.send_header(id, value).unwrap(),
        None => peer.send_unavailable(id, height).unwrap(),
    }
}
fn chunk(
    peer: &mut Channel,
    bundle: Hash,
    offset: usize,
    descriptor: crate::eng2::bootstrap::Descriptor,
    bytes: Option<&[u8]>,
) {
    let (id, message) = peer.receive_request().unwrap();
    let Request::BootstrapChunk(query) = message else {
        panic!("expected snapshot request");
    };
    assert_eq!(query.bundle, bundle);
    assert_eq!(query.object, Object::Snapshot);
    assert_eq!(query.offset, offset as u64);
    if let Some(bytes) = bytes {
        peer.send_bootstrap_chunk(
            id,
            query,
            &Chunk {
                descriptor,
                bytes: bytes.to_vec(),
            },
        )
        .unwrap();
    }
}

fn resume_after_header_interruption(interruption: HeaderInterruption) {
    use crate::eng2::bootstrap::MAX_CHUNK_BYTES;

    let root = directory();
    let (genesis, limits, _) = crate::eng2::bootstrap::tests::framing_fixture();
    let genesis = Arc::new(genesis);
    let chain = genesis.config();
    let mut parent = genesis.id();
    let headers: Vec<_> = (1..=1119)
        .map(|height| {
            let header = Header {
                network: chain.network,
                height,
                parent,
                timestamp: chain.genesis_timestamp + height * 300,
                target: [255; 32],
                execution_commitment: [7; 32],
                body_commitment: [8; 32],
                nonce: 0,
            };
            parent = header.id().unwrap();
            header
        })
        .collect();
    let snapshot = vec![9; 2 * MAX_CHUNK_BYTES];
    let manifest = crate::eng2::bootstrap::tests::resume_manifest(&headers, &snapshot);
    let encoded = manifest.encode().unwrap();
    let bundle = manifest.bundle();
    let descriptor = manifest.snapshot;
    let network_id = chain.network;
    let budget = p2p::Budget::new(256 * 1024 * 1024);
    let body = super::super::super::body::Policy {
        profile: crate::proofs::protocol_profile_fingerprint(),
        max_body_bytes: 1024,
        slot_rule: crate::wire::SlotRule::Legacy,
        max_settlement_proof_bytes: 1024,
    };
    let identity = |name| {
        let path = root.join(name);
        let mut create = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            create.mode(0o700);
        }
        create.create(&path).unwrap();
        Arc::new(NativeIdentity::initialize(&path, genesis.peer_binding()).unwrap())
    };
    let service = |name| {
        let identity = identity(name);
        let descriptor = identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding()).unwrap();
        let expected =
            p2p::ExpectedPeer::from_pinned_descriptor(genesis.peer_binding(), descriptor, pin)
                .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let destination = config::Destination {
            endpoint: listener.local_addr().unwrap(),
            dial: true,
            mesh_seed: false,
            checkpoint_reference: true,
            expected,
        };
        let connector =
            Connector::new(genesis.clone(), identity, Vec::new(), budget.clone(), body).unwrap();
        (destination, listener, connector)
    };
    let policy = Policy::decode(&json!({
        "version": 1, "work_floor": "1", "max_headers": 1200,
        "max_payload_bytes": "16777216", "max_rounds": 128, "max_seconds": 40,
    }))
    .unwrap();
    // Seed durable history before any fixture listener or round deadline starts.
    let cache_policy = cache::Policy {
        max_bytes: policy.payload,
        max_chunks_per_object: 8,
        max_body_bytes: 1024,
    };
    let cache = cache::Quarantine::create(
        &root.join("quarantine"),
        manifest.clone(),
        cache_policy,
        budget.clone(),
    )
    .unwrap();
    let prefix = match interruption {
        HeaderInterruption::DuringBatch => 1116,
        HeaderInterruption::AtRoundClose => 1109,
        HeaderInterruption::RetainedSourceLost => 1117,
    };
    for header in &headers[..prefix] {
        cache.put_header(header).unwrap();
    }
    let (first, listener_a, connector_a) = service("a");
    let (second, listener_b, connector_b) = service("b");
    let connector = Connector::new(
        genesis.clone(),
        identity("client"),
        vec![first.expected.clone(), second.expected.clone()],
        budget.clone(),
        body,
    )
    .unwrap();
    let owner = Arc::new(Mutex::new(Fixture::new(Arc::new(
        crate::eng2::bootstrap::tests::transport_fixture(),
    ))));
    let owner_a = owner.clone();
    let encoded_a = encoded.clone();
    let header_1117 = headers[1116].clone();
    let batch = headers[1109..1119].to_vec();
    let resume_tail = [headers[1117].clone(), headers[1118].clone()];
    let server_a = std::thread::spawn(move || {
        let mut peer = accept(&listener_a, &connector_a);
        if interruption == HeaderInterruption::RetainedSourceLost {
            offer(&mut peer, Some(bundle), None);
            offer(&mut peer, None, None);
            finish(&mut peer, &owner_a, network_id);
            return;
        }
        offer(&mut peer, None, Some(&encoded_a));
        finish(&mut peer, &owner_a, network_id);
        if interruption == HeaderInterruption::AtRoundClose {
            for value in &batch {
                header(&mut peer, value.height, Some(value));
            }
            let (_, message) = peer.receive_request().unwrap();
            assert!(matches!(message, Request::Tip { height: 0, .. }));
        } else {
            header(&mut peer, 1117, Some(&header_1117));
        }
        // The first provider stays unavailable. The client must rotate before
        // attempting to wait out its interruption.
    });
    let server_b = std::thread::spawn(move || {
        let mut peer = accept(&listener_b, &connector_b);
        offer(&mut peer, Some(bundle), None);
        offer(&mut peer, None, Some(&encoded));
        finish(&mut peer, &owner, network_id);
        if interruption == HeaderInterruption::DuringBatch {
            // The prefix received before transport loss is durable. Resume at
            // the next height and then fetch the final header.
            for value in &resume_tail {
                header(&mut peer, value.height, Some(value));
                finish(&mut peer, &owner, network_id);
            }
        } else if interruption == HeaderInterruption::RetainedSourceLost {
            for value in &resume_tail {
                header(&mut peer, value.height, Some(value));
                finish(&mut peer, &owner, network_id);
            }
        }
        chunk(
            &mut peer,
            bundle,
            0,
            descriptor,
            Some(&snapshot[..MAX_CHUNK_BYTES]),
        );
        finish(&mut peer, &owner, network_id);
        chunk(&mut peer, bundle, MAX_CHUNK_BYTES, descriptor, None);
        drop(peer); // Half the object is durable; the second chunk is outstanding.

        let mut peer = accept(&listener_b, &connector_b);
        offer(&mut peer, Some(bundle), None);
        offer(&mut peer, None, Some(&encoded));
        finish(&mut peer, &owner, network_id);
        chunk(
            &mut peer,
            bundle,
            MAX_CHUNK_BYTES,
            descriptor,
            Some(&snapshot[MAX_CHUNK_BYTES..]),
        );
        finish(&mut peer, &owner, network_id);
    });

    let mut operation = Operation::new(&policy).unwrap();
    let mut source = Acquisition::new(
        &connector,
        &first,
        &genesis,
        Arc::new(Mutex::new(Accounting::default())),
        None,
    )
    .for_source(0);
    let cursor = Cell::new(Cursor::default());
    if interruption != HeaderInterruption::RetainedSourceLost {
        source
            .round_tracked(&mut operation, "offer", &cursor, |p| p.exact_manifest(None))
            .unwrap()
            .unwrap();
    }
    source.bind(&manifest).unwrap();
    let mut alternate = std::iter::once((1, &second)).peekable();
    {
        let cache = if interruption == HeaderInterruption::RetainedSourceLost {
            drop(cache);
            source.alternate_needs_lease = true;
            source.single_header = true;
            source
                .resume_source(&mut operation, &mut alternate, |source, operation| {
                    source.ready(operation, cursor.get(), RETRIES)
                })
                .unwrap();
            assert_eq!(source.source, Some(1));
            cache::Quarantine::reopen(
                &root.join("quarantine"),
                manifest.clone(),
                cache_policy,
                budget,
            )
            .unwrap()
        } else {
            cache
        };
        let mut candidate = Candidate::new(
            cache,
            &genesis,
            import::Policy {
                state: limits,
                max_headers: policy.headers,
                max_verification_bytes: policy.payload,
            },
            body,
        )
        .unwrap();
        acquire_headers(
            &mut source,
            &mut operation,
            &mut alternate,
            &cursor,
            &mut candidate,
            None,
            &[],
            |_| {},
        )
        .unwrap();
        assert_eq!(source.source, Some(1));
        assert!(source.single_header);
        assert_eq!(cursor.get().durable_header, Some(1119));
        let mut client = client::select(
            vec![candidate.prepare(&genesis, policy.floor).unwrap()],
            policy.floor,
        )
        .unwrap();
        for _ in 0..2 {
            cursor.set(Cursor::client(&client).unwrap());
            acquire_object_step(
                &mut source,
                &mut operation,
                &mut alternate,
                &cursor,
                &mut client,
                &mut ObjectMisses::default(),
            )
            .unwrap();
        }
        assert_eq!(client.durable_object_offset(0).unwrap(), descriptor.length);
        assert_eq!(
            client.progress().unwrap(),
            Progress::Receipts {
                next: 1,
                total: 1094
            }
        );
    }
    assert_eq!(operation.connections, 3);
    assert_eq!(operation.last_complete_round, operation.rounds);
    assert!(!root.join("chain.redb").exists());
    server_a.join().unwrap();
    server_b.join().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn outer_source_switch_reopens_partially_downloaded_exact_offer() {
    outer_source_switch_reuses_committed_headers(false, false);
}

#[test]
fn outer_source_switch_to_advanced_offer_reuses_only_known_ancestors() {
    outer_source_switch_reuses_committed_headers(true, false);
}

#[test]
fn snapshot_supply_resumes_after_provider_quota_window() {
    outer_source_switch_reuses_committed_headers(false, true);
}

#[test]
fn receipt_supply_backoff_keeps_retrying_and_honors_busy() {
    let now = Instant::now();
    let receipt = Cursor {
        object: Some("receipt"),
        height: Some(7),
        offset: 128,
        ..Cursor::default()
    };
    let missing = Failure::new("objects", "remote_unavailable", true);
    let mut backoff = 0;
    for expected in [10, 20, 40, 40, 40, 40] {
        let mut misses = ObjectMisses::default();
        misses.record(receipt, missing, now);
        assert_eq!(
            misses.next_delay(receipt, missing, &mut backoff, now),
            Some(Duration::from_secs(expected))
        );
    }
    let mut misses = ObjectMisses::default();
    let busy = Failure::network("objects", network::Error::BootstrapBusy(3_000));
    misses.record(receipt, busy, now);
    let next = now + Duration::from_millis(500);
    assert_eq!(
        misses.next_delay(receipt, busy, &mut backoff, next),
        Some(Duration::from_millis(2_500))
    );
    let eof = Failure::new("objects", "transport_eof", true);
    assert_eq!(
        ObjectMisses::default().next_delay(receipt, eof, &mut backoff, now),
        None
    );
    let rejected = Failure::new("objects", "object_digest_mismatch", false);
    assert_eq!(
        misses.next_delay(receipt, rejected, &mut backoff, now),
        None
    );
    let tail = Cursor {
        object: Some("native_tail"),
        ..receipt
    };
    assert_eq!(misses.next_delay(tail, missing, &mut backoff, now), None);
}

fn outer_source_switch_reuses_committed_headers(advanced: bool, quota: bool) {
    let root = directory();
    use crate::eng2::bootstrap::{MAX_CHUNK_BYTES, tests::signed_framing_manifest_with_snapshot};
    let (genesis, signed_plan, witness, certificate) =
        import::tests::bootstrap_checkpoint_fixture(false);
    witness
        .verify_binding(
            &certificate.statement,
            signed_plan.headers(),
            limits().chain.max_component_bytes,
        )
        .unwrap();
    let genesis = Arc::new(genesis);
    let network_id = genesis.config().network;
    let mut headers: Vec<_> = (1..=96)
        .map(|height| signed_plan.headers().header(height).unwrap().clone())
        .collect();
    while headers.len() < 102 {
        let mut next = headers.last().unwrap().clone();
        next.parent = next.id().unwrap();
        next.height += 1;
        next.timestamp += 300;
        headers.push(next);
    }
    let prefix_len = 3 * MAX_CHUNK_BYTES;
    let snapshot = if quota {
        vec![7; prefix_len + 123]
    } else {
        b"fixture".to_vec()
    };
    let first_manifest = signed_framing_manifest_with_snapshot(
        &genesis,
        &headers[..97],
        certificate.clone(),
        witness.clone(),
        &snapshot,
    );
    let selected_headers = if advanced {
        &headers[..]
    } else {
        &headers[..97]
    };
    let manifest = signed_framing_manifest_with_snapshot(
        &genesis,
        selected_headers,
        certificate,
        witness,
        &snapshot,
    );
    let bundle = manifest.bundle();
    let encoded = manifest.encode().unwrap();
    assert_eq!(first_manifest.certificate, manifest.certificate);
    assert_eq!(first_manifest.bundle() != bundle, advanced);
    let budget = p2p::Budget::new(256 * 1024 * 1024);
    let body_policy = crate::eng2::body::Policy {
        profile: crate::proofs::protocol_profile_fingerprint(),
        max_body_bytes: 1024,
        slot_rule: crate::wire::SlotRule::Legacy,
        max_settlement_proof_bytes: 1024,
    };
    let identity = |name| {
        let path = root.join(name);
        cache::create_directory(&path).unwrap();
        Arc::new(NativeIdentity::initialize(&path, genesis.peer_binding()).unwrap())
    };
    let service = |name| {
        let identity = identity(name);
        let descriptor = identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding()).unwrap();
        let expected =
            p2p::ExpectedPeer::from_pinned_descriptor(genesis.peer_binding(), descriptor, pin)
                .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let destination = config::Destination {
            endpoint: listener.local_addr().unwrap(),
            dial: true,
            mesh_seed: false,
            checkpoint_reference: true,
            expected,
        };
        let connector = Connector::new(
            genesis.clone(),
            identity,
            Vec::new(),
            budget.clone(),
            body_policy,
        )
        .unwrap();
        (destination, listener, connector)
    };
    let (first, listener_a, connector_a) = service("a");
    let (second, listener_b, connector_b) = service("b");
    let (third, listener_c, connector_c) = service("c");
    let destination_directory = root.join("acquisition");
    cache::create_directory(&destination_directory).unwrap();
    let connector = Connector::new(
        genesis.clone(),
        identity("client"),
        vec![
            first.expected.clone(),
            second.expected.clone(),
            third.expected.clone(),
        ],
        budget.clone(),
        body_policy,
    )
    .unwrap();
    let owner = || {
        Arc::new(Mutex::new(Fixture::new(Arc::new(
            crate::eng2::bootstrap::tests::transport_fixture(),
        ))))
    };
    let owner_a = owner();
    let encoded_a = first_manifest.encode().unwrap();
    let sealed = headers[..HEADER_BATCH_SIZE].to_vec();
    let server_a = std::thread::spawn(move || {
        let mut peer = accept(&listener_a, &connector_a);
        offer(&mut peer, None, Some(&encoded_a));
        finish(&mut peer, &owner_a, network_id);
        for value in &sealed {
            header(&mut peer, value.height, Some(value));
        }
        finish(&mut peer, &owner_a, network_id);
        let (_, message) = peer.receive_request().unwrap();
        assert_eq!(
            message,
            Request::Header {
                height: HEADER_BATCH_SIZE as u64 + 1
            }
        );
    });
    let run = |destinations: &[(usize, &config::Destination)],
               resume,
               stop: &mut dyn FnMut(Progress) -> Result<(), String>| {
        let mut policy = Policy::decode(&json!({
            "version": 1, "work_floor": "1", "max_headers": 1200,
            "max_payload_bytes": "16777216", "max_rounds": 512, "max_seconds": 18,
        }))
        .unwrap();
        policy.resume = resume;
        let mut operation = Operation::new(&policy).unwrap();
        let scope = budget.bootstrap_body_scope(operation.deadline).unwrap();
        let progress = Reporter::new(
            &destination_directory,
            &genesis,
            operation.started,
            None,
            false,
        );
        Download {
            directory: &destination_directory,
            genesis: &genesis,
            connector: &connector,
            budget: &budget,
            policy: &policy,
            body_policy,
            accounting: &Arc::new(Mutex::new(Accounting::default())),
            records: &BTreeMap::new(),
            body_scope: &scope,
            ordinary_count: 0,
            per_candidate: policy.payload,
            progress: &progress,
            verified_headers: None,
            migration: None,
            reference_tip: None,
        }
        .try_pool(
            destinations.iter().copied(),
            std::iter::empty(),
            &mut operation,
            &mut Vec::new(),
            &mut |progress| stop(progress),
            &mut StagedOffers::default(),
        )
        .map_err(DownloadFailure::into_reason)
    };
    let mut incomplete = |_| panic!("incomplete headers reached objects");
    assert!(run(&[(0, &first)], false, &mut incomplete).is_err());
    server_a.join().unwrap();
    let first_path = offer_quarantine_path(&destination_directory, &first_manifest);
    let cache_policy = cache::Policy {
        max_bytes: 16_777_216,
        max_chunks_per_object: 1_048_576,
        max_body_bytes: body_policy.max_body_bytes,
    };
    {
        let cached =
            cache::Quarantine::reopen(&first_path, first_manifest, cache_policy, budget.clone())
                .unwrap();
        let candidate = Candidate::new(
            cached,
            &genesis,
            import::Policy {
                state: limits(),
                max_headers: 1200,
                max_verification_bytes: 32 * 1024 * 1024,
            },
            body_policy,
        )
        .unwrap();
        assert_eq!(
            candidate.progress(),
            Progress::Headers {
                next: HEADER_BATCH_SIZE as u64 + 1,
                total: 97
            }
        );
    }
    let owner_b = owner();
    let encoded_b = encoded.clone();
    let newest: Vec<_> = selected_headers
        .iter()
        .rev()
        .take(HEADER_BATCH_SIZE)
        .cloned()
        .collect();
    let server_b = std::thread::spawn(move || {
        let mut peer = accept(&listener_b, &connector_b);
        offer(&mut peer, None, Some(&encoded_b));
        finish(&mut peer, &owner_b, network_id);
        header(&mut peer, 0, None); // Legacy provider capability response.
        for value in &newest {
            header(&mut peer, value.height, Some(value));
        }
        finish(&mut peer, &owner_b, network_id);
        let (_, message) = peer.receive_request().unwrap();
        assert_eq!(
            message,
            Request::Header {
                height: newest.last().unwrap().height - 1
            }
        );
    });
    assert!(run(&[(0, &first), (1, &second)], true, &mut incomplete).is_err());
    server_b.join().unwrap();
    let path = offer_quarantine_path(&destination_directory, &manifest);
    assert_eq!(first_path == path, !advanced);
    assert_eq!(
        cache::Quarantine::retained_manifest(&path)
            .unwrap()
            .unwrap(),
        encoded
    );

    let owner_c = owner();
    let missing: Vec<_> = selected_headers
        [HEADER_BATCH_SIZE..selected_headers.len() - HEADER_BATCH_SIZE]
        .iter()
        .rev()
        .cloned()
        .collect();
    let missing_count = missing.len();
    let first_resumed = missing.first().unwrap().height;
    let last_resumed = missing.last().unwrap().height;
    let descriptor = manifest.snapshot;
    let server_c = std::thread::spawn(move || {
        let mut peer = accept(&listener_c, &connector_c);
        offer(&mut peer, None, Some(&encoded));
        finish(&mut peer, &owner_c, network_id);
        if advanced {
            let (id, message) = peer.receive_request().unwrap();
            assert_eq!(message, Request::Header { height: 0 });
            peer.send_exact_capabilities(id, true).unwrap();
        } else {
            header(&mut peer, 0, None);
        }
        for batch in missing.chunks(HEADER_BATCH_SIZE) {
            for value in batch {
                if advanced {
                    let (id, message) = peer.receive_request().unwrap();
                    assert_eq!(
                        message,
                        Request::HeaderById {
                            height: value.height,
                            id: value.id().unwrap()
                        }
                    );
                    peer.send_header(id, value).unwrap();
                } else {
                    header(&mut peer, value.height, Some(value));
                }
            }
            finish(&mut peer, &owner_c, network_id);
        }
        drop(peer);
        let mut peer = accept(&listener_c, &connector_c);
        offer(&mut peer, Some(bundle), Some(&encoded));
        finish(&mut peer, &owner_c, network_id);
        if quota {
            for (index, bytes) in snapshot[..prefix_len].chunks(MAX_CHUNK_BYTES).enumerate() {
                chunk(
                    &mut peer,
                    bundle,
                    index * MAX_CHUNK_BYTES,
                    descriptor,
                    Some(bytes),
                );
                finish(&mut peer, &owner_c, network_id);
            }
            let (id, message) = peer.receive_request().unwrap();
            let Request::BootstrapChunk(query) = message else {
                panic!("expected the next snapshot chunk");
            };
            assert_eq!(
                (query.bundle, query.object, query.offset),
                (bundle, Object::Snapshot, prefix_len as u64)
            );
            let refill = Instant::now() + Duration::from_secs(10);
            peer.send_bootstrap_missing(id).unwrap();
            drop(peer);

            let mut resumed = accept(&listener_c, &connector_c);
            assert!(
                Instant::now() >= refill,
                "source was retried before the quota window refilled"
            );
            offer(&mut resumed, Some(bundle), Some(&encoded));
            finish(&mut resumed, &owner_c, network_id);
            chunk(
                &mut resumed,
                bundle,
                prefix_len,
                descriptor,
                Some(&snapshot[prefix_len..]),
            );
            finish(&mut resumed, &owner_c, network_id);
        } else {
            chunk(&mut peer, bundle, 0, descriptor, Some(&snapshot));
            finish(&mut peer, &owner_c, network_id);
        }
        missing.len()
    });
    let mut prefix_seen = false;
    let outcome = run(&[(2, &third)], true, &mut |progress| {
        if quota && let Progress::Snapshot { received, total } = progress {
            assert!(received <= prefix_len as u64);
            assert_eq!(total, descriptor.length);
            prefix_seen |= received == prefix_len as u64;
            return Ok(());
        }
        assert_eq!(progress, Progress::Receipts { next: 1, total: 72 });
        Err("test stopped after verified header selection".into())
    });
    assert_eq!(prefix_seen, quota);
    assert_eq!(
        outcome.err().as_deref(),
        Some("test stopped after verified header selection")
    );
    assert_eq!(server_c.join().unwrap(), missing_count);
    println!(
        "Outer source resume: advanced={advanced}, verified tip={}, resumed heights {first_resumed} through {last_resumed}, fresh requests {missing_count}, retained requests 0",
        selected_headers.len()
    );
    assert!(!destination_directory.join("chain.redb").exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn ordinary_bootstrap_downloads_ranges_from_eight_authenticated_sources_concurrently() {
    concurrent_ordinary_ranges(8, None);
}

#[test]
fn ordinary_bootstrap_commits_only_the_contiguous_prefix_when_a_source_is_missing() {
    concurrent_ordinary_ranges(4, Some(1));
}

fn concurrent_ordinary_ranges(count: usize, missing: Option<usize>) {
    use crate::eng2::{
        bootstrap::{MAX_CHUNK_BYTES, tests::signed_framing_manifest_with_snapshot},
        transport::{FEATURE_MULTI_BOOTSTRAP, FEATURE_RETRY_BUSY, MESH_FEATURE_HEIGHT},
    };
    let root = directory();
    let (genesis, plan, witness, certificate) = import::tests::bootstrap_checkpoint_fixture(false);
    let genesis = Arc::new(genesis);
    let snapshot = Arc::new(vec![17; count * MAX_CHUNK_BYTES]);
    let headers: Vec<_> = (1..=96)
        .map(|height| plan.headers().header(height).unwrap().clone())
        .collect();
    let manifest =
        signed_framing_manifest_with_snapshot(&genesis, &headers, certificate, witness, &snapshot);
    let budget = p2p::Budget::new(256 * 1024 * 1024);
    let body = crate::eng2::body::Policy {
        profile: crate::proofs::protocol_profile_fingerprint(),
        max_body_bytes: 1024,
        slot_rule: crate::wire::SlotRule::Legacy,
        max_settlement_proof_bytes: 1024,
    };
    let identity = |name: &str| {
        let path = root.join(name);
        cache::create_directory(&path).unwrap();
        Arc::new(NativeIdentity::initialize(&path, genesis.peer_binding()).unwrap())
    };
    let cache = cache::Quarantine::create(
        &root.join("quarantine"),
        manifest.clone(),
        cache::Policy {
            max_bytes: 32 * 1024 * 1024,
            max_chunks_per_object: 32,
            max_body_bytes: body.max_body_bytes,
        },
        budget.clone(),
    )
    .unwrap();
    for header in &headers {
        cache.put_header(header).unwrap();
    }
    let prepared = Candidate::new(
        cache,
        &genesis,
        import::Policy {
            state: limits(),
            max_headers: 1000,
            max_verification_bytes: 64 * 1024 * 1024,
        },
        body,
    )
    .unwrap()
    .prepare(&genesis, Work::one())
    .unwrap();
    let mut client = client::select(vec![prepared], Work::one()).unwrap();
    assert!(client.parallel_ranges(0).unwrap().is_empty());
    assert!(client.parallel_ranges(1).unwrap().is_empty());
    assert_eq!(
        client.parallel_ranges(usize::MAX).unwrap().len(),
        count.min(8)
    );
    let mut records = BTreeMap::new();
    let mut destinations = Vec::new();
    let mut servers = Vec::new();
    let overlap = Arc::new((Mutex::new(0usize), std::sync::Condvar::new()));
    for index in 0..count {
        let server_identity = identity(&format!("server-{index}"));
        let record = SignedEndpoint::issue(
            &server_identity,
            std::net::SocketAddr::from(([10, index as u8 + 1, 0, 1], 8243)),
            super::super::mesh_discovery::unix_now().unwrap(),
        )
        .unwrap();
        let expected = p2p::ExpectedPeer::from_signed_endpoint(&record);
        records.insert(expected.fingerprint(), record);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        destinations.push(config::Destination {
            endpoint: listener.local_addr().unwrap(),
            dial: true,
            mesh_seed: false,
            checkpoint_reference: true,
            expected,
        });
        let server_connector = Connector::new(
            genesis.clone(),
            server_identity,
            Vec::new(),
            budget.clone(),
            body,
        )
        .unwrap();
        let encoded = manifest.encode().unwrap();
        let descriptor = manifest.snapshot;
        let snapshot = snapshot.clone();
        let overlap = overlap.clone();
        let network = genesis.config().network;
        servers.push(std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline);
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("ordinary fixture accept failed: {error}"),
                }
            };
            let (mut peer, route) = server_connector
                .accept_routed(
                    socket,
                    Instant::now(),
                    p2p::Role::Miner,
                    p2p::Cancellation::default(),
                    RouteAdmission::Mesh,
                )
                .unwrap();
            assert!(route == Some(MeshRoute::Session));
            let status = Arc::new(super::super::peers::NetworkStatus::default());
            let _connected = status.connected(peer.peer()).unwrap();
            let features = FEATURE_MULTI_BOOTSTRAP | FEATURE_RETRY_BUSY;
            let (id, request) = peer.receive_request().unwrap();
            assert_eq!(
                request,
                Request::Header {
                    height: MESH_FEATURE_HEIGHT
                }
            );
            peer.send_mesh_feature_capabilities(id, features, features)
                .unwrap();
            let (id, request) = peer.receive_request().unwrap();
            assert_eq!(
                request,
                Request::MeshFeatureSelection { selected: features }
            );
            peer.accept_mesh_feature_selection(id, features, features, features)
                .unwrap();
            let owner = Arc::new(Mutex::new(Fixture::new(Arc::new(
                crate::eng2::bootstrap::tests::transport_fixture(),
            ))));
            let mut close = |peer: &mut Channel, first| {
                let (id, request) = peer.receive_request().unwrap();
                assert!(matches!(request, Request::Tip { height: 0, .. }));
                peer.finish_round(id).unwrap();
                checkpoint_exchange::respond(peer, &[], network).unwrap();
                if first {
                    mesh_policy_exchange::exchange(peer, false, 1, b"fixture").unwrap();
                }
                transaction_exchange::respond(peer, &owner).unwrap();
                renewal::respond_to_cold_test(peer, &status);
            };
            peer.begin_mesh_main_round(60);
            offer(
                &mut peer,
                Some(*blake3::hash(&encoded[..encoded.len() - 32]).as_bytes()),
                Some(&encoded),
            );
            close(&mut peer, true);
            peer.begin_mesh_main_round(60);
            let (id, request) = peer.receive_request().unwrap();
            let Request::BootstrapRange(query) = request else {
                panic!("expected range request")
            };
            assert_eq!(query.chunk.offset, (index * MAX_CHUNK_BYTES) as u64);
            assert_eq!(query.chunk.maximum as usize, MAX_CHUNK_BYTES);
            let (lock, changed) = &*overlap;
            let mut active = lock.lock().unwrap();
            *active += 1;
            changed.notify_all();
            let (active, timeout) = changed
                .wait_timeout_while(active, Duration::from_secs(5), |active| *active < count)
                .unwrap();
            assert!(!timeout.timed_out());
            assert_eq!(
                *active, count,
                "all ranges must be outstanding before any response"
            );
            drop(active);
            if missing == Some(index) {
                peer.send_bootstrap_missing(id).unwrap();
                // The client retires a negative range without closing this round.
                return 0;
            }
            let start = query.chunk.offset as usize;
            peer.send_bootstrap_range(
                id,
                query,
                &Chunk {
                    descriptor,
                    bytes: snapshot[start..start + MAX_CHUNK_BYTES].to_vec(),
                },
            )
            .unwrap();
            close(&mut peer, false);
            MAX_CHUNK_BYTES
        }));
    }
    let connector = Connector::new(
        genesis.clone(),
        identity("receiver"),
        Vec::new(),
        budget,
        body,
    )
    .unwrap();
    let accounting = Arc::new(Mutex::new(Accounting::default()));
    let mut sources: Vec<_> = destinations
        .iter()
        .enumerate()
        .map(|(index, destination)| {
            let mut source =
                Acquisition::new(&connector, destination, &genesis, accounting.clone(), None)
                    .for_source(index)
                    .with_ordinary_sources(&records);
            source.bind(&manifest).unwrap();
            source
        })
        .collect();
    let mut primary = sources.remove(0);
    let policy = Policy::decode(&json!({
        "version":1,"work_floor":"1","max_headers":1000,
        "max_payload_bytes":"67108864","max_rounds":512,"max_seconds":20,
    }))
    .unwrap();
    let mut operation = Operation::new(&policy).unwrap();
    assert!(operation.range_workers(1).is_none());
    assert!(operation.range_workers(9).is_none());
    assert!(
        acquire_parallel_ranges(&mut primary, &mut sources, &mut operation, &mut client).unwrap()
    );
    assert_eq!(*overlap.0.lock().unwrap(), count);
    let committed = missing.unwrap_or(count) * MAX_CHUNK_BYTES;
    assert_eq!(client.durable_object_offset(0).unwrap(), committed as u64);
    assert_eq!(sources.len(), count - 1 - usize::from(missing.is_some()));
    assert!(operation.rounds <= operation.maximum_rounds);
    assert!(operation.connections <= operation.maximum_connections);
    for (index, server) in servers.into_iter().enumerate() {
        assert_eq!(
            server.join().unwrap(),
            if missing == Some(index) {
                0
            } else {
                MAX_CHUNK_BYTES
            }
        );
    }
    assert!(!root.join("chain.redb").exists());
    drop(primary);
    drop(sources);
    drop(client);
    std::fs::remove_dir_all(root).unwrap();
}
