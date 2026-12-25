use super::*;
use crate::{
    eng2::{
        body::Policy,
        connector::{Connector, RouteAdmission},
        genesis::FeeMode,
        transport::{
            Request,
            directory::{BlobKind, CAPABILITY_HEIGHT, Frame, channel::Channel},
        },
    },
    identity::{NativeIdentity, PeerPin},
    p2p::{self, Deadline, Role},
};
use ed25519_dalek::SigningKey;
use siworld_directory_wire::{MAX_REGISTRATION_BYTES, MAX_WORK_TRIALS, Position, Registration};
use std::{net::TcpListener, time::Instant};

struct Lab {
    root: PathBuf,
    genesis: Arc<Genesis>,
    chain: Chain,
    policy: Policy,
}

impl Lab {
    fn new(network: Id) -> Self {
        let mut random = [0; 12];
        getrandom::fill(&mut random).unwrap();
        let root = Path::new("/tmp").join(format!("sdt-{}", crate::local::hex(&random)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let fixture = crate::eng2::snapshot::tests::bootstrap_for(network);
        let genesis = Arc::new(
            Genesis::seal(
                fixture.chain.config,
                fixture.governance,
                FeeMode::LegacyMiner,
            )
            .unwrap(),
        );
        let binding = genesis.peer_binding();
        let chain = Chain::parse(
            &crate::local::hex(&binding.network),
            &crate::local::hex(&binding.genesis),
        )
        .unwrap();
        let policy = Policy {
            profile: crate::proofs::protocol_profile_fingerprint(),
            max_body_bytes: 4 * 1024 * 1024,
            slot_rule: crate::wire::SlotRule::Legacy,
            max_settlement_proof_bytes: 4096,
        };
        Self {
            root,
            genesis,
            chain,
            policy,
        }
    }

    fn node(&self, name: &str, anchor: Id) -> (Directory, Arc<NativeIdentity>) {
        let root = self.root.join(name);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let identity = NativeIdentity::initialize(&root, self.genesis.peer_binding()).unwrap();
        let socket = root.join("lookup.sock");
        (
            Directory::open(&root, &self.genesis, anchor, &socket).unwrap(),
            Arc::new(identity),
        )
    }

    fn connector(&self, identity: Arc<NativeIdentity>) -> Connector {
        Connector::new(
            self.genesis.clone(),
            identity,
            vec![],
            p2p::Budget::default(),
            self.policy,
        )
        .unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
#[ignore = "owner-local authenticated loopback with directory registration work"]
fn directory_v3_native_tls_preserves_signed_bytes_and_rejects_forgery() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../directory-wire/tests/fixtures/version-3.json"
    )))
    .unwrap();
    let network = crate::eng2_operations::public_bytes(&vector["network"], 32).unwrap();
    let lab = Lab::new(network.try_into().unwrap());
    let key = SigningKey::from_bytes(&[31; 32]);
    let anchor = key.verifying_key().to_bytes();
    let (origin, origin_identity) = lab.node("o", anchor);
    let (follower, follower_identity) = lab.node("f", anchor);
    let (fresh, fresh_identity) = lab.node("n", anchor);
    let follower_id = follower_identity.descriptor().unwrap().fingerprint();
    let fresh_id = fresh_identity.descriptor().unwrap().fingerprint();
    let source_descriptor = origin_identity.descriptor().unwrap();
    let source_id = source_descriptor.fingerprint();
    let binding = lab.genesis.peer_binding();
    let pin = PeerPin::from_trusted_descriptor(&source_descriptor, &binding).unwrap();
    let expected =
        p2p::ExpectedPeer::from_pinned_descriptor(binding, source_descriptor, pin).unwrap();

    let full = vector["address"].as_str().unwrap();
    let timestamp = 43_200;
    let mut public_bytes = Registration::new_bytes(lab.chain, full, timestamp, [23; 32]).unwrap();
    let unsigned = Registration::decode(&public_bytes).unwrap();
    let work = (0..512)
        .find_map(|batch| unsigned.find_work(batch * u64::from(MAX_WORK_TRIALS), MAX_WORK_TRIALS))
        .expect("bounded directory fixture work");
    public_bytes[MAX_REGISTRATION_BYTES - 8..].copy_from_slice(&work.to_le_bytes());
    let request = Registration::decode(&public_bytes).unwrap();
    let fingerprint = lab.chain.fingerprint_full(full).unwrap();
    let verifier = &origin.state.verifier;
    let record = verifier
        .sign_record(&key, &request, timestamp, Position::EMPTY)
        .unwrap();
    let position = Position {
        sequence: 1,
        id: siworld_directory_wire::record_id(&record),
    };
    let page = verifier
        .sign_page(&key, position, Position::EMPTY, &[record.clone()])
        .unwrap();
    let announcement = verifier
        .sign_page(&key, position, position, &[])
        .unwrap()
        .try_into()
        .unwrap();
    let (head, after) = origin.state.accept_head(&announcement).unwrap();
    origin
        .state
        .apply_page(
            Pull::Page {
                head,
                after: after.unwrap(),
                limit: PAGE_RECORDS,
            },
            &page,
            None,
            &announcement,
        )
        .unwrap();
    origin.state.publish_complete(head).unwrap();

    let client = lab.connector(follower_identity);
    let fresh_client = lab.connector(fresh_identity);
    let server = lab.connector(origin_identity);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let accept = || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, address)) => {
                    assert!(address.ip().is_loopback());
                    break stream;
                }
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("isolated listener unavailable: {error}"),
            }
        };
        server
            .accept_routed(
                stream,
                Instant::now(),
                Role::Bootstrap,
                Cancellation::default(),
                RouteAdmission::Mesh,
            )
            .unwrap()
            .0
    };
    thread::scope(|worker| {
        let remote = worker.spawn(|| {
            let mut connected = accept();
            assert_eq!(connected.peer(), follower_id);
            let (id, message) = connected.receive_request().unwrap();
            assert_eq!(
                message,
                Request::Header {
                    height: CAPABILITY_HEIGHT
                }
            );
            origin
                .mesh
                .serve(
                    &mut connected,
                    id,
                    &origin.state,
                    Cancellation::default(),
                    |_| true,
                )
                .unwrap();
        });
        let mut connected = client
            .connect_seed(
                address,
                expected.clone(),
                Role::Validator,
                Cancellation::default(),
            )
            .unwrap();
        assert_eq!(connected.peer(), source_id);
        follower
            .mesh
            .fetch(&mut connected, &follower.state, Cancellation::default())
            .unwrap();
        remote.join().unwrap();
    });
    assert_eq!(
        follower
            .state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .lookup(&fingerprint),
        super::super::super::transport::directory::lookup::Reply::found(&record, 1)
            .map_err(|_| Error::Unavailable),
    );

    // Act as the old header-only dispatcher on an authenticated socket.
    thread::scope(|worker| {
        let remote = worker.spawn(|| {
            let mut connected = accept();
            assert_eq!(connected.peer(), follower_id);
            let (probe, message) = connected.receive_request().unwrap();
            assert_eq!(
                message,
                Request::Header {
                    height: CAPABILITY_HEIGHT
                }
            );
            connected
                .send_unavailable(probe, CAPABILITY_HEIGHT)
                .unwrap();
            let (id, message) = connected.receive_request().unwrap();
            assert_eq!(message, Request::GetTip);
            connected.advertise_tip(id, 0, lab.genesis.id()).unwrap();
        });
        let mut connected = client
            .connect_seed(
                address,
                expected.clone(),
                Role::Validator,
                Cancellation::default(),
            )
            .unwrap();
        let deadline = Deadline::new(Duration::from_secs(5));
        assert!(
            Channel::open(&mut connected, 1, &deadline)
                .unwrap()
                .is_none()
        );
        assert_eq!(connected.fetch_tip(2).unwrap(), (0, lab.genesis.id()));
        remote.join().unwrap();
    });

    // A valid transport digest cannot authenticate a forged page signature.
    let mut forged = page;
    *forged.last_mut().unwrap() ^= 1;
    thread::scope(|worker| {
        let remote = worker.spawn(|| {
            let mut connected = accept();
            assert_eq!(connected.peer(), fresh_id);
            let (id, message) = connected.receive_request().unwrap();
            assert_eq!(
                message,
                Request::Header {
                    height: CAPABILITY_HEIGHT
                }
            );
            let deadline = Deadline::new(Duration::from_secs(5));
            let mut channel = Channel::accept(&mut connected, id, &deadline).unwrap();
            channel
                .send(id, Frame::Head(&announcement), &deadline)
                .unwrap();
            let (id, query, _) = channel.receive(&deadline).unwrap();
            assert!(matches!(Frame::decode(&query), Ok(Frame::GetPage { .. })));
            let digest = Sha256::digest(&forged).into();
            channel
                .send(
                    id,
                    Frame::BlobStart {
                        kind: BlobKind::Page,
                        total: forged.len() as u32,
                        digest,
                    },
                    &deadline,
                )
                .unwrap();
            channel
                .send(
                    id,
                    Frame::BlobChunk {
                        offset: 0,
                        bytes: &forged,
                    },
                    &deadline,
                )
                .unwrap();
        });
        let mut connected = fresh_client
            .connect_seed(address, expected, Role::Validator, Cancellation::default())
            .unwrap();
        assert_eq!(
            fresh
                .mesh
                .fetch(&mut connected, &fresh.state, Cancellation::default()),
            Err(mesh::Error::Invalid),
        );
        remote.join().unwrap();
    });
    assert_eq!(
        fresh
            .state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .cursor()
            .sequence,
        0
    );
    eprintln!(
        "directory_tls_work={work} valid_peer_count=1 legacy_probe_retains_tip=true forged_signature_rejected=true cold_cursor=0"
    );
}
