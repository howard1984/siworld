//! Chain-bound directory state, local signed intake, and private lookup.

use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, MutexGuard},
    thread::{self, JoinHandle},
    time::Duration,
};

use sha2::{Digest, Sha256};
use siworld_directory_wire::Verifier;
use siworld_recipient_directory::Chain;

use super::{Genesis, directory_lookup};

mod mesh;
use crate::{
    eng2::transport::directory::{
        Cursor, EMPTY_PAGE_BYTES, Id, PAGE_BYTES, PAGE_RECORDS, Pull, Status,
        replica::{Error, Replica},
        verification::{self, CheckedPull},
    },
    p2p::Cancellation,
};

pub(super) struct Directory {
    state: Arc<State>,
    mesh: mesh::Mesh,
    _intake: Intake,
    _socket: directory_lookup::Socket,
}

pub(super) struct State {
    replica: directory_lookup::ReplicaSlot,
    verifier: Verifier,
    journal: PathBuf,
    binding: Id,
}

impl Directory {
    pub(super) fn open(
        root: &Path,
        genesis: &Genesis,
        anchor: Id,
        lookup_socket: &Path,
    ) -> Result<Self, String> {
        let chain = Chain::parse(
            &crate::local::hex(&genesis.config().network),
            &crate::local::hex(&genesis.id()),
        )?;
        Self::open_bound(root, chain, anchor, lookup_socket)
    }

    pub(super) fn fetch(
        &self,
        peer: &mut crate::eng2::transport::Peer<crate::p2p::NativeTlsChannel>,
        cancel: Cancellation,
    ) -> bool {
        matches!(
            self.mesh.fetch(peer, &self.state, cancel),
            Err(mesh::Error::Invalid)
        )
    }

    pub(super) fn serve(
        &self,
        peer: &mut crate::eng2::transport::Peer<crate::p2p::NativeTlsChannel>,
        probe: u64,
        cancel: Cancellation,
        reserve_shared: impl Fn(usize) -> bool,
    ) -> bool {
        matches!(
            self.mesh
                .serve(peer, probe, &self.state, cancel, reserve_shared),
            Err(mesh::Error::Invalid)
        )
    }

    fn open_bound(
        root: &Path,
        chain: Chain,
        anchor: Id,
        lookup_socket: &Path,
    ) -> Result<Self, String> {
        siworld_recipient_directory::wallet_lookup::validate_socket_path(lookup_socket)
            .map_err(|error| error.to_string())?;
        let parent = lookup_socket
            .parent()
            .ok_or("directory lookup parent unavailable")?;
        if !private_directory(parent)
            || !parent
                .canonicalize()
                .is_ok_and(|canonical| canonical.as_os_str() == parent.as_os_str())
        {
            return Err("directory lookup requires a canonical owner-only parent".into());
        }
        let verifier =
            Verifier::new(chain, anchor).map_err(|_| "directory verification anchor rejected")?;
        let mut binding = Sha256::new();
        binding.update(b"siworld resident directory store v3\0");
        binding.update(chain.network());
        binding.update(chain.genesis());
        binding.update(anchor);

        let directory = root.join("eng2-directory");
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err("directory owner path unavailable".into()),
        }
        if !private_directory(&directory) {
            return Err("directory storage requires an owner-only directory".into());
        }
        let journal = directory.join("replica.redb");
        match journal.symlink_metadata() {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.uid() == rustix::process::geteuid().as_raw()
                    && metadata.nlink() == 1 => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            _ => return Err("directory journal path rejected".into()),
        }

        let binding = binding.finalize().into();
        let replica = Replica::open_signed(&journal, binding, &verifier)
            .map_err(|_| "directory journal verification failed")?;
        let state = Arc::new(State {
            replica: Arc::new(std::sync::Mutex::new(Some(replica))),
            verifier,
            journal,
            binding,
        });
        let socket = directory_lookup::Socket::bind(lookup_socket, state.replica.clone())?;
        let intake = Intake::start(state.clone(), directory.join("inbox"))?;
        Ok(Self {
            state,
            mesh: mesh::Mesh::new(),
            _intake: intake,
            _socket: socket,
        })
    }
}

impl State {
    fn lock(&self) -> Result<MutexGuard<'_, Option<Replica>>, Error> {
        self.replica.lock().map_err(|_| Error::Unavailable)
    }

    pub(super) fn accept_head(
        &self,
        announcement: &[u8; EMPTY_PAGE_BYTES],
    ) -> Result<(Cursor, Option<Cursor>), Error> {
        let head = self.verify_head(announcement)?;
        let mut slot = self.lock()?;
        let replica = slot.as_mut().ok_or(Error::Unavailable)?;
        if !replica.is_published() {
            match replica.cold_position()? {
                Some(fixed) if head != fixed => return Ok((head, None)),
                Some(_) => {}
                None => replica.begin_cold(head, announcement)?,
            }
        }
        Ok((head, Some(replica.cursor())))
    }

    fn verify_head(&self, announcement: &[u8; EMPTY_PAGE_BYTES]) -> Result<Cursor, Error> {
        let signed = self
            .verifier
            .verify_page(announcement)
            .map_err(|error| Error::InvalidSignedData(error.code()))?;
        Ok(signed.head.into())
    }

    fn read_pull(&self, pull: Pull) -> Result<Vec<u8>, Status> {
        self.lock()
            .map_err(|_| Status::Unavailable)?
            .as_ref()
            .ok_or(Status::Unavailable)?
            .read_pull(pull)
    }

    fn next_head(
        &self,
        after: Option<u64>,
    ) -> Result<Option<(u64, [u8; EMPTY_PAGE_BYTES])>, Error> {
        self.lock()?
            .as_ref()
            .ok_or(Error::Unavailable)?
            .next_head(after)
    }

    fn accept_evidence(&self, bytes: &[u8]) -> Result<(), Error> {
        let (sequence, fingerprints) = verification::evidence(&self.verifier, bytes)
            .map_err(|error| Error::InvalidSignedData(error.code()))?;
        let mut slot = self.lock()?;
        let replica = slot.as_mut().ok_or(Error::Unavailable)?;
        replica.block_equivocation(sequence, fingerprints, bytes)?;
        let notice = replica.take_conflict_notice();
        drop(slot);
        emit_conflict(notice);
        Ok(())
    }

    pub(super) fn apply_page(
        &self,
        request: Pull,
        bytes: &[u8],
        source: Option<Id>,
        announcement: &[u8; EMPTY_PAGE_BYTES],
    ) -> Result<Cursor, Error> {
        let response = CheckedPull::verify(&self.verifier, request, bytes, announcement)
            .map_err(|error| Error::InvalidSignedData(error.code()))?;
        let through = response.through();
        let mut slot = self.lock()?;
        let replica = slot.as_mut().ok_or(Error::Unavailable)?;
        let result = replica.apply_signed(response, source, &self.verifier);
        let notice = replica.take_conflict_notice();
        drop(slot);
        emit_conflict(notice);
        result?;
        through.ok_or(Error::Unavailable)
    }

    pub(super) fn publish_complete(&self, head: Cursor) -> Result<(), Error> {
        let mut slot = self.lock()?;
        let replica = slot.as_ref().ok_or(Error::Unavailable)?;
        if replica.is_published()
            || replica.cursor() != head
            || replica.cold_position()? != Some(head)
        {
            return Ok(());
        }
        // Drop the writer before opening redb again. Until independently
        // verified pages activate, lookups report that the directory is syncing.
        drop(slot.take());
        let mut reopened = Replica::open_signed(&self.journal, self.binding, &self.verifier)?;
        reopened.publish_cold()?;
        *slot = Some(reopened);
        Ok(())
    }

    fn ingest(&self, inbox: &Path) -> Result<(), Error> {
        if !private_directory(inbox) {
            return Ok(());
        }
        let Some(announcement) = read_input(&inbox.join("head.bin"), EMPTY_PAGE_BYTES)
            .and_then(|bytes| <[u8; EMPTY_PAGE_BYTES]>::try_from(bytes).ok())
        else {
            return Ok(());
        };
        let (head, Some(after)) = self.accept_head(&announcement)? else {
            return Ok(());
        };
        if head == after {
            return self.publish_complete(head);
        }
        if head.sequence < after.sequence {
            return Ok(());
        }
        let generation = inbox.join(crate::local::hex(&head.record_id));
        if !private_directory(&generation) {
            return Ok(());
        }
        let Some(bytes) = read_input(
            &generation.join(format!("{}.page", after.sequence)),
            PAGE_BYTES,
        ) else {
            return Ok(());
        };
        self.apply_page(
            Pull::Page {
                head,
                after,
                limit: PAGE_RECORDS,
            },
            &bytes,
            None,
            &announcement,
        )?;
        self.publish_complete(head)
    }

    fn next_evidence(&self, after: u64) -> Result<Option<(u64, Id)>, Error> {
        self.lock()?
            .as_ref()
            .ok_or(Error::Unavailable)?
            .next_evidence(after)
    }
}

struct Intake {
    stop: Cancellation,
    worker: Option<JoinHandle<()>>,
}

impl Intake {
    fn start(state: Arc<State>, inbox: PathBuf) -> Result<Self, String> {
        let stop = Cancellation::default();
        let cancellation = stop.clone();
        let worker = thread::Builder::new()
            .name("eng2-directory-intake".into())
            .spawn(move || {
                let mut last_error = None;
                while !cancellation.is_cancelled() {
                    let error = state.ingest(&inbox).err().map(|error| match error {
                        Error::InvalidSignedData(code) => code,
                        Error::InvalidPage(_) => "invalid_page",
                        _ => "local_storage",
                    });
                    if let Some(code) = error.filter(|code| last_error != Some(*code)) {
                        eprintln!("native-directory-intake-rejected reason={code}");
                    }
                    last_error = error;
                    thread::park_timeout(Duration::from_millis(500));
                }
            })
            .map_err(|_| "directory intake worker unavailable")?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn emit_conflict(notice: Option<(u64, Id)>) {
    if let Some((sequence, id)) = notice {
        eprintln!(
            "native-directory-equivocation sequence={sequence} evidence_id={}",
            crate::local::hex(&id)
        );
    }
}

fn private_directory(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|metadata| {
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o777 == 0o700
    })
}

fn read_input(path: &Path, maximum: usize) -> Option<Vec<u8>> {
    let file = crate::local::regular_read(path, true, maximum).ok()?;
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= maximum).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eng2::transport::directory::{lookup, lookup::Reply};
    use ed25519_dalek::SigningKey;
    use std::{io::Write, os::unix::fs::OpenOptionsExt, os::unix::net::UnixStream};

    #[test]
    fn signed_directory_mesh_retries_and_serves_a_fresh_replica_after_origin_exit() {
        use crate::{
            eng2::{
                body::Policy,
                genesis::FeeMode,
                transport::{Peer, Request, directory::CAPABILITY_HEIGHT},
            },
            p2p,
        };
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../directory-wire/tests/fixtures/version-3.json"
        )))
        .unwrap();
        let field = |name: &str, maximum| {
            crate::eng2_operations::public_bytes(&vector[name], maximum).unwrap()
        };
        let chain = Chain::parse(
            vector["network"].as_str().unwrap(),
            vector["genesis"].as_str().unwrap(),
        )
        .unwrap();
        let anchor = field("anchor", 32).try_into().unwrap();
        let fingerprint = field("fingerprint", 32).try_into().unwrap();
        let mut name = [0; 12];
        getrandom::fill(&mut name).unwrap();
        let scratch = Scratch(
            Path::new("/tmp")
                .canonicalize()
                .unwrap()
                .join(format!("sdm-{}", crate::local::hex(&name))),
        );
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&scratch.0)
            .unwrap();
        let create = |name| {
            let root = scratch.0.join(name);
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Directory::open_bound(&root, chain, anchor, &root.join("lookup.sock")).unwrap()
        };
        let origin = create("o");
        let verifier = &origin.state.verifier;
        let page = field("page", PAGE_BYTES);
        let position = verifier.verify_page(&page).unwrap().head;
        let announcement = verifier
            .sign_page(&SigningKey::from_bytes(&[31; 32]), position, position, &[])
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

        let fixture = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            fixture.chain.config.clone(),
            fixture.governance.clone(),
            FeeMode::LegacyMiner,
        )
        .unwrap();
        let policy = Policy {
            profile: crate::proofs::protocol_profile_fingerprint(),
            max_body_bytes: 4 * 1024 * 1024,
            slot_rule: crate::wire::SlotRule::Legacy,
            max_settlement_proof_bytes: 4096,
        };

        let exchange = |client: &Directory, server: &Directory, source: Id, upload| {
            let (dialer, listener) = UnixStream::pair().unwrap();
            for socket in [&dialer, &listener] {
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
            }
            let peer = |socket, identity| {
                Peer::new(
                    p2p::Session::from_test_peer_channel(
                        socket,
                        genesis.peer_binding(),
                        p2p::Budget::default(),
                        identity,
                        p2p::Role::Validator,
                    ),
                    &genesis,
                    policy,
                )
                .unwrap()
            };
            let mut dialer = peer(dialer, source);
            let mut listener = peer(listener, [7; 32]);
            thread::scope(|scope| {
                let worker = scope.spawn(move || {
                    let (request, message) = listener.receive_request().unwrap();
                    assert_eq!(
                        message,
                        Request::Header {
                            height: CAPABILITY_HEIGHT
                        }
                    );
                    server.mesh.serve(
                        &mut listener,
                        request,
                        &server.state,
                        Cancellation::default(),
                        |_| upload,
                    )
                });
                client
                    .mesh
                    .fetch(&mut dialer, &client.state, Cancellation::default())
                    .unwrap();
                drop(dialer);
                worker.join().unwrap().unwrap();
            });
        };
        let follower = create("f");
        exchange(&follower, &origin, [8; 32], false);
        assert_eq!(
            follower
                .state
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .lookup(&fingerprint),
            Ok(Reply::Syncing),
        );
        exchange(&follower, &origin, [8; 32], true);
        exchange(&follower, &origin, [8; 32], true);
        drop(origin);
        let fresh = create("n");
        exchange(&fresh, &follower, [9; 32], true);
        for replica in [&follower, &fresh] {
            assert!(matches!(
                replica
                    .state
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .lookup(&fingerprint),
                Ok(Reply::Found {
                    distinct_peers: 1,
                    ..
                })
            ));
        }

        let proof = field(
            "evidence",
            crate::eng2::transport::directory::EVIDENCE_BYTES,
        );
        follower.state.accept_evidence(&proof).unwrap();
        exchange(&fresh, &follower, [9; 32], true);
        assert_eq!(
            fresh
                .state
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .lookup(&fingerprint),
            Ok(Reply::Quarantined),
        );
        let journal = fresh.state.journal.clone();
        let binding = fresh.state.binding;
        drop(fresh);
        let verifier = Verifier::new(chain, anchor).unwrap();
        let reopened = Replica::open_signed(&journal, binding, &verifier).unwrap();
        assert_eq!(reopened.lookup(&fingerprint), Ok(Reply::Quarantined));
    }

    #[test]
    fn signed_inbox_activates_on_managed_lookup_socket_and_survives_restart() {
        fn input(path: &Path, bytes: &[u8]) {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        }
        fn lookup(path: &Path, fingerprint: Id) -> Vec<u8> {
            let mut socket = UnixStream::connect(path).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(&lookup::request(fingerprint)).unwrap();
            let mut bytes = Vec::new();
            socket
                .take(lookup::MAX_REPLY_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            bytes
        }
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../directory-wire/tests/fixtures/version-3.json"
        )))
        .unwrap();
        let field = |name: &str, maximum| {
            crate::eng2_operations::public_bytes(&vector[name], maximum).unwrap()
        };
        let chain = Chain::parse(
            vector["network"].as_str().unwrap(),
            vector["genesis"].as_str().unwrap(),
        )
        .unwrap();
        let anchor = field("anchor", 32).try_into().unwrap();
        let fingerprint = field("fingerprint", 32).try_into().unwrap();
        let key = SigningKey::from_bytes(&[31; 32]);
        let verifier = Verifier::new(chain, anchor).unwrap();
        let page = field("page", PAGE_BYTES);
        let head = verifier.verify_page(&page).unwrap().head;
        let announcement = verifier.sign_page(&key, head, head, &[]).unwrap();

        let mut name = [0; 12];
        getrandom::fill(&mut name).unwrap();
        let scratch = Scratch(
            Path::new("/tmp")
                .canonicalize()
                .unwrap()
                .join(format!("sid-{}", crate::local::hex(&name))),
        );
        let root = scratch.0.join("store");
        let managed = scratch.0.join("managed");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&scratch.0)
            .unwrap();
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new().mode(0o755).create(&managed).unwrap();
        fs::set_permissions(&managed, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = managed.join("lookup.sock");
        assert!(Directory::open_bound(&root, chain, anchor, &socket).is_err());
        fs::set_permissions(&managed, fs::Permissions::from_mode(0o700)).unwrap();
        let redirected = scratch.0.join("redirected");
        std::os::unix::fs::symlink(&managed, &redirected).unwrap();
        assert!(
            Directory::open_bound(&root, chain, anchor, &redirected.join("lookup.sock")).is_err()
        );
        fs::write(&socket, b"existing path").unwrap();
        assert!(Directory::open_bound(&root, chain, anchor, &socket).is_err());
        assert_eq!(fs::read(&socket).unwrap().as_slice(), b"existing path");
        fs::remove_file(&socket).unwrap();
        let directory = Directory::open_bound(&root, chain, anchor, &socket).unwrap();
        assert!(!root.join("eng2-directory/lookup.sock").exists());
        assert_eq!(
            Reply::decode(&lookup(&socket, fingerprint)),
            Ok(Reply::Syncing)
        );

        let inbox = root.join("eng2-directory/inbox");
        fs::DirBuilder::new().mode(0o700).create(&inbox).unwrap();
        let generation = inbox.join(crate::local::hex(&head.id));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&generation)
            .unwrap();
        input(&generation.join("0.page"), &page);
        input(&inbox.join("head.bin"), &announcement);
        directory.state.ingest(&inbox).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let reply = loop {
            let response = lookup(&socket, fingerprint);
            match Reply::decode(&response) {
                Ok(Reply::Found {
                    distinct_peers: 0, ..
                }) => break response,
                Ok(Reply::Syncing) if std::time::Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                other => panic!("unexpected directory lookup: {other:?}"),
            }
        };
        drop(directory);

        assert!(!socket.exists());
        let directory = Directory::open_bound(&root, chain, anchor, &socket).unwrap();
        assert_eq!(lookup(&socket, fingerprint), reply);
        drop(directory);
        assert!(!socket.exists());
    }
}

#[cfg(test)]
mod tls_tests;
