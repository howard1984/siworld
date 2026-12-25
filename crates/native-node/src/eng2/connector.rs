//! Native routing with eng-2 bindings, pinned peers and opt-in mesh ingress.
//!
//! Bootstrap destinations remain independently pinned. An inbound miner presents
//! a signed descriptor and completes the same encrypted hybrid authentication.

use super::{body::Policy, genesis::Genesis, transport::Peer};
use crate::{
    identity::{Descriptor, NativeIdentity, endpoint::SignedEndpoint},
    p2p::{self, AdmissionContext, Budget, Cancellation, ConnectionRole, ExpectedPeer, Role},
    wire::Hash,
};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
const PINNED_ROUTE: &[u8; 4] = b"SWP2";
const MINER_ROUTE: &[u8; 4] = b"SWP3";
const ADMISSION: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(20);
pub(crate) const MESH_PROTOCOL_VERSION: u16 = 2;
pub(crate) const MESH_RENEWAL_VERSION: u16 = 2;
const MESH_VERSION_REQUEST: u64 = 1;
const MESH_VERSION_RANGE: u8 = 0x67;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeshRoute {
    Session,
    Introduction,
    Probe,
    Renewal,
    BlockOnly,
}
impl MeshRoute {
    fn prelude(self) -> &'static [u8; 4] {
        match self {
            Self::Session => b"SWM1",
            Self::Introduction => b"SWM2",
            Self::Probe => b"SWM3",
            Self::Renewal => b"SWM4",
            Self::BlockOnly => b"SWM5",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteAdmission {
    Legacy,
    Mesh,
    MeshWithLegacy,
}

pub struct Connector {
    genesis: Arc<Genesis>,
    identity: Arc<NativeIdentity>,
    peers: BTreeMap<Hash, ExpectedPeer>,
    local: Hash,
    budget: Budget,
    policy: Policy,
    minimum_mesh_protocol: AtomicU16,
    pinned_routes: Option<BTreeMap<Hash, SocketAddr>>,
}
impl Connector {
    pub fn new(
        genesis: Arc<Genesis>,
        identity: Arc<NativeIdentity>,
        peers: Vec<ExpectedPeer>,
        budget: Budget,
        policy: Policy,
    ) -> Result<Self, p2p::Error> {
        let descriptor = identity
            .descriptor()
            .map_err(|_| p2p::Error::InvalidProtocol)?;
        if descriptor.binding() != genesis.peer_binding()
            || peers.len() > 16
            || policy.profile != crate::proofs::protocol_profile_fingerprint()
            || policy.max_body_bytes == 0
            || policy.max_settlement_proof_bytes == 0
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        let local = descriptor.fingerprint();
        let mut known = BTreeMap::new();
        for peer in peers {
            if !peer.independently_pinned()
                || peer.descriptor().binding() != genesis.peer_binding()
                || peer.fingerprint() == local
                || known.insert(peer.fingerprint(), peer).is_some()
            {
                return Err(p2p::Error::InvalidProtocol);
            }
        }
        Ok(Self {
            genesis,
            identity,
            peers: known,
            local,
            budget,
            policy,
            minimum_mesh_protocol: AtomicU16::new(1),
            pinned_routes: None,
        })
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn set_minimum_mesh_protocol(&self, version: u16) {
        self.minimum_mesh_protocol.store(version, Ordering::Release);
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn with_pinned_routes(mut self, routes: Option<BTreeMap<Hash, SocketAddr>>) -> Self {
        self.pinned_routes = routes;
        self
    }

    fn negotiate_mesh_protocol(
        &self,
        peer: &mut Peer<p2p::NativeTlsChannel>,
        initiator: bool,
        started: Instant,
        cancel: Cancellation,
    ) -> Result<u16, p2p::Error> {
        let minimum = self.minimum_mesh_protocol.load(Ordering::Acquire);
        let deadline = p2p::Deadline::from_started(started, ADMISSION, cancel);
        let mut local = [MESH_VERSION_RANGE, 0, 0, 0, 0];
        local[1..3].copy_from_slice(&minimum.to_le_bytes());
        local[3..].copy_from_slice(&MESH_PROTOCOL_VERSION.to_le_bytes());
        if initiator {
            peer.send_application_before(MESH_VERSION_REQUEST, &local, &deadline)?;
        }
        let (request, remote, _charge) = peer.receive_application_before(&deadline, local.len())?;
        let [MESH_VERSION_RANGE, min_lo, min_hi, max_lo, max_hi] = remote.as_slice() else {
            return Err(p2p::Error::InvalidProtocol);
        };
        if request != MESH_VERSION_REQUEST {
            return Err(p2p::Error::InvalidProtocol);
        }
        let version = common_mesh_version(
            minimum,
            MESH_PROTOCOL_VERSION,
            u16::from_le_bytes([*min_lo, *min_hi]),
            u16::from_le_bytes([*max_lo, *max_hi]),
        )
        .ok_or(p2p::Error::InvalidProtocol)?;
        if !initiator {
            peer.send_application_before(MESH_VERSION_REQUEST, &local, &deadline)?;
        }
        Ok(version)
    }
    /// One dial, with no credential retry or unpinned bootstrap discovery.
    pub fn connect(
        &self,
        endpoint: SocketAddr,
        peer: Hash,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        let expected = self.peers.get(&peer).ok_or(p2p::Error::Unconfigured)?;
        let route = if role == Role::Miner {
            MINER_ROUTE
        } else {
            PINNED_ROUTE
        };
        self.connect_route(endpoint, expected.clone(), route, role, cancel)
    }

    pub(crate) fn introduce(
        &self,
        endpoint: SocketAddr,
        peer: ExpectedPeer,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        if !peer.independently_pinned()
            || peer.descriptor().binding() != self.genesis.peer_binding()
            || peer.fingerprint() == self.local
        {
            return Err(p2p::Error::Unconfigured);
        }
        self.connect_route(
            endpoint,
            peer,
            MeshRoute::Introduction.prelude(),
            role,
            cancel,
        )
    }

    pub(crate) fn connect_seed(
        &self,
        endpoint: SocketAddr,
        expected: ExpectedPeer,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        if !expected.independently_pinned()
            || expected.descriptor().binding() != self.genesis.peer_binding()
            || expected.fingerprint() == self.local
        {
            return Err(p2p::Error::Unconfigured);
        }
        self.connect_route(
            endpoint,
            expected,
            MeshRoute::Session.prelude(),
            role,
            cancel,
        )
    }

    pub(crate) fn connect_mesh(
        &self,
        endpoint: &SignedEndpoint,
        destination: SocketAddr,
        route: MeshRoute,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        let expected = ExpectedPeer::from_signed_endpoint(endpoint);
        if expected.fingerprint() == self.local
            || expected.descriptor().binding() != self.genesis.peer_binding()
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        self.connect_route(destination, expected, route.prelude(), role, cancel)
    }

    #[cfg(feature = "eng2-runtime")]
    pub(crate) fn connect_renewal(
        &self,
        endpoint: SocketAddr,
        expected: ExpectedPeer,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        if expected.fingerprint() == self.local
            || expected.descriptor().binding() != self.genesis.peer_binding()
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        self.connect_route(
            endpoint,
            expected,
            MeshRoute::Renewal.prelude(),
            role,
            cancel,
        )
    }

    fn connect_route(
        &self,
        endpoint: SocketAddr,
        expected: ExpectedPeer,
        prelude: &[u8; 4],
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        if cancel.is_cancelled() {
            return Err(p2p::Error::Unavailable);
        }
        if let Some(routes) = &self.pinned_routes
            && (!expected.independently_pinned()
                || routes.get(&expected.fingerprint()) != Some(&endpoint)
                || !matches!(prelude, b"SWM1" | b"SWM4"))
        {
            return Err(p2p::Error::Unconfigured);
        }
        let started = Instant::now();
        let mut socket = TcpStream::connect_timeout(&endpoint, ADMISSION)
            .map_err(|_| p2p::Error::Unavailable)?;
        configure(&socket)?;
        let _route_charge = self
            .budget
            .reserve(crate::identity::DESCRIPTOR_BYTES + 4096)?;
        let mut route = [0; 36];
        route[..4].copy_from_slice(prelude);
        route[4..].copy_from_slice(&self.local);
        route_io(&mut socket, &mut route, true, started, &cancel)?;
        if prelude != PINNED_ROUTE {
            let mut descriptor = self
                .identity
                .descriptor()
                .map_err(|_| p2p::Error::InvalidProtocol)?
                .encode();
            route_io(&mut socket, &mut descriptor, true, started, &cancel)?;
        }
        let admission = AdmissionContext::new_started(
            expected,
            ConnectionRole::Initiator,
            cancel.clone(),
            started,
        );
        let mut peer = Peer::establish(
            socket,
            self.identity.clone(),
            &admission,
            role,
            self.budget.clone(),
            &self.genesis,
            self.policy,
        )?;
        if prelude != PINNED_ROUTE && prelude != MINER_ROUTE {
            let version = self.negotiate_mesh_protocol(&mut peer, true, started, cancel.clone())?;
            let block_only = prelude == MeshRoute::BlockOnly.prelude();
            if (prelude == MeshRoute::Renewal.prelude() || block_only)
                && version < MESH_RENEWAL_VERSION
            {
                return Err(p2p::Error::InvalidProtocol);
            }
            if block_only {
                peer.negotiate_block_only(
                    version,
                    true,
                    &p2p::Deadline::from_started(started, ADMISSION, cancel),
                )?;
            } else if prelude == MeshRoute::Session.prelude()
                || prelude == MeshRoute::Renewal.prelude()
            {
                peer.set_mesh_protocol(version);
            }
        }
        Ok(peer)
    }
    /// The listener owner must bound workers before calling this method. The
    /// acceptance instant is captured before routing and never refreshed.
    pub fn accept(
        &self,
        socket: TcpStream,
        started: Instant,
        role: Role,
        cancel: Cancellation,
    ) -> Result<Peer<p2p::NativeTlsChannel>, p2p::Error> {
        self.accept_routed(socket, started, role, cancel, RouteAdmission::Legacy)
            .map(|(peer, _)| peer)
    }

    pub(crate) fn accept_routed(
        &self,
        mut socket: TcpStream,
        started: Instant,
        role: Role,
        cancel: Cancellation,
        admission: RouteAdmission,
    ) -> Result<(Peer<p2p::NativeTlsChannel>, Option<MeshRoute>), p2p::Error> {
        configure(&socket)?;
        let _route_charge = self
            .budget
            .reserve(crate::identity::DESCRIPTOR_BYTES + 4096)?;
        let mut route = [0; 36];
        route_io(&mut socket, &mut route, false, started, &cancel)?;
        let hint: Hash = route[4..].try_into().expect("fixed routing fingerprint");
        if hint == self.local {
            return Err(p2p::Error::InvalidProtocol);
        }
        let prelude = &route[..4];
        let mesh = [
            MeshRoute::Session,
            MeshRoute::Introduction,
            MeshRoute::Probe,
            MeshRoute::Renewal,
            MeshRoute::BlockOnly,
        ]
        .into_iter()
        .find(|route| route.prelude() == prelude);
        if matches!(
            (mesh, admission),
            (Some(_), RouteAdmission::Legacy) | (None, RouteAdmission::Mesh)
        ) {
            return Err(p2p::Error::InvalidProtocol);
        }
        if mesh == Some(MeshRoute::BlockOnly)
            && (!matches!(role, Role::Miner | Role::Wallet) || self.pinned_routes.is_some())
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        let presented = if prelude == MINER_ROUTE || mesh.is_some() {
            let mut bytes = [0; crate::identity::DESCRIPTOR_BYTES];
            route_io(&mut socket, &mut bytes, false, started, &cancel)?;
            let descriptor = Descriptor::decode(&bytes, &self.genesis.peer_binding())
                .map_err(|_| p2p::Error::InvalidProtocol)?;
            if descriptor.fingerprint() != hint {
                return Err(p2p::Error::InvalidProtocol);
            }
            Some(descriptor)
        } else if prelude == PINNED_ROUTE {
            None
        } else {
            return Err(p2p::Error::InvalidProtocol);
        };
        let expected = match self.peers.get(&hint) {
            Some(expected) => expected.clone(),
            None => p2p::ExpectedPeer::from_presented_descriptor(
                self.genesis.peer_binding(),
                presented.ok_or(p2p::Error::InvalidProtocol)?,
            )?,
        };
        let public_miner = mesh.is_none() && !expected.independently_pinned();
        let admission = AdmissionContext::new_started(
            expected,
            ConnectionRole::Responder,
            cancel.clone(),
            started,
        );
        let mut peer = Peer::establish(
            socket,
            self.identity.clone(),
            &admission,
            role,
            self.budget.clone(),
            &self.genesis,
            self.policy,
        )?;
        if public_miner && peer.role() != Role::Miner {
            return Err(p2p::Error::InvalidProtocol);
        }
        if let Some(route) = mesh {
            let version =
                self.negotiate_mesh_protocol(&mut peer, false, started, cancel.clone())?;
            if matches!(route, MeshRoute::Renewal | MeshRoute::BlockOnly)
                && version < MESH_RENEWAL_VERSION
            {
                return Err(p2p::Error::InvalidProtocol);
            }
            if route == MeshRoute::BlockOnly {
                peer.negotiate_block_only(
                    version,
                    false,
                    &p2p::Deadline::from_started(started, ADMISSION, cancel),
                )?;
            } else if matches!(route, MeshRoute::Session | MeshRoute::Renewal) {
                peer.set_mesh_protocol(version);
            }
        }
        Ok((peer, mesh))
    }
}

fn common_mesh_version(
    local_minimum: u16,
    local_maximum: u16,
    remote_minimum: u16,
    remote_maximum: u16,
) -> Option<u16> {
    let maximum = local_maximum.min(remote_maximum);
    (remote_minimum > 0 && maximum >= local_minimum.max(remote_minimum)).then_some(maximum)
}

fn configure(socket: &TcpStream) -> Result<(), p2p::Error> {
    socket
        .set_read_timeout(Some(POLL))
        .and_then(|_| socket.set_write_timeout(Some(POLL)))
        .map_err(|_| p2p::Error::Unavailable)
}
fn route_io(
    socket: &mut TcpStream,
    bytes: &mut [u8],
    write: bool,
    started: Instant,
    cancel: &Cancellation,
) -> Result<(), p2p::Error> {
    let mut offset = 0;
    while offset < bytes.len() {
        if cancel.is_cancelled() || started.elapsed() >= ADMISSION {
            return Err(p2p::Error::Unavailable);
        }
        let result = if write {
            socket.write(&bytes[offset..])
        } else {
            socket.read(&mut bytes[offset..])
        };
        match result {
            Ok(0) => return Err(p2p::Error::Unavailable),
            Ok(count) => offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(p2p::Error::Unavailable),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{eng2::genesis::FeeMode, identity::PeerPin};
    use std::{
        net::{Ipv4Addr, TcpListener},
        sync::atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn mesh_protocol_requires_an_overlapping_version_range() {
        assert_eq!(common_mesh_version(1, 1, 1, 1), Some(1));
        assert_eq!(common_mesh_version(2, 4, 1, 3), Some(3));
        assert_eq!(common_mesh_version(2, 4, 1, 1), None);
        assert_eq!(common_mesh_version(1, 1, 2, 2), None);
        assert_eq!(common_mesh_version(1, 1, 0, 1), None);
        assert_eq!(common_mesh_version(1, 4, 3, 2), None);
    }
    fn genesis() -> Arc<Genesis> {
        let state = crate::eng2::snapshot::tests::bootstrap();
        Arc::new(
            Genesis::seal(
                state.chain.config.clone(),
                state.governance.clone(),
                FeeMode::LegacyMiner,
            )
            .unwrap(),
        )
    }
    fn identity(g: &Genesis) -> Arc<NativeIdentity> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "eng2-connector-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let result =
            NativeIdentity::initialize(&path.canonicalize().unwrap(), g.peer_binding()).unwrap();
        std::fs::remove_dir_all(path).unwrap();
        Arc::new(result)
    }
    fn expected(identity: &NativeIdentity, g: &Genesis) -> ExpectedPeer {
        let descriptor = identity.descriptor().unwrap();
        let pin = PeerPin::from_trusted_descriptor(&descriptor, &g.peer_binding()).unwrap();
        ExpectedPeer::from_pinned_descriptor(g.peer_binding(), descriptor, pin).unwrap()
    }
    fn policy() -> Policy {
        Policy {
            profile: crate::proofs::protocol_profile_fingerprint(),
            max_body_bytes: 4 * 1024 * 1024,
            slot_rule: crate::wire::SlotRule::Legacy,
            max_settlement_proof_bytes: 4096,
        }
    }
    fn exchange(
        role: Role,
        registered: bool,
        admission: RouteAdmission,
    ) -> (Result<(), p2p::Error>, Result<(), p2p::Error>) {
        let g = genesis();
        let a = identity(&g);
        let b = identity(&g);
        let target = expected(&b, &g);
        let fingerprint = target.fingerprint();
        let server_peers = if registered {
            vec![expected(&a, &g)]
        } else {
            vec![]
        };
        let client =
            Connector::new(g.clone(), a, vec![target], Budget::default(), policy()).unwrap();
        let server =
            Connector::new(g.clone(), b, server_peers, Budget::default(), policy()).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let (mut peer, _) = server.accept_routed(
                socket,
                Instant::now(),
                Role::Validator,
                Cancellation::default(),
                admission,
            )?;
            let (request, message) = peer.receive_request()?;
            if request != 1
                || message
                    != (super::super::transport::Request::Tip {
                        height: 0,
                        id: g.id(),
                    })
            {
                return Err(p2p::Error::InvalidProtocol);
            }
            Ok(())
        });
        let result = client
            .connect(endpoint, fingerprint, role, Cancellation::default())
            .and_then(|mut peer| peer.advertise_tip(1, 0, client.genesis.id()));
        (result, thread.join().unwrap())
    }
    #[test]
    fn ordinary_miner_joins_without_a_manual_peer_pin_and_completes_hybrid_auth() {
        let (a, b) = exchange(Role::Miner, false, RouteAdmission::Legacy);
        a.unwrap();
        b.unwrap();
    }
    #[test]
    fn independently_pinned_service_uses_the_existing_pinned_route() {
        let (a, b) = exchange(Role::Validator, true, RouteAdmission::Legacy);
        a.unwrap();
        b.unwrap();
    }
    #[test]
    fn unknown_validator_cannot_use_open_miner_ingress() {
        let (a, b) = exchange(Role::Validator, false, RouteAdmission::Legacy);
        assert!(a.is_err());
        assert!(matches!(b, Err(p2p::Error::InvalidProtocol)));
    }
    #[test]
    fn mesh_listener_accepts_legacy_routes_only_with_compatibility_enabled() {
        for (role, pinned) in [(Role::Miner, false), (Role::Validator, true)] {
            let (client, server) = exchange(role, pinned, RouteAdmission::Mesh);
            assert!(client.is_err());
            assert!(matches!(server, Err(p2p::Error::InvalidProtocol)));
            let (client, server) = exchange(role, pinned, RouteAdmission::MeshWithLegacy);
            client.unwrap();
            server.unwrap();
        }
    }

    #[test]
    fn block_only_denies_bootstrap_without_changing_the_normal_session_route() {
        use crate::eng2::transport::Request;
        let g = genesis();
        let client_identity = identity(&g);
        let server_identity = identity(&g);
        let server_pin = expected(&server_identity, &g);
        let client = Connector::new(
            g.clone(),
            client_identity,
            vec![server_pin.clone()],
            Budget::default(),
            policy(),
        )
        .unwrap();
        let server = Connector::new(
            g.clone(),
            server_identity,
            vec![],
            Budget::default(),
            policy(),
        )
        .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server_worker = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let (mut limited, route) = server
                .accept_routed(
                    socket,
                    Instant::now(),
                    Role::Miner,
                    Cancellation::default(),
                    RouteAdmission::Mesh,
                )
                .unwrap();
            assert!(route == Some(MeshRoute::BlockOnly));
            assert!(limited.is_block_only());
            assert_eq!(limited.receive_request().unwrap(), (4, Request::GetTip));
            limited.advertise_tip(4, 0, g.id()).unwrap();
            assert!(matches!(
                limited.receive_request(),
                Err(p2p::Error::InvalidProtocol)
            ));
            drop(limited);

            let (socket, _) = listener.accept().unwrap();
            let (mut normal, route) = server
                .accept_routed(
                    socket,
                    Instant::now(),
                    Role::Miner,
                    Cancellation::default(),
                    RouteAdmission::Mesh,
                )
                .unwrap();
            assert!(route == Some(MeshRoute::Session));
            assert!(!normal.is_block_only());
            assert_eq!(normal.receive_request().unwrap(), (2, Request::GetTip));
            normal.advertise_tip(2, 0, g.id()).unwrap();
        });
        let mut limited = client
            .connect_route(
                endpoint,
                server_pin.clone(),
                MeshRoute::BlockOnly.prelude(),
                Role::Miner,
                Cancellation::default(),
            )
            .unwrap();
        assert!(limited.is_block_only());
        assert_eq!(limited.fetch_tip(4).unwrap(), (0, client.genesis.id()));
        assert!(limited.fetch_bootstrap_manifest(5).is_err());
        drop(limited);

        let mut normal = client
            .connect_seed(endpoint, server_pin, Role::Miner, Cancellation::default())
            .unwrap();
        assert!(!normal.is_block_only());
        assert_eq!(normal.fetch_tip(2).unwrap(), (0, client.genesis.id()));
        server_worker.join().unwrap();
    }

    #[test]
    fn cancelled_dial_and_unknown_target_do_not_create_a_socket() {
        let g = genesis();
        let a = identity(&g);
        let b = identity(&g);
        let target = expected(&b, &g);
        let fingerprint = target.fingerprint();
        let connector = Connector::new(g, a, vec![target], Budget::default(), policy()).unwrap();
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let cancel = Cancellation::default();
        cancel.cancel();
        assert!(matches!(
            connector.connect(endpoint, fingerprint, Role::Miner, cancel),
            Err(p2p::Error::Unavailable)
        ));
        assert!(matches!(
            connector.connect(endpoint, [0; 32], Role::Miner, Cancellation::default()),
            Err(p2p::Error::Unconfigured)
        ));
    }
}
