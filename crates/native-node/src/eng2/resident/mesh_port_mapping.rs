//! Short-lived router mappings for the resident TCP listener.

mod gateway;
mod upnp;

use super::{
    config::{Configuration, MeshLimits},
    mesh_discovery::Discovery,
};
use crate::{identity::endpoint::public_endpoint, p2p::Cancellation};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ROUTER_PORT: u16 = 5351;
const LIFETIME: u32 = 600;
const RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
    Pcp,
    NatPmp,
    Upnp,
}

impl Protocol {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Pcp => "pcp",
            Self::NatPmp => "nat-pmp",
            Self::Upnp => "upnp",
        }
    }
}

#[derive(Clone, Copy)]
struct Lease {
    endpoint: SocketAddr,
    lifetime: u32,
    protocol: Protocol,
}

pub(super) struct Router {
    socket: UdpSocket,
    client: Ipv4Addr,
    port: u16,
    nonce: [u8; 12],
    gateway: Ipv4Addr,
    upnp: Option<upnp::Gateway>,
}

impl Router {
    fn open(gateway: Ipv4Addr, listener: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((gateway, ROUTER_PORT))?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        socket.set_write_timeout(Some(Duration::from_millis(500)))?;
        let SocketAddr::V4(local) = socket.local_addr()? else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };
        if !local.ip().is_private()
            || (!listener.ip().is_unspecified() && listener.ip() != *local.ip())
        {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| io::ErrorKind::Other)?;
        Ok(Self {
            socket,
            client: *local.ip(),
            port: listener.port(),
            nonce,
            gateway,
            upnp: None,
        })
    }

    fn exchange<const N: usize>(&self, request: &[u8], minimum: usize) -> Option<([u8; N], usize)> {
        let mut response = [0; N];
        self.socket.send(request).ok()?;
        let received = self.socket.recv(&mut response).ok()?;
        (received >= minimum).then_some((response, received))
    }

    fn pcp(&self, previous: Option<&Lease>, lifetime: u32) -> Option<Lease> {
        let mut packet = [0; 60];
        packet[0] = 2;
        packet[1] = 1;
        packet[4..8].copy_from_slice(&lifetime.to_be_bytes());
        packet[8..24].copy_from_slice(&self.client.to_ipv6_mapped().octets());
        packet[24..36].copy_from_slice(&self.nonce);
        packet[36] = 6; // TCP
        packet[40..42].copy_from_slice(&self.port.to_be_bytes());
        if let Some(previous) = previous {
            packet[42..44].copy_from_slice(&previous.endpoint.port().to_be_bytes());
            if let SocketAddr::V4(address) = previous.endpoint {
                packet[44..60].copy_from_slice(&address.ip().to_ipv6_mapped().octets());
            }
        } else {
            packet[42..44].copy_from_slice(&self.port.to_be_bytes());
        }
        let (response, _) = self.exchange::<128>(&packet, 60)?;
        self.pcp_response(&response[..60], lifetime)
    }

    fn pcp_response(&self, response: &[u8], requested: u32) -> Option<Lease> {
        if response[..4] != [2, 0x81, 0, 0]
            || response[24..36] != self.nonce
            || response[36..40] != [6, 0, 0, 0]
            || response[40..42] != self.port.to_be_bytes()
        {
            return None;
        }
        let lifetime = u32::from_be_bytes(response[4..8].try_into().ok()?);
        let port = u16::from_be_bytes(response[42..44].try_into().ok()?);
        let bytes: [u8; 16] = response[44..60].try_into().ok()?;
        let external = Ipv6Addr::from(bytes).to_ipv4_mapped()?;
        lease(external, port, lifetime, requested, Protocol::Pcp)
    }

    fn nat_pmp(&self, previous: Option<&Lease>, lifetime: u32) -> Option<Lease> {
        let address = if lifetime == 0 {
            Ipv4Addr::UNSPECIFIED
        } else {
            let (response, size) = self.exchange::<64>(&[0, 0], 12)?;
            if size != 12 || response[..4] != [0, 128, 0, 0] {
                return None;
            }
            Ipv4Addr::new(response[8], response[9], response[10], response[11])
        };
        let port = if lifetime == 0 {
            0
        } else {
            previous.map_or(self.port, |lease| lease.endpoint.port())
        };
        let mut packet = [0; 12];
        packet[1] = 2; // TCP mapping
        packet[4..6].copy_from_slice(&self.port.to_be_bytes());
        packet[6..8].copy_from_slice(&port.to_be_bytes());
        packet[8..12].copy_from_slice(&lifetime.to_be_bytes());
        let (response, size) = self.exchange::<64>(&packet, 16)?;
        if size != 16
            || response[..4] != [0, 130, 0, 0]
            || response[8..10] != self.port.to_be_bytes()
        {
            return None;
        }
        let external_port = u16::from_be_bytes(response[10..12].try_into().ok()?);
        let lifetime_granted = u32::from_be_bytes(response[12..16].try_into().ok()?);
        lease(
            address,
            external_port,
            lifetime_granted,
            lifetime,
            Protocol::NatPmp,
        )
    }

    fn upnp(&mut self) -> Option<Lease> {
        if self.upnp.is_none() {
            self.upnp = upnp::Gateway::discover(self.gateway, self.client, &self.nonce);
        }
        let gateway = self.upnp.as_ref()?;
        let (external, duration) = gateway.map(self.client, self.port, LIFETIME)?;
        lease(external, self.port, duration, LIFETIME, Protocol::Upnp)
    }

    fn renew(&mut self, previous: Option<&Lease>, stop: &Cancellation) -> Option<Lease> {
        match previous.map(|lease| lease.protocol) {
            Some(Protocol::Pcp) => self.pcp(previous, LIFETIME),
            Some(Protocol::NatPmp) => self.nat_pmp(previous, LIFETIME),
            Some(Protocol::Upnp) => self.upnp(),
            None => {
                let mut mapping = self.pcp(None, LIFETIME);
                if mapping.is_none() && !stop.is_cancelled() {
                    mapping = self.nat_pmp(None, LIFETIME);
                }
                if mapping.is_none() && !stop.is_cancelled() {
                    mapping = self.upnp();
                }
                mapping
            }
        }
    }

    fn remove(&self, lease: &Lease) {
        match lease.protocol {
            Protocol::Pcp => {
                let _ = self.pcp(Some(lease), 0);
            }
            Protocol::NatPmp => {
                let _ = self.nat_pmp(Some(lease), 0);
            }
            Protocol::Upnp => {
                if let Some(gateway) = &self.upnp {
                    gateway.remove(self.client, self.port);
                }
            }
        }
    }
}

pub(super) struct Preparation {
    pub listener: Option<TcpListener>,
    pub router: Result<Option<Router>, &'static str>,
}

pub(super) fn prepare(config: &mut Configuration) -> Preparation {
    let mut listener = None;
    let router = (|| {
        if !config.mesh_port_mapping {
            return Ok(None);
        }
        let gateway = config
            .mesh_port_mapping_gateway
            .or_else(gateway::default_ipv4)
            .ok_or("private_gateway_unavailable")?;
        let endpoint = match config.listen {
            Some(endpoint) => endpoint,
            None => {
                let route = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                    .and_then(|socket| {
                        socket.connect((gateway, ROUTER_PORT))?;
                        socket.local_addr()
                    })
                    .map_err(|_| "listener_route_unavailable")?;
                let SocketAddr::V4(route) = route else {
                    return Err("listener_route_unavailable");
                };
                if !route.ip().is_private() {
                    return Err("listener_route_unavailable");
                }
                let socket =
                    TcpListener::bind((*route.ip(), 0)).map_err(|_| "listener_unavailable")?;
                socket
                    .set_nonblocking(true)
                    .map_err(|_| "listener_unavailable")?;
                let endpoint = socket.local_addr().map_err(|_| "listener_unavailable")?;
                listener = Some(socket);
                endpoint
            }
        };
        let router = Router::open(gateway, endpoint).map_err(|_| "listener_route_unavailable")?;
        if listener.is_some() {
            config.listen = Some(endpoint);
            config.mesh_limits = Some(MeshLimits {
                inbound: 4,
                inbound_ceiling: Some(4),
            });
        }
        Ok(Some(router))
    })();
    if router.is_err() {
        listener = None;
    }
    Preparation { listener, router }
}

fn lease(
    ip: Ipv4Addr,
    port: u16,
    granted: u32,
    requested: u32,
    protocol: Protocol,
) -> Option<Lease> {
    let endpoint = SocketAddr::V4(SocketAddrV4::new(ip, port));
    (requested > 0 && granted > 0 && port > 0 && !ip.is_unspecified() && !ip.is_multicast())
        .then_some(Lease {
            endpoint,
            lifetime: granted.min(requested),
            protocol,
        })
}

pub(super) struct Worker {
    cancel: Cancellation,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(
        mut router: Router,
        discovery: Arc<Discovery>,
        parent: &Cancellation,
    ) -> io::Result<Self> {
        let cancel = parent.child();
        let stop = cancel.clone();
        let handle = thread::Builder::new()
            .name("eng2-port-mapping".into())
            .spawn(move || {
                let mut current = None::<(Lease, Instant)>;
                let mut next = Instant::now();
                while !stop.is_cancelled() {
                    let now = Instant::now();
                    if now < next {
                        thread::sleep((next - now).min(Duration::from_millis(100)));
                        continue;
                    }
                    if current.as_ref().is_some_and(|(_, ends)| now >= *ends) {
                        let _ = discovery.set_mapped_endpoint(None, Some("lease_expired"));
                        if let Some((lease, _)) = current.take() {
                            // A lost renewal reply can leave a remote lease
                            // alive beyond its conservative local deadline.
                            router.remove(&lease);
                        }
                        router.upnp = None;
                        if stop.is_cancelled() {
                            break;
                        }
                    }
                    let previous = current.as_ref().map(|(lease, _)| lease);
                    let now = Instant::now();
                    if let Some(lease) = router.renew(previous, &stop) {
                        let duration = Duration::from_secs(u64::from(lease.lifetime));
                        let until = now + duration;
                        // PCP and NAT-PMP update the same mapping for this
                        // internal port. Deleting the old external endpoint
                        // after a changed reply could delete the new lease.
                        let reason = (!public_endpoint(lease.endpoint))
                            .then_some("non_public_external_address");
                        if discovery
                            .set_mapped_endpoint(
                                Some((lease.endpoint, until, lease.protocol)),
                                reason,
                            )
                            .is_err()
                        {
                            router.remove(&lease);
                            break;
                        }
                        next = now + duration / 2;
                        current = Some((lease, until));
                    } else {
                        let reason = if current.is_some() {
                            "renewal_failed"
                        } else {
                            "mapping_unavailable"
                        };
                        let _ = discovery.set_mapping_failure(Some(reason));
                        if current.is_none() {
                            router.upnp = None;
                        }
                        next = current
                            .as_ref()
                            .map_or(now + RETRY, |(_, until)| (now + RETRY).min(*until));
                    }
                }
                let _ = discovery.set_mapped_endpoint(None, None);
                if let Some((lease, _)) = current {
                    router.remove(&lease);
                }
            })?;
        Ok(Self {
            cancel,
            handle: Some(handle),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_router() -> (Router, UdpSocket) {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.connect(server.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        (
            Router {
                socket,
                client: Ipv4Addr::new(192, 168, 1, 2),
                port: 8243,
                nonce: [11; 12],
                gateway: Ipv4Addr::LOCALHOST,
                upnp: None,
            },
            server,
        )
    }

    fn pcp_reply(request: &[u8], external: Ipv4Addr, port: u16, lifetime: u32) -> [u8; 60] {
        let mut reply = [0; 60];
        reply[..4].copy_from_slice(&[2, 0x81, 0, 0]);
        reply[4..8].copy_from_slice(&lifetime.to_be_bytes());
        reply[24..42].copy_from_slice(&request[24..42]);
        reply[42..44].copy_from_slice(&port.to_be_bytes());
        reply[44..60].copy_from_slice(&external.to_ipv6_mapped().octets());
        reply
    }

    #[test]
    fn mesh_pcp_reply_matches_mapping_nonce_protocol_and_local_port() {
        let (router, _) = fixture_router();
        let mut response = [0; 60];
        response[..4].copy_from_slice(&[2, 0x81, 0, 0]);
        response[4..8].copy_from_slice(&600u32.to_be_bytes());
        response[24..36].copy_from_slice(&router.nonce);
        response[36] = 6;
        response[40..42].copy_from_slice(&router.port.to_be_bytes());
        response[42..44].copy_from_slice(&8244u16.to_be_bytes());
        response[44..60].copy_from_slice(&Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped().octets());
        let accepted = router.pcp_response(&response, 600).unwrap();
        assert_eq!(accepted.endpoint.port(), 8244);
        assert!(router.pcp_response(&response, 0).is_none());
        response[24] ^= 1;
        assert!(router.pcp_response(&response, 600).is_none());
    }

    #[test]
    fn pcp_renews_the_same_mapping_and_removes_the_latest_granted_endpoint() {
        let (mut router, server) = fixture_router();
        let fake = thread::spawn(move || {
            let mut packet = [0; 60];
            for (suggested, granted, lifetime) in [(8243, 8244, 20), (8244, 8245, 20), (8245, 0, 0)]
            {
                let (len, source) = server.recv_from(&mut packet).unwrap();
                assert_eq!(len, 60);
                assert_eq!(&packet[..4], &[2, 1, 0, 0]);
                assert_eq!(packet[36], 6);
                assert_eq!(u16::from_be_bytes(packet[40..42].try_into().unwrap()), 8243);
                assert_eq!(
                    u16::from_be_bytes(packet[42..44].try_into().unwrap()),
                    suggested
                );
                assert_eq!(
                    u32::from_be_bytes(packet[4..8].try_into().unwrap()),
                    if lifetime == 0 { 0 } else { LIFETIME }
                );
                server
                    .send_to(
                        &pcp_reply(&packet, Ipv4Addr::new(1, 1, 1, 1), granted, lifetime),
                        source,
                    )
                    .unwrap();
            }
        });
        let stop = Cancellation::default();
        let lease = router.renew(None, &stop).unwrap();
        assert!(lease.protocol == Protocol::Pcp);
        assert_eq!(lease.lifetime, 20);
        let renewed = router.renew(Some(&lease), &stop).unwrap();
        assert_eq!(renewed.endpoint.port(), 8245);
        router.remove(&renewed);
        fake.join().unwrap();
    }

    #[test]
    fn nat_pmp_fallback_reports_shared_leases_and_deletes_only_its_tcp_mapping() {
        let (mut router, server) = fixture_router();
        let fake = thread::spawn(move || {
            let mut packet = [0; 60];
            let (len, source) = server.recv_from(&mut packet).unwrap();
            assert_eq!(len, 60);
            server.send_to(&[0, 0x81], source).unwrap();

            let (len, source) = server.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..len], &[0, 0]);
            server
                .send_to(&[0, 128, 0, 0, 0, 0, 0, 1, 100, 64, 0, 5], source)
                .unwrap();

            for (wanted_port, lifetime) in [(8243u16, LIFETIME), (0u16, 0)] {
                let (len, source) = server.recv_from(&mut packet).unwrap();
                assert_eq!(len, 12);
                assert_eq!(&packet[..4], &[0, 2, 0, 0]);
                assert_eq!(&packet[4..6], &8243u16.to_be_bytes());
                assert_eq!(&packet[6..8], &wanted_port.to_be_bytes());
                assert_eq!(&packet[8..12], &lifetime.to_be_bytes());
                let mut reply = [0, 130, 0, 0, 0, 0, 0, 1, 0x20, 0x33, 0x20, 0x34, 0, 0, 0, 0];
                reply[12..16].copy_from_slice(&lifetime.to_be_bytes());
                server.send_to(&reply, source).unwrap();
            }
        });
        let lease = router.renew(None, &Cancellation::default()).unwrap();
        assert!(lease.protocol == Protocol::NatPmp);
        assert!(!public_endpoint(lease.endpoint));
        router.remove(&lease);
        fake.join().unwrap();
    }

    #[test]
    fn router_rejection_and_a_failed_renewal_do_not_create_a_lease() {
        let (mut router, server) = fixture_router();
        let fake = thread::spawn(move || {
            let mut packet = [0; 60];
            let (_, address) = server.recv_from(&mut packet).unwrap();
            let mut reject = pcp_reply(&packet, Ipv4Addr::new(1, 1, 1, 1), 8243, 50);
            reject[3] = 2;
            server.send_to(&reject, address).unwrap();

            let (_, address) = server.recv_from(&mut packet).unwrap();
            let granted = pcp_reply(&packet, Ipv4Addr::new(1, 1, 1, 1), 8243, 50);
            server.send_to(&granted, address).unwrap();
            // Allow the renewal request to arrive but withhold its reply.
            let (_, _) = server.recv_from(&mut packet).unwrap();
        });
        assert!(router.pcp(None, LIFETIME).is_none());
        let granted = router.pcp(None, LIFETIME).unwrap();
        assert!(
            router
                .renew(Some(&granted), &Cancellation::default())
                .is_none()
        );
        fake.join().unwrap();
    }

    #[test]
    fn unsupported_router_leaves_no_active_mapping() {
        let (mut router, server) = fixture_router();
        let fake = thread::spawn(move || {
            let mut packet = [0; 60];
            let (len, source) = server.recv_from(&mut packet).unwrap();
            assert_eq!(len, 60);
            server.send_to(&[2, 0x81, 0, 1], source).unwrap();
            let (len, source) = server.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..len], &[0, 0]);
            server.send_to(&[0, 128, 0, 1], source).unwrap();
        });
        assert!(router.renew(None, &Cancellation::default()).is_none());
        fake.join().unwrap();
    }
}
