//! Opt-in, short-lived router mappings for the resident TCP listener.

use super::mesh_discovery::Discovery;
use crate::{identity::endpoint::public_endpoint, p2p::Cancellation};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ROUTER_PORT: u16 = 5351;
const LIFETIME: u32 = 600;
const RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Pcp,
    NatPmp,
}

struct Lease {
    endpoint: SocketAddr,
    lifetime: u32,
    protocol: Protocol,
}

struct Router {
    socket: UdpSocket,
    client: Ipv4Addr,
    port: u16,
    nonce: [u8; 12],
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

    fn renew(&self, previous: Option<&Lease>) -> Option<Lease> {
        match previous.map(|lease| lease.protocol) {
            Some(Protocol::Pcp) => self.pcp(previous, LIFETIME),
            Some(Protocol::NatPmp) => self.nat_pmp(previous, LIFETIME),
            None => self
                .pcp(None, LIFETIME)
                .or_else(|| self.nat_pmp(None, LIFETIME)),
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
        }
    }
}

fn lease(
    ip: Ipv4Addr,
    port: u16,
    granted: u32,
    requested: u32,
    protocol: Protocol,
) -> Option<Lease> {
    let endpoint = SocketAddr::V4(SocketAddrV4::new(ip, port));
    (requested > 0 && granted > 0 && public_endpoint(endpoint)).then_some(Lease {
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
        gateway: Ipv4Addr,
        listener: SocketAddr,
        discovery: Arc<Discovery>,
        parent: &Cancellation,
    ) -> io::Result<Self> {
        let cancel = parent.child();
        let stop = cancel.clone();
        let handle = thread::Builder::new()
            .name("eng2-port-mapping".into())
            .spawn(move || {
                let Ok(router) = Router::open(gateway, listener) else {
                    return;
                };
                let mut current = None::<(Lease, Instant)>;
                let mut next = Instant::now();
                while !stop.is_cancelled() {
                    let now = Instant::now();
                    if now < next {
                        thread::sleep((next - now).min(Duration::from_millis(100)));
                        continue;
                    }
                    if current.as_ref().is_some_and(|(_, ends)| now >= *ends) {
                        current = None;
                        let _ = discovery.set_mapped_endpoint(None);
                    }
                    let previous = current.as_ref().map(|(lease, _)| lease);
                    if let Some(lease) = router.renew(previous) {
                        let duration = Duration::from_secs(u64::from(lease.lifetime));
                        let until = now + duration;
                        if discovery
                            .set_mapped_endpoint(Some((lease.endpoint, until)))
                            .is_err()
                        {
                            router.remove(&lease);
                            break;
                        }
                        next = now + duration / 2;
                        current = Some((lease, until));
                    } else {
                        next = current
                            .as_ref()
                            .map_or(now + RETRY, |(_, until)| (now + RETRY).min(*until));
                    }
                }
                let _ = discovery.set_mapped_endpoint(None);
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

    #[test]
    fn mesh_pcp_reply_matches_mapping_nonce_protocol_and_local_port() {
        let router = Router {
            socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            client: Ipv4Addr::new(192, 0, 2, 1),
            port: 8243,
            nonce: [11; 12],
        };
        let mut response = [0; 60];
        response[..4].copy_from_slice(&[2, 0x81, 0, 0]);
        response[4..8].copy_from_slice(&600u32.to_be_bytes());
        response[24..36].copy_from_slice(&router.nonce);
        response[36] = 6;
        response[40..42].copy_from_slice(&router.port.to_be_bytes());
        response[42..44].copy_from_slice(&8244u16.to_be_bytes());
        let external = crate::identity::endpoint::fixture_public_ipv4();
        response[44..60].copy_from_slice(&external.to_ipv6_mapped().octets());
        let accepted = router.pcp_response(&response, 600).unwrap();
        assert_eq!(accepted.endpoint.port(), 8244);
        assert!(router.pcp_response(&response, 0).is_none());
        response[24] ^= 1;
        assert!(router.pcp_response(&response, 600).is_none());
    }
}
