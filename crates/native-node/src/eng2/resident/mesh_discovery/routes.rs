//! Destination admission for public discovery and isolated loopback rehearsals.

#[cfg(test)]
use crate::eng2::mesh_policy::policy_fixture_alias;
use crate::identity::endpoint::public_endpoint;
use std::net::{IpAddr, SocketAddr};
#[cfg(any(test, feature = "eng2-rehearsal"))]
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Clone, Default)]
pub(in crate::eng2::resident) enum Routes {
    #[default]
    Public,
    #[cfg(any(test, feature = "eng2-rehearsal"))]
    Loopback(BTreeMap<SocketAddr, SocketAddr>),
}

impl Routes {
    pub(in crate::eng2::resident) fn dial(&self, address: SocketAddr) -> Option<SocketAddr> {
        match self {
            Self::Public => public_endpoint(address).then_some(address),
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::Loopback(routes) => routes.get(&address).copied(),
        }
    }

    pub(in crate::eng2::resident) fn accepts_local(&self, address: SocketAddr) -> bool {
        match self {
            Self::Public => public_endpoint(address),
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::Loopback(_) => simulation_address(address),
        }
    }

    pub(super) fn callback(&self, address: SocketAddr, source: IpAddr) -> Option<SocketAddr> {
        match self {
            Self::Public if address.ip() == source.to_canonical() => self.dial(address),
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::Loopback(_) if source == IpAddr::V4(Ipv4Addr::LOCALHOST) => self.dial(address),
            _ => None,
        }
    }

    pub(in crate::eng2::resident) fn configured(
        value: Option<&serde_json::Value>,
        listen: Option<SocketAddr>,
        enabled: bool,
    ) -> Result<Self, String> {
        let Some(value) = value else {
            return Ok(Self::Public);
        };
        #[cfg(any(test, feature = "eng2-rehearsal"))]
        {
            if !enabled || listen.is_some_and(|socket| !socket.ip().is_loopback()) {
                return Err("isolated mesh routes require mesh mode and loopback listeners".into());
            }
            let map = value
                .as_object()
                .filter(|map| map.len() <= 64)
                .ok_or("isolated mesh route table is invalid")?;
            let mut routes = BTreeMap::new();
            for (key, value) in map {
                let origin = key
                    .parse()
                    .ok()
                    .filter(|address| simulation_address(*address))
                    .ok_or("isolated mesh origin must use a virtual address")?;
                let destination = value
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port >= 1024)
                    .ok_or("isolated mesh route requires a loopback port")?;
                if routes
                    .insert(origin, SocketAddr::from((Ipv4Addr::LOCALHOST, destination)))
                    .is_some()
                {
                    return Err("duplicate isolated mesh route".into());
                }
            }
            Ok(Self::Loopback(routes))
        }
        #[cfg(not(any(test, feature = "eng2-rehearsal")))]
        {
            let _ = (value, listen, enabled);
            Err("isolated mesh routes require the local rehearsal build".into())
        }
    }

    pub(super) fn published_pin(&self, endpoint: SocketAddr) -> SocketAddr {
        #[cfg(test)]
        if let Self::Loopback(routes) = self {
            return routes
                .iter()
                .find_map(|(published, dial)| {
                    (*dial == endpoint
                        && (public_endpoint(*published) || policy_fixture_alias(*published)))
                    .then_some(*published)
                })
                .unwrap_or(endpoint);
        }
        endpoint
    }

    pub(in crate::eng2::resident) fn accepts_pin(&self, endpoint: SocketAddr) -> bool {
        let _ = endpoint;
        match self {
            Self::Public => true,
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::Loopback(_) => endpoint.ip().is_loopback(),
        }
    }
}

#[cfg(any(test, feature = "eng2-rehearsal"))]
fn simulation_address(address: SocketAddr) -> bool {
    address.port() >= 1024
        && (matches!(address.ip(), IpAddr::V4(ip) if ip.octets()[0] == 10)
            // In-test aliases exercise actual signed public-endpoint checks.
            // Every such alias still maps to an explicit loopback port.
            || (cfg!(test) && matches!(address.ip(), IpAddr::V4(ip) if ip.is_documentation()))
            || (cfg!(test) && public_endpoint(address)))
}
