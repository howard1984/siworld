//! Schedule optional directory pulls through authenticated mesh routes.

use super::*;

pub(super) const WORKER_LANE: u8 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(6);

pub(super) enum Route {
    Pinned(SocketAddr, Hash),
    Seed(SocketAddr, p2p::ExpectedPeer),
    Verified(SignedEndpoint),
}

impl Route {
    pub(super) fn peer(&self) -> Hash {
        match self {
            Self::Pinned(_, id) => *id,
            Self::Seed(_, expected) => expected.fingerprint(),
            Self::Verified(record) => record.descriptor().fingerprint(),
        }
    }

    pub(super) fn fetch(
        self,
        connector: &Connector,
        role: p2p::Role,
        shared: &Shared,
        discovery: Option<&Discovery>,
    ) -> Result<(), String> {
        let Some(directory) = &shared.directory else {
            return Ok(());
        };
        let id = self.peer();
        let now = Instant::now();
        if !shared.network.has_session(id)? || !shared.network.mesh_guard.admits_peer(id, now) {
            return Ok(());
        }
        let endpoint = match &self {
            Self::Pinned(endpoint, _) | Self::Seed(endpoint, _) => *endpoint,
            Self::Verified(record) => discovery
                .ok_or("directory discovery unavailable")?
                .dial(record)?,
        };
        if !shared.network.mesh_guard.admits_address(endpoint.ip(), now) {
            return Ok(());
        }
        let cancel = shared.cancel.child();
        let mut peer = match self {
            Self::Pinned(endpoint, identity) => {
                connector.connect(endpoint, identity, role, cancel.clone())
            }
            Self::Seed(endpoint, expected) => {
                connector.connect_seed(endpoint, expected, role, cancel.clone())
            }
            Self::Verified(record) => {
                connector.connect_mesh(&record, endpoint, MeshRoute::Session, role, cancel.clone())
            }
        }
        .map_err(|_| "peer authentication unavailable")?;
        if !shared
            .network
            .mesh_guard
            .verified(id, endpoint.ip(), Instant::now())
        {
            return Ok(());
        }
        if directory.fetch(&mut peer, cancel) {
            shared.network.invalid_mesh_data(id, Instant::now());
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Schedule {
    next: Option<Instant>,
    after: Option<Hash>,
}

impl Schedule {
    pub(super) fn candidate<'a>(
        &mut self,
        shared: &Shared,
        workers: &[Worker],
        fixed: impl Iterator<Item = &'a config::Destination>,
        now: Instant,
    ) -> Option<Route> {
        if shared.directory.is_none() || self.next.is_some_and(|next| next > now) {
            return None;
        }
        self.next = Some(now + POLL_INTERVAL);
        let mut routes = BTreeMap::new();
        for destination in fixed {
            let id = destination.expected.fingerprint();
            let route = if destination.mesh_seed {
                Route::Seed(destination.endpoint, destination.expected.clone())
            } else {
                Route::Pinned(destination.endpoint, id)
            };
            routes.insert(id, route);
        }
        for record in workers
            .iter()
            .filter_map(|worker| worker.mesh_primary.as_ref())
        {
            routes
                .entry(record.descriptor().fingerprint())
                .or_insert_with(|| Route::Verified(record.clone()));
        }
        routes.retain(|id, _| {
            shared.network.has_session(*id).unwrap_or(false)
                && shared.network.mesh_guard.admits_peer(*id, now)
                && !workers
                    .iter()
                    .any(|worker| worker.outbound == Some((*id, WORKER_LANE)))
        });
        let selected = self
            .after
            .and_then(|after| {
                use std::ops::Bound::{Excluded, Unbounded};
                routes
                    .range((Excluded(after), Unbounded))
                    .next()
                    .map(|(&id, _)| id)
            })
            .or_else(|| routes.first_key_value().map(|(&id, _)| id))?;
        self.after = Some(selected);
        routes.remove(&selected)
    }
}
