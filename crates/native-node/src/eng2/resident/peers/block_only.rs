//! Independent block-only sessions never grant a full-session lane or readiness.

use super::*;

pub(super) const WORKER_CLASS: u8 = 4;

#[derive(Clone, Copy)]
pub(super) struct Entry {
    ordinal: u64,
    pub(super) outbound: bool,
}

struct Slot {
    network: Arc<NetworkStatus>,
    identity: Hash,
    ordinal: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut status) = self.network.inner.lock()
            && status
                .block_only
                .get(&self.identity)
                .map(|slot| slot.ordinal)
                == Some(self.ordinal)
        {
            status.block_only.remove(&self.identity);
        }
    }
}

impl NetworkStatus {
    fn admit_block_only(self: &Arc<Self>, identity: Hash, outbound: bool) -> Result<Slot, String> {
        let limits = self
            .mesh_limits
            .filter(|_| self.pinned_routes.is_none())
            .ok_or("block_only_admission_rejected")?;
        let mut status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let (inbound_limit, _) = self.mesh_capacity(limits)?;
        let active = status
            .block_only
            .values()
            .filter(|slot| slot.outbound == outbound)
            .count();
        let limit = if outbound {
            config::MeshLimits::BLOCK_OUTBOUND
        } else {
            let full = self.session_counts(&status)[SessionClass::Inbound as usize];
            // Preserve most ordinary inbound capacity even during a burst of
            // block-only handshakes. Both classes share the listener ceiling.
            (inbound_limit / 4).min(inbound_limit.saturating_sub(full))
        };
        if active >= limit
            || status.connections.contains_key(&identity)
            || status.block_only.contains_key(&identity)
            || self.lane_identities.contains(&identity)
        {
            return Err("block_only_admission_rejected".into());
        }
        let ordinal = status
            .next_connection
            .checked_add(1)
            .ok_or("block-only ordinal exhausted")?;
        status.next_connection = ordinal;
        status
            .block_only
            .insert(identity, Entry { ordinal, outbound });
        Ok(Slot {
            network: self.clone(),
            identity,
            ordinal,
        })
    }

    pub(super) fn block_only_status(&self) -> Result<Value, String> {
        let status = self
            .inner
            .lock()
            .map_err(|_| "connection registry lock poisoned")?;
        let outbound = status
            .block_only
            .values()
            .filter(|entry| entry.outbound)
            .count();
        Ok(json!({
            "authenticated_outbound": outbound,
            "authenticated_inbound": status.block_only.len() - outbound,
            "outbound_limit": config::MeshLimits::BLOCK_OUTBOUND,
        }))
    }
}

pub(super) fn run(
    mut peer: Peer<p2p::NativeTlsChannel>,
    shared: &Arc<Shared>,
    source: std::net::IpAddr,
    inbound: Option<(p2p::Reservation, p2p::Cancellation)>,
    authenticated: &AtomicBool,
    retire: Option<&AtomicBool>,
) -> Result<(), String> {
    let identity = peer.peer();
    let now = Instant::now();
    if !peer.is_block_only()
        || !matches!(peer.role(), p2p::Role::Miner | p2p::Role::Wallet)
        || !shared.network.mesh_guard.verified(identity, source, now)
        || (inbound.is_some()
            && shared.network.optional_features.peer_scoring
            && !shared.network.mesh_guard.admits_inbound(identity, now))
    {
        return Err("block_only_admission_rejected".into());
    }
    let initiator = inbound.is_none();
    let slot = shared.network.admit_block_only(identity, initiator)?;
    let cancel = inbound.map_or_else(|| shared.cancel.clone(), |(_, cancel)| cancel);
    authenticated.store(true, Ordering::Release);
    peer.bind_mesh_uploads(shared.network.mesh_uploads.clone(), cancel.clone());
    peer.observe_connection(slot.ordinal);
    let mut sequence = network::Sequence::default();
    // The version exchange uses request 1 and the role probe uses 2 and 3.
    for _ in 0..3 {
        sequence.next().map_err(|_| "block_only_round_rejected")?;
    }
    let retiring = || retire.is_some_and(|flag| flag.load(Ordering::Acquire));
    while !cancel.is_cancelled()
        && !retiring()
        && shared
            .network
            .mesh_guard
            .admits_peer(identity, Instant::now())
        && shared.network.permits_mesh_protocol(peer.mesh_protocol())?
    {
        peer.begin_mesh_main_round(shared.network.policy_limits()?.receipt_ceiling_seconds);
        let limits = network::Limits {
            blocks: ROUND_BLOCKS,
        };
        let result = if initiator {
            network::initiate(&mut peer, &shared.owner, &mut sequence, limits)
        } else {
            network::respond(&mut peer, &shared.owner, &mut sequence, limits)
        };
        if let Err(error) = result {
            if matches!(
                error,
                network::Error::Transport(p2p::Error::InvalidBlockBody)
            ) {
                shared.network.invalid_mesh_data(identity, Instant::now());
            }
            return Err("block_only_round_rejected".into());
        }
        if initiator {
            for _ in 0..10 {
                if cancel.is_cancelled() || retiring() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    if retiring() {
        return Err("peer_local_retire".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_block_slots_use_distinct_identities_and_refill_without_dropping_full_sessions() {
        let network = Arc::new(NetworkStatus::with_pinned_peers([]).with_mesh_limits(Some(
            config::MeshLimits {
                inbound: 32,
                inbound_ceiling: None,
            },
        )));
        let full = (1..=8)
            .map(|id| network.admit_session([id; 32], true, true).unwrap())
            .collect::<Vec<_>>();
        assert!(network.admit_block_only([8; 32], true).is_err());
        let first = network.admit_block_only([9; 32], true).unwrap();
        let second = network.admit_block_only([10; 32], true).unwrap();
        assert!(network.admit_session([9; 32], false, true).is_err());
        assert!(network.admit_block_only([11; 32], true).is_err());
        drop(first);
        let replacement = network.admit_block_only([11; 32], true).unwrap();
        assert_eq!(network.snapshot().unwrap().connections, 8);
        assert_eq!(
            network.block_only_status().unwrap()["authenticated_outbound"],
            2
        );
        drop((full, second, replacement));
        assert_eq!(
            network.block_only_status().unwrap()["authenticated_outbound"],
            0
        );
    }
}
