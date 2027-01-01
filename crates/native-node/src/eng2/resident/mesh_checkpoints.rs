//! Bounded forwarding cache for checkpoint messages already authenticated by the observer.

use super::*;
use crate::eng2::{
    checkpoint_observer::Outcome,
    checkpoint_wire::{Incoming, MAX_MESSAGES_PER_TICK},
};
use std::collections::{BTreeMap, VecDeque};

const RETAINED: usize = 12;
const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// A peer may have dropped a packet, so it is offered again, but not in every round.
const REPEAT_AFTER: Duration = Duration::from_secs(60);
const REMEMBERED_PEERS: usize = 1024;

/// Which packets each peer took recently. Only decides when a packet is repeated.
#[derive(Default)]
pub(super) struct Sent {
    peers: Mutex<BTreeMap<Hash, Vec<(Hash, Instant)>>>,
}

impl Sent {
    /// The packets this peer took within `REPEAT_AFTER`.
    pub(super) fn recent(&self, peer: &Hash, now: Instant) -> Result<Vec<Hash>, String> {
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| "checkpoint repeat lock unavailable")?;
        let Some(packets) = peers.get_mut(peer) else {
            return Ok(Vec::new());
        };
        packets.retain(|(_, sent)| now.saturating_duration_since(*sent) < REPEAT_AFTER);
        Ok(packets.iter().map(|(digest, _)| *digest).collect())
    }

    /// Call only after the whole exchange succeeded.
    pub(super) fn record(
        &self,
        peer: Hash,
        packets: &[Vec<u8>],
        now: Instant,
    ) -> Result<(), String> {
        if packets.is_empty() {
            return Ok(());
        }
        let mut peers = self
            .peers
            .lock()
            .map_err(|_| "checkpoint repeat lock unavailable")?;
        if peers.len() >= REMEMBERED_PEERS && !peers.contains_key(&peer) {
            peers.retain(|_, packets| {
                packets.retain(|(_, sent)| now.saturating_duration_since(*sent) < REPEAT_AFTER);
                !packets.is_empty()
            });
            if peers.len() >= REMEMBERED_PEERS {
                // Unremembered peers simply get the packet again.
                return Ok(());
            }
        }
        let remembered = peers.entry(peer).or_default();
        for packet in packets {
            let digest = digest(packet);
            remembered.retain(|(known, sent)| {
                *known != digest && now.saturating_duration_since(*sent) < REPEAT_AFTER
            });
            remembered.push((digest, now));
        }
        Ok(())
    }
}

pub(super) fn digest(packet: &[u8]) -> Hash {
    *blake3::hash(packet).as_bytes()
}

struct Entry {
    identity: Hash,
    roster: Hash,
    received: Instant,
    packet: Vec<u8>,
    _charge: p2p::Reservation,
}

#[derive(Default)]
pub(super) struct Relay {
    packets: Mutex<VecDeque<Entry>>,
}

impl Relay {
    pub(super) fn save(
        &self,
        message: &Incoming,
        outcome: &Result<Outcome, super::super::checkpoint_observer::Error>,
        budget: &p2p::Budget,
    ) -> Result<(), String> {
        let (statement, kind) = match (outcome, message) {
            (Ok(Outcome::Vote), Incoming::Vote { statement, vote }) => (statement, vote.slot),
            (Ok(Outcome::Proposal), Incoming::Proposal(proposal)) => (&proposal.statement, 4),
            (Ok(Outcome::CurrentCertificate(_)), Incoming::Certified { certificate, .. }) => {
                (&certificate.statement, 3)
            }
            _ => return Ok(()),
        };
        let mut hasher = blake3::Hasher::new_derive_key("siworld mesh checkpoint relay v1");
        hasher.update(&[kind]);
        hasher.update(
            &statement
                .encode()
                .map_err(|_| "mesh checkpoint statement rejected")?,
        );
        let identity = *hasher.finalize().as_bytes();
        let mut packets = self
            .packets
            .lock()
            .map_err(|_| "mesh checkpoint relay lock unavailable")?;
        let now = Instant::now();
        packets.retain(|entry| now.saturating_duration_since(entry.received) < LIFETIME);
        if packets.iter().any(|entry| entry.identity == identity) {
            return Ok(());
        }
        let packet = message.encode(limits().chain.max_component_bytes)?;
        let Ok(charge) = budget.reserve(packet.len() + 256) else {
            return Ok(());
        };
        if packets.len() == RETAINED {
            packets.pop_front();
        }
        packets.push_back(Entry {
            identity,
            roster: statement.roster_digest,
            received: now,
            packet,
            _charge: charge,
        });
        Ok(())
    }

    pub(super) fn merge(
        &self,
        local: Vec<Vec<u8>>,
        roster: Hash,
        cursor: &mut usize,
        recent: &[Hash],
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut cache = self
            .packets
            .lock()
            .map_err(|_| "mesh checkpoint relay lock unavailable")?;
        let now = Instant::now();
        cache.retain(|entry| now.saturating_duration_since(entry.received) < LIFETIME);
        let mut all: Vec<_> = local.iter().map(Vec::as_slice).collect();
        for entry in cache.iter().filter(|entry| entry.roster == roster) {
            if !all.contains(&entry.packet.as_slice()) && !recent.contains(&digest(&entry.packet)) {
                all.push(&entry.packet);
            }
        }
        if all.len() <= MAX_MESSAGES_PER_TICK {
            return Ok(all.into_iter().map(<[u8]>::to_vec).collect());
        }
        let start = *cursor % all.len();
        *cursor = (start + MAX_MESSAGES_PER_TICK) % all.len();
        Ok(all
            .iter()
            .cycle()
            .skip(start)
            .take(MAX_MESSAGES_PER_TICK)
            .map(|bytes| bytes.to_vec())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_is_repeated_to_a_peer_only_after_a_while() {
        let sent = Sent::default();
        let start = Instant::now();
        let (first, second) = (vec![1; 80_000], vec![2; 80_000]);
        assert!(sent.recent(&[1; 32], start).unwrap().is_empty());
        sent.record([1; 32], std::slice::from_ref(&first), start)
            .unwrap();
        // The same peer does not get it again at once, also over another connection.
        assert_eq!(sent.recent(&[1; 32], start).unwrap(), [digest(&first)]);
        // Nobody else is affected, and a new packet is never held back.
        assert!(sent.recent(&[2; 32], start).unwrap().is_empty());
        assert!(
            !sent
                .recent(&[1; 32], start)
                .unwrap()
                .contains(&digest(&second))
        );
        let later = start + REPEAT_AFTER - Duration::from_secs(1);
        sent.record([1; 32], &[second.clone()], later).unwrap();
        assert_eq!(
            sent.recent(&[1; 32], later).unwrap(),
            [digest(&first), digest(&second)]
        );
        assert_eq!(
            sent.recent(&[1; 32], start + REPEAT_AFTER).unwrap(),
            [digest(&second)]
        );
        assert!(
            sent.recent(&[1; 32], later + REPEAT_AFTER)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn remembered_peers_are_bounded() {
        let sent = Sent::default();
        let start = Instant::now();
        let peer = |number: usize| *blake3::hash(&number.to_le_bytes()).as_bytes();
        for number in 0..REMEMBERED_PEERS + 10 {
            sent.record(peer(number), &[vec![1]], start).unwrap();
        }
        assert_eq!(sent.peers.lock().unwrap().len(), REMEMBERED_PEERS);
        assert!(
            sent.recent(&peer(REMEMBERED_PEERS + 5), start)
                .unwrap()
                .is_empty()
        );
        sent.record(peer(REMEMBERED_PEERS + 5), &[vec![1]], start + REPEAT_AFTER)
            .unwrap();
        assert_eq!(sent.peers.lock().unwrap().len(), 1);
    }

    #[test]
    fn relayed_packets_follow_each_other_until_the_peer_has_all() {
        let relay = Relay::default();
        let sent = Sent::default();
        let budget = p2p::Budget::new(1024 * 1024);
        let now = Instant::now();
        for number in 0..7u8 {
            relay.packets.lock().unwrap().push_back(Entry {
                identity: [number; 32],
                roster: [9; 32],
                received: now,
                packet: vec![number; 100],
                _charge: budget.reserve(356).unwrap(),
            });
        }
        let mut cursor = 0;
        let mut seen = std::collections::BTreeSet::new();
        for expected in [3, 3, 1, 0, 0] {
            let recent = sent.recent(&[1; 32], now).unwrap();
            let packets = relay
                .merge(Vec::new(), [9; 32], &mut cursor, &recent)
                .unwrap();
            assert_eq!(packets.len(), expected);
            sent.record([1; 32], &packets, now).unwrap();
            for packet in packets {
                assert!(seen.insert(packet), "a packet was repeated");
            }
        }
        assert_eq!(seen.len(), 7);
    }
}
