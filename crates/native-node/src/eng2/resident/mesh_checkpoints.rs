//! Bounded forwarding cache for checkpoint messages already authenticated by the observer.

use super::*;
use crate::eng2::{
    checkpoint_observer::Outcome,
    checkpoint_wire::{Incoming, MAX_MESSAGES_PER_TICK},
};
use std::collections::VecDeque;

const RETAINED: usize = 12;
const LIFETIME: Duration = Duration::from_secs(10 * 60);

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
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut cache = self
            .packets
            .lock()
            .map_err(|_| "mesh checkpoint relay lock unavailable")?;
        let now = Instant::now();
        cache.retain(|entry| now.saturating_duration_since(entry.received) < LIFETIME);
        let mut all: Vec<_> = local.iter().map(Vec::as_slice).collect();
        for entry in cache.iter().filter(|entry| entry.roster == roster) {
            if !all.contains(&entry.packet.as_slice()) {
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
