//! Sequential assembly for one explicitly requested directory object.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::{BlobKind, CHUNK_BYTES, Id};

const IDLE: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30);
const GLOBAL_ASSEMBLIES: usize = 4;
const GLOBAL_VALIDATIONS: usize = 4;

#[derive(Default)]
struct InFlight {
    receiving: BTreeSet<Id>,
    sending: BTreeSet<Id>,
    validations: usize,
}

/// One owner per node, shared across sessions and reconnects. Separate
/// directions permit one concurrent send and receive for the same identity.
#[derive(Default)]
pub struct Activity(Arc<Mutex<InFlight>>);

#[derive(Clone, Copy)]
pub enum Direction {
    Receive,
    Send,
}

impl Activity {
    pub fn transfer(&self, peer: Id, direction: Direction) -> Option<Transfer> {
        let mut counters = self.0.lock().ok()?;
        if counters.receiving.len() + counters.sending.len() >= GLOBAL_ASSEMBLIES {
            return None;
        }
        if !transfers(&mut counters, direction).insert(peer) {
            return None;
        }
        Some(Transfer {
            owner: Arc::clone(&self.0),
            peer,
            direction,
        })
    }

    pub fn validation(&self) -> Option<Validation> {
        let mut counters = self.0.lock().ok()?;
        if counters.validations >= GLOBAL_VALIDATIONS {
            return None;
        }
        counters.validations += 1;
        Some(Validation(Arc::clone(&self.0)))
    }
}

fn transfers(state: &mut InFlight, direction: Direction) -> &mut BTreeSet<Id> {
    match direction {
        Direction::Receive => &mut state.receiving,
        Direction::Send => &mut state.sending,
    }
}

pub struct Transfer {
    owner: Arc<Mutex<InFlight>>,
    peer: Id,
    direction: Direction,
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if let Ok(mut state) = self.owner.lock() {
            transfers(&mut state, self.direction).remove(&self.peer);
        }
    }
}

pub struct Validation(Arc<Mutex<InFlight>>);

impl Drop for Validation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.validations -= 1;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AssemblyError {
    InvalidStart,
    InvalidChunk,
    DigestMismatch,
    Expired,
}

/// The session owner must obtain both global and peer memory reservations
/// before starting an assembly, and retain its reservations through validation.
pub struct Assembly {
    request_id: u64,
    kind: BlobKind,
    digest: Id,
    total: usize,
    data: Vec<u8>,
    started: Instant,
    updated: Instant,
}

impl Assembly {
    pub fn start(
        request_id: u64,
        expected_kind: BlobKind,
        response_kind: BlobKind,
        digest: Id,
        bytes: usize,
        now: Instant,
    ) -> Result<Self, AssemblyError> {
        if request_id == 0 || expected_kind != response_kind || !response_kind.accepts_len(bytes) {
            return Err(AssemblyError::InvalidStart);
        }
        Ok(Self {
            request_id,
            kind: response_kind,
            digest,
            total: bytes,
            data: Vec::with_capacity(bytes),
            started: now,
            updated: now,
        })
    }

    pub fn push(
        &mut self,
        request_id: u64,
        offset: usize,
        chunk: &[u8],
        now: Instant,
    ) -> Result<bool, AssemblyError> {
        if now.saturating_duration_since(self.started) >= LIFETIME
            || now.saturating_duration_since(self.updated) >= IDLE
        {
            return Err(AssemblyError::Expired);
        }
        if request_id != self.request_id
            || offset != self.data.len()
            || chunk.is_empty()
            || chunk.len() > CHUNK_BYTES
            || chunk.len() > self.total - self.data.len()
        {
            return Err(AssemblyError::InvalidChunk);
        }
        self.data.extend_from_slice(chunk);
        self.updated = now;
        Ok(self.data.len() == self.total)
    }

    /// Check the requested object's digest before the shared validator parses
    /// it. Digest equality alone authenticates neither the page nor a record.
    pub fn complete(self, _slot: &Validation) -> Result<(BlobKind, Vec<u8>), AssemblyError> {
        if self.data.len() != self.total {
            return Err(AssemblyError::InvalidChunk);
        }
        let digest: Id = Sha256::digest(&self.data).into();
        if digest != self.digest {
            return Err(AssemblyError::DigestMismatch);
        }
        Ok((self.kind, self.data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembly_requires_contiguous_chunks_for_the_requested_object() {
        let now = Instant::now();
        let mut fixture = vec![1; 150];
        fixture.extend_from_slice(&[2; 150]);
        let digest = Sha256::digest(&fixture).into();
        let mut assembly =
            Assembly::start(1, BlobKind::Page, BlobKind::Page, digest, 300, now).unwrap();
        assert_eq!(
            assembly.push(2, 0, &[0; 150], now),
            Err(AssemblyError::InvalidChunk)
        );
        assert_eq!(
            assembly.push(1, 1, &[0; 150], now),
            Err(AssemblyError::InvalidChunk)
        );
        assert_eq!(assembly.push(1, 0, &[1; 150], now), Ok(false));
        assert_eq!(
            assembly.push(1, 150, &[0; 151], now),
            Err(AssemblyError::InvalidChunk)
        );
        assert_eq!(assembly.push(1, 150, &[2; 150], now), Ok(true));
        let activity = Activity::default();
        let slot = activity.validation().unwrap();
        let (kind, bytes) = assembly.complete(&slot).unwrap();
        assert_eq!((kind, bytes), (BlobKind::Page, fixture));

        let mut corrupted =
            Assembly::start(2, BlobKind::Page, BlobKind::Page, digest, 300, now).unwrap();
        corrupted.push(2, 0, &[1; 300], now).unwrap();
        assert_eq!(
            corrupted.complete(&slot),
            Err(AssemblyError::DigestMismatch)
        );
    }

    #[test]
    fn shared_slots_bound_transfers_and_validation_across_peer_sessions() {
        let activity = Activity::default();
        let peer = [1; 32];
        let receive = activity.transfer(peer, Direction::Receive).unwrap();
        let _send = activity.transfer(peer, Direction::Send).unwrap();
        assert!(activity.transfer(peer, Direction::Receive).is_none());
        assert!(activity.transfer(peer, Direction::Send).is_none());
        let _second = activity.transfer([2; 32], Direction::Receive).unwrap();
        let _third = activity.transfer([3; 32], Direction::Receive).unwrap();
        assert!(activity.transfer([4; 32], Direction::Receive).is_none());
        drop(receive);
        assert!(activity.transfer([4; 32], Direction::Receive).is_some());
        let mut slots: Vec<_> = (0..GLOBAL_VALIDATIONS)
            .map(|_| activity.validation().unwrap())
            .collect();
        assert!(activity.validation().is_none());
        drop(slots.pop());
        assert!(activity.validation().is_some());
    }

    #[test]
    fn assembly_has_independent_idle_and_absolute_deadlines() {
        let start = Instant::now();
        let new =
            || Assembly::start(1, BlobKind::Page, BlobKind::Page, [3; 32], 300, start).unwrap();
        assert_eq!(
            new().push(1, 0, &[0], start + IDLE),
            Err(AssemblyError::Expired)
        );
        let mut continuously_active = new();
        for i in 0..7 {
            assert_eq!(
                continuously_active.push(1, i, &[0], start + Duration::from_secs(4 * i as u64 + 4)),
                Ok(false)
            );
        }
        assert_eq!(
            continuously_active.push(1, 7, &[0], start + LIFETIME),
            Err(AssemblyError::Expired)
        );
    }
}
