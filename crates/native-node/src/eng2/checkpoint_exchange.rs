//! Bounded checkpoint batches after a completed bidirectional block round.
//! This phase never interrupts a header/body response and never mutates Store.
use super::{
    checkpoint_wire::{Incoming, MAX_CHECKPOINT_PACKET_BYTES, MAX_MESSAGES_PER_TICK},
    transport::Peer,
};
use crate::{p2p, wire::Hash};
use std::{
    io::{Read, Write},
    time::Duration,
};
const BATCH: u8 = 0x20;
const PACKET: u8 = 0x21;
const VERSION: u16 = 1;
const REQUEST: u64 = 0;
const BATCH_BYTES: usize = 4;
const PACKET_PREFIX: usize = 6;
pub(crate) const PHASE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_GOVERNANCE_BYTES: usize = 131072;

/// This new reservation remains live for the complete decoded message, through
/// enqueue and Host consumption. Moving either field requires retaining both.
pub struct OwnedIncoming {
    pub message: Incoming,
    pub reservation: p2p::Reservation,
}
/// The initiator sends one complete batch before reading the responder's batch.
/// On any error discard this connection; the resident validator keeps running.
pub fn initiate<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    network: Hash,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    initiate_before(peer, outgoing, network, &p2p::Deadline::new(PHASE_TIMEOUT))
}
/// The responder reads one complete batch before sending its batch. Call only
/// after the ordinary block-round completion marker has been consumed.
pub fn respond<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    network: Hash,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    respond_before(peer, outgoing, network, &p2p::Deadline::new(PHASE_TIMEOUT))
}
/// Use one caller-owned deadline through exchange and independent validation.
pub(crate) fn initiate_before<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    network: Hash,
    deadline: &p2p::Deadline,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    exchange(peer, outgoing, network, true, deadline)
}
/// Complete the response within the same caller-owned control-phase deadline.
pub(crate) fn respond_before<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    network: Hash,
    deadline: &p2p::Deadline,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    exchange(peer, outgoing, network, false, deadline)
}
fn exchange<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    network: Hash,
    initiator: bool,
    deadline: &p2p::Deadline,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    if peer.application_network() != network || outgoing.len() > MAX_MESSAGES_PER_TICK {
        return Err(p2p::Error::InvalidProtocol);
    }
    for packet in outgoing {
        check_length(packet.len())?;
        let _decoded_charge = peer.reserve_application(packet.len())?;
        Incoming::decode(packet, network, MAX_GOVERNANCE_BYTES)
            .map_err(|_| p2p::Error::InvalidProtocol)?;
        deadline.check().map_err(|_| p2p::Error::Unavailable)?;
    }
    if initiator {
        send_batch(peer, outgoing, deadline)?;
        receive_batch(peer, network, deadline)
    } else {
        let received = receive_batch(peer, network, deadline)?;
        send_batch(peer, outgoing, deadline)?;
        Ok(received)
    }
}
fn check_length(length: usize) -> Result<(), p2p::Error> {
    if length == 0 || length > MAX_CHECKPOINT_PACKET_BYTES {
        Err(p2p::Error::ResourceExhausted)
    } else {
        Ok(())
    }
}
fn send_batch<S: Read + Write>(
    peer: &mut Peer<S>,
    outgoing: &[Vec<u8>],
    deadline: &p2p::Deadline,
) -> Result<(), p2p::Error> {
    let header = [
        BATCH,
        VERSION as u8,
        (VERSION >> 8) as u8,
        outgoing.len() as u8,
    ];
    peer.send_owner_control_before(REQUEST, &header, deadline)?;
    for (index, packet) in outgoing.iter().enumerate() {
        // The source bytes retain their mailbox ownership; this reservation
        // accounts for the one additional bounded application-frame copy.
        let _scratch = peer.reserve_application(packet.len())?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(PACKET_PREFIX + packet.len())
            .map_err(|_| p2p::Error::ResourceExhausted)?;
        bytes.push(PACKET);
        bytes.push(index as u8);
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packet);
        peer.send_owner_control_before(REQUEST, &bytes, deadline)?;
    }
    Ok(())
}
fn receive_batch<S: Read + Write>(
    peer: &mut Peer<S>,
    network: Hash,
    deadline: &p2p::Deadline,
) -> Result<Vec<OwnedIncoming>, p2p::Error> {
    let (request, header, header_charge) =
        peer.receive_owner_control_before(deadline, BATCH_BYTES)?;
    if request != REQUEST
        || header.len() != BATCH_BYTES
        || header[0] != BATCH
        || header[1..3] != VERSION.to_le_bytes()
        || usize::from(header[3]) > MAX_MESSAGES_PER_TICK
    {
        return Err(p2p::Error::InvalidProtocol);
    }
    let count = usize::from(header[3]);
    drop(header);
    drop(header_charge);
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| p2p::Error::ResourceExhausted)?;
    // Once the batch arrives, its packets share a single wire deadline.
    let wire = deadline
        .clone()
        .capped_at(std::time::Instant::now() + PHASE_TIMEOUT);
    for index in 0..count {
        let (request, bytes, wire_charge) =
            peer.receive_application_before(&wire, PACKET_PREFIX + MAX_CHECKPOINT_PACKET_BYTES)?;
        if request != REQUEST
            || bytes.len() < PACKET_PREFIX
            || bytes[0] != PACKET
            || usize::from(bytes[1]) != index
        {
            return Err(p2p::Error::InvalidProtocol);
        }
        let length = u32::from_le_bytes(bytes[2..6].try_into().expect("fixed length")) as usize;
        check_length(length)?;
        if length.checked_add(PACKET_PREFIX) != Some(bytes.len()) {
            return Err(p2p::Error::InvalidProtocol);
        }
        // Wire Vec and its original charge stay live during decoding. The
        // decoded message receives a separate reservation from the same node
        // budget, which moves to the caller and its eventual mailbox.
        let reservation = peer.reserve_application(length)?;
        let message = Incoming::decode(&bytes[PACKET_PREFIX..], network, MAX_GOVERNANCE_BYTES)
            .map_err(|_| p2p::Error::InvalidProtocol)?;
        deadline.check().map_err(|_| p2p::Error::Unavailable)?;
        drop(bytes);
        drop(wire_charge);
        result.push(OwnedIncoming {
            message,
            reservation,
        });
    }
    Ok(result)
}
#[cfg(test)]
mod tests;
