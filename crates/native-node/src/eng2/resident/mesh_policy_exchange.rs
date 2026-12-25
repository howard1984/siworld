//! Mesh-only policy discovery after the authenticated block and checkpoint exchange.

use crate::{
    eng2::{mesh_policy::MAX_PACKET_BYTES, transport::Peer},
    p2p::{Deadline, Error},
};
use std::io::{Read, Write};

const REQUEST: u64 = 1;
const STATUS: u8 = 0x65;
const PACKET: u8 = 0x66;
const VERSION: u16 = 1;

pub(in crate::eng2) struct Candidate {
    pub sequence: u64,
    pub bytes: Vec<u8>,
    _charge: crate::p2p::Reservation,
}

pub(in crate::eng2) fn exchange<S: Read + Write>(
    peer: &mut Peer<S>,
    initiator: bool,
    sequence: u64,
    packet: &[u8],
) -> Result<Option<Candidate>, Error> {
    let deadline = Deadline::new(peer.owner_wait(crate::p2p::CONTROL_TIMEOUT));
    if initiator {
        send_status(peer, sequence, &deadline)?;
    }
    let (request, fields, charge) = peer.receive_owner_control_before(&deadline, 11)?;
    if request != REQUEST
        || fields.len() != 11
        || fields[0] != STATUS
        || fields[1..3] != VERSION.to_le_bytes()
    {
        return Err(Error::InvalidProtocol);
    }
    let their_sequence = u64::from_le_bytes(fields[3..].try_into().expect("checked length"));
    drop(fields);
    drop(charge);
    if !initiator {
        send_status(peer, sequence, &deadline)?;
    }
    if sequence > their_sequence {
        let _charge = peer.reserve_application(1 + packet.len())?;
        let mut frame = Vec::with_capacity(1 + packet.len());
        frame.push(PACKET);
        frame.extend_from_slice(packet);
        peer.send_owner_control_before(REQUEST, &frame, &deadline)?;
        return Ok(None);
    }
    if sequence == their_sequence {
        return Ok(None);
    }
    let (request, mut frame, charge) =
        peer.receive_owner_control_before(&deadline, 1 + MAX_PACKET_BYTES)?;
    if request != REQUEST || frame.len() < 2 || frame[0] != PACKET {
        return Err(Error::InvalidProtocol);
    }
    frame.remove(0);
    Ok(Some(Candidate {
        sequence: their_sequence,
        bytes: frame,
        _charge: charge,
    }))
}

fn send_status<S: Read + Write>(
    peer: &mut Peer<S>,
    sequence: u64,
    deadline: &Deadline,
) -> Result<(), Error> {
    let mut frame = [0; 11];
    frame[0] = STATUS;
    frame[1..3].copy_from_slice(&VERSION.to_le_bytes());
    frame[3..].copy_from_slice(&sequence.to_le_bytes());
    peer.send_owner_control_before(REQUEST, &frame, deadline)
}
