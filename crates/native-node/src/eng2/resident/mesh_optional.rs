//! Optional mesh extensions that are disabled unless explicitly selected.

use crate::{eng2::transport::Peer, p2p};
use std::io::{Read, Write};

const PUNCH: u8 = 0x70;
const PUNCH_REPLY: u8 = 0x71;
const PROBE: u8 = 0x63;
const PROBE_REPLY: u8 = 0x64;
const REQUEST: u64 = 1;

fn encode_punch(nonce: [u8; 16]) -> [u8; 17] {
    let mut frame = [0; 17];
    frame[0] = PUNCH;
    frame[1..].copy_from_slice(&nonce);
    frame
}

fn decode_punch_reply(frame: &[u8], nonce: &[u8; 16]) -> bool {
    frame.len() == 17 && frame[0] == PUNCH_REPLY && frame[1..] == nonce[..]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Options {
    pub hole_punching: bool,
    pub peer_scoring: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hole_punching: false,
            peer_scoring: false,
        }
    }
}

pub(super) fn punch<S: Read + Write>(peer: &mut Peer<S>) -> Result<(), p2p::Error> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| p2p::Error::Unavailable)?;
    let deadline = p2p::Deadline::new(std::time::Duration::from_secs(5));
    let frame = encode_punch(nonce);
    peer.send_application_before(REQUEST, &frame, &deadline)?;
    let (request, reply, _charge) = peer.receive_application_before(&deadline, 1 + 16)?;
    if request != REQUEST || !decode_punch_reply(&reply, &nonce) {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(())
}

pub(super) fn respond_probe_or_punch<S: Read + Write>(
    peer: &mut Peer<S>,
    allow_punch: bool,
) -> Result<(), p2p::Error> {
    let deadline = p2p::Deadline::new(std::time::Duration::from_secs(5));
    let (request, frame, _charge) = peer.receive_application_before(&deadline, 17)?;
    if request != REQUEST {
        return Err(p2p::Error::InvalidProtocol);
    }
    if frame == [PROBE] {
        return peer.send_application_before(REQUEST, &[PROBE_REPLY], &deadline);
    }
    if allow_punch && frame.len() == 17 && frame[0] == PUNCH {
        let mut reply = [0; 17];
        reply[0] = PUNCH_REPLY;
        reply[1..].copy_from_slice(&frame[1..]);
        return peer.send_application_before(REQUEST, &reply, &deadline);
    }
    Err(p2p::Error::InvalidProtocol)
}

#[cfg(test)]
mod tests {
    #[test]
    fn options_are_disabled_by_default() {
        let options = super::Options::default();
        assert!(!options.hole_punching);
        assert!(!options.peer_scoring);
    }

    #[test]
    fn punch_reply_is_bound_to_the_probe_nonce() {
        let nonce = [7; 16];
        let mut reply = [0; 17];
        reply[0] = super::PUNCH_REPLY;
        reply[1..].copy_from_slice(&nonce);
        assert!(super::decode_punch_reply(&reply, &nonce));
        reply[16] ^= 1;
        assert!(!super::decode_punch_reply(&reply, &nonce));
    }
}
