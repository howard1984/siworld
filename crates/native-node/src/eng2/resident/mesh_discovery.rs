//! Authenticated, bounded control exchanges for peer introductions and probes.

use super::{super::transport::Peer, mesh_address_book::AddressBook};
use crate::{
    identity::endpoint::{RECORD_BYTES, SignedEndpoint},
    p2p,
    wire::Hash,
};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod routes;
mod state;
pub(super) use routes::Routes;
pub(super) use state::{Discovery, Query};

const INTRODUCE: u8 = 0x60;
const INTRODUCTION: u8 = 0x61;
const RECORDS: u8 = 0x62;
const PROBE: u8 = 0x63;
const PROBE_REPLY: u8 = 0x64;
const REFERRAL_PROBE: [u8; 2] = [0x69, 1];
const REFERRAL_ACK: [u8; 2] = [0x6a, 1];
const REQUEST: u64 = 1;
const CHUNK_RECORDS: usize = 8;
const MAX_RECORDS: usize = 250;
const MAX_NEW_REFERRALS: usize = 32;

pub(super) const INTRODUCTION_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const REFERRAL_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "mesh clock predates the Unix epoch".into())
}

pub(super) fn nonce() -> Result<Hash, String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "mesh sampling entropy unavailable")?;
    Ok(bytes)
}

pub(super) fn sample(
    book: &AddressBook,
    requester: Hash,
    seeds: &BTreeSet<Hash>,
    maximum: usize,
    include_new: bool,
) -> Result<Vec<SignedEndpoint>, String> {
    let maximum = maximum.min(MAX_RECORDS);
    let draw = nonce()?;
    let mut excluded = seeds.clone();
    excluded.insert(requester);
    let new = if include_new {
        book.referrals(
            &draw,
            &excluded,
            (maximum / 4).min(MAX_NEW_REFERRALS),
            unix_now()?,
        )
    } else {
        Vec::new()
    };
    let maximum = maximum - new.len();
    let mut records = book.verified(&draw, &excluded, maximum);
    records.extend(
        seeds
            .iter()
            .filter(|&&seed| seed != requester)
            .filter_map(|seed| book.verified_record(seed))
            .take(maximum - records.len())
            .cloned(),
    );
    records.extend(new);
    Ok(records)
}

pub(super) fn negotiate_referrals<S: Read + Write>(
    peer: &mut Peer<S>,
    deadline: &p2p::Deadline,
) -> Result<(), p2p::Error> {
    peer.send_application_before(REQUEST, &REFERRAL_PROBE, deadline)?;
    let (request, frame, _charge) =
        peer.receive_application_before(deadline, REFERRAL_ACK.len())?;
    if request != REQUEST || frame != REFERRAL_ACK {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(())
}

pub(super) fn request<S: Read + Write>(
    peer: &mut Peer<S>,
    offer: Option<&SignedEndpoint>,
    binding: &p2p::Binding,
    maximum: usize,
    allowed: impl Fn(SocketAddr) -> bool,
    deadline: &p2p::Deadline,
) -> Result<(bool, Vec<SignedEndpoint>), p2p::Error> {
    let mut bytes = Vec::with_capacity(1 + RECORD_BYTES * usize::from(offer.is_some()));
    bytes.push(INTRODUCE);
    if let Some(offer) = offer {
        bytes.extend_from_slice(&offer.encode().map_err(|_| p2p::Error::InvalidProtocol)?);
    }
    peer.send_application_before(REQUEST, &bytes, deadline)?;

    let (request, header, _charge) = peer.receive_application_before(deadline, 4)?;
    if request != REQUEST
        || header.len() != 4
        || header[0] != INTRODUCTION
        || header[1] > 1
        || (header[1] == 1 && offer.is_none())
    {
        return Err(p2p::Error::InvalidProtocol);
    }
    let count = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if count > MAX_RECORDS {
        return Err(p2p::Error::InvalidProtocol);
    }
    let accept_records = count <= maximum;
    let mut records = Vec::with_capacity(if accept_records { count } else { 0 });
    let _charge = peer.reserve_application(if accept_records {
        count * RECORD_BYTES
    } else {
        0
    })?;
    let now = unix_now().map_err(|_| p2p::Error::Unavailable)?;
    for remaining in (0..count).step_by(CHUNK_RECORDS) {
        let expected = 1 + CHUNK_RECORDS.min(count - remaining) * RECORD_BYTES;
        let (request, frame, _charge) = peer.receive_application_before(deadline, expected)?;
        if request != REQUEST || frame.len() != expected || frame[0] != RECORDS {
            return Err(p2p::Error::InvalidProtocol);
        }
        if accept_records {
            for bytes in frame[1..].chunks_exact(RECORD_BYTES) {
                if let Ok(record) = SignedEndpoint::decode(bytes, binding, now)
                    && allowed(record.address())
                {
                    records.push(record);
                }
            }
        }
    }
    Ok((header[1] == 1, records))
}

pub(super) fn receive_offer<S: Read + Write>(
    peer: &mut Peer<S>,
    binding: &p2p::Binding,
    deadline: &p2p::Deadline,
) -> Result<(Option<SignedEndpoint>, bool), p2p::Error> {
    let (request, frame, _charge) = peer.receive_application_before(deadline, 1 + RECORD_BYTES)?;
    let include_new = request == REQUEST && frame == REFERRAL_PROBE;
    let (request, frame, _charge) = if include_new {
        peer.send_application_before(REQUEST, &REFERRAL_ACK, deadline)?;
        peer.receive_application_before(deadline, 1 + RECORD_BYTES)?
    } else {
        (request, frame, _charge)
    };
    if request != REQUEST || frame.first() != Some(&INTRODUCE) {
        return Err(p2p::Error::InvalidProtocol);
    }
    match frame.len() {
        1 => Ok((None, include_new)),
        length if length == 1 + RECORD_BYTES => {
            let now = unix_now().map_err(|_| p2p::Error::Unavailable)?;
            let record = SignedEndpoint::decode(&frame[1..], binding, now)
                .map_err(|_| p2p::Error::InvalidProtocol)?;
            if record.descriptor().fingerprint() != peer.peer() {
                return Err(p2p::Error::InvalidProtocol);
            }
            Ok((Some(record), include_new))
        }
        _ => Err(p2p::Error::InvalidProtocol),
    }
}

pub(super) fn respond<S: Read + Write>(
    peer: &mut Peer<S>,
    callback_confirmed: bool,
    records: &[SignedEndpoint],
    deadline: &p2p::Deadline,
) -> Result<(), p2p::Error> {
    if records.len() > MAX_RECORDS {
        return Err(p2p::Error::InvalidProtocol);
    }
    let count = (records.len() as u16).to_le_bytes();
    let header = [
        INTRODUCTION,
        u8::from(callback_confirmed),
        count[0],
        count[1],
    ];
    peer.send_application_before(REQUEST, &header, deadline)?;
    for records in records.chunks(CHUNK_RECORDS) {
        let length = 1 + records.len() * RECORD_BYTES;
        let _charge = peer.reserve_application(length)?;
        let mut frame = Vec::with_capacity(length);
        frame.push(RECORDS);
        for record in records {
            frame.extend_from_slice(&record.encode().map_err(|_| p2p::Error::InvalidProtocol)?);
        }
        peer.send_application_before(REQUEST, &frame, deadline)?;
    }
    Ok(())
}

pub(super) fn probe<S: Read + Write>(peer: &mut Peer<S>) -> Result<(), p2p::Error> {
    let deadline = p2p::Deadline::new(PROBE_TIMEOUT);
    peer.send_application_before(REQUEST, &[PROBE], &deadline)?;
    let (request, frame, _charge) = peer.receive_application_before(&deadline, 1)?;
    if request != REQUEST || frame != [PROBE_REPLY] {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(())
}

pub(super) fn respond_probe<S: Read + Write>(peer: &mut Peer<S>) -> Result<(), p2p::Error> {
    let deadline = p2p::Deadline::new(PROBE_TIMEOUT);
    let (request, frame, _charge) = peer.receive_application_before(&deadline, 1)?;
    if request != REQUEST || frame != [PROBE] {
        return Err(p2p::Error::InvalidProtocol);
    }
    peer.send_application_before(REQUEST, &[PROBE_REPLY], &deadline)
}

#[cfg(test)]
mod tests;
