//! One optional directory exchange over an independently authenticated socket.
//! Its deadlines and partial reads do not affect a peer's ordinary block stream.

use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::p2p::{self, Deadline, Reservation};

use super::{
    BlobKind, CAPS, CHUNK_BYTES, Capability, EVIDENCE_BYTES, Frame, Id, PAGE_BYTES, Pull, Status,
    assembly::{Activity, Assembly, AssemblyError, Direction, Transfer, Validation},
    capability_query, capability_reply,
};
use crate::eng2::transport::Peer;

const MAX_FRAME_BYTES: usize = 8 + CHUNK_BYTES;
const IDLE: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30);
const OVERLOAD: Status = Status::Busy {
    retry_after_ms: 1_000,
};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Transport(p2p::Error),
    InvalidFrame,
    InvalidBlob,
    Capacity,
    Expired,
}

impl From<p2p::Error> for Error {
    fn from(value: p2p::Error) -> Self {
        Self::Transport(value)
    }
}

pub(crate) struct Channel<'a, S>(&'a mut Peer<S>);

pub(crate) enum Reply {
    Status(Status),
    Blob(Blob),
}

pub(crate) struct Blob {
    pub(crate) bytes: Vec<u8>,
    // Both limits apply until object authentication has finished.
    _charge: Reservation,
    _validation: Validation,
    _transfer: Transfer,
}

impl<'a, S: Read + Write> Channel<'a, S> {
    /// A legacy decline is an ordinary negative probe and sends no new frame.
    /// At the resident call site this must use a socket other than the block stream.
    pub(crate) fn open(
        peer: &'a mut Peer<S>,
        request: u64,
        deadline: &Deadline,
    ) -> Result<Option<Self>, Error> {
        peer.send_application_before(request, &capability_query(), deadline)?;
        let (id, reply, _charge) = peer.receive_application_before(deadline, 9)?;
        if id != request {
            return Err(Error::InvalidFrame);
        }
        match capability_reply(&reply) {
            Some(Capability::Supported) => Ok(Some(Self(peer))),
            Some(Capability::Legacy) => Ok(None),
            None => Err(Error::InvalidFrame),
        }
    }

    /// Only call after consuming the authenticated reserved-height request.
    pub(crate) fn accept(
        peer: &'a mut Peer<S>,
        request: u64,
        deadline: &Deadline,
    ) -> Result<Self, Error> {
        peer.send_application_before(request, &CAPS, deadline)?;
        Ok(Self(peer))
    }

    pub(crate) fn send(
        &mut self,
        request: u64,
        frame: Frame<'_>,
        deadline: &Deadline,
    ) -> Result<(), Error> {
        let bytes = frame.encode().map_err(|_| Error::InvalidFrame)?;
        self.0.send_application_before(request, &bytes, deadline)?;
        Ok(())
    }

    pub(crate) fn receive(
        &mut self,
        deadline: &Deadline,
    ) -> Result<(u64, Vec<u8>, Reservation), Error> {
        Ok(self
            .0
            .receive_application_before(deadline, MAX_FRAME_BYTES)?)
    }

    fn response(
        &mut self,
        request: u64,
        deadline: &Deadline,
    ) -> Result<(Vec<u8>, Reservation), Error> {
        let (received, bytes, charge) = self.receive(deadline)?;
        if received != request {
            return Err(Error::InvalidFrame);
        }
        Ok((bytes, charge))
    }

    /// Read one requested object under the same absolute deadline and a
    /// sliding idle deadline. Capacity errors are local, not data violations.
    pub(crate) fn pull(
        &mut self,
        request: u64,
        query: Pull,
        activity: &Activity,
        deadline: &Deadline,
    ) -> Result<Reply, Error> {
        let transfer = activity
            .transfer(self.0.peer(), Direction::Receive)
            .ok_or(Error::Capacity)?;
        let absolute = deadline.clone().capped_at(Instant::now() + LIFETIME);
        self.send(request, query.frame(), &absolute)?;
        let idle = absolute.clone().capped_at(Instant::now() + IDLE);
        let (first, first_charge) = self.response(request, &idle)?;
        let (kind, total, digest) = match Frame::decode(&first).map_err(|_| Error::InvalidFrame)? {
            Frame::Status(status) => return Ok(Reply::Status(status)),
            Frame::BlobStart {
                kind,
                total,
                digest,
            } if kind == query.kind() => (kind, total as usize, digest),
            _ => return Err(Error::InvalidFrame),
        };
        if matches!(query, Pull::Evidence(id) if id != digest) {
            return Err(Error::InvalidBlob);
        }
        let charge = self
            .0
            .reserve_application(total)
            .map_err(|_| Error::Capacity)?;
        let mut assembly =
            Assembly::start(request, query.kind(), kind, digest, total, Instant::now())
                .map_err(|_| Error::InvalidBlob)?;
        drop(first_charge);
        loop {
            let idle = absolute.clone().capped_at(Instant::now() + IDLE);
            let (frame, _charge) = self.response(request, &idle)?;
            let Frame::BlobChunk { offset, bytes } =
                Frame::decode(&frame).map_err(|_| Error::InvalidFrame)?
            else {
                return Err(Error::InvalidFrame);
            };
            let full = assembly
                .push(request, offset as usize, bytes, Instant::now())
                .map_err(|error| match error {
                    AssemblyError::Expired => Error::Expired,
                    _ => Error::InvalidBlob,
                })?;
            if full {
                break;
            }
        }
        let validation = activity.validation().ok_or(Error::Capacity)?;
        let (_, bytes) = assembly
            .complete(&validation)
            .map_err(|_| Error::InvalidBlob)?;
        Ok(Reply::Blob(Blob {
            bytes,
            _charge: charge,
            _validation: validation,
            _transfer: transfer,
        }))
    }

    /// Serve an exact object only after acquiring both an activity slot and
    /// shared memory for its largest legal encoding. No journal read occurs
    /// when memory admission fails.
    pub(crate) fn serve_pull(
        &mut self,
        request: u64,
        payload: &[u8],
        activity: &Activity,
        read: impl FnOnce(Pull) -> Result<Vec<u8>, Status>,
        reserve_upload: impl FnOnce(Id, usize) -> bool,
        deadline: &Deadline,
    ) -> Result<(), Error> {
        let pull = Pull::from_frame(Frame::decode(payload).map_err(|_| Error::InvalidFrame)?)
            .ok_or(Error::InvalidFrame)?;
        let kind = pull.kind();
        let Some(_transfer) = activity.transfer(self.0.peer(), Direction::Send) else {
            return self.send(request, Frame::Status(OVERLOAD), deadline);
        };
        let maximum = match kind {
            BlobKind::Page => PAGE_BYTES,
            BlobKind::Evidence => EVIDENCE_BYTES,
        };
        let Ok(_charge) = self.0.reserve_application(maximum) else {
            return self.send(request, Frame::Status(OVERLOAD), deadline);
        };
        let bytes = match read(pull) {
            Ok(bytes) => bytes,
            Err(status) => return self.send(request, Frame::Status(status), deadline),
        };
        if !kind.accepts_len(bytes.len()) {
            return Err(Error::InvalidBlob);
        }
        let application_bytes = bytes.len() + 39 + 8 * bytes.len().div_ceil(CHUNK_BYTES);
        if !reserve_upload(self.0.peer(), application_bytes) {
            return self.send(request, Frame::Status(OVERLOAD), deadline);
        }
        let absolute = deadline.clone().capped_at(Instant::now() + LIFETIME);
        self.send(
            request,
            Frame::BlobStart {
                kind,
                total: bytes.len() as u32,
                digest: Sha256::digest(&bytes).into(),
            },
            &absolute,
        )?;
        for (index, bytes) in bytes.chunks(CHUNK_BYTES).enumerate() {
            let idle = absolute.clone().capped_at(Instant::now() + IDLE);
            self.send(
                request,
                Frame::BlobChunk {
                    offset: (index * CHUNK_BYTES) as u32,
                    bytes,
                },
                &idle,
            )?;
        }
        Ok(())
    }
}
