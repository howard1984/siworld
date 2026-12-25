//! Bounded directory turns on an independently authenticated socket.

use std::{
    io::{Read, Write},
    sync::Mutex,
    time::{Duration, Instant},
};

use super::State;
use crate::{
    eng2::transport::{
        Peer,
        directory::{
            CAPABILITY_HEIGHT, Cursor, Frame, Id, PAGE_RECORDS, Pull, Status,
            assembly::Activity,
            budget::Budget,
            channel::{Channel, Error as ChannelError, Reply},
            index::ApplyError,
            replica::Error as ReplicaError,
        },
    },
    p2p::{self, Cancellation, Deadline},
};

const TURN: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(5);
const ORIGIN: Cursor = Cursor {
    sequence: 0,
    record_id: [0; 32],
};
const BUSY: Status = Status::Busy {
    retry_after_ms: 1000,
};

pub(super) struct Mesh {
    activity: Activity,
    outbound: Mutex<Budget>,
    inbound: Mutex<Budget>,
    sessions: p2p::Budget,
}

impl Mesh {
    pub(super) fn new() -> Self {
        Self {
            activity: Activity::default(),
            outbound: Mutex::new(Budget::new(Instant::now())),
            inbound: Mutex::new(Budget::new(Instant::now())),
            sessions: p2p::Budget::new(4),
        }
    }

    /// A legacy decline, ordinary timeout or local capacity issue is a
    /// directory-only miss and never penalizes the peer.
    pub(super) fn fetch<S: Read + Write>(
        &self,
        peer: &mut Peer<S>,
        state: &State,
        cancel: Cancellation,
    ) -> Result<(), Error> {
        let _session = self.sessions.reserve(1).map_err(|_| Error::Local)?;
        let id = peer.peer();
        let turn = Deadline::cancellable(TURN, cancel);
        let Some(mut channel) = Channel::open(peer, 1, &idle(&turn)).map_err(|_| Error::Local)?
        else {
            return Ok(());
        };
        let mut request = 1;
        loop {
            let (notice, bytes, _charge) = channel.receive(&idle(&turn))?;
            if notice != 1 {
                return Err(Error::Invalid);
            }
            match Frame::decode(&bytes).map_err(|_| Error::Invalid)? {
                Frame::Status(Status::Unavailable) => {
                    self.inbound
                        .lock()
                        .map_err(|_| Error::Local)?
                        .finish_head(id, None);
                    return Ok(());
                }
                Frame::Status(_) => return Ok(()),
                Frame::EvidenceAvailable(evidence) => {
                    if !claim_notice(&self.inbound, id) {
                        return Ok(());
                    }
                    request += 1;
                    let Reply::Blob(blob) =
                        channel.pull(request, Pull::Evidence(evidence), &self.activity, &turn)?
                    else {
                        return Ok(());
                    };
                    state.accept_evidence(&blob.bytes)?;
                }
                Frame::Head(announcement) => {
                    if !claim_notice(&self.inbound, id) {
                        return Ok(());
                    }
                    let (head, local) = state.accept_head(announcement)?;
                    if let Some(local) = local {
                        let budget = self.inbound.lock().map_err(|_| Error::Local)?;
                        let previous = budget
                            .head_progress(id)
                            .filter(|cursor| cursor.sequence < head.sequence)
                            .unwrap_or(ORIGIN);
                        let saved = budget.page_progress(id, head);
                        drop(budget);
                        // For archived generations, replay their original ranges
                        // to establish independent authenticated corroboration.
                        let mut after = if local.sequence >= head.sequence {
                            saved.unwrap_or(previous)
                        } else {
                            local
                        };
                        while after.sequence < head.sequence {
                            request += 1;
                            let pull = Pull::Page {
                                head,
                                after,
                                limit: PAGE_RECORDS,
                            };
                            let Reply::Blob(blob) =
                                channel.pull(request, pull, &self.activity, &turn)?
                            else {
                                return Ok(());
                            };
                            after = state.apply_page(pull, &blob.bytes, Some(id), announcement)?;
                            self.inbound
                                .lock()
                                .map_err(|_| Error::Local)?
                                .finish_page(id, head, after);
                        }
                        state.publish_complete(head)?;
                    }
                    // The canonical empty page acknowledges this offered head.
                    // Preserve the wire's normal GET_PAGE/response relationship.
                    request += 1;
                    let end = Pull::Page {
                        head,
                        after: head,
                        limit: PAGE_RECORDS,
                    };
                    let Reply::Blob(blob) = channel.pull(request, end, &self.activity, &turn)?
                    else {
                        return Ok(());
                    };
                    if blob.bytes.as_slice() != announcement {
                        return Err(Error::Invalid);
                    }
                    self.inbound
                        .lock()
                        .map_err(|_| Error::Local)?
                        .finish_head(id, Some(head));
                }
                _ => return Err(Error::Invalid),
            }
        }
    }

    pub(super) fn serve<S: Read + Write>(
        &self,
        peer: &mut Peer<S>,
        probe: u64,
        state: &State,
        cancel: Cancellation,
        reserve_shared: impl Fn(usize) -> bool,
    ) -> Result<(), Error> {
        let turn = Deadline::cancellable(TURN, cancel);
        let Ok(_session) = self.sessions.reserve(1) else {
            peer.send_unavailable(probe, CAPABILITY_HEIGHT)
                .map_err(ChannelError::Transport)?;
            return Ok(());
        };
        let id = peer.peer();
        let mut channel = Channel::accept(peer, probe, &idle(&turn))?;
        let (mut head_after, evidence_after) = {
            let budget = self.outbound.lock().map_err(|_| Error::Local)?;
            (
                budget.head_progress(id).map(|head| head.sequence),
                budget.evidence_progress(id),
            )
        };
        // One evidence notification per visit ensures neither evidence nor
        // head announcements can monopolize the notice budget.
        let next_evidence = match state.next_evidence(evidence_after)? {
            None if evidence_after != 0 => state.next_evidence(0)?,
            next => next,
        };
        if let Some((sequence, evidence)) = next_evidence
            && claim_notice(&self.outbound, id)
        {
            channel.send(probe, Frame::EvidenceAvailable(evidence), &idle(&turn))?;
            let (_, served) = self.serve_request(
                &mut channel,
                state,
                None,
                Some(evidence),
                &reserve_shared,
                &turn,
            )?;
            if !served {
                return Ok(());
            }
            self.outbound
                .lock()
                .map_err(|_| Error::Local)?
                .finish_evidence(id, sequence);
        }
        loop {
            if !claim_notice(&self.outbound, id) {
                channel.send(probe, Frame::Status(BUSY), &idle(&turn))?;
                return Ok(());
            }
            let Some((sequence, signed)) = state.next_head(head_after)? else {
                channel.send(probe, Frame::Status(Status::Unavailable), &idle(&turn))?;
                self.outbound
                    .lock()
                    .map_err(|_| Error::Local)?
                    .finish_head(id, None);
                return Ok(());
            };
            let head = state.verify_head(&signed)?;
            channel.send(probe, Frame::Head(&signed), &idle(&turn))?;
            loop {
                let (pull, served) = self.serve_request(
                    &mut channel,
                    state,
                    Some(head),
                    None,
                    &reserve_shared,
                    &turn,
                )?;
                if !served {
                    return Ok(());
                }
                if matches!(pull, Pull::Page { after, .. } if after == head) {
                    break;
                }
            }
            head_after = Some(sequence);
            self.outbound
                .lock()
                .map_err(|_| Error::Local)?
                .finish_head(id, Some(head));
        }
    }

    fn serve_request<S: Read + Write>(
        &self,
        channel: &mut Channel<'_, S>,
        state: &State,
        head: Option<Cursor>,
        evidence: Option<Id>,
        reserve_shared: &impl Fn(usize) -> bool,
        turn: &Deadline,
    ) -> Result<(Pull, bool), Error> {
        let (id, payload, _charge) = channel.receive(&idle(turn))?;
        let pull = match Frame::decode(&payload).map_err(|_| Error::Invalid)? {
            Frame::GetEvidence(id) if evidence == Some(id) => Pull::Evidence(id),
            Frame::GetPage {
                head: wanted,
                after,
                limit,
            } if head == Some(wanted) => Pull::Page {
                head: wanted,
                after,
                limit,
            },
            _ => return Err(Error::Invalid),
        };
        let served = std::cell::Cell::new(false);
        channel.serve_pull(
            id,
            &payload,
            &self.activity,
            |pull| state.read_pull(pull),
            |peer, bytes| {
                let admitted = self.outbound.lock().is_ok_and(|mut budget| {
                    budget.reserve_upload(peer, bytes, Instant::now(), reserve_shared)
                });
                served.set(admitted);
                admitted
            },
            turn,
        )?;
        Ok((pull, served.get()))
    }
}

fn claim_notice(budget: &Mutex<Budget>, peer: Id) -> bool {
    budget
        .lock()
        .is_ok_and(|mut budget| budget.accept_notice(peer, Instant::now()))
}

fn idle(turn: &Deadline) -> Deadline {
    turn.clone().capped_at(Instant::now() + IDLE)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Invalid,
    Local,
    Transport,
}

impl From<ChannelError> for Error {
    fn from(error: ChannelError) -> Self {
        match error {
            ChannelError::InvalidFrame | ChannelError::InvalidBlob => Self::Invalid,
            ChannelError::Capacity => Self::Local,
            _ => Self::Transport,
        }
    }
}

impl From<ReplicaError> for Error {
    fn from(error: ReplicaError) -> Self {
        match error {
            ReplicaError::InvalidSignedData(_)
            | ReplicaError::InvalidPage(
                ApplyError::InvalidPage
                | ApplyError::DuplicateFingerprint(_)
                | ApplyError::Equivocation(_),
            ) => Self::Invalid,
            // A local cursor can advance while awaiting an otherwise valid reply.
            _ => Self::Local,
        }
    }
}
