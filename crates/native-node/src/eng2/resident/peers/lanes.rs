//! Independent authenticated optional sockets, each retained by one peer worker.
use super::super::header_lane::Hub;
use super::*;
use crate::eng2::transport::{Request, propagation::PropagationRequest, receipt_wait};
mod pieces;
struct ConnectedLane {
    status: Arc<NetworkStatus>,
    headers: Arc<Hub>,
    peer: Hash,
    lane: Lane,
    ordinal: u64,
    session_id: u64,
}
impl Drop for ConnectedLane {
    fn drop(&mut self) {
        if let Ok(mut status) = self.status.inner.lock() {
            status.lanes.remove(&(self.peer, self.lane as u8));
            if self.lane == Lane::Bodies
                && status
                    .body_sessions
                    .get(&self.peer)
                    .is_some_and(|&(_, session)| session == self.session_id)
            {
                status.body_sessions.remove(&self.peer);
            }
        }
        if self.lane == Lane::Headers {
            self.headers.disconnected(self.peer);
        } else {
            self.headers.forget_body_tip(self.peer, self.session_id);
        }
    }
}
pub(super) fn lane_session(
    mut peer: Peer<p2p::NativeTlsChannel>,
    inbound_open: Option<u64>,
    lane: Lane,
    shared: &Arc<Shared>,
) -> Result<(), String> {
    let fingerprint = peer.peer();
    let initiator = inbound_open.is_none();
    let Some((generation, features)) = shared.network.lane_parent(fingerprint)? else {
        if let Some(request) = inbound_open {
            peer.send_unavailable(request, lane.reserved_height())
                .map_err(|_| "optional lane decline failed")?;
            return Ok(());
        }
        return Err("lane parent session closed".into());
    };
    if peer.is_mesh_session() {
        peer.set_mesh_features(features)
            .map_err(|_| "main mesh features differ")?;
    }
    // Do not ask the peer for a lane that this node would then give up.
    if initiator
        && !shared
            .network
            .outbound_lane_available(fingerprint, lane, std::iter::empty())?
    {
        return Err("lane slot unavailable locally".into());
    }
    if initiator
        && !peer
            .open_lane(1, lane)
            .map_err(|_| "optional lane opening rejected")?
    {
        // The ordinary session remains usable; the lane's existing backoff
        // applies if a pinned peer temporarily cannot admit another socket.
        return Err("lane declined by peer".into());
    }
    let Some(ordinal) = if initiator {
        shared.network.admit_outbound_lane(fingerprint, lane)
    } else {
        shared.network.admit_lane(fingerprint, lane)
    }?
    else {
        if let Some(request) = inbound_open {
            peer.send_unavailable(request, lane.reserved_height())
                .map_err(|_| "optional lane decline failed")?;
            return Ok(());
        }
        return Err("lane slot unavailable locally".into());
    };
    let _connected = ConnectedLane {
        ordinal,
        session_id: peer.propagation_session_id(),
        status: shared.network.clone(),
        headers: shared.headers.clone(),
        peer: fingerprint,
        lane,
    };
    if let Some(request) = inbound_open {
        peer.accept_lane(request, lane)
            .map_err(|_| "optional lane acceptance failed")?;
    }
    if lane == Lane::Bodies
        && !shared.network.register_body_session(
            fingerprint,
            generation,
            peer.propagation_session_id(),
        )?
    {
        return Ok(());
    }
    peer.observe_connection(_connected.ordinal);
    match lane {
        Lane::Headers => headers(&mut peer, initiator, generation, shared),
        Lane::Bodies => bodies(&mut peer, initiator, generation, shared),
    }
}
fn pause(shared: &Shared, millis: u64) {
    for _ in 0..millis.div_ceil(10) {
        if shared.cancel.is_cancelled() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn headers(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    initiator: bool,
    generation: u64,
    shared: &Shared,
) -> Result<(), String> {
    let mut sequence = 1u64;
    let mut header_rate = HeaderRate::new(Instant::now());
    while !shared.cancel.is_cancelled() {
        if !shared
            .network
            .lane_parent(peer.peer())?
            .is_some_and(|(current, _)| current == generation)
        {
            return if initiator {
                Err("lane parent session closed".into())
            } else {
                Ok(())
            };
        }
        if !peer.ready_for_cycle()
            || (peer.is_mesh_session()
                && !shared
                    .network
                    .mesh_guard
                    .admits_peer(peer.peer(), Instant::now()))
            || !shared.network.permits_mesh_protocol(peer.mesh_protocol())?
        {
            return Ok(());
        }
        if initiator {
            sequence = sequence
                .checked_add(1)
                .ok_or("header lane sequence exhausted")?;
            let outgoing = send_header_batch(peer, shared, sequence)?;
            for header in outgoing {
                shared.block_events.header_forwarded(&header);
            }
            let (request, incoming) = peer
                .receive_headers()
                .map_err(|_| "header lane response rejected")?;
            if request != sequence {
                return Err("header lane response sequence differs".into());
            }
            admit_headers(peer, shared, &mut header_rate, incoming)?;
        } else {
            let (request, incoming) = peer
                .receive_headers()
                .map_err(|_| "header lane request rejected")?;
            if request
                != sequence
                    .checked_add(1)
                    .ok_or("header lane sequence exhausted")?
            {
                return Err("header lane request sequence differs".into());
            }
            sequence = request;
            admit_headers(peer, shared, &mut header_rate, incoming)?;
            let outgoing = send_header_batch(peer, shared, request)?;
            for header in outgoing {
                shared.block_events.header_forwarded(&header);
            }
        }
        pause(shared, 50);
    }
    Ok(())
}

fn send_header_batch(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    shared: &Shared,
    request: u64,
) -> Result<Vec<crate::eng2::header::Header>, String> {
    if peer.is_mesh_session() && peer.announcements_supported() {
        let announcements = shared.headers.outgoing_announcements(peer.peer())?;
        if !announcements.is_empty() {
            let headers = announcements
                .iter()
                .map(|item| item.header.clone())
                .collect();
            peer.send_announcements(
                request,
                &announcements,
                &p2p::Deadline::new(Duration::from_secs(2)),
            )
            .map_err(|_| "header announcement transmission failed")?;
            return Ok(headers);
        }
    }
    let outgoing = if peer.is_mesh_session() {
        shared.headers.outgoing_headers(peer.peer(), true)?
    } else {
        shared.headers.outgoing(peer.peer())?
    };
    peer.send_headers(request, &outgoing)
        .map_err(|_| "header lane transmission failed")?;
    Ok(outgoing)
}
struct HeaderRate {
    started: Instant,
    count: usize,
    penalized: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum HeaderBatch {
    WithinLimit,
    FirstExcess,
    FurtherExcess,
}

impl HeaderRate {
    fn new(started: Instant) -> Self {
        Self {
            started,
            count: 0,
            penalized: false,
        }
    }

    fn observe(&mut self, now: Instant, batch: usize, limit: usize) -> HeaderBatch {
        if now.saturating_duration_since(self.started) >= Duration::from_secs(1) {
            *self = Self::new(now);
        }
        self.count = self.count.saturating_add(batch);
        if batch == 0 || self.count <= limit {
            HeaderBatch::WithinLimit
        } else if self.penalized {
            HeaderBatch::FurtherExcess
        } else {
            self.penalized = true;
            HeaderBatch::FirstExcess
        }
    }
}
fn admit_headers(
    peer: &Peer<p2p::NativeTlsChannel>,
    shared: &Shared,
    rate: &mut HeaderRate,
    headers: Vec<crate::eng2::header::Header>,
) -> Result<(), String> {
    let now = Instant::now();
    let mesh = peer.is_mesh_session();
    if mesh {
        let limits = shared.network.policy_limits()?;
        match rate.observe(now, headers.len(), usize::from(limits.message_rate)) {
            HeaderBatch::WithinLimit => (),
            HeaderBatch::FirstExcess => {
                shared.network.mesh_guard.rate_violation(
                    peer.peer(),
                    now,
                    limits.penalty_threshold,
                    Duration::from_secs(u64::from(limits.rate_violation_ban_minutes) * 60),
                );
                return Ok(());
            }
            HeaderBatch::FurtherExcess => return Ok(()),
        }
    }
    for header in headers {
        match shared.headers.offer(header.clone(), peer.peer()) {
            Ok(true) => shared.block_events.header_qualified(&header),
            Ok(false) => (),
            Err(error) => {
                if mesh
                    && matches!(
                        error.as_str(),
                        "header proof of work rejected" | "header target rejected"
                    )
                {
                    shared.network.invalid_mesh_data(peer.peer(), now);
                }
                return Err(error);
            }
        }
    }
    Ok(())
}
fn bodies(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    initiator: bool,
    generation: u64,
    shared: &Shared,
) -> Result<(), String> {
    let mut outgoing = 1u64;
    let mut incoming = 1u64;
    let mut source_announced = false;
    while !shared.cancel.is_cancelled() {
        if !shared
            .network
            .lane_parent(peer.peer())?
            .is_some_and(|(current, _)| current == generation)
        {
            return if initiator {
                Err("lane parent session closed".into())
            } else {
                Ok(())
            };
        }
        if !peer.ready_for_cycle()
            || (peer.is_mesh_session()
                && !shared
                    .network
                    .mesh_guard
                    .admits_peer(peer.peer(), Instant::now()))
            || !shared.network.permits_mesh_protocol(peer.mesh_protocol())?
        {
            return Ok(());
        }
        if initiator {
            pull_one(peer, shared, &mut outgoing, &mut source_announced)?;
            peer.finish_round(outgoing)
                .map_err(|_| "body lane turn completion failed")?;
            serve_turn(peer, shared, &mut incoming)?;
        } else {
            serve_turn(peer, shared, &mut incoming)?;
            pull_one(peer, shared, &mut outgoing, &mut source_announced)?;
            peer.finish_round(outgoing)
                .map_err(|_| "body lane turn completion failed")?;
        }
        pause(shared, 50);
    }
    Ok(())
}
fn body_lane_source<S: std::io::Read + std::io::Write>(
    peer: &Peer<S>,
    shared: &Shared,
) -> Result<super::super::transfers::BodyLaneSource, String> {
    shared
        .network
        .current_body_source(
            peer.peer(),
            peer.propagation_session_id(),
            peer.is_mesh_session(),
        )?
        .ok_or_else(|| "body lane authentication is no longer current".into())
}

fn pull_one(
    peer: &mut Peer<p2p::NativeTlsChannel>,
    shared: &Shared,
    sequence: &mut u64,
    source_announced: &mut bool,
) -> Result<(), String> {
    body_lane_source(peer, shared)?;
    *sequence = sequence
        .checked_add(1)
        .ok_or("body lane sequence exhausted")?;
    if !peer.propagation_known() {
        peer.probe_propagation(*sequence)
            .map_err(|_| "body propagation negotiation failed")?;
        return Ok(());
    }
    if !*source_announced {
        refresh_body_tip(peer, &shared.headers, *sequence)?;
        *source_announced = true;
        return Ok(());
    }
    shared.transfers.reap(shared)?;
    if peer.propagation_supported() {
        let miner = shared.relay.sender();
        if miner && pieces::offer(peer, shared, *sequence)? {
            return Ok(());
        }
        if pieces::pull_batch(peer, shared, *sequence)? {
            return Ok(());
        }
        if !miner && pieces::offer(peer, shared, *sequence)? {
            return Ok(());
        }
        let source = body_lane_source(peer, shared)?;
        if let Some(download) = shared.headers.download_preferred(
            peer.peer(),
            p2p::BodyMode::Pieces,
            None,
            &shared.network.body_sources()?,
        )? {
            let mut ledger = shared.transfers.ledger(
                &download.header,
                &download.deadline,
                shared.headers.body_policy().max_body_bytes,
                source,
            )?;
            let validation = shared.transfers.capture(shared, &download);
            if body_lane_source(peer, shared)? != source {
                return Err("body lane changed before metadata request".into());
            }
            let metadata = peer.fetch_propagation_metadata_at(
                *sequence,
                &download.header,
                &mut ledger,
                download.ownership()?,
            );
            shared
                .transfers
                .metadata_observed(shared, &download, &ledger, metadata.is_ok());
            let metadata = match metadata {
                Ok(metadata) => metadata,
                Err(p2p::Error::BodyNotFound) => {
                    shared.headers.body_missing(
                        peer.peer(),
                        download.header.id().map_err(|_| "body identity rejected")?,
                    )?;
                    return Ok(());
                }
                Err(p2p::Error::Unavailable) => {
                    let block = download.header.id().map_err(|_| "body identity rejected")?;
                    if let Some(wait) = peer.body_busy_remaining(block, Instant::now()) {
                        shared.headers.body_source_busy(peer.peer(), block, wait)?;
                        return Ok(());
                    }
                    return Err("piece metadata unavailable".into());
                }
                Err(_) => return Err("piece metadata interrupted or rejected".into()),
            };
            shared
                .transfers
                .insert(download, metadata, ledger, validation, source, shared)?;
            return Ok(());
        }
    }
    let source = body_lane_source(peer, shared)?;
    if let Some(mut download) = shared.headers.download_preferred(
        peer.peer(),
        p2p::BodyMode::Legacy,
        None,
        &shared.network.body_sources()?,
    )? {
        let path = shared.headers.path(&download.header)?;
        if body_lane_source(peer, shared)? != source {
            return Err("body lane changed before body request".into());
        }
        let ownership = download.take_ownership()?;
        let received = peer.fetch_body_owned(
            *sequence,
            &download.header,
            ownership,
            Some(&|bytes, total| download.received(bytes, total)),
        );
        // Preserve every actual attempt, including partial reads and failures,
        // before an error can close this independently authenticated lane.
        let (timing, overwritten) = peer.take_fetch_observation();
        if peer.is_mesh_session() {
            shared
                .network
                .mesh_guard
                .note_timed_download(peer.peer(), timing);
        }
        shared
            .block_events
            .body_fetch(peer.peer(), &download.header, timing, overwritten);
        let received = received.map_err(|error| {
            if error == p2p::Error::InvalidBlockBody {
                shared
                    .network
                    .invalid_mesh_data(peer.peer(), Instant::now());
            }
            "body lane download interrupted or rejected"
        })?;
        if let Some(received) = received {
            download.decoded();
            // Socket turns finish after authenticated decode. The retained,
            // bounded admission owner alone can validate or append this body.
            shared.bodies.submit(super::super::body_admission::Ready {
                download,
                received,
                path,
            });
        } else {
            let block = download.header.id().map_err(|_| "body identity rejected")?;
            if let Some(wait) = peer.body_busy_remaining(block, Instant::now()) {
                shared.headers.body_source_busy(peer.peer(), block, wait)?;
            } else {
                shared.headers.body_missing(peer.peer(), block)?;
            }
        }
    } else {
        refresh_body_tip(peer, &shared.headers, *sequence)?;
        pause(shared, 50);
    }
    Ok(())
}
fn refresh_body_tip<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    headers: &Hub,
    request: u64,
) -> Result<(), String> {
    let (height, id) = peer
        .fetch_tip(request)
        .map_err(|_| "body lane heartbeat failed")?;
    headers.observe_body_lane_tip(
        peer.peer(),
        peer.propagation_session_id(),
        height,
        id,
        peer.propagation_supported(),
        peer.role(),
    )
}
fn serve_turn<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    sequence: &mut u64,
) -> Result<(), String> {
    let before = peer.application_totals();
    let receipt_ceiling = if peer.is_mesh_session() {
        shared.network.policy_limits()?.receipt_ceiling_seconds
    } else {
        300
    };
    receive_turn(peer, sequence, receipt_ceiling, |peer, request, message| {
        let source = body_lane_source(peer, shared)?;
        match message {
            Request::Header {
                height: crate::eng2::transport::propagation::CAPABILITY_HEIGHT,
            } => {
                peer.send_propagation_capabilities(request)
                    .map_err(|_| "body propagation negotiation failed")?;
            }
            Request::Propagation(message) if peer.propagation_supported() => pieces::serve(
                peer,
                shared,
                request,
                message,
                peer.application_totals().received - before.received,
                source,
            )?,
            Request::GetTip => {
                let (height, id) = shared.headers.tip()?;
                peer.advertise_tip(request, height, id)
                    .map_err(|_| "body lane heartbeat failed")?;
            }
            Request::Body { height, id } => {
                if !peer.is_mesh_session()
                    && let Some(cached) = shared.headers.local_body(height, id)?
                {
                    let _charge = peer
                        .reserve_body(cached.length())
                        .map_err(|_| "local body serving budget unavailable")?;
                    body_lane_source(peer, shared)?;
                    peer.send_body(request, cached.header(), cached.body())
                        .map_err(|_| "local body serving failed")?;
                } else {
                    body_lane_source(peer, shared)?;
                    network::serve(peer, &shared.owner, request, Request::Body { height, id })
                        .map_err(|_| "body lane serving failed")?;
                }
            }
            _ => return Err("body lane message rejected".into()),
        }
        Ok(())
    })
}
fn receive_turn<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    sequence: &mut u64,
    receipt_ceiling_seconds: u16,
    serve: impl FnOnce(&mut Peer<S>, u64, Request) -> Result<(), String>,
) -> Result<(), String> {
    let (request, message) = peer
        .receive_request()
        .map_err(|_| "body lane request rejected")?;
    if request
        != sequence
            .checked_add(1)
            .ok_or("body lane sequence exhausted")?
    {
        return Err("body lane sequence differs".into());
    }
    let started = Instant::now();
    let before = peer.application_totals().sent;
    serve(peer, request, message)?;
    *sequence = request;
    if peer.is_mesh_session() {
        let sent = peer.application_totals().sent.saturating_sub(before);
        return peer
            .receive_round_done_before(
                request,
                &p2p::Deadline::new(receipt_wait(
                    sent,
                    started.elapsed(),
                    receipt_ceiling_seconds,
                )),
            )
            .map_err(|_| "mesh body turn completion rejected".into());
    }
    let (done, message) = peer
        .receive_request()
        .map_err(|_| "body lane turn completion rejected")?;
    if done != request || message != Request::RoundDone {
        return Err("body lane turn completion differs".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor, Read, Write};

    #[test]
    fn empty_header_turns_do_not_recharge_a_rate_penalty() {
        use HeaderBatch::{FirstExcess, FurtherExcess, WithinLimit};
        let now = Instant::now();
        let mut rate = HeaderRate::new(now);
        assert_eq!(rate.observe(now, 8, 8), WithinLimit);
        assert_eq!(rate.observe(now, 1, 8), FirstExcess);
        assert_eq!(rate.observe(now, 0, 8), WithinLimit);
        assert_eq!(rate.observe(now, 2, 8), FurtherExcess);
        let next = now + Duration::from_secs(1);
        assert_eq!(rate.observe(next, 0, 8), WithinLimit);
        assert_eq!(rate.observe(next, 8, 8), WithinLimit);
        assert_eq!(rate.observe(next, 1, 8), FirstExcess);
    }
    #[test]
    fn mesh_receipt_wait_uses_payload_and_observed_rate_with_a_hard_ceiling() {
        assert_eq!(
            receipt_wait(1, Duration::ZERO, 300),
            Duration::from_secs(10)
        );
        assert_eq!(
            receipt_wait(10_000_000, Duration::ZERO, 300),
            Duration::from_secs(45)
        );
        assert_eq!(
            receipt_wait(10_000_000, Duration::from_secs(80), 300),
            Duration::from_secs(85)
        );
        assert!(
            (Duration::from_secs(285)..Duration::from_secs(286)).contains(&receipt_wait(
                10_000_000,
                Duration::from_secs(280),
                300
            ))
        );
        assert_eq!(
            receipt_wait(u64::MAX, Duration::ZERO, 300),
            Duration::from_secs(300)
        );
        assert_eq!(
            receipt_wait(u64::MAX, Duration::ZERO, 60),
            Duration::from_secs(60)
        );
    }
    struct Script {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Script {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.input.read(bytes)
        }
    }
    impl Write for Script {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn frame(request: u64, message: u8, binding: p2p::Binding) -> Vec<u8> {
        let mut bytes = b"SWPF".to_vec();
        bytes.extend_from_slice(&p2p::VERSION.to_le_bytes());
        bytes.push(p2p::ENG2_MESSAGE);
        bytes.extend_from_slice(&request.to_le_bytes());
        bytes.extend_from_slice(&binding.network);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.push(message);
        bytes
    }
    #[test]
    fn body_turn_serves_one_request_and_rejects_cross_turn_sequences_or_extra_work() {
        let state = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Genesis::seal(
            state.chain.config.clone(),
            state.governance.clone(),
            crate::eng2::genesis::FeeMode::LegacyMiner,
        )
        .unwrap();
        let binding = genesis.peer_binding();
        for (request, done, message, valid) in [
            (2, 2, 9, true),
            (3, 3, 9, false),
            (2, 3, 9, false),
            (2, 2, 8, false),
        ] {
            let mut input = frame(request, 8, binding);
            input.extend_from_slice(&frame(done, message, binding));
            let session = p2p::Session::from_test_channel(
                Script {
                    input: Cursor::new(input),
                    output: Vec::new(),
                },
                binding,
                p2p::Budget::default(),
            );
            let policy = crate::eng2::body::Policy {
                profile: crate::proofs::protocol_profile_fingerprint(),
                max_body_bytes: 1024,
                slot_rule: crate::wire::SlotRule::Legacy,
                max_settlement_proof_bytes: 1024,
            };
            let mut peer = Peer::new(session, &genesis, policy).unwrap();
            let mut sequence = 1;
            let mut calls = 0;
            let result = receive_turn(&mut peer, &mut sequence, 300, |_, _, message| {
                calls += 1;
                assert_eq!(message, Request::GetTip);
                Ok(())
            });
            assert_eq!(result.is_ok(), valid);
            assert_eq!(calls, usize::from(request == 2));
        }
    }
}
