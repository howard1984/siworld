//! One bounded propagation exchange per original body socket turn.
use super::*;
use crate::eng2::{body::Body, header::Header, network::Owner};

pub(super) fn pull_batch<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
) -> Result<bool, String> {
    let source = super::body_lane_source(peer, shared)?;
    let ordinary = if source.ordinary_generation.is_some() {
        shared.network.ordinary_body_sessions()?
    } else {
        Default::default()
    };
    let connected = if source.ordinary_generation.is_some() {
        ordinary.keys().copied().collect()
    } else {
        shared.network.body_sources()?
    };
    let Some(batch) = shared
        .transfers
        .batch(source, &shared.headers, &connected, &ordinary)?
    else {
        return Ok(false);
    };
    let super::super::super::transfers::Batch {
        job,
        requests,
        alternates,
        reassigned,
    } = batch;
    // The transfer mutex is acquired only for assignments, accounting and
    // authenticated pieces. It is never retained across a socket read/write.
    let abandon = || -> Result<(), String> {
        job.transfer
            .lock()
            .map_err(|_| "piece transfer lock poisoned")?
            .abandon_batch(requests[0].peer, requests[0].sequence, Instant::now());
        Ok(())
    };
    match super::body_lane_source(peer, shared) {
        Ok(current) if current == source => {}
        result => {
            abandon()?;
            return result.and(Err("body lane changed before piece request".into()));
        }
    }
    let usage = match shared.relay.take(
        peer.peer(),
        peer.propagation_session_id(),
        requests[0].block,
    ) {
        Ok(usage) => usage,
        Err(error) => {
            abandon()?;
            return Err(error);
        }
    };
    let started = Instant::now();
    let fingerprint = peer.peer();
    let previous = job
        .transfer
        .lock()
        .map_err(|_| "piece transfer lock poisoned")?
        .source_bytes(fingerprint)
        .unwrap_or_default();
    let guard = &shared.network.mesh_guard;
    let limits = shared.network.policy_limits()?;
    let minimum = u64::from(limits.slow_source_kbit) * 125;
    let mut mesh =
        peer.is_mesh_session()
            .then(|| crate::eng2::transport::propagation::MeshPieceRead {
                stall: Duration::from_secs(u64::from(limits.stall_seconds)),
                minimum_rate: guard
                    .has_faster_source(&alternates, minimum, started)
                    .then_some((
                        minimum,
                        Duration::from_secs(u64::from(limits.slow_source_seconds)),
                    )),
                stalled: false,
                retry_after: None,
                payload: None,
            });
    let observe = |transfer: &super::super::super::super::propagation::pipeline::Transfer| {
        job.download
            .received(transfer.verified_bytes(), transfer.body_bytes());
        if let Some(pipeline) = &job.validation {
            let _ = pipeline.observe(transfer);
        }
        Ok(())
    };
    let mut operation = |peer: &mut Peer<S>| {
        if let Some(mesh) = &mut mesh {
            peer.fetch_mesh_propagation_batch(
                request,
                &requests,
                &job.transfer,
                &job.ownership,
                &observe,
                mesh,
            )
        } else {
            peer.fetch_propagation_batch_observed_at(
                request,
                &requests,
                &job.transfer,
                &job.ownership,
                &observe,
            )
        }
    };
    let result = if let Some(usage) = &usage {
        peer.with_wire_fence(usage.clone(), operation)
    } else {
        operation(peer)
    };
    if let Some(usage) = usage {
        let _ = shared.relay.close(usage);
    }
    #[cfg(feature = "eng2-rehearsal")]
    if let Some(span) = mesh.as_ref().and_then(|limits| limits.payload) {
        shared.block_events.piece_io(
            &job.download.header,
            source.peer,
            source.session,
            source.ordinary_generation,
            request,
            requests.len(),
            span,
            false,
        );
    }
    if result == Err(p2p::Error::BodyNotFound) {
        shared
            .headers
            .body_missing(fingerprint, requests[0].block)?;
        return Ok(true);
    }
    if let Some(mesh) = mesh {
        if let Some(retry_after) = mesh.retry_after {
            if result != Err(p2p::Error::Unavailable) {
                return Err("piece busy response could not release the batch".into());
            }
            shared
                .headers
                .body_source_busy(fingerprint, requests[0].block, retry_after)?;
            return Ok(true);
        }
        if reassigned {
            shared.transfers.note_source_switch();
        }
        let now = Instant::now();
        let source = job
            .transfer
            .lock()
            .map_err(|_| "piece transfer lock poisoned")?
            .source_bytes(fingerprint);
        if source.is_some_and(|source| source.bad_pieces > previous.bad_pieces) {
            guard.invalid(
                fingerprint,
                now,
                Duration::from_secs(u64::from(limits.invalid_data_ban_minutes) * 60),
            );
        } else if mesh.stalled {
            guard.slow(fingerprint, now);
        } else if let Some(source) = source.filter(|_| result.is_ok()) {
            guard.note_download(
                fingerprint,
                source
                    .authenticated_body_bytes
                    .saturating_sub(previous.authenticated_body_bytes),
                now - started,
                now,
            );
        }
    }
    if result.is_err() {
        abandon()?;
        return Err("piece batch interrupted or rejected".into());
    }
    Ok(true)
}
pub(super) fn offer<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
) -> Result<bool, String> {
    if peer.is_mesh_session() {
        return offer_mesh_body(peer, shared, request);
    }
    if peer.propagation_streaming()
        && shared.relay.forwarding_selected(peer.peer(), peer.role())
        && let Some(forwarding) = shared
            .transfers
            .forwarding(peer.peer(), shared.cancel.clone())?
    {
        let body_bytes = forwarding
            .transfer
            .lock()
            .map_err(|_| "piece transfer lock poisoned")?
            .body_bytes();
        let now = Instant::now();
        let Some(lifetime) = forwarding.deadline.expires_at().checked_duration_since(now) else {
            return Ok(false);
        };
        let permit = match shared.relay.open(
            peer.peer(),
            peer.propagation_session_id(),
            request,
            &forwarding.header,
            body_bytes,
            &forwarding.deadline,
        ) {
            Ok(permit) => permit,
            Err(_) => {
                forwarding.forwarding_deferred(peer.peer());
                return Ok(false);
            }
        };
        let result = peer.with_wire_fence(permit.clone(), |peer| {
            let credit = peer.offer_propagation(
                request,
                &forwarding.header,
                body_bytes,
                now,
                lifetime,
                shared.cancel.clone(),
            )?;
            if let Some(credit) = credit {
                peer.send_credited_transfer(
                    credit,
                    &forwarding.header,
                    &forwarding.transfer,
                    &forwarding.deadline,
                )?;
            }
            Ok(())
        });
        shared.relay.close(permit)?;
        result.map_err(|_| "verified piece forwarding interrupted or rejected")?;
        return Ok(true);
    }
    if !shared.relay.sender() || !shared.relay.selected(peer.peer(), peer.role()) {
        return Ok(false);
    }
    let Some((body, deadline)) = shared.headers.relay_body(peer.peer())? else {
        return Ok(false);
    };
    let now = Instant::now();
    let Some(lifetime) = deadline.expires_at().checked_duration_since(now) else {
        return Ok(false);
    };
    let permit = match shared.relay.open(
        peer.peer(),
        peer.propagation_session_id(),
        request,
        body.header(),
        body.length(),
        &deadline,
    ) {
        Ok(permit) => permit,
        Err(_) => return Ok(false),
    };
    if let Err(error) = shared.headers.relay_offered(body.header(), peer.peer()) {
        shared.relay.close(permit)?;
        return Err(error);
    }
    let before = peer.application_totals().sent;
    let streaming = peer.propagation_streaming();
    let result = peer.with_wire_fence(permit.clone(), |peer| {
        peer.offer_propagation(
            request,
            body.header(),
            body.length(),
            now,
            lifetime,
            shared.cancel.clone(),
        )
        .and_then(|credit| match credit {
            Some(credit) => peer
                .send_credited_metadata(credit, body.header(), body.body())
                .map(|_| true),
            None => Ok(false),
        })
    });
    shared.block_events.direct_push(
        body.header(),
        peer.peer(),
        match result {
            Ok(true) if streaming => "body_sent",
            Ok(true) => "metadata_sent",
            Ok(false) => "credit_declined",
            Err(_) => "interrupted",
        },
        body.length(),
        peer.application_totals().sent - before,
    );
    if matches!(result, Ok(true)) && !streaming {
        shared.relay.save(
            peer.peer(),
            peer.propagation_session_id(),
            body.header()
                .id()
                .map_err(|_| "relay body identity rejected")?,
            deadline,
            permit,
        )?;
    } else {
        shared.relay.close(permit)?;
    }
    result.map_err(|_| "relay offer interrupted or rejected")?;
    Ok(true)
}
fn offer_mesh_body<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
) -> Result<bool, String> {
    if !peer.announcements_supported() || !peer.propagation_streaming() {
        return Ok(false);
    }
    let now = Instant::now();
    let qualified = shared.network.direct_push_peers(now)?;
    if !qualified.contains(&peer.peer()) {
        return Ok(false);
    }
    let Some(_slot) = peer
        .try_mesh_upload_slot()
        .map_err(|_| "mesh upload queue unavailable")?
    else {
        return Ok(false);
    };
    let Some((header, deadline)) = shared
        .headers
        .mesh_push_claim(peer.peer(), &qualified, now)?
    else {
        return Ok(false);
    };
    let prepared = {
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "piece owner lock poisoned")?;
        let id = header.id().map_err(|_| "mesh push identity rejected")?;
        if Owner::head(&*owner)? != (header.height, id) {
            return Ok(false);
        }
        let Some(length) = Owner::block_size(&*owner, header.height)? else {
            return Ok(false);
        };
        let Ok(upload) = peer.reserve_recent_upload(length) else {
            return Ok(false);
        };
        let memory = peer
            .reserve_body(length)
            .map_err(|_| "mesh push memory unavailable")?;
        let (stored, body) = Owner::block(&*owner, header.height)?;
        if stored != header {
            return Err("mesh push body identity changed".into());
        }
        (length, upload, memory, body)
    };
    let (length, upload, _memory, body) = prepared;
    let now = Instant::now();
    let Some(lifetime) = deadline.expires_at().checked_duration_since(now) else {
        return Ok(false);
    };
    let before = peer.application_totals().sent;
    let delivered = peer
        .offer_propagation(
            request,
            &header,
            length,
            now,
            lifetime,
            shared.cancel.clone(),
        )
        .and_then(|credit| match credit {
            Some(credit) => peer
                .send_reserved_credit(credit, &header, &body, upload)
                .map(|()| true),
            None => Ok(false),
        });
    shared.block_events.direct_push(
        &header,
        peer.peer(),
        match delivered {
            Ok(true) => "body_sent",
            Ok(false) => "credit_declined",
            Err(_) => "interrupted",
        },
        length,
        peer.application_totals().sent.saturating_sub(before),
    );
    delivered.map_err(|_| "mesh direct push interrupted or rejected")?;
    Ok(true)
}

pub(super) fn serve<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
    message: PropagationRequest,
    received_wire: u64,
    source: super::super::super::transfers::BodyLaneSource,
) -> Result<(), String> {
    let mesh = peer.is_mesh_session();
    let check_source = || {
        if shared
            .network
            .current_body_source(source.peer, source.session, mesh)
            .map_err(|_| p2p::Error::Unavailable)?
            == Some(source)
        {
            Ok(())
        } else {
            Err(p2p::Error::Unavailable)
        }
    };
    match message {
        PropagationRequest::Capability => peer
            .send_propagation_capabilities(request)
            .map_err(|_| "piece capability response failed")?,
        PropagationRequest::Offer(offer) => {
            let accepted = if mesh {
                peer.announcements_supported() && peer.propagation_streaming()
            } else {
                shared.relay.selected(peer.peer(), peer.role()) && !shared.relay.sender()
                    || peer.propagation_streaming()
                        && shared.relay.forwarding_selected(peer.peer(), peer.role())
            };
            if !accepted {
                return peer
                    .reject_propagation_offer(
                        offer,
                        Instant::now(),
                        Duration::from_secs(10),
                        shared.cancel.clone(),
                    )
                    .map_err(|_| "relay refusal failed".into());
            }
            let header = offer.header().clone();
            // Qualification verifies the complete known-parent timestamp/work
            // context before a policy ticket, body buffer or Credit is granted.
            shared.headers.offer(header.clone(), peer.peer())?;
            let Some(download) = shared
                .headers
                .download_offered(&offer, &shared.network.body_sources()?)?
            else {
                return peer
                    .reject_propagation_offer(
                        offer,
                        Instant::now(),
                        Duration::from_secs(10),
                        shared.cancel.clone(),
                    )
                    .map_err(|_| "relay busy refusal failed".into());
            };
            let mut ledger = shared.transfers.ledger(
                &header,
                &download.deadline,
                shared.headers.body_policy().max_body_bytes,
                source,
            )?;
            let validation = shared.transfers.capture(shared, &download);
            if super::body_lane_source(peer, shared)? != source {
                return Err("body lane changed before offer credit".into());
            }
            let ownership = download.ownership()?;
            let permit = if mesh {
                None
            } else {
                match shared.relay.open(
                    peer.peer(),
                    peer.propagation_session_id(),
                    request,
                    &header,
                    offer.body_bytes(),
                    &download.deadline,
                ) {
                    Ok(permit) => Some(permit),
                    Err(_) => {
                        return peer
                            .reject_propagation_offer(
                                offer,
                                Instant::now(),
                                Duration::from_secs(10),
                                shared.cancel.clone(),
                            )
                            .map_err(|_| "relay quota refusal failed".into());
                    }
                }
            };
            let metadata = if let Some(permit) = &permit {
                shared.relay.account(permit, received_wire)?;
                peer.with_wire_fence(permit.clone(), |peer| {
                    peer.accept_propagation_offer(offer, &mut ledger, ownership)
                })
            } else {
                peer.accept_propagation_offer(offer, &mut ledger, ownership)
            };
            shared
                .transfers
                .metadata_observed(shared, &download, &ledger, metadata.is_ok());
            match metadata {
                Ok(metadata) => {
                    let deadline = download.deadline.clone();
                    let job = match shared
                        .transfers
                        .insert(download, metadata, ledger, validation, source, shared)
                    {
                        Ok(job) => job,
                        Err(error) => {
                            if let Some(permit) = permit {
                                shared.relay.close(permit)?;
                            }
                            return Err(error);
                        }
                    };
                    if peer.propagation_streaming() {
                        let receive = |peer: &mut Peer<S>| {
                            peer.receive_credited_transfer(
                                request,
                                &job.transfer,
                                &job.ownership,
                                &|transfer| {
                                    job.download
                                        .received(transfer.verified_bytes(), transfer.body_bytes());
                                    if let Some(pipeline) = &job.validation {
                                        let _ = pipeline.observe(transfer);
                                    }
                                    Ok(())
                                },
                            )
                        };
                        let result = if let Some(permit) = permit {
                            let result = peer.with_wire_fence(permit.clone(), receive);
                            shared.relay.close(permit)?;
                            result
                        } else {
                            receive(peer)
                        };
                        result.map_err(|_| "credited body stream interrupted or rejected")?;
                    } else if let Some(permit) = permit {
                        shared.relay.save(
                            peer.peer(),
                            peer.propagation_session_id(),
                            header.id().map_err(|_| "relay header identity rejected")?,
                            deadline,
                            permit,
                        )?;
                    }
                }
                Err(error) => {
                    if let Some(permit) = permit {
                        shared.relay.close(permit)?;
                    }
                    let block = header.id().map_err(|_| "body identity rejected")?;
                    if error == p2p::Error::BodyNotFound {
                        shared.headers.body_missing(peer.peer(), block)?;
                    } else if error == p2p::Error::Unavailable
                        && let Some(wait) = peer.body_busy_remaining(block, Instant::now())
                    {
                        shared.headers.body_source_busy(peer.peer(), block, wait)?;
                    } else {
                        return Err("relay metadata interrupted or rejected".into());
                    }
                }
            }
        }
        PropagationRequest::Metadata { height, id } => {
            with_body(peer, shared, request, height, id, |peer, header, body| {
                peer.write_propagation_metadata(
                    request,
                    header,
                    body,
                    &p2p::Deadline::cancellable(Duration::from_secs(180), shared.cancel.clone()),
                    check_source,
                )
            })?;
        }
        PropagationRequest::Pieces(query) => {
            let usage =
                shared
                    .relay
                    .take(peer.peer(), peer.propagation_session_id(), query.block)?;
            if let Some(usage) = &usage {
                shared.relay.account(usage, received_wire)?;
            }
            let result = with_body(
                peer,
                shared,
                request,
                query.height,
                query.block,
                |peer, header, body| {
                    let mut payload = None;
                    let deadline =
                        p2p::Deadline::cancellable(Duration::from_secs(180), shared.cancel.clone());
                    let mut operation = |peer: &mut Peer<S>| {
                        deadline.check().map_err(|_| p2p::Error::Unavailable)?;
                        peer.write_propagation_pieces(
                            request,
                            &query,
                            header,
                            body,
                            &deadline,
                            &mut payload,
                            check_source,
                        )
                    };
                    let result = if let Some(usage) = &usage {
                        peer.with_wire_fence(usage.clone(), operation)
                    } else {
                        operation(peer)
                    };
                    #[cfg(feature = "eng2-rehearsal")]
                    if peer.is_mesh_session()
                        && let Some(span) = payload
                    {
                        shared.block_events.piece_io(
                            header,
                            peer.peer(),
                            peer.propagation_session_id(),
                            source.ordinary_generation,
                            request,
                            query.pieces.len(),
                            span,
                            true,
                        );
                    }
                    result
                },
            );
            if let Some(usage) = usage {
                let _ = shared.relay.close(usage);
            }
            result?;
        }
    }
    Ok(())
}
fn with_body<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    shared: &Shared,
    request: u64,
    height: u64,
    id: Hash,
    send: impl FnOnce(&mut Peer<S>, &Header, &Body) -> Result<(), p2p::Error>,
) -> Result<(), String> {
    if !peer.is_mesh_session()
        && let Some(body) = shared.headers.local_body(height, id)?
    {
        return send(peer, body.header(), body.body())
            .map_err(|_| "piece cached body response failed".into());
    }
    let prepared = (|| -> Result<Option<_>, String> {
        let owner = shared
            .owner
            .lock()
            .map_err(|_| "piece owner lock poisoned")?;
        let canonical = Owner::header(&*owner, height)?.filter(|h| h.id().ok() == Some(id));
        if let Some(header) = canonical {
            let Some(length) = Owner::block_size(&*owner, height)? else {
                return Ok(None);
            };
            let charge = peer
                .reserve_body(length)
                .map_err(|_| "piece serving memory unavailable")?;
            let (stored, body) = Owner::block(&*owner, height)?;
            if stored != header {
                return Err("piece canonical identity changed".into());
            }
            Ok(Some((header, body, charge)))
        } else if (!peer.is_mesh_session() || Owner::branch_executed(&*owner, id)?)
            && let Some(header) = Owner::branch_header(&*owner, id)?
        {
            if header.height != height || header.id().ok() != Some(id) {
                return Err("piece branch identity differs".into());
            }
            let Some(length) = Owner::branch_block_size(&*owner, id)? else {
                return Ok(None);
            };
            let charge = peer
                .reserve_body(length)
                .map_err(|_| "piece serving memory unavailable")?;
            let (stored, body) = Owner::branch_block(&*owner, id)?;
            if stored != header {
                return Err("piece branch identity changed".into());
            }
            Ok(Some((header, body, charge)))
        } else {
            Ok(None)
        }
    })()?;
    match prepared {
        Some((header, body, _charge)) => {
            send(peer, &header, &body).map_err(|_| "piece body response failed".into())
        }
        None => peer
            .send_unavailable(request, height)
            .map_err(|_| "piece missing response failed".into()),
    }
}

#[cfg(all(test, unix))]
#[path = "pieces_tests.rs"]
mod tests;
