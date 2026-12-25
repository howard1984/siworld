//! Replace an authenticated mesh transport at a complete exchange boundary.

use super::*;

const FRAME: u8 = 0x68;
const REQUEST: u64 = 0;
const CONTROL_BUDGET: Duration = Duration::from_secs(20);
const CANDIDATE_LIFETIME: Duration = Duration::from_secs(120);
const RETRY: Duration = Duration::from_secs(1);

type Transport = Peer<p2p::NativeTlsChannel>;

pub(super) struct Candidate {
    token: Hash,
    transport: Transport,
    cancel: p2p::Cancellation,
    created: Instant,
}

impl Candidate {
    fn live(&self) -> bool {
        !self.cancel.is_cancelled() && self.created.elapsed() < CANDIDATE_LIFETIME
    }
}

pub(super) struct Destination {
    pub(super) endpoint: SocketAddr,
    pub(super) expected: p2p::ExpectedPeer,
}

pub(super) struct Dialer {
    destination: Destination,
    connector: Arc<Connector>,
    role: p2p::Role,
    cancel: p2p::Cancellation,
    budget: p2p::Budget,
    pending: Option<(p2p::Cancellation, JoinHandle<Result<Candidate, p2p::Error>>)>,
    candidate: Option<Candidate>,
    retry_at: Instant,
}

impl Dialer {
    pub(super) fn new(
        destination: Destination,
        connector: Arc<Connector>,
        role: p2p::Role,
        cancel: p2p::Cancellation,
        budget: p2p::Budget,
    ) -> Self {
        Self {
            destination,
            connector,
            role,
            cancel,
            budget,
            pending: None,
            candidate: None,
            retry_at: Instant::now(),
        }
    }

    fn maintain(&mut self, requested: bool) {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, handle)| handle.is_finished())
        {
            let (_, pending) = self.pending.take().expect("finished renewal worker");
            self.candidate = pending.join().ok().and_then(Result::ok);
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|candidate| !candidate.live())
        {
            self.candidate = None;
        }
        let now = Instant::now();
        if !requested || self.pending.is_some() || self.candidate.is_some() || now < self.retry_at {
            return;
        }
        self.retry_at = now + RETRY;
        let Ok(charge) = self.budget.reserve(WORKER_BYTES) else {
            return;
        };
        let connector = self.connector.clone();
        let expected = self.destination.expected.clone();
        let endpoint = self.destination.endpoint;
        let role = self.role;
        let cancel = self.cancel.child();
        let worker_cancel = cancel.clone();
        self.pending = std::thread::Builder::new()
            .name("eng2-mesh-renewal".into())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let _charge = charge;
                let cancel = worker_cancel;
                let mut transport =
                    connector.connect_renewal(endpoint, expected, role, cancel.clone())?;
                let mut token = [0; 32];
                getrandom::fill(&mut token).map_err(|_| p2p::Error::Unavailable)?;
                let mut offer = [FRAME; 33];
                offer[1..].copy_from_slice(&token);
                let deadline = p2p::Deadline::cancellable(CONTROL_BUDGET, cancel.clone());
                transport.send_application_before(REQUEST, &offer, &deadline)?;
                let (request, response, _charge) =
                    transport.receive_application_before(&deadline, offer.len())?;
                if request != REQUEST || response != offer {
                    return Err(p2p::Error::InvalidProtocol);
                }
                Ok(Candidate {
                    token,
                    transport,
                    cancel,
                    created: Instant::now(),
                })
            })
            .ok()
            .map(|handle| (cancel, handle));
    }
}

impl Drop for Dialer {
    fn drop(&mut self) {
        if let Some((cancel, pending)) = self.pending.take() {
            cancel.cancel();
            let _ = pending.join();
        }
    }
}

pub(super) fn stage(
    mut transport: Transport,
    network: &NetworkStatus,
    cancel: p2p::Cancellation,
) -> Result<(), String> {
    let deadline = p2p::Deadline::cancellable(Duration::from_secs(5), cancel.clone());
    let (request, offer, _charge) = transport
        .receive_application_before(&deadline, 33)
        .map_err(|_| "mesh renewal candidate unavailable")?;
    let [FRAME, token @ ..] = offer.as_slice() else {
        return Err("invalid mesh renewal candidate".into());
    };
    let token = token.try_into().map_err(|_| "invalid mesh renewal token")?;
    if request != REQUEST {
        return Err("invalid mesh renewal candidate".into());
    }
    // Confirm the candidate can return data before offering it on the old
    // transport. An offer arriving before registration can simply be retried.
    transport
        .send_application_before(REQUEST, &offer, &deadline)
        .map_err(|_| "mesh renewal candidate response unavailable")?;
    let fingerprint = transport.peer();
    let mut status = network
        .inner
        .lock()
        .map_err(|_| "connection registry lock poisoned")?;
    let connection = status
        .connections
        .get_mut(&fingerprint)
        .filter(|connection| connection.renewable && !connection.diagnostic.initiator)
        .ok_or("mesh renewal requires an established inbound session")?;
    if connection.staged.as_ref().is_some_and(Candidate::live) {
        return Err("mesh renewal already staged".into());
    }
    connection.staged = Some(Candidate {
        token,
        transport,
        cancel,
        created: Instant::now(),
    });
    Ok(())
}

/// Finish the ordinary renewal control phase without staging a replacement.
pub(in crate::eng2) fn decline<S: std::io::Read + std::io::Write>(
    transport: &mut Peer<S>,
    cancel: &p2p::Cancellation,
) -> Result<bool, p2p::Error> {
    let deadline = p2p::Deadline::cancellable(transport.owner_wait(CONTROL_BUDGET), cancel.clone());
    transport.send_owner_control_before(REQUEST, &[FRAME, 0], &deadline)?;
    let (accepted, needed) = response(transport, &deadline)?;
    if accepted {
        return Err(p2p::Error::InvalidProtocol);
    }
    Ok(needed)
}

fn response<S: std::io::Read + std::io::Write>(
    transport: &mut Peer<S>,
    deadline: &p2p::Deadline,
) -> Result<(bool, bool), p2p::Error> {
    let (request, frame, _charge) = transport.receive_owner_control_before(deadline, 3)?;
    match frame.as_slice() {
        [FRAME, accepted @ 0..=1, needed @ 0..=1] if request == REQUEST => {
            Ok((*accepted == 1, *needed == 1))
        }
        _ => Err(p2p::Error::InvalidProtocol),
    }
}

/// The old transport acknowledges a unique candidate received on the new
/// authenticated transport. Only a full round can reach this exchange.
pub(super) fn exchange(
    transport: &mut Transport,
    dialer: Option<&mut Dialer>,
    network: &NetworkStatus,
    cancel: &p2p::Cancellation,
) -> Result<Option<Candidate>, p2p::Error> {
    let deadline = p2p::Deadline::cancellable(transport.owner_wait(CONTROL_BUDGET), cancel.clone());
    let low_headroom = !transport.ready_for_cycle();
    let candidate = if let Some(dialer) = dialer {
        dialer.maintain(low_headroom);
        let mut offer = [FRAME; 34];
        offer[1] = 0;
        let length = if let Some(candidate) = &dialer.candidate {
            offer[1] = 1;
            offer[2..].copy_from_slice(&candidate.token);
            offer.len()
        } else {
            2
        };
        transport.send_owner_control_before(REQUEST, &offer[..length], &deadline)?;
        let (accepted, needed) = response(transport, &deadline)?;
        if accepted && dialer.candidate.is_none() {
            return Err(p2p::Error::InvalidProtocol);
        }
        if accepted {
            dialer.candidate.take()
        } else {
            dialer.maintain(needed);
            None
        }
    } else {
        let (request, offer, _charge) = transport.receive_owner_control_before(&deadline, 34)?;
        let token = match offer.as_slice() {
            [FRAME, 0] if request == REQUEST => None,
            [FRAME, 1, token @ ..] if request == REQUEST => {
                Some(<&Hash>::try_from(token).map_err(|_| p2p::Error::InvalidProtocol)?)
            }
            _ => return Err(p2p::Error::InvalidProtocol),
        };
        let candidate = {
            let mut status = network.inner.lock().map_err(|_| p2p::Error::Unavailable)?;
            let connection = status
                .connections
                .get_mut(&transport.peer())
                .ok_or(p2p::Error::Unavailable)?;
            if connection
                .staged
                .as_ref()
                .is_some_and(|candidate| !candidate.live())
            {
                connection.staged = None;
            }
            if connection
                .staged
                .as_ref()
                .is_some_and(|candidate| token == Some(&candidate.token))
            {
                connection.staged.take()
            } else {
                None
            }
        };
        let response = [FRAME, u8::from(candidate.is_some()), u8::from(low_headroom)];
        transport.send_owner_control_before(REQUEST, &response, &deadline)?;
        candidate
    };
    Ok(candidate)
}

pub(super) fn install(
    mut candidate: Candidate,
    transport: &mut Transport,
    network: &NetworkStatus,
    shutdown: &p2p::Cancellation,
) -> Result<(), String> {
    let mut status = network
        .inner
        .lock()
        .map_err(|_| "connection registry lock poisoned")?;
    let entry = status
        .connections
        .get_mut(&transport.peer())
        .ok_or("established session disappeared")?;
    if let Some(inbound) = &mut entry.inbound {
        if inbound.cancel.is_cancelled() {
            candidate.cancel.cancel();
        }
        inbound.cancel = candidate.cancel;
    }
    candidate
        .transport
        .bind_mesh_uploads(network.mesh_uploads.clone(), shutdown.clone());
    candidate.transport.allow_inbound_lanes();
    candidate.transport.continue_observation(transport);
    entry.lane_features = None;
    status.last_planned_renewal = Some((entry.diagnostic.ordinal, Instant::now()));
    status.planned_renewals = status.planned_renewals.saturating_add(1);
    drop(status);
    *transport = candidate.transport;
    Ok(())
}

#[cfg(test)]
pub(in crate::eng2) fn respond_to_cold_test(transport: &mut Transport, network: &NetworkStatus) {
    assert!(
        exchange(transport, None, network, &p2p::Cancellation::default())
            .unwrap()
            .is_none()
    );
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        eng2::{
            genesis::FeeMode,
            transport::{
                Request,
                tests::{body_header, policy},
            },
        },
        identity::PeerPin,
    };
    use std::os::unix::fs::DirBuilderExt;

    fn identity(genesis: &Genesis) -> Arc<NativeIdentity> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("eng2-renewal-{}", crate::local::hex(&nonce)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let identity =
            NativeIdentity::initialize(&path.canonicalize().unwrap(), genesis.peer_binding())
                .unwrap();
        std::fs::remove_dir_all(path).unwrap();
        Arc::new(identity)
    }

    fn accept(
        listener: &TcpListener,
        connector: &Connector,
        cancel: p2p::Cancellation,
        expected: MeshRoute,
    ) -> Transport {
        let until = Instant::now() + Duration::from_secs(15);
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("loopback renewal accept failed: {}", error.kind()),
            }
        };
        let (transport, route) = connector
            .accept_routed(
                socket,
                Instant::now(),
                p2p::Role::Bootstrap,
                cancel,
                RouteAdmission::Mesh,
            )
            .unwrap();
        assert!(route == Some(expected));
        transport
    }

    #[test]
    fn authenticated_renewal_preserves_main_slot_and_readiness() {
        renewal_body_round(Duration::ZERO);
    }

    #[test]
    #[ignore = "bounded wall-clock validation delay on a local authenticated socket"]
    fn authenticated_main_transfer_keeps_the_same_neighbor_after_delayed_body_acceptance() {
        renewal_body_round(Duration::from_millis(11_900));
    }

    fn renewal_body_round(validation_delay: Duration) {
        let fixture = crate::eng2::snapshot::tests::bootstrap();
        let genesis = Arc::new(
            Genesis::seal(
                fixture.chain.config.clone(),
                fixture.governance,
                FeeMode::LegacyMiner,
            )
            .unwrap(),
        );
        let sender = identity(&genesis);
        let receiver = identity(&genesis);
        let receiver_descriptor = receiver.descriptor().unwrap();
        let binding = genesis.peer_binding();
        let expected = p2p::ExpectedPeer::from_pinned_descriptor(
            binding,
            receiver_descriptor.clone(),
            PeerPin::from_trusted_descriptor(&receiver_descriptor, &binding).unwrap(),
        )
        .unwrap();
        let mut policy = policy();
        let (mut body, mut header) = body_header(&genesis);
        if !validation_delay.is_zero() {
            policy.max_body_bytes = 16 * 1024 * 1024;
            policy.max_settlement_proof_bytes = 16 * 1024 * 1024;
            body.settlement_proof.resize(9_400_000, 8);
            header.body_commitment = body.commitment(policy).unwrap();
        }
        let budget = p2p::Budget::default();
        let connector = |identity| {
            Arc::new(
                Connector::new(
                    genesis.clone(),
                    identity,
                    Vec::new(),
                    budget.clone(),
                    policy,
                )
                .unwrap(),
            )
        };
        let server = connector(receiver);
        let client = connector(sender);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let shutdown = p2p::Cancellation::default();
        let head = (1, [9; 32]);

        std::thread::scope(|scope| {
            let responder = scope.spawn(|| {
                let cancel = shutdown.child();
                let network = Arc::new(NetworkStatus::default());
                let mut current = accept(&listener, &server, cancel.clone(), MeshRoute::Session);
                let fingerprint = current.peer();
                let connected = network
                    .admit_session_from(
                        fingerprint,
                        false,
                        true,
                        false,
                        Some(InboundPeer {
                            group: [4, 127, 0, 0, 0],
                            cancel,
                            last_block: None,
                            control_round: None,
                        }),
                    )
                    .unwrap();
                network
                    .inner
                    .lock()
                    .unwrap()
                    .connections
                    .get_mut(&fingerprint)
                    .unwrap()
                    .renewable = true;
                network.round(fingerprint, 0, Some(head)).unwrap();

                let next_cancel = shutdown.child();
                let candidate = accept(&listener, &server, next_cancel.clone(), MeshRoute::Renewal);
                stage(candidate, &network, next_cancel).unwrap();
                assert!(
                    exchange(&mut current, None, &network, &shutdown)
                        .unwrap()
                        .is_none()
                );
                let next = exchange(&mut current, None, &network, &shutdown)
                    .unwrap()
                    .unwrap();
                install(next, &mut current, &network, &shutdown).unwrap();
                let (reason, report) = network.observed_readiness_at(head).unwrap();
                assert_eq!(reason, PeerReadiness::Ready);
                let report = report.json(Instant::now());
                assert_eq!(report["connections"][0]["ordinal"], connected.ordinal);
                assert_eq!(report["disconnections"], 0);
                assert_eq!(report["planned_renewals"], 1);

                let (sequence, message) = current.receive_request().unwrap();
                assert_eq!(sequence, 43);
                assert_eq!(
                    message,
                    Request::Tip {
                        height: head.0,
                        id: head.1
                    }
                );
                let (request, message) = current.receive_request().unwrap();
                assert_eq!(request, 44);
                assert_eq!(
                    message,
                    Request::Body {
                        height: header.height,
                        id: header.id().unwrap()
                    }
                );
                current.begin_mesh_main_round(60);
                current.send_body(request, &header, &body).unwrap();
                if !validation_delay.is_zero() {
                    let waited = Instant::now();
                    assert_eq!(current.receive_request().unwrap(), (45, Request::GetTip));
                    let elapsed = waited.elapsed();
                    current.advertise_tip(45, head.0, head.1).unwrap();
                    let (_, report) = network.observed_readiness_at(head).unwrap();
                    let after = report.json(Instant::now());
                    assert_eq!(after["connections"][0]["ordinal"], connected.ordinal);
                    assert_eq!(after["disconnections"], 0);
                    assert!(elapsed >= validation_delay);
                    eprintln!(
                        "sender waited {} ms for the next request, disconnects 0",
                        elapsed.as_millis()
                    );
                }
            });

            let mut current = client
                .connect_seed(
                    endpoint,
                    expected.clone(),
                    p2p::Role::Miner,
                    shutdown.clone(),
                )
                .unwrap();
            let mut dialer = Dialer::new(
                Destination { endpoint, expected },
                client,
                p2p::Role::Miner,
                shutdown.clone(),
                budget,
            );
            let network = Arc::new(NetworkStatus::default());
            let fingerprint = current.peer();
            let connected = network
                .admit_session_from(fingerprint, true, true, false, None)
                .unwrap();
            network.round(fingerprint, 0, Some(head)).unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while dialer.candidate.is_none() && Instant::now() < until {
                dialer.maintain(true);
                std::thread::sleep(Duration::from_millis(10));
            }
            let candidate = dialer
                .candidate
                .as_mut()
                .expect("authenticated replacement");
            let token = candidate.token;
            candidate.token[0] ^= 1;
            assert!(
                exchange(&mut current, Some(&mut dialer), &network, &shutdown)
                    .unwrap()
                    .is_none()
            );
            dialer.candidate.as_mut().unwrap().token = token;
            let next = exchange(&mut current, Some(&mut dialer), &network, &shutdown)
                .unwrap()
                .unwrap();
            install(next, &mut current, &network, &shutdown).unwrap();
            let (reason, report) = network.observed_readiness_at(head).unwrap();
            assert_eq!(reason, PeerReadiness::Ready);
            let report = report.json(Instant::now());
            assert_eq!(report["connections"][0]["ordinal"], connected.ordinal);
            assert_eq!(report["disconnections"], 0);
            assert_eq!(report["planned_renewals"], 1);
            current.advertise_tip(43, head.0, head.1).unwrap();
            let received = current.fetch_body(44, &header).unwrap().unwrap();
            assert_eq!(received.body, body);
            assert_eq!(
                received.body.commitment(policy).unwrap(),
                header.body_commitment
            );
            eprintln!(
                "renewed transport delivered {} canonical body bytes",
                body.encoded_len(policy).unwrap()
            );
            if !validation_delay.is_zero() {
                std::thread::sleep(validation_delay);
                assert_eq!(current.fetch_tip(45).unwrap(), head);
                let (_, report) = network.observed_readiness_at(head).unwrap();
                let after = report.json(Instant::now());
                assert_eq!(after["connections"][0]["ordinal"], connected.ordinal);
                assert_eq!(after["disconnections"], 0);
                eprintln!(
                    "receiver delayed validation completion {} ms, disconnects 0",
                    validation_delay.as_millis()
                );
            }
            responder.join().unwrap();
        });
    }
}
