//! Bounded observations at native production and canonical durable-commit edges.
//!
//! Events are diagnostics, never admission, readiness or finality decisions.
use crate::eng2::accept_observation::{DiagnosticError, FetchTiming, Observer, Rejection};
use crate::eng2::{header::Header, store::CommitObserver};
use crate::wire::Hash;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SEGMENTS: usize = 4;
const SEGMENT_BYTES: u64 = 1024 * 1024;
const RECORD_BYTES: usize = 2048;
const HEADER_TIMING_SLOTS: usize = 128;

#[derive(Clone, Copy, Default, serde::Serialize)]
pub(super) struct TemplateTiming {
    pub(super) accepted_to_peer_ready_us: Option<u64>,
    pub(super) peer_ready_to_assembly_us: Option<u64>,
    pub(super) assembly_us: u64,
    pub(super) assembly_to_prover_wait_us: u64,
    pub(super) prover_wait_us: u64,
    pub(super) proving_us: u64,
    pub(super) proof_to_prepare_work_us: u64,
    pub(super) prepare_work_us: u64,
    pub(super) prepare_work_to_first_hash_us: Option<u64>,
}

pub(super) fn micros(duration: Duration) -> u64 {
    duration.as_micros().try_into().unwrap_or(u64::MAX)
}

#[derive(Clone, Copy)]
enum Kind {
    Produced {
        template: Hash,
    },
    SolutionDiscarded {
        template: Hash,
        reason: &'static str,
    },
    SolutionUnresolved {
        template: Hash,
        reason: &'static str,
    },
    Accepted,
    HeaderQualified,
    HeaderForwarded,
    BodyFetch {
        peer: Hash,
        body: Hash,
        timing: Option<FetchTiming>,
        overwritten: u64,
    },
    PieceSource {
        source: super::super::propagation::pipeline::SourceBytes,
        timing: FetchTiming,
        outcome: &'static str,
    },
    #[cfg(any(test, feature = "eng2-rehearsal"))]
    PieceIo {
        peer: Hash,
        session: u64,
        parent_generation: Option<u64>,
        request: u64,
        assigned: usize,
        span: super::super::transport::propagation::PieceIo,
        outbound: bool,
    },
    DirectPush {
        peer: Hash,
        outcome: &'static str,
        body_bytes: usize,
        sent_application_bytes: u64,
    },
    TemplateReady {
        template: Hash,
        micros: u64,
        parent: Hash,
        body: Hash,
        timing: Option<TemplateTiming>,
    },
    TemplateFirstHash {
        template: Hash,
        parent: Hash,
        timing: TemplateTiming,
    },
    #[cfg(feature = "eng2-rehearsal")]
    SettlementSelfCheck {
        template: Hash,
        started: Instant,
        finished: Instant,
        accepted: bool,
    },
    #[cfg(feature = "eng2-rehearsal")]
    StockTask {
        started: Instant,
        finished: Instant,
        proof_current_at_exit: bool,
    },
}
impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Produced { .. } => "native-block-produced",
            Self::SolutionDiscarded { .. } => "native-solution-discarded",
            Self::SolutionUnresolved { .. } => "native-solution-unresolved",
            Self::Accepted => "native-block-durably-accepted",
            Self::HeaderQualified => "native-header-qualified",
            Self::HeaderForwarded => "native-header-forwarded",
            Self::BodyFetch { .. } => "native-body-fetch-observed",
            Self::TemplateReady { .. } => "native-template-ready",
            Self::TemplateFirstHash { .. } => "native-template-first-hash",
            #[cfg(feature = "eng2-rehearsal")]
            Self::StockTask { .. } => "native-padding-stock-task-exit",
            #[cfg(feature = "eng2-rehearsal")]
            Self::SettlementSelfCheck { .. } => "native-template-settlement-self-check",
            Self::PieceSource { .. } => "native-piece-source-observed",
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::PieceIo {
                outbound: false, ..
            } => "native-piece-payload-read",
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Self::PieceIo { outbound: true, .. } => "native-piece-payload-written",
            Self::DirectPush { .. } => "native-miner-direct-push",
        }
    }
}

struct Binding {
    network: Hash,
    genesis: Hash,
    node: Option<Hash>,
    run: String,
    binary: String,
    source: Option<String>,
}
struct State {
    log: Option<Ring>,
    sequence: u64,
    written: u64,
    dropped: u64,
    error: Option<&'static str>,
    start_written: bool,
    end_written: bool,
    header_times: VecDeque<(Hash, u128)>,
}
pub(super) struct Recorder {
    binding: Binding,
    started: Instant,
    state: Mutex<State>,
    reported: AtomicBool,
    accepted: Mutex<Option<(Hash, Instant)>>,
}

impl Recorder {
    /// Binary and run bindings come from the actual resident startup. Source is
    /// a build-time declaration; an external build receipt must authenticate it.
    pub(super) fn new(
        directory: &Path,
        network: Hash,
        genesis: Hash,
        node: Option<Hash>,
        run: &str,
        binary: &str,
    ) -> Self {
        let source = option_env!("SIWORLD_BUILD_COMMIT")
            .filter(|value| hex_text(value, 40))
            .map(str::to_owned);
        let opened = if node.is_some() && hex_text(run, 64) && hex_text(binary, 64) {
            Ring::open(directory, SEGMENT_BYTES)
        } else {
            Err("native_event_binding_unavailable")
        };
        let (log, error) = match opened {
            Ok(log) => (Some(log), None),
            Err(error) => (None, Some(error)),
        };
        let result = Self {
            binding: Binding {
                network,
                genesis,
                node,
                run: run.to_owned(),
                binary: binary.to_owned(),
                source,
            },
            started: Instant::now(),
            state: Mutex::new(State {
                log,
                sequence: 0,
                written: 0,
                dropped: 0,
                error,
                start_written: false,
                end_written: false,
                header_times: VecDeque::with_capacity(HEADER_TIMING_SLOTS),
            }),
            reported: AtomicBool::new(false),
            accepted: Mutex::new(None),
        };
        if let Some(error) = error {
            result.report(error);
        } else if let Ok(mut state) = result.state.lock() {
            match result.marker(&mut state, "native-event-stream-start") {
                Ok(()) => state.start_written = true,
                Err(error) => result.disable(&mut state, error),
            }
        }
        result
    }

    #[cfg(all(test, unix, feature = "eng2-runtime", feature = "eng2-rehearsal"))]
    pub(super) fn main_fetch_trace_run(&self) -> Option<std::sync::Arc<str>> {
        (std::env::var("SIWORLD_MESH_STAGE_TRACE").as_deref() == Ok("1"))
            .then(|| std::sync::Arc::from(self.binding.run.as_str()))
    }

    pub(super) fn produced(&self, header: &Header, template: Hash) {
        self.header(Kind::Produced { template }, header);
    }

    pub(super) fn solution_discarded(&self, header: &Header, template: Hash, reason: &'static str) {
        self.header(Kind::SolutionDiscarded { template, reason }, header);
    }

    pub(super) fn solution_unresolved(
        &self,
        header: &Header,
        template: Hash,
        reason: &'static str,
    ) {
        self.header(Kind::SolutionUnresolved { template, reason }, header);
    }

    pub(super) fn template_ready(
        &self,
        header: &Header,
        template: Hash,
        elapsed: Duration,
        timing: Option<TemplateTiming>,
    ) {
        self.header(
            Kind::TemplateReady {
                template,
                micros: micros(elapsed),
                parent: header.parent,
                body: header.body_commitment,
                timing,
            },
            header,
        );
    }
    pub(super) fn template_first_hash(
        &self,
        header: &Header,
        template: Hash,
        at: Instant,
        timing: TemplateTiming,
    ) {
        let elapsed = at
            .saturating_duration_since(self.started)
            .as_nanos()
            .to_string();
        self.record(
            Kind::TemplateFirstHash {
                template,
                parent: header.parent,
                timing,
            },
            header.height,
            header
                .id()
                .ok()
                .filter(|_| header.network == self.binding.network),
            None,
            elapsed,
        );
    }

    #[cfg(feature = "eng2-rehearsal")]
    pub(super) fn settlement_self_check(
        &self,
        header: &Header,
        started: Instant,
        finished: Instant,
        accepted: bool,
    ) {
        if let Ok(template) = header.pow_seed() {
            self.header(
                Kind::SettlementSelfCheck {
                    template,
                    started,
                    finished,
                    accepted,
                },
                header,
            );
        }
    }

    #[cfg(feature = "eng2-rehearsal")]
    pub(super) fn stock_task_exit(
        &self,
        parent: (u64, Hash),
        started: Instant,
        finished: Instant,
        proof_current_at_exit: bool,
    ) {
        self.record(
            Kind::StockTask {
                started,
                finished,
                proof_current_at_exit,
            },
            parent.0,
            Some(parent.1),
            None,
            finished
                .saturating_duration_since(self.started)
                .as_nanos()
                .to_string(),
        );
    }

    pub(super) fn accepted_at(&self, parent: Hash) -> Option<Instant> {
        self.accepted
            .lock()
            .ok()?
            .filter(|(id, _)| *id == parent)
            .map(|(_, at)| at)
    }

    pub(super) fn header_qualified(&self, header: &Header) {
        self.header(Kind::HeaderQualified, header);
    }
    pub(super) fn header_forwarded(&self, header: &Header) {
        self.header(Kind::HeaderForwarded, header);
    }
    pub(super) fn body_fetch(
        &self,
        peer: Hash,
        header: &Header,
        timing: Option<FetchTiming>,
        overwritten: u64,
    ) {
        let timing = timing.filter(|timing| {
            timing.height == header.height && header.id().ok() == Some(timing.block)
        });
        self.header(
            Kind::BodyFetch {
                peer,
                body: header.body_commitment,
                timing,
                overwritten,
            },
            header,
        );
    }
    pub(super) fn piece_source(
        &self,
        header: &Header,
        source: super::super::propagation::pipeline::SourceBytes,
        timing: FetchTiming,
        outcome: &'static str,
    ) {
        self.header(
            Kind::PieceSource {
                source,
                timing,
                outcome,
            },
            header,
        );
    }
    #[cfg(any(test, feature = "eng2-rehearsal"))]
    pub(super) fn piece_io(
        &self,
        header: &Header,
        peer: Hash,
        session: u64,
        parent_generation: Option<u64>,
        request: u64,
        assigned: usize,
        span: super::super::transport::propagation::PieceIo,
        outbound: bool,
    ) {
        self.header(
            Kind::PieceIo {
                peer,
                session,
                parent_generation,
                request,
                assigned,
                span,
                outbound,
            },
            header,
        );
    }

    pub(super) fn direct_push(
        &self,
        header: &Header,
        peer: Hash,
        outcome: &'static str,
        body_bytes: usize,
        sent_application_bytes: u64,
    ) {
        self.header(
            Kind::DirectPush {
                peer,
                outcome,
                body_bytes,
                sent_application_bytes,
            },
            header,
        );
    }

    pub(super) fn accept_binding_unavailable(&self) {
        if let Ok(mut state) = self.state.lock() {
            self.disable(&mut state, "native_rejection_binding_unavailable");
        } else {
            self.report("native_event_lock_poisoned");
        }
    }

    fn native_rejection(&self, event: &Rejection<'_>) -> Result<(), DiagnosticError> {
        let Ok(mut state) = self.state.lock() else {
            self.report("native_event_lock_poisoned");
            return Err(DiagnosticError::Output);
        };
        let Some(sequence) = state.sequence.checked_add(1) else {
            self.fail(&mut state, "native_event_sequence_exhausted");
            return Err(DiagnosticError::Output);
        };
        state.sequence = sequence;
        if state.end_written {
            self.fail(&mut state, "native_event_stream_closed");
            return Err(DiagnosticError::Output);
        }
        // Compare with this existing recorder's actual startup binding, not
        // merely with a caller's claim that a different binding is equivalent.
        if event.run.network() != self.binding.network
            || event.run.genesis() != self.binding.genesis
            || Some(event.run.node()) != self.binding.node
            || crate::local::hex(&event.run.run()) != self.binding.run
            || crate::local::hex(&event.run.binary()) != self.binding.binary
        {
            self.fail(&mut state, "native_rejection_binding_mismatch");
            return Err(DiagnosticError::Binding);
        }
        let receiver = crate::local::hex(&event.run.node());
        let frame = crate::local::hex(&event.frame.frame_id());
        let elapsed = event
            .event_instant
            .checked_duration_since(self.started)
            .map(|value| value.as_nanos().to_string());
        let kind = "native-proof-rejected";
        let mut value = json!({
            "version":1,"record":"block-event","event_source":"native-runtime-hook","kind":kind,
            "network_id":crate::local::hex(&self.binding.network),
            "genesis_id":crate::local::hex(&self.binding.genesis),
            "source_commit":self.binding.source,"source_commit_origin":"compile-time-declaration",
            "source_commit_externally_verified":false,"binary_sha256":self.binding.binary,
            "node_id":receiver,"receiver_node_id":receiver,"run_id":self.binding.run,
            "sequence":sequence,"block_id":crate::local::hex(&event.frame.header_id()),
            "height":event.frame.height(),"event_unix_ms":event.event_unix_ms,
            "elapsed_monotonic_ns":elapsed,
        });
        value["peer_id"] = json!(crate::local::hex(&event.frame.peer_id()));
        value["frame_id"] = json!(frame);
        value["body_commitment"] = json!(crate::local::hex(&event.frame.body_commitment()));
        value["body_bytes"] = json!(event.frame.body_bytes());
        value["owner_attempt"] = json!(event.attempt);
        value["native_error_code"] = json!(event.native.code());
        value["owner_dropped_before"] = json!(event.dropped_before);
        value["stream_dropped_before"] = json!(state.dropped);
        value["clock_offset_ms"] = Value::Null;
        value["clock_uncertainty_ms"] = Value::Null;
        value["clock_calibration_measured"] = json!(false);
        value["deduplication_key"] =
            json!([kind, receiver, self.binding.run, event.attempt, frame]);
        let result = serde_json::to_vec(&value)
            .map_err(|_| "native_event_encoding_failed")
            .and_then(|mut bytes| {
                bytes.push(b'\n');
                if bytes.len() > RECORD_BYTES {
                    return Err("native_event_record_limit");
                }
                state
                    .log
                    .as_mut()
                    .ok_or("native_event_log_disabled")?
                    .append(&bytes)
            });
        match result {
            Ok(()) => {
                state.written = state.written.saturating_add(1);
                Ok(())
            }
            Err(error) => {
                self.fail(&mut state, error);
                Err(DiagnosticError::Output)
            }
        }
    }

    fn header(&self, kind: Kind, header: &Header) {
        // Capture the edge before file locking, encoding or I/O. A wall-clock
        // failure leaves timing unknown rather than inventing a timestamp.
        let wall = wall_ms();
        let elapsed = self.started.elapsed().as_nanos().to_string();
        let identity = header
            .id()
            .ok()
            .filter(|_| header.network == self.binding.network);
        self.record(kind, header.height, identity, wall, elapsed);
    }

    fn record(
        &self,
        kind: Kind,
        height: u64,
        identity: Option<Hash>,
        wall: Option<u64>,
        elapsed: String,
    ) {
        let Ok(mut state) = self.state.lock() else {
            self.report("native_event_lock_poisoned");
            return;
        };
        let Some(sequence) = state.sequence.checked_add(1) else {
            self.fail(&mut state, "native_event_sequence_exhausted");
            return;
        };
        state.sequence = sequence;
        if state.end_written {
            self.fail(&mut state, "native_event_stream_closed");
            return;
        }
        let Some(block) = identity else {
            self.fail(&mut state, "native_event_header_unavailable");
            return;
        };
        let block_id = crate::local::hex(&block);
        let node_id = self.binding.node.map(|node| crate::local::hex(&node));
        let mut value = json!({
            "version":1,"record":"block-event","event_source":"native-runtime-hook","kind":kind.name(),
            "network_id":crate::local::hex(&self.binding.network),
            "genesis_id":crate::local::hex(&self.binding.genesis),
            "source_commit":self.binding.source,"source_commit_origin":"compile-time-declaration",
            "source_commit_externally_verified":false,"binary_sha256":self.binding.binary,
            "node_id":node_id,"run_id":self.binding.run,"sequence":sequence,
            "block_id":block_id,"height":height,"event_unix_ms":wall,
            "elapsed_monotonic_ns":elapsed,"clock_offset_ms":null,"clock_uncertainty_ms":null,
            "clock_calibration_measured":false,
            "deduplication_key":[kind.name(),node_id,self.binding.run,block_id],
        });
        match kind {
            Kind::Produced { template } => {
                value["produced_unix_ms"] = json!(wall);
                value["template_id"] = json!(crate::local::hex(&template));
            }
            Kind::SolutionDiscarded { template, reason }
            | Kind::SolutionUnresolved { template, reason } => {
                value["template_id"] = json!(crate::local::hex(&template));
                value["reason_code"] = json!(reason);
            }
            Kind::Accepted => {
                value["accepted_unix_ms"] = json!(wall);
                if let Some(index) = state.header_times.iter().position(|(id, _)| *id == block)
                    && let Some((_, qualified)) = state.header_times.remove(index)
                    && let Ok(accepted) = elapsed.parse::<u128>()
                {
                    value["header_qualified_to_durable_ns"] =
                        json!(accepted.checked_sub(qualified).map(|ns| ns.to_string()));
                }
            }
            Kind::HeaderQualified => {
                value["qualified_unix_ms"] = json!(wall);
                if !state.header_times.iter().any(|(id, _)| *id == block)
                    && let Ok(qualified) = elapsed.parse()
                {
                    if state.header_times.len() == HEADER_TIMING_SLOTS {
                        state.header_times.pop_front();
                    }
                    state.header_times.push_back((block, qualified));
                }
            }
            Kind::HeaderForwarded => value["forwarded_unix_ms"] = json!(wall),
            Kind::BodyFetch {
                peer,
                body,
                timing,
                overwritten,
            } => {
                value["peer_id"] = json!(crate::local::hex(&peer));
                value["body_commitment"] = json!(crate::local::hex(&body));
                value["transport_lane"] = json!("optional_body");
                value["fetch_timing"] = timing
                    .map(|timing| timing.json(self.started))
                    .unwrap_or(Value::Null);
                value["fetch_observations_overwritten"] = json!(overwritten);
                value["event_timestamp_basis"] = json!("fetch_observation_recorded");
                value["body_start_basis"] = json!("validated_body_start_control_complete");
                value["native_acceptance_implied"] = json!(false);
                value["deduplication_key"] = json!([
                    kind.name(),
                    node_id,
                    self.binding.run,
                    crate::local::hex(&peer),
                    timing.map(|timing| timing.connection),
                    timing.map(|timing| timing.attempt),
                    block_id
                ]);
            }
            Kind::PieceSource {
                source,
                timing,
                outcome,
            } => {
                use crate::eng2::accept_observation::monotonic_ns;
                value["peer_id"] = json!(crate::local::hex(&source.peer));
                value["transport_lane"] = json!("pieces");
                value["owner_generation"] = json!(timing.attempt);
                value["source_counters"] = json!({
                    "attempts":source.requested,"queries":source.queries,
                    "received_application_bytes":source.received,"sent_application_bytes":source.sent,
                    "unique_body_bytes":source.authenticated_body_bytes,
                    "reserved_wire_bytes":source.reserved_wire,"bad_pieces":source.bad_pieces,"failures":source.failures,
                });
                value["transfer_times_ns"] = json!({
                    "start":monotonic_ns(timing.start,self.started),
                    "metadata":monotonic_ns(timing.body_start,self.started),
                    "body":monotonic_ns(timing.chunks_end,self.started),
                    "decoded":monotonic_ns(timing.decoded,self.started),
                    "end":monotonic_ns(timing.end,self.started),
                });
                if let Some(piece) = source.contribution {
                    value["unique_piece_span"] =
                        json!([piece.minimum_index, piece.maximum_index, piece.count]);
                    value["unique_piece_times_ns"] = json!([
                        monotonic_ns(Some(piece.first_verified_at), self.started),
                        monotonic_ns(Some(piece.last_verified_at), self.started),
                    ]);
                }
                value["outcome"] = json!(outcome);
                value["native_acceptance_implied"] = json!(false);
                // Keep the existing logical identity without repeating every
                // fixed-width hash in the bounded event record.
                let logical_key = json!([
                    kind.name(),
                    node_id,
                    self.binding.run,
                    block_id,
                    crate::local::hex(&source.peer),
                    timing.attempt,
                    outcome,
                ]);
                let key = blake3::derive_key(
                    "siworld native piece source observation v1",
                    logical_key.to_string().as_bytes(),
                );
                value["deduplication_key"] = json!([kind.name(), crate::local::hex(&key)]);
            }
            #[cfg(any(test, feature = "eng2-rehearsal"))]
            Kind::PieceIo {
                peer,
                session,
                parent_generation,
                request,
                assigned,
                span,
                ..
            } => {
                use crate::eng2::accept_observation::monotonic_ns;
                value["peer_id"] = json!(crate::local::hex(&peer));
                value["body_session_id"] = json!(session);
                value["parent_generation"] = json!(parent_generation);
                value["request_sequence"] = json!(request);
                value["assigned_piece_count"] = json!(assigned);
                value["payload_piece_span"] = json!([span.minimum, span.maximum, span.pieces]);
                value["payload_bytes"] = json!(span.bytes);
                value["payload_first_call_ns"] =
                    json!(monotonic_ns(Some(span.first_start), self.started));
                value["payload_times_ns"] = json!([
                    monotonic_ns(Some(span.first), self.started),
                    monotonic_ns(Some(span.last), self.started),
                ]);
                value["deduplication_key"] =
                    json!([kind.name(), self.binding.run, session, request]);
            }
            Kind::DirectPush {
                peer,
                outcome,
                body_bytes,
                sent_application_bytes,
            } => {
                let peer_id = crate::local::hex(&peer);
                value["peer_id"] = json!(peer_id);
                value["outcome"] = json!(outcome);
                value["declared_body_bytes"] = json!(body_bytes);
                value["sent_application_bytes"] = json!(sent_application_bytes);
                value["native_acceptance_implied"] = json!(false);
                value["deduplication_key"] =
                    json!([kind.name(), node_id, self.binding.run, block_id, peer_id,]);
            }
            Kind::TemplateReady {
                template,
                micros,
                parent,
                body,
                timing,
            } => {
                value["assembly_excluding_pow_us"] = json!(micros);
                value["template_id"] = json!(crate::local::hex(&template));
                value["parent_id"] = json!(crate::local::hex(&parent));
                value["body_commitment"] = json!(crate::local::hex(&body));
                value["validity_basis"] = json!("fully_verified_current_parent_state");
                value["template_header_id_is_mined_block_id"] = json!(false);
                if let Some(timing) = timing {
                    value["template_timing_us"] = json!(timing);
                }
            }
            Kind::TemplateFirstHash {
                template,
                parent,
                timing,
            } => {
                value["template_id"] = json!(crate::local::hex(&template));
                value["parent_id"] = json!(crate::local::hex(&parent));
                value["template_header_id_is_mined_block_id"] = json!(false);
                value["template_timing_us"] = json!(timing);
                value["event_timestamp_basis"] = json!("first_hash_start_monotonic");
            }
            #[cfg(feature = "eng2-rehearsal")]
            Kind::SettlementSelfCheck {
                template,
                started,
                finished,
                accepted,
            } => {
                use crate::eng2::accept_observation::monotonic_ns;
                value["template_id"] = json!(crate::local::hex(&template));
                value["self_check_times_ns"] = json!([
                    monotonic_ns(Some(started), self.started),
                    monotonic_ns(Some(finished), self.started),
                ]);
                value["accepted"] = json!(accepted);
            }
            #[cfg(feature = "eng2-rehearsal")]
            Kind::StockTask {
                started,
                finished,
                proof_current_at_exit,
            } => {
                use crate::eng2::accept_observation::monotonic_ns;
                value["stock_task_times_ns"] = json!([
                    monotonic_ns(Some(started), self.started),
                    monotonic_ns(Some(finished), self.started),
                ]);
                value["proof_current_at_exit"] = json!(proof_current_at_exit);
                value["deduplication_key"] = json!([kind.name(), self.binding.run, sequence]);
            }
        }
        let encoded = serde_json::to_vec(&value).map_err(|_| "native_event_encoding_failed");
        let result = encoded.and_then(|mut bytes| {
            bytes.push(b'\n');
            if bytes.len() > RECORD_BYTES {
                return Err("native_event_record_limit");
            }
            state
                .log
                .as_mut()
                .ok_or("native_event_log_disabled")?
                .append(&bytes)
        });
        match result {
            Ok(()) => state.written = state.written.saturating_add(1),
            Err(error) => self.fail(&mut state, error),
        }
    }

    fn fail(&self, state: &mut State, error: &'static str) {
        state.dropped = state.dropped.saturating_add(1);
        self.disable(state, error);
    }
    fn disable(&self, state: &mut State, error: &'static str) {
        state.error.get_or_insert(error);
        // A partial write must never be followed by another JSON record in the
        // same process. Keep the diagnostic and let a later run open a new slot.
        state.log = None;
        self.report(error);
    }
    fn marker(&self, state: &mut State, kind: &str) -> Result<(), &'static str> {
        let mut bytes = serde_json::to_vec(&json!({
            "version":1,"record":"stream-marker","kind":kind,
            "event_source":"native-runtime-hook","node_id":self.binding.node.map(|node|crate::local::hex(&node)),
            "network_id":crate::local::hex(&self.binding.network),
            "genesis_id":crate::local::hex(&self.binding.genesis),
            "source_commit":self.binding.source,"source_commit_externally_verified":false,
            "binary_sha256":self.binding.binary,"run_id":self.binding.run,
            "event_attempts":state.sequence,"written_events":state.written,
            "dropped_events":state.dropped,"error_code":state.error,
            "event_unix_ms":wall_ms(),
            "elapsed_monotonic_ns":self.started.elapsed().as_nanos().to_string(),
        })).map_err(|_| "native_event_encoding_failed")?;
        bytes.push(b'\n');
        if bytes.len() > RECORD_BYTES {
            return Err("native_event_record_limit");
        }
        state
            .log
            .as_mut()
            .ok_or("native_event_log_disabled")?
            .append(&bytes)
    }
    pub(super) fn finish(&self) {
        let Ok(mut state) = self.state.lock() else {
            self.report("native_event_lock_poisoned");
            return;
        };
        if state.end_written || state.log.is_none() {
            return;
        }
        match self.marker(&mut state, "native-event-stream-end") {
            Ok(()) => state.end_written = true,
            Err(error) => self.disable(&mut state, error),
        }
    }
    fn report(&self, error: &'static str) {
        if !self.reported.swap(true, Ordering::Relaxed) {
            let _ = writeln!(
                std::io::stderr().lock(),
                "native block event recording unavailable: {error}"
            );
        }
    }
    pub(super) fn diagnostic(&self) -> Value {
        match self.state.lock() {
            Ok(state) => json!({
                "enabled":state.log.is_some(),"error_code":state.error,
                "last_sequence":state.sequence,"written_events":state.written,
                "event_attempts":state.sequence,"dropped_events":state.dropped,
                "stream_start_written":state.start_written,"stream_end_written":state.end_written,
                "segment_rollovers":state.log.as_ref().map(|log|log.rollovers),
                "retention_replaced_prior_slot":state.log.as_ref().map(|log|log.replaced_prior_slot),
                "coverage_established":false,"segment_count_limit":SEGMENTS,
                "segment_bytes_limit":SEGMENT_BYTES,"record_bytes_limit":RECORD_BYTES,
                "source_commit_available":self.binding.source.is_some(),
                "source_commit_externally_verified":false,"clock_calibration_measured":false,
            }),
            Err(_) => json!({"enabled":false,"error_code":"native_event_lock_poisoned"}),
        }
    }
}
impl CommitObserver for Recorder {
    fn committed(&self, header: &Header) {
        let at = Instant::now();
        if cfg!(all(target_os = "linux", feature = "linux-miner"))
            && let Ok(mut accepted) = self.accepted.lock()
        {
            *accepted = header.id().ok().map(|id| (id, at));
        }
        self.header(Kind::Accepted, header);
    }
}
impl Observer for Recorder {
    fn rejected(&self, event: &Rejection<'_>) -> Result<(), DiagnosticError> {
        self.native_rejection(event)
    }
}
fn wall_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}
fn hex_text(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

struct Ring {
    directory: PathBuf,
    file: File,
    index: usize,
    bytes: u64,
    limit: u64,
    rollovers: u64,
    replaced_prior_slot: bool,
}
impl Ring {
    fn open(directory: &Path, limit: u64) -> Result<Self, &'static str> {
        let mut first_absent = None;
        // Check exactly the four owned filenames. Never enumerate or remove
        // other files, create run directories or repair an oversized old log.
        for index in 0..SEGMENTS {
            match fs::symlink_metadata(path(directory, index)) {
                Ok(metadata)
                    if metadata.is_file()
                        && !metadata.file_type().is_symlink()
                        && metadata.len() <= limit => {}
                Ok(_) => return Err("native_event_existing_log_rejected"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    first_absent.get_or_insert(index);
                }
                Err(_) => return Err("native_event_log_metadata_failed"),
            }
        }
        // A fresh run never appends to a possibly interrupted JSON record.
        // Retention is bounded across runs; collection must precede rollover.
        let index = first_absent.unwrap_or(0);
        let file = open_slot(directory, index, true)?;
        Ok(Self {
            directory: directory.to_owned(),
            file,
            index,
            bytes: 0,
            limit,
            rollovers: 0,
            replaced_prior_slot: first_absent.is_none(),
        })
    }
    fn append(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() as u64 > self.limit {
            return Err("native_event_record_limit");
        }
        if self
            .file
            .metadata()
            .map_err(|_| "native_event_log_metadata_failed")?
            .len()
            != self.bytes
        {
            return Err("native_event_log_changed");
        }
        if self.bytes + bytes.len() as u64 > self.limit {
            let next = (self.index + 1) % SEGMENTS;
            self.file = open_slot(&self.directory, next, true)?;
            self.index = next;
            self.bytes = 0;
            self.rollovers = self.rollovers.saturating_add(1);
        }
        self.file
            .write_all(bytes)
            .and_then(|()| self.file.sync_data())
            .map_err(|_| "native_event_log_write_failed")?;
        self.bytes += bytes.len() as u64;
        Ok(())
    }
}
fn path(directory: &Path, index: usize) -> PathBuf {
    directory.join(format!("native-block-events-{index}.jsonl"))
}
fn open_slot(directory: &Path, index: usize, truncate: bool) -> Result<File, &'static str> {
    let path = path(directory, index);
    #[cfg(windows)]
    let mut file = {
        let parent = siworld_miner_platform::Directory::open(directory)
            .map_err(|_| "native_event_directory_rejected")?;
        let name = path.file_name().ok_or("native_event_filename_rejected")?;
        if path
            .try_exists()
            .map_err(|_| "native_event_log_metadata_failed")?
        {
            parent.open_file(name, true)
        } else {
            parent.create_file(name)
        }
        .map_err(|_| "native_event_log_open_failed")?
    };
    #[cfg(not(windows))]
    let mut file = {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        options
            .open(&path)
            .map_err(|_| "native_event_log_open_failed")?
    };
    let metadata = file
        .metadata()
        .map_err(|_| "native_event_log_metadata_failed")?;
    if !metadata.is_file() {
        return Err("native_event_log_shape_rejected");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err("native_event_log_permissions_rejected");
        }
    }
    if truncate {
        file.set_len(0)
            .map_err(|_| "native_event_log_reset_failed")?;
    }
    file.seek(SeekFrom::End(0))
        .map_err(|_| "native_event_log_seek_failed")?;
    Ok(file)
}

#[cfg(test)]
mod tests;
