//! Public-safe signed bootstrap acquisition diagnostics.

use super::*;
use crate::eng2::{bootstrap::session::RoundStage, network};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Cursor {
    pub height: Option<u64>,
    pub durable_header: Option<u64>,
    pub durable_header_suffix_count: Option<u64>,
    pub object: Option<&'static str>,
    pub offset: u64,
    pub last_object_length: Option<u64>,
}

impl Cursor {
    pub fn header(next: u64) -> Self {
        Self {
            height: Some(next),
            durable_header: Some(next.saturating_sub(1)),
            ..Self::default()
        }
    }

    pub fn header_suffix(next_height: u64, durable_count: u64) -> Self {
        Self {
            height: (next_height != 0).then_some(next_height),
            durable_header_suffix_count: Some(durable_count),
            ..Self::default()
        }
    }

    pub fn client(client: &client::Client) -> Result<Self, String> {
        let mut cursor = Self {
            durable_header: Some(client.manifest().tip_height),
            ..Self::default()
        };
        let object = match client.progress()? {
            Progress::Snapshot { .. } => ("snapshot", 0),
            Progress::Receipts { next, .. } => ("receipt", next),
            Progress::NativeTail { next, .. } => ("native_tail", next),
            Progress::Downloaded => return Ok(cursor),
            Progress::Headers { .. } => return Err("bootstrap object cursor unavailable".into()),
        };
        cursor.object = Some(object.0);
        cursor.height = (object.1 != 0).then_some(object.1);
        cursor.offset = client.durable_object_offset(object.1)?;
        Ok(cursor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Failure {
    pub stage: &'static str,
    pub code: &'static str,
    pub retryable: bool,
    acquisition: Option<&'static str>,
    connection_retries: Option<u32>,
    pub retry_after_ms: Option<u32>,
    pub operation_budget: bool,
}

impl Failure {
    pub fn new(stage: &'static str, code: &'static str, retryable: bool) -> Self {
        Self {
            stage,
            code,
            retryable,
            acquisition: None,
            connection_retries: None,
            retry_after_ms: None,
            operation_budget: false,
        }
    }

    pub fn with_operation_budget(mut self) -> Self {
        self.operation_budget = true;
        self
    }

    pub fn with_connection_retries(mut self, retries: u32) -> Self {
        self.connection_retries = Some(retries);
        self
    }

    pub fn network(stage: &'static str, error: network::Error) -> Self {
        use network::Error as N;
        use p2p::{Error as P, PeerIoFailure as Io};
        let hint = Io::take();
        if let N::BootstrapBusy(retry_after_ms) = error {
            return Self {
                retry_after_ms: Some(retry_after_ms),
                ..Self::new(stage, "remote_busy", true)
            };
        }
        let (code, retryable) = match error {
            N::Unavailable | N::Transport(P::BodyNotFound) => ("remote_unavailable", true),
            N::Transport(P::Unconfigured) => ("configuration_rejected", false),
            N::Transport(P::Unavailable) => (
                match hint {
                    Some(Io::ReadEof) => "transport_eof",
                    Some(Io::Reset) => "transport_reset",
                    Some(Io::Deadline) => "timeout",
                    Some(Io::BrokenPipe) => "transport_broken_pipe",
                    None => "transport_unavailable",
                },
                true,
            ),
            N::BootstrapDigestMismatch => ("object_digest_mismatch", false),
            N::RequestLimit | N::Transport(P::ResourceExhausted) => ("limit", false),
            N::Owner(reason) => (
                match reason.as_str() {
                    "bootstrap operation byte budget exceeded"
                    | "bootstrap headers and snapshot exceed logical payload budget"
                    | "bootstrap resume exceeds operation budget"
                    | "bootstrap complete header byte bound overflow"
                    | "bootstrap total byte overflow"
                    | "bootstrap chunk write memory unavailable"
                    | "bootstrap body chunk memory unavailable"
                    | "bootstrap quarantine cache memory unavailable" => "limit",
                    "bootstrap progress unavailable"
                    | "bootstrap progress unreadable"
                    | "bootstrap progress read failed"
                    | "bootstrap body progress unavailable"
                    | "bootstrap body progress read failed" => "local_read",
                    "bootstrap header write unavailable"
                    | "bootstrap header durability unavailable"
                    | "bootstrap header table unavailable"
                    | "bootstrap header write failed"
                    | "bootstrap header commit failed"
                    | "bootstrap chunk transaction unavailable"
                    | "bootstrap chunk durability unavailable"
                    | "bootstrap chunk table unavailable"
                    | "bootstrap chunk write failed"
                    | "bootstrap object table unavailable"
                    | "bootstrap progress write failed"
                    | "bootstrap durable chunk commit failed" => "local_write",
                    _ => "local_state_or_validation",
                },
                false,
            ),
            _ => ("protocol_rejected", false),
        };
        Self::new(stage, code, retryable)
    }

    pub fn round(stage: RoundStage, pull_stage: &'static str, error: network::Error) -> Self {
        let stage = match stage {
            RoundStage::Pull => pull_stage,
            RoundStage::RoundClose => "round_close",
            RoundStage::Checkpoint => "checkpoint_phase",
            RoundStage::Policy => "policy_phase",
            RoundStage::Transactions => "transaction_phase",
            RoundStage::Renewal => "renewal_phase",
        };
        Self {
            acquisition: Some(pull_stage),
            ..Self::network(stage, error)
        }
    }

    pub fn header_round_interrupted(self) -> bool {
        self.acquisition == Some("headers")
            && matches!(self.stage, "headers" | "round_close")
            && matches!(
                self.code,
                "transport_eof"
                    | "transport_reset"
                    | "transport_broken_pipe"
                    | "transport_unavailable"
            )
    }

    pub fn lost_fixed_offer(self) -> bool {
        self.retryable
            && self.code == "remote_unavailable"
            && matches!(self.stage, "exact_offer" | "headers" | "objects")
    }

    pub fn interrupted_transport(self) -> bool {
        self.retryable
            && matches!(
                self.code,
                "timeout"
                    | "transport_eof"
                    | "transport_reset"
                    | "transport_broken_pipe"
                    | "transport_unavailable"
                    | "transport_rotation"
            )
    }

    pub fn label(self) -> String {
        format!(
            "signed bootstrap {}: {}; quarantine preserved",
            self.stage, self.code
        )
    }
}

#[derive(Clone)]
pub(super) struct Offer {
    bundle: String,
    checkpoint: u64,
    checkpoint_id: String,
    head: u64,
    head_id: String,
}

impl From<&Manifest> for Offer {
    fn from(manifest: &Manifest) -> Self {
        Self {
            bundle: crate::local::hex(&manifest.bundle()),
            checkpoint: manifest.checkpoint_height(),
            checkpoint_id: crate::local::hex(&manifest.certificate.statement.checkpoint_block),
            head: manifest.tip_height,
            head_id: crate::local::hex(&manifest.tip_id),
        }
    }
}

pub(super) fn report(
    source: Option<usize>,
    offer: Option<&Offer>,
    failure: Failure,
    operation: &Operation,
    requested: Cursor,
    durable: Cursor,
    retries: u32,
    detail: Option<&str>,
) {
    let object = requested.object.map(|kind| {
        // A changed cursor means this object finished and the next object is
        // tracked independently. Its completed length is supplied by the caller.
        json!({"type": kind, "offset": requested.offset,
            "validated_length": durable.last_object_length.unwrap_or(requested.offset)})
    });
    let mut details = json!({
        "event": "native-bootstrap-source-failure",
        "source": source.map(|index| index + 1),
        "stage": failure.stage,
        "acquisition": failure.acquisition,
        "reason": failure.code,
        "retryable": failure.retryable,
        "bundle": offer.map(|v| &v.bundle),
        "checkpoint_height": offer.map(|v| v.checkpoint),
        "checkpoint_id": offer.map(|v| &v.checkpoint_id),
        "offered_head_height": offer.map(|v| v.head),
        "offered_head_id": offer.map(|v| &v.head_id),
        "requested_height": requested.height,
        "last_durable_header_height": durable.durable_header,
        "durable_header_suffix_count": durable.durable_header_suffix_count,
        "last_complete_round": operation.last_complete_round,
        "round": operation.rounds,
        "retries": retries,
        "connection_retries": failure.connection_retries,
        "retry_after_ms": failure.retry_after_ms,
        "remaining_ms": operation.remaining().as_millis(),
        "object": object,
    });
    if let Some(detail) = detail {
        details["detail"] = json!(detail);
    }
    eprintln!("{details}");
}
