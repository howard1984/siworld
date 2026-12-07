//! Body transfer observations for an explicitly enabled local mesh rehearsal.
use super::BodyClaim;
use crate::eng2::accept_observation::FetchTiming;
use std::{
    cell::Cell,
    io::{ErrorKind, Write},
    marker::PhantomData,
    rc::Rc,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type Edge = (&'static str, Instant);

#[derive(Clone, Copy, Default)]
struct Edges {
    local: Option<Edge>,
    io: Option<Edge>,
}

thread_local! {
    // A body fetch performs synchronous I/O on its current worker.
    static EDGES: Cell<Option<Edges>> = const { Cell::new(None) };
}

struct Watched {
    flag: Arc<AtomicBool>,
    first: OnceLock<Edge>,
}

static WATCHED: Mutex<Vec<Arc<Watched>>> = Mutex::new(Vec::new());

pub(super) fn retiring(flag: &Arc<AtomicBool>, reason: &'static str) {
    if let Ok(entries) = WATCHED.lock() {
        for entry in entries
            .iter()
            .filter(|entry| Arc::ptr_eq(&entry.flag, flag))
        {
            entry.first.get_or_init(|| (reason, Instant::now()));
        }
    }
}

pub(super) fn local_edge(reason: &'static str) {
    EDGES.set(EDGES.get().map(|mut edges| {
        edges.local.get_or_insert_with(|| (reason, Instant::now()));
        edges
    }));
}

pub(super) fn observe_io(kind: ErrorKind) {
    EDGES.set(EDGES.get().map(|mut edges| {
        let reason = match kind {
            ErrorKind::UnexpectedEof => "eof",
            ErrorKind::ConnectionReset => "connection_reset",
            ErrorKind::ConnectionAborted => "connection_aborted",
            ErrorKind::BrokenPipe => "broken_pipe",
            ErrorKind::TimedOut => "timed_out",
            ErrorKind::InvalidData => "invalid_data",
            _ => "other_io",
        };
        edges.io.get_or_insert_with(|| (reason, Instant::now()));
        edges
    }));
}

pub(crate) struct IoScope {
    previous: Option<Edges>,
    // The next observation belongs to the same synchronous worker.
    _worker: PhantomData<Rc<()>>,
}

impl IoScope {
    pub(crate) fn new() -> Self {
        Self {
            previous: EDGES.replace(Some(Edges::default())),
            _worker: PhantomData,
        }
    }
}

impl Drop for IoScope {
    fn drop(&mut self) {
        EDGES.set(self.previous);
    }
}

fn relative(edge: Option<Edge>, start: Option<Instant>) -> Option<serde_json::Value> {
    edge.map(|(reason, at)| {
        serde_json::json!({
            "reason": reason,
            "ns_after_start": start.and_then(|start| at.checked_duration_since(start))
                .map(|elapsed| elapsed.as_nanos().to_string()),
        })
    })
}

fn unix_ms() -> Option<u128> {
    Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
}

pub(crate) fn write_send(
    run: &str,
    connection: u64,
    request: u64,
    header: &crate::eng2::header::Header,
    start: Instant,
) {
    let edges = EDGES.get().unwrap_or_default();
    let record = serde_json::json!({
        "run": run, "connection": connection, "request": request, "height": header.height,
        "block": header.id().ok().map(|id| crate::local::hex(&id)), "unix_ms": unix_ms(),
        "local_io_edge": relative(edges.local, Some(start)), "returned_io": relative(edges.io, Some(start)),
    });
    let _ = writeln!(std::io::stderr().lock(), "MESH_MAIN_SEND_FAILURE {record}");
}

pub(crate) struct Attempt {
    watch: Arc<Watched>,
    deadline: Option<Instant>,
    cancelled_before: bool,
    _io: IoScope,
}

impl Attempt {
    pub(crate) fn new(claim: &BodyClaim) -> Self {
        Self::from_flag(
            claim.lease.cancel.clone(),
            Some(claim.deadline().expires_at()),
        )
    }

    fn from_flag(flag: Arc<AtomicBool>, deadline: Option<Instant>) -> Self {
        let io = IoScope::new();
        let watch = Arc::new(Watched {
            flag,
            first: OnceLock::new(),
        });
        if let Ok(mut entries) = WATCHED.lock() {
            entries.push(watch.clone());
        }
        let cancelled_before = watch.flag.load(Ordering::Acquire);
        Self {
            watch,
            deadline,
            cancelled_before,
            _io: io,
        }
    }

    fn retirement(&self) -> Option<Edge> {
        self.watch.first.get().copied()
    }

    pub(crate) fn write(&self, run: &str, request: u64, timing: &FetchTiming) {
        let edges = EDGES.get().unwrap_or_default();
        let record = serde_json::json!({
            "run": run, "connection": timing.connection, "attempt": timing.attempt, "request": request,
            "unix_ms": unix_ms(), "transport_error_code": timing.transport_error,
            "height": timing.height, "block": crate::local::hex(&timing.block),
            "announced_bytes": timing.bytes, "received_bytes": timing.received_bytes,
            "lease_ms_remaining_at_fetch_start": self.deadline.zip(timing.start)
                .map(|(deadline, start)| deadline.saturating_duration_since(start).as_millis()),
            "lease_cancelled_before": self.cancelled_before,
            "lease_cancelled_at_observation": self.watch.flag.load(Ordering::Acquire),
            "local_retirement": relative(self.retirement(), timing.start), "local_io_edge": relative(edges.local, timing.start),
            "returned_io": relative(edges.io, timing.start),
        });
        let _ = writeln!(std::io::stderr().lock(), "MESH_MAIN_FETCH_FAILURE {record}");
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Ok(mut entries) = WATCHED.lock()
            && let Some(i) = entries
                .iter()
                .position(|entry| Arc::ptr_eq(entry, &self.watch))
        {
            entries.swap_remove(i);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Record one registry decision for a real lease without requiring a worker.
    pub(in crate::p2p) fn with_lease(
        flag: Arc<AtomicBool>,
        action: impl FnOnce(),
    ) -> Option<&'static str> {
        let attempt = Attempt::from_flag(flag, None);
        action();
        attempt.retirement().map(|(reason, _)| reason)
    }

    #[test]
    fn fetch_records_keep_the_first_retirement_and_separate_local_and_io_edges() {
        let flag = Arc::new(AtomicBool::new(false));
        let attempt = Attempt::from_flag(flag.clone(), None);
        retiring(&Arc::new(AtomicBool::new(false)), "scope_closed");
        assert!(attempt.retirement().is_none());
        retiring(&flag, "insufficient_time");
        retiring(&flag, "accepted");
        assert_eq!(attempt.retirement().unwrap().0, "insufficient_time");
        let deadline = crate::p2p::Deadline::new(std::time::Duration::ZERO);
        assert_eq!(
            crate::p2p::io_error(deadline.check().unwrap_err()),
            crate::p2p::Error::Unavailable
        );
        {
            let _other = Attempt::from_flag(Arc::new(AtomicBool::new(false)), None);
            let eof = std::io::Error::from(ErrorKind::UnexpectedEof);
            assert_eq!(crate::p2p::io_error(eof), crate::p2p::Error::Unavailable);
            assert_eq!(EDGES.get().unwrap().io.unwrap().0, "eof");
            assert!(EDGES.get().unwrap().local.is_none());
        }
        assert_eq!(EDGES.get().unwrap().io.unwrap().0, "timed_out");
        assert_eq!(EDGES.get().unwrap().local.unwrap().0, "operation_deadline");
        drop(attempt);
        assert!(EDGES.get().is_none());
    }
}
