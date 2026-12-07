//! Live stage observations for local multi-resident rehearsals.
use super::super::header::Header;
use std::{
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(in crate::eng2) struct Binding {
    node: u16,
    run: String,
    pub(in crate::eng2) produced: bool,
}

impl Binding {
    pub(in crate::eng2) fn new(directory: &Path, run: &str) -> Option<Self> {
        if std::env::var("SIWORLD_MESH_STAGE_TRACE").as_deref() != Ok("1") {
            return None;
        }
        let node = directory
            .file_name()?
            .to_str()?
            .strip_prefix("node-")?
            .parse()
            .ok()?;
        Some(Self {
            node,
            run: run.to_owned(),
            produced: false,
        })
    }

    pub(in crate::eng2) fn start(&self, header: &Header, produced: bool) -> Option<Span<'_>> {
        let span = Span {
            binding: self,
            height: header.height,
            block: crate::local::hex(&header.id().ok()?),
            origin: if produced { "produced" } else { "received" },
        };
        span.write("start", None, None);
        Some(span)
    }
}

pub(in crate::eng2) struct Span<'a> {
    binding: &'a Binding,
    height: u64,
    block: String,
    origin: &'static str,
}

impl Span<'_> {
    pub(in crate::eng2) fn finish(self, elapsed: Duration, valid: bool) {
        self.write("end", Some(elapsed.as_nanos()), Some(valid));
    }

    fn write(&self, phase: &str, elapsed_ns: Option<u128>, valid: Option<bool>) {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis());
        let record = serde_json::json!({
            "node": self.binding.node, "run": self.binding.run, "height": self.height,
            "block": self.block, "origin": self.origin, "phase": phase,
            "unix_ms": wall, "elapsed_ns": elapsed_ns, "valid": valid,
        });
        let _ = writeln!(std::io::stderr().lock(), "MESH_NATIVE_STAGE {record}");
    }
}
