//! Exercise one HTTP client against the synthetic listener during the observation window.
use std::{net::SocketAddr, path::Path, process::Command};

pub(super) fn record_http_misdial(listener: SocketAddr, directory: &Path) {
    assert!(listener.ip().is_loopback());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/mesh_http_compat.py");
    match Command::new("python3")
        .arg("-B")
        .arg(script)
        .arg(directory)
        .arg(listener.port().to_string())
        .output()
    {
        Ok(output) if output.status.success() => eprintln!(
            "endurance_followup_protocol_check={}",
            String::from_utf8_lossy(&output.stdout).trim()
        ),
        Ok(output) => eprintln!(
            "endurance_followup_protocol_check_unavailable={}",
            output.status
        ),
        Err(error) => eprintln!(
            "endurance_followup_protocol_check_unavailable={:?}",
            error.kind()
        ),
    }
}
