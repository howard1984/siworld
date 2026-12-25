//! Build-time trust root validation shared by SIWORLD update clients.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

const FIXTURE_ENVELOPES: &[&str] = &[
    "RWQj7wa6088EFoAhf29gScF1cJ9iP79BFeViUwYH2UH5wnKS6BZ69e10",
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
    "RWQ5huPQRbzBrcoM+axfQ+raUYvHf9ihkJS6RMBiSX+PjX/ADLIOFLvq",
    "RWQv4bO3t1grnQ5Aaq7VpwTa1d5hMIARRlNlHOiwrR0rGsi7XMigWYB5",
];
const FIXTURE_ID: &str = "io.siworld.sivault.update-fixture";
const MAC_RELEASE_ID: &str = "io.siworld.sivault";
const FRAME_MARKER: &[u8] = b"SIWORLD:UPDATE:ROOT:v1\0";

pub fn mode(
    enabled: bool,
    production: bool,
    fixture: bool,
    identifier: Option<&str>,
) -> Result<Option<&'static str>, &'static str> {
    if identifier == Some(MAC_RELEASE_ID) && !production {
        return Err("The macOS release identifier requires the production updater.");
    }
    if production && (!enabled || fixture) {
        return Err("Production updates require the shared updater and prohibit test fixtures.");
    }
    if enabled && !production && !fixture {
        return Err("Select either the production or isolated fixture updater feature.");
    }
    if fixture && (!enabled || identifier != Some(FIXTURE_ID)) {
        return Err("The update fixture requires its isolated Tauri identifier.");
    }
    if identifier == Some(FIXTURE_ID) && !fixture {
        return Err("The update fixture identifier requires the fixture build feature.");
    }
    Ok(enabled.then_some(if fixture { "fixture" } else { "production" }))
}

pub fn frame(public: &[u8], approved: &str, mode: &str) -> Result<Vec<u8>, &'static str> {
    let invalid = "The update public key does not match the approved Minisign envelope.";
    let text = std::str::from_utf8(public).map_err(|_| invalid)?;
    let mut lines = text.split_terminator('\n');
    let comment = lines.next().ok_or(invalid)?;
    let encoded = lines.next().ok_or(invalid)?;
    let envelope = STANDARD.decode(encoded).map_err(|_| invalid)?;
    if public.len() > 512
        || !text.ends_with('\n')
        || !comment.starts_with("untrusted comment: ")
        || comment.bytes().any(|byte| !(32..=126).contains(&byte))
        || lines.next().is_some()
        || envelope.len() != 42
        || !envelope.starts_with(b"Ed")
        || !envelope[10..].iter().any(|byte| *byte != 0)
        || STANDARD.encode(&envelope) != encoded
    {
        return Err(invalid);
    }
    let digest = Sha256::digest(&envelope);
    if format!("{digest:x}") != approved {
        return Err(invalid);
    }
    if mode == "production"
        && FIXTURE_ENVELOPES.iter().any(|fixture| {
            let fixture = STANDARD.decode(fixture).expect("synthetic key envelope");
            envelope[10..] == fixture[10..]
        })
    {
        return Err("A synthetic update key cannot be embedded in a production build.");
    }
    Ok([FRAME_MARKER, &[0, 42], &envelope, digest.as_slice()].concat())
}
