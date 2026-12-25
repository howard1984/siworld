//! Bounded extraction of the executable from an authenticated Linux update.

use flate2::read::MultiGzDecoder;
use siworld_update_policy::{Artifact, Trust};
use std::io::{self, Read, Seek, Write};
use tar::Archive;

const EXPANDED_LIMIT: u64 = 128 * 1024 * 1024;
const ELF_LIMIT: u64 = 64 * 1024 * 1024;
const MEMBER_LIMIT: usize = 64;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid Linux update archive")
}

fn component(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn executable_header(header: &[u8; 64], machine: u16) -> bool {
    &header[..7] == b"\x7fELF\x02\x01\x01"
        && matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3)
        && u16::from_le_bytes([header[18], header[19]]) == machine
        && header[20..24] == [1, 0, 0, 0]
        && u16::from_le_bytes([header[52], header[53]]) == 64
}

/// Copy and authenticate the entire signed package before decoding any member.
pub(super) fn stage_verified(
    trust: &Trust,
    artifact: &Artifact,
    signature: &[u8],
    source: impl Read,
    destination: impl Write,
) -> Result<(), String> {
    if artifact.format() != "linux-tar-gz" || artifact.size() > EXPANDED_LIMIT {
        return Err("Unsupported Linux update package format or size".into());
    }

    let mut verified = tempfile::tempfile().map_err(|_| "Cannot open a private update archive")?;
    trust
        .write_package(
            artifact.version(),
            artifact,
            signature,
            source,
            &mut verified,
        )
        .map_err(|_| "Linux update package failed size, SHA-256 or signature verification")?;
    verified
        .rewind()
        .map_err(|_| "Cannot read the verified update archive")?;
    stage(verified, destination, artifact.cpu())
        .map_err(|_| "Verified Linux archive contains no usable miner executable".into())
}

fn stage(source: impl Read, mut destination: impl Write, cpu: &str) -> io::Result<()> {
    let machine = match cpu {
        "x86-64" | "x86-64-v3" => 62,
        "aarch64-generic" => 183,
        _ => return Err(invalid()),
    };
    let decoder = MultiGzDecoder::new(source).take(EXPANDED_LIMIT + 1);
    let mut archive = Archive::new(decoder);
    let mut root = None::<String>;
    let mut staged = false;

    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        if index >= MEMBER_LIMIT {
            return Err(invalid());
        }
        let mut entry = entry?;
        let bytes = entry.path_bytes();
        let path = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let kind = entry.header().entry_type();
        let path = if kind.is_dir() {
            path.strip_suffix('/').unwrap_or(path)
        } else {
            path
        };
        let mut components = path.split('/');
        let package = components
            .next()
            .filter(|name| component(name))
            .ok_or_else(invalid)?;
        if !package.starts_with("siworld-miner-") || !components.clone().all(component) {
            return Err(invalid());
        }
        if root.get_or_insert_with(|| package.to_owned()).as_str() != package {
            return Err(invalid());
        }
        if !kind.is_file() && !kind.is_dir() {
            return Err(invalid());
        }
        let Some(relative) = path
            .strip_prefix(package)
            .and_then(|path| path.strip_prefix('/'))
        else {
            if kind.is_dir() {
                continue;
            }
            return Err(invalid());
        };
        if relative != "bin/siworld-miner" {
            continue;
        }
        let size = entry.size();
        if staged || !kind.is_file() || !(64..=ELF_LIMIT).contains(&size) {
            return Err(invalid());
        }
        let mut header = [0; 64];
        entry.read_exact(&mut header)?;
        if !executable_header(&header, machine) {
            return Err(invalid());
        }
        destination.write_all(&header)?;
        if io::copy(&mut entry, &mut destination)? != size - header.len() as u64 {
            return Err(invalid());
        }
        staged = true;
    }

    // Consume the gzip trailer and reject data after the tar terminator.
    let mut stream = archive.into_inner();
    let mut padding = [0; 4096];
    loop {
        let size = stream.read(&mut padding)?;
        if size == 0 {
            break;
        }
        if padding[..size].iter().any(|byte| *byte != 0) {
            return Err(invalid());
        }
    }
    if !staged || stream.limit() == 0 {
        return Err(invalid());
    }
    destination.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use tar::{Builder, Header};

    fn elf(machine: u16) -> [u8; 72] {
        let mut bytes = [0; 72];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[20] = 1;
        bytes[52] = 64;
        bytes
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut tar = Builder::new(encoder);
        for (path, bytes) in members {
            let mut header = Header::new_ustar();
            header.set_path(path).unwrap();
            header.set_mode(0o755);
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            tar.append(&header, *bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn selects_the_only_regular_miner_and_checks_its_machine() {
        const MINER: &str = "siworld-miner-test/bin/siworld-miner";
        let elf = elf(62);
        let archive = archive(&[("siworld-miner-test/README.md", b"ignored"), (MINER, &elf)]);
        let mut bytes = Vec::new();
        stage(archive.as_slice(), &mut bytes, "x86-64-v3").unwrap();
        assert_eq!(bytes, elf);
        assert!(stage(archive.as_slice(), io::sink(), "aarch64-generic").is_err());
        let cutoff = archive.len() - 5;
        assert!(stage(&archive[..cutoff], io::sink(), "x86-64").is_err());
    }

    #[test]
    fn authenticated_non_executable_fixture_leaves_the_staging_file_empty() {
        const ORIGIN: &str = "https://updates.example.invalid";
        let trust = Trust::from_minisign(include_bytes!(
            "../../../update-policy/src/fixtures/update.pub"
        ))
        .unwrap();
        let feed = trust
            .manifest(
                include_bytes!("../../../update-policy/src/fixtures/manifest.json"),
                include_bytes!("../../../update-policy/src/fixtures/manifest.json.minisig"),
                ORIGIN,
            )
            .unwrap();
        let artifact = feed.linux_artifact("x86_64", false).unwrap();
        let source =
            include_bytes!("../../../update-policy/src/fixtures/synthetic-linux-baseline.tar.gz");
        let signature = include_bytes!(
            "../../../update-policy/src/fixtures/synthetic-linux-baseline.tar.gz.minisig"
        );
        let mut staged = Vec::new();
        let reason = stage_verified(&trust, artifact, signature, source.as_slice(), &mut staged)
            .unwrap_err();
        assert!(reason.contains("no usable miner"));
        assert!(staged.is_empty());

        let mut corrupted = source.to_vec();
        corrupted[0] ^= 1;
        let reason = stage_verified(
            &trust,
            artifact,
            signature,
            corrupted.as_slice(),
            &mut staged,
        )
        .unwrap_err();
        assert!(reason.contains("SHA-256"));
        assert!(staged.is_empty());
    }

    #[test]
    fn rejects_missing_duplicate_and_cross_package_executables() {
        const MINER: &str = "siworld-miner-test/bin/siworld-miner";
        let elf = elf(62);
        let missing = archive(&[("siworld-miner-test/README.md", b"ignored")]);
        let duplicate = archive(&[(MINER, &elf), (MINER, &elf)]);
        let other_root = archive(&[(MINER, &elf), ("siworld-miner-other/README.md", b"ignored")]);
        for candidate in [missing, duplicate, other_root] {
            assert!(stage(candidate.as_slice(), io::sink(), "x86-64").is_err());
        }
    }
}
