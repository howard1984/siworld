//! Verification for the SIWORLD stable update feed.

pub mod state;

use base64::{Engine, engine::general_purpose::STANDARD};
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Deserializer};
use sha2::Sha256;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

pub const MANIFEST_LIMIT: u64 = 128 * 1024;
pub const SIGNATURE_LIMIT: u64 = 2048;

const INVALID: &str = "manifest_invalid";
const PACKAGE_INVALID: &str = "package_invalid";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version([u32; 3]);

impl Version {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        let mut parts = input.split('.');
        let mut version = [0; 3];
        for component in &mut version {
            let part = parts.next().ok_or(INVALID)?;
            if part.is_empty()
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(INVALID);
            }
            *component = part.parse().map_err(|_| INVALID)?;
        }
        if parts.next().is_some() {
            return Err(INVALID);
        }
        Ok(Self(version))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum MandatoryReason {
    Consensus,
    Security,
}

fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(input)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(remote = "Manifest", deny_unknown_fields)]
pub struct Manifest {
    schema: u8,
    channel: String,
    revision: u64,
    release_commit: String,
    notes: String,
    mandatory: bool,
    #[serde(deserialize_with = "nullable")]
    mandatory_reason: Option<MandatoryReason>,
    #[serde(deserialize_with = "nullable")]
    deadline_height: Option<u64>,
    rollout_percent: u8,
    platforms: Platforms,
    #[serde(skip)]
    wire_sha256: [u8; 32],
}

fn present_artifact<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Artifact>, D::Error> {
    Artifact::deserialize(input).map(Some)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Platforms {
    #[serde(
        rename = "darwin-aarch64",
        default,
        deserialize_with = "present_artifact"
    )]
    mac_arm: Option<Artifact>,
    #[serde(
        rename = "darwin-x86_64",
        default,
        deserialize_with = "present_artifact"
    )]
    mac_x64: Option<Artifact>,
    #[serde(
        rename = "windows-x86_64",
        default,
        deserialize_with = "present_artifact"
    )]
    win_x64: Option<Artifact>,
    #[serde(
        rename = "linux-x86_64-baseline",
        default,
        deserialize_with = "present_artifact"
    )]
    linux_baseline: Option<Artifact>,
    #[serde(
        rename = "linux-x86_64-v3",
        default,
        deserialize_with = "present_artifact"
    )]
    linux_v3: Option<Artifact>,
    #[serde(
        rename = "linux-aarch64",
        default,
        deserialize_with = "present_artifact"
    )]
    linux_arm: Option<Artifact>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(remote = "Artifact", deny_unknown_fields)]
pub struct Artifact {
    version: String,
    cpu: String,
    format: String,
    file: String,
    url: String,
    size: u64,
    sha256: String,
}

impl Artifact {
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn cpu(&self) -> &str {
        &self.cpu
    }
    pub fn format(&self) -> &str {
        &self.format
    }
    pub fn file(&self) -> &str {
        &self.file
    }
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

fn lower_hex(input: &str, width: usize) -> bool {
    input.len() == width
        && input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decoded<const N: usize>(encoded: &str) -> Result<[u8; N], &'static str> {
    let data = STANDARD.decode(encoded).map_err(|_| INVALID)?;
    data.try_into().map_err(|_| INVALID)
}

fn lines<const N: usize>(bytes: &[u8]) -> Result<[&str; N], &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    if text.contains('\r') {
        return Err(INVALID);
    }
    text.strip_suffix('\n')
        .ok_or(INVALID)?
        .split('\n')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| INVALID)
}

pub struct Trust {
    key_id: [u8; 8],
    public_key: VerifyingKey,
}

impl Trust {
    pub fn from_minisign(public_key: &[u8]) -> Result<Self, &'static str> {
        let [comment, envelope] = lines(public_key)?;
        if !comment.starts_with("untrusted comment: ") {
            return Err(INVALID);
        }
        Self::from_minisign_record(&decoded(envelope)?)
    }

    /// Construct verification state from the canonical decoded Minisign public record.
    pub fn from_minisign_record(record: &[u8; 42]) -> Result<Self, &'static str> {
        let [0x45, 0x64, a, b, c, d, e, f, g, h, public_key @ ..] = *record else {
            return Err(INVALID);
        };
        let public_key = VerifyingKey::from_bytes(&public_key).map_err(|_| INVALID)?;
        if public_key.is_weak() {
            return Err(INVALID);
        }
        Ok(Self {
            key_id: [a, b, c, d, e, f, g, h],
            public_key,
        })
    }

    fn verify_digest<'a>(&self, digest: &[u8], minisig: &'a [u8]) -> Result<&'a str, &'static str> {
        if minisig.len() as u64 > SIGNATURE_LIMIT {
            return Err(INVALID);
        }
        let [untrusted, sig, trusted, global] = lines(minisig)?;
        let signature_bytes = decoded::<74>(sig)?;
        if !untrusted.starts_with("untrusted comment: ")
            || &signature_bytes[..2] != b"ED"
            || signature_bytes[2..10] != self.key_id
        {
            return Err(INVALID);
        }
        let trusted = trusted.strip_prefix("trusted comment: ").ok_or(INVALID)?;
        let message_signature: [u8; 64] = signature_bytes[10..].try_into().map_err(|_| INVALID)?;
        self.public_key
            .verify_strict(digest, &Signature::from_bytes(&message_signature))
            .map_err(|_| INVALID)?;
        let global = Signature::from_bytes(&decoded(global)?);
        let authenticated_comment = [message_signature.as_slice(), trusted.as_bytes()].concat();
        self.public_key
            .verify_strict(&authenticated_comment, &global)
            .map_err(|_| INVALID)?;
        Ok(trusted)
    }

    pub fn manifest(
        &self,
        bytes: &[u8],
        signature: &[u8],
        origin: &str,
    ) -> Result<Manifest, &'static str> {
        if bytes.len() as u64 > MANIFEST_LIMIT {
            return Err(INVALID);
        }
        let comment = self.verify_digest(&Blake2b512::digest(bytes), signature)?;
        #[derive(Deserialize)]
        struct WireManifest(#[serde(deserialize_with = "Manifest::deserialize")] Manifest);

        let WireManifest(mut manifest) = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if comment != format!("siworld:update-manifest:v1\trevision:{}", manifest.revision) {
            return Err(INVALID);
        }
        manifest.validate(origin)?;
        manifest.wire_sha256 = Sha256::digest(bytes).into();
        Ok(manifest)
    }

    /// Copy to a private staging file. Make the output visible only after success.
    pub fn write_package(
        &self,
        version: &str,
        artifact: &Artifact,
        signature: &[u8],
        mut input: impl Read,
        mut target: impl Write,
    ) -> Result<(), &'static str> {
        if version != artifact.version {
            return Err(PACKAGE_INVALID);
        }
        let mut sha = Sha256::new();
        let mut blake = Blake2b512::new();
        let mut size = 0_u64;
        let mut buffer = [0; 32 * 1024];
        loop {
            let count = input.read(&mut buffer).map_err(|_| "failed")?;
            if count == 0 {
                break;
            }
            size = size
                .checked_add(count as u64)
                .filter(|value| *value <= artifact.size)
                .ok_or(PACKAGE_INVALID)?;
            let bytes = &buffer[..count];
            sha.update(bytes);
            blake.update(bytes);
            target.write_all(bytes).map_err(|_| "failed")?;
        }
        if size != artifact.size || format!("{:x}", sha.finalize()) != artifact.sha256 {
            return Err(PACKAGE_INVALID);
        }
        let comment = self
            .verify_digest(&blake.finalize(), signature)
            .map_err(|_| PACKAGE_INVALID)?;
        if comment != format!("siworld:update-package:v1\tversion:{version}") {
            return Err(PACKAGE_INVALID);
        }
        Ok(())
    }
}

impl Manifest {
    fn validate(&self, origin: &str) -> Result<(), &'static str> {
        if self.schema != 1
            || self.channel != "stable"
            || self.revision == 0
            || !lower_hex(&self.release_commit, 40)
            || self.rollout_percent > 100
            || self.notes.trim_matches([' ', '\t', '\n']).is_empty()
            || self.notes.len() > 16 * 1024
            || self
                .notes
                .chars()
                .any(|ch| ch.is_control() && ch != '\t' && ch != '\n')
            || !matches!(
                (self.mandatory, self.mandatory_reason, self.deadline_height),
                (true, Some(_), Some(1..)) | (false, None, None)
            )
        {
            return Err(INVALID);
        }
        let mut names = BTreeSet::new();
        for (target, artifact) in self.artifacts() {
            let (cpu, formats) = match target {
                "darwin-aarch64" => ("aarch64-generic", MAC_FORMATS),
                "darwin-x86_64" => ("x86-64", MAC_FORMATS),
                "windows-x86_64" => ("x86-64", &[("nsis", ".exe")][..]),
                "linux-x86_64-baseline" => ("x86-64", LINUX_FORMATS),
                "linux-x86_64-v3" => ("x86-64-v3", LINUX_FORMATS),
                "linux-aarch64" => ("aarch64-generic", LINUX_FORMATS),
                _ => return Err(INVALID),
            };
            Version::parse(&artifact.version)?;
            if artifact.cpu != cpu {
                return Err(INVALID);
            }
            if artifact.size == 0
                || !lower_hex(&artifact.sha256, 64)
                || !(1..=128).contains(&artifact.file.len())
                || !artifact.file.as_bytes()[0].is_ascii_alphanumeric()
                || !artifact
                    .file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !formats.iter().any(|(format, suffix)| {
                    artifact.format == *format && artifact.file.ends_with(suffix)
                })
                || artifact.url
                    != format!(
                        "{origin}/downloads/updates/{}/{}",
                        artifact.version, artifact.file
                    )
                || !names.insert(&artifact.file)
            {
                return Err(INVALID);
            }
        }
        if names.is_empty() {
            return Err(INVALID);
        }
        Ok(())
    }

    /// Select the Linux target for an execution architecture and verified v3 support.
    pub fn linux_artifact(&self, architecture: &str, supports_v3: bool) -> Option<&Artifact> {
        match architecture {
            "aarch64" => self.platforms.linux_arm.as_ref(),
            "x86_64" if supports_v3 => self
                .platforms
                .linux_v3
                .as_ref()
                .or(self.platforms.linux_baseline.as_ref()),
            "x86_64" => self.platforms.linux_baseline.as_ref(),
            _ => None,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn notes(&self) -> &str {
        &self.notes
    }
    pub fn deadline_height(&self) -> Option<u64> {
        self.deadline_height
    }
    pub fn rollout_percent(&self) -> u8 {
        self.rollout_percent
    }

    pub fn release_commit(&self) -> &str {
        &self.release_commit
    }

    pub fn follows(&self, previous: &Self) -> bool {
        self.revision > previous.revision
            || (self.revision == previous.revision && self.wire_sha256 == previous.wire_sha256)
    }

    pub fn artifacts(&self) -> impl Iterator<Item = (&'static str, &Artifact)> {
        [
            ("darwin-aarch64", &self.platforms.mac_arm),
            ("darwin-x86_64", &self.platforms.mac_x64),
            ("windows-x86_64", &self.platforms.win_x64),
            ("linux-x86_64-baseline", &self.platforms.linux_baseline),
            ("linux-x86_64-v3", &self.platforms.linux_v3),
            ("linux-aarch64", &self.platforms.linux_arm),
        ]
        .into_iter()
        .filter_map(|(target, value)| value.as_ref().map(|artifact| (target, artifact)))
    }
}

const MAC_FORMATS: &[(&str, &str)] = &[("macos-zip", ".zip"), ("tauri-app-tar-gz", ".app.tar.gz")];
const LINUX_FORMATS: &[(&str, &str)] = &[("linux-tar-gz", ".tar.gz")];

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://updates.example.invalid";
    const MANIFEST: &[u8] = include_bytes!("fixtures/manifest.json");
    const SIGNATURE: &[u8] = include_bytes!("fixtures/manifest.json.minisig");

    fn trust() -> Trust {
        Trust::from_minisign(include_bytes!("fixtures/update.pub")).unwrap()
    }

    #[test]
    fn decoded_minisign_record_authenticates_the_same_manifest() {
        let [_, public] = lines(include_bytes!("fixtures/update.pub")).unwrap();
        let mut record = decoded::<42>(public).unwrap();
        let embedded = Trust::from_minisign_record(&record).unwrap();
        assert_eq!(
            embedded
                .manifest(MANIFEST, SIGNATURE, ORIGIN)
                .unwrap()
                .revision,
            1
        );
        record[2] ^= 1;
        assert!(
            Trust::from_minisign_record(&record)
                .unwrap()
                .manifest(MANIFEST, SIGNATURE, ORIGIN)
                .is_err()
        );
        record[..2].copy_from_slice(b"ED");
        assert!(Trust::from_minisign_record(&record).is_err());
    }

    #[test]
    fn slot_two_vector_authenticates_mixed_platform_versions() {
        let manifest = trust().manifest(MANIFEST, SIGNATURE, ORIGIN).unwrap();
        assert_eq!(manifest.revision, 1);
        assert_eq!(manifest.deadline_height, Some(12345));
        let versions = manifest
            .artifacts()
            .map(|(target, artifact)| (target, artifact.version.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            versions,
            [
                ("darwin-aarch64", "0.1.3"),
                ("windows-x86_64", "0.1.3"),
                ("linux-x86_64-baseline", "0.1.2"),
                ("linux-x86_64-v3", "0.1.2"),
                ("linux-aarch64", "0.1.2"),
            ]
        );
    }

    #[test]
    fn rejects_invalid_signature_wrong_origin_and_signed_target_mismatch() {
        let trust = trust();
        let mut altered = MANIFEST.to_owned();
        altered.push(b' ');
        assert!(trust.manifest(&altered, SIGNATURE, ORIGIN).is_err());
        assert!(
            trust
                .manifest(MANIFEST, SIGNATURE, "https://other.example.invalid")
                .is_err()
        );
        assert!(
            trust
                .manifest(
                    include_bytes!("fixtures/manifest-invalid-signed.json"),
                    include_bytes!("fixtures/manifest-invalid-signed.json.minisig"),
                    ORIGIN,
                )
                .is_err()
        );
    }

    #[test]
    fn linux_platform_selection_falls_back_only_within_x86_64() {
        let mut manifest = trust().manifest(MANIFEST, SIGNATURE, ORIGIN).unwrap();
        assert_eq!(
            manifest.linux_artifact("x86_64", false).unwrap().cpu,
            "x86-64"
        );
        assert_eq!(
            manifest.linux_artifact("x86_64", true).unwrap().cpu,
            "x86-64-v3"
        );
        assert_eq!(
            manifest.linux_artifact("aarch64", true).unwrap().cpu,
            "aarch64-generic"
        );
        assert!(manifest.linux_artifact("riscv64", false).is_none());
        manifest.platforms.linux_v3 = None;
        assert_eq!(
            manifest.linux_artifact("x86_64", true).unwrap().cpu,
            "x86-64"
        );
        manifest.platforms.linux_arm = None;
        assert!(manifest.linux_artifact("aarch64", false).is_none());
    }

    #[test]
    fn equal_revision_requires_identical_authenticated_bytes() {
        let previous = trust().manifest(MANIFEST, SIGNATURE, ORIGIN).unwrap();
        assert!(previous.follows(&previous));
        let mut conflicting = previous.clone();
        conflicting.wire_sha256[0] ^= 1;
        assert!(!conflicting.follows(&previous));
        conflicting.revision += 1;
        assert!(conflicting.follows(&previous));
        assert!(!previous.follows(&conflicting));
    }

    #[test]
    fn each_linux_archive_matches_only_its_signed_target() {
        let trust = trust();
        let manifest = trust.manifest(MANIFEST, SIGNATURE, ORIGIN).unwrap();
        let baseline = manifest.linux_artifact("x86_64", false).unwrap();
        let v3 = manifest.linux_artifact("x86_64", true).unwrap();
        let arm = manifest.linux_artifact("aarch64", false).unwrap();
        for (artifact, package, signature) in [
            (
                baseline,
                include_bytes!("fixtures/synthetic-linux-baseline.tar.gz").as_slice(),
                include_bytes!("fixtures/synthetic-linux-baseline.tar.gz.minisig").as_slice(),
            ),
            (
                v3,
                include_bytes!("fixtures/synthetic-linux-v3.tar.gz").as_slice(),
                include_bytes!("fixtures/synthetic-linux-v3.tar.gz.minisig").as_slice(),
            ),
            (
                arm,
                include_bytes!("fixtures/synthetic-linux-arm64.tar.gz").as_slice(),
                include_bytes!("fixtures/synthetic-linux-arm64.tar.gz.minisig").as_slice(),
            ),
        ] {
            let mut staging = Vec::new();
            trust
                .write_package(
                    artifact.version(),
                    artifact,
                    signature,
                    package,
                    &mut staging,
                )
                .unwrap();
            assert_eq!(staging, package);
            let other = if artifact == baseline { v3 } else { baseline };
            assert!(
                trust
                    .write_package(other.version(), other, signature, package, std::io::sink())
                    .is_err()
            );
        }
    }

    #[test]
    fn package_requires_both_exact_sha256_and_its_signed_version() {
        let trust = trust();
        let manifest = trust.manifest(MANIFEST, SIGNATURE, ORIGIN).unwrap();
        let mut artifact = manifest.platforms.mac_arm.unwrap();
        let package: &[u8] = include_bytes!("fixtures/synthetic-mac.zip");
        let signature = include_bytes!("fixtures/synthetic-mac.zip.minisig");
        let mut decoded = Vec::new();
        trust
            .write_package(
                &artifact.version,
                &artifact,
                signature,
                package,
                &mut decoded,
            )
            .unwrap();
        assert_eq!(decoded, package);
        assert!(
            trust
                .write_package("0.1.4", &artifact, signature, package, std::io::sink())
                .is_err()
        );
        artifact.sha256 = "0".repeat(64);
        assert!(
            trust
                .write_package(
                    &artifact.version,
                    &artifact,
                    signature,
                    package,
                    std::io::sink()
                )
                .is_err()
        );
    }
}
