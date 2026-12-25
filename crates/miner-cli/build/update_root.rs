use ed25519_dalek::VerifyingKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

#[allow(dead_code)] // The desktop-specific mode and identifier checks have a separate caller.
#[path = "../../../release/update-root.rs"]
mod shared_root;

const MAGIC: &[u8] = b"SIWORLD:UPDATE:ROOT:v1\0";
const PUBLIC_FILE: &str = "SIWORLD_UPDATE_ROOT_PUBLIC_FILE";
const APPROVAL_FILE: &str = "SIWORLD_UPDATE_ROOT_APPROVAL_FILE";
const FREEZE_FILE: &str = "SIWORLD_UPDATE_ROOT_BUILD_FREEZE_FILE";
const LEGACY: &[&str] = &[
    "SIWORLD_UPDATE_MINISIGN_PUBLIC_KEY",
    "SIVAULT_UPDATE_PUBLIC_KEY",
    "SIVAULT_UPDATE_PUBLIC_KEY_SHA256",
    "SIVAULT_WSL_RELEASE_URL",
    "SIVAULT_WSL_RELEASE_PUBLIC_KEY",
];
#[cfg(feature = "linux-update-fixture")]
const FIXTURE_PUBLIC: &[u8] = b"untrusted comment: isolated Linux update fixture\nRWQj7wa6088EFoAhf29gScF1cJ9iP79BFeViUwYH2UH5wnKS6BZ69e10\n";
#[cfg(feature = "linux-update-fixture")]
const FIXTURE_FINGERPRINT: &str =
    "84b7231344b89588dedadc3333505c083c9832fbbed23a071d9e1a3fcf8aafce";

fn invalid(message: &str) -> String {
    message.to_owned()
}

fn variable(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} is required"))
}

fn input_path(name: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(variable(name)?);
    if !path.is_absolute() {
        return Err(format!("{name} must be absolute"));
    }
    Ok(path)
}

fn read(path: &Path, label: &str, limit: u64) -> Result<Vec<u8>, String> {
    println!("cargo:rerun-if-changed={}", path.display());
    let mut bytes = Vec::new();
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file()) {
        return Err(format!("{label} must be a regular, non-symlink file"));
    }
    fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|_| format!("cannot read {label}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{label} exceeds its size limit"));
    }
    Ok(bytes)
}

fn lower_hex(text: &str, size: usize) -> bool {
    text.len() == size
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn fingerprint(input: &[u8]) -> Result<&str, String> {
    let text = std::str::from_utf8(input).map_err(|_| invalid("invalid root approval"))?;
    text.strip_suffix('\n')
        .filter(|text| lower_hex(text, 64))
        .ok_or_else(|| invalid("root approval must be one lowercase SHA-256 followed by LF"))
}

fn load_frame(public: &[u8], approved: &str, mode: &str) -> Result<Vec<u8>, String> {
    let frame = shared_root::frame(public, approved, mode)?;
    let point_start = MAGIC.len() + 2 + 10;
    let point: [u8; 32] = frame[point_start..point_start + 32]
        .try_into()
        .expect("validated record length");
    if !VerifyingKey::from_bytes(&point).is_ok_and(|key| !key.is_weak()) {
        return Err(invalid("invalid Minisign Ed record"));
    }
    Ok(frame)
}

fn target(triple: &str, flags: &str) -> Result<(&'static str, &'static str), String> {
    let cpus: Vec<_> = flags
        .split('\x1f')
        .filter_map(|flag| {
            ["target-cpu=", "-Ctarget-cpu=", "--codegen=target-cpu="]
                .iter()
                .find_map(|prefix| flag.strip_prefix(*prefix))
        })
        .collect();
    let selected = match (triple, cpus.as_slice()) {
        ("x86_64-unknown-linux-gnu", ["x86-64"]) => ("linux-x86_64-baseline", "x86-64"),
        ("x86_64-unknown-linux-gnu", ["x86-64-v3"]) => ("linux-x86_64-v3", "x86-64-v3"),
        ("aarch64-unknown-linux-gnu", ["generic"]) => ("linux-aarch64", "generic"),
        _ => {
            return Err(invalid(
                "unsupported updater target or ambiguous target-cpu",
            ));
        }
    };
    Ok(selected)
}

pub fn build() -> Result<(), String> {
    for name in LEGACY.iter().copied().chain([
        PUBLIC_FILE,
        APPROVAL_FILE,
        FREEZE_FILE,
        "SIWORLD_BUILD_COMMIT",
        "SIWORLD_BUILD_TREE",
    ]) {
        println!("cargo:rerun-if-env-changed={name}");
        if LEGACY.contains(&name) && env::var_os(name).is_some() {
            return Err(format!("obsolete update input {name} is set"));
        }
    }
    let mut features: Vec<_> = env::vars_os()
        .filter_map(|(name, _)| {
            name.to_str()?
                .strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort_unstable();
    let fixture = cfg!(feature = "linux-update-fixture");
    let mode = match (cfg!(feature = "linux-update-production"), fixture) {
        (true, false) => "production",
        (false, true) => "fixture",
        (true, true) => return Err(invalid("production updates prohibit the fixture feature")),
        (false, false) => return Err(invalid("select a production or isolated fixture updater")),
    };
    let expected_features: &[&str] = if fixture {
        &[
            "default",
            "linux-resident",
            "linux-update-fixture",
            "linux-updater",
            "network",
        ]
    } else {
        &[
            "default",
            "linux-resident",
            "linux-update-production",
            "linux-updater",
            "network",
        ]
    };
    if features
        .iter()
        .map(String::as_str)
        .ne(expected_features.iter().copied())
    {
        return Err(invalid(
            "updater build has an incompatible effective feature set",
        ));
    }
    let triple = variable("TARGET")?;
    let flags = variable("CARGO_ENCODED_RUSTFLAGS")?;
    let (target, cpu) = target(&triple, &flags)?;
    let out = PathBuf::from(variable("OUT_DIR")?);
    let (frame, receipt) = if fixture {
        if variable("PROFILE")? != "debug"
            || variable("OPT_LEVEL")? != "0"
            || [PUBLIC_FILE, APPROVAL_FILE, FREEZE_FILE]
                .iter()
                .any(|name| env::var_os(name).is_some())
        {
            return Err(invalid(
                "update fixture requires an isolated unoptimized build and no release inputs",
            ));
        }
        let (frame, fingerprint) = fixture_frame(mode)?;
        let rustflags: Vec<_> = flags.split('\x1f').collect();
        let receipt = json!({
            "mode": "synthetic", "target": target, "rust_target": triple,
            "target_cpu": cpu, "rustflags": rustflags, "features": features, "fingerprint": fingerprint
        });
        (frame, receipt)
    } else {
        let public_path = input_path(PUBLIC_FILE)?;
        let manifest = PathBuf::from(variable("CARGO_MANIFEST_DIR")?);
        let frozen = read(
            &manifest.join("../../release/update-root.sha256"),
            "frozen source root approval",
            65,
        )?;
        let approval = read(
            &input_path(APPROVAL_FILE)?,
            "independent owner approval",
            65,
        )?;
        if fingerprint(&frozen)? != fingerprint(&approval)? {
            return Err(invalid(
                "owner approval differs from the frozen source root",
            ));
        }
        let public = read(&public_path, "public root export", 512)?;
        let record_hash = fingerprint(&approval)?;
        let frame = load_frame(&public, record_hash, mode)?;
        let commit = variable("SIWORLD_BUILD_COMMIT")?;
        let tree = variable("SIWORLD_BUILD_TREE")?;
        if !lower_hex(&commit, 40) || !lower_hex(&tree, 40) {
            return Err(invalid(
                "release build requires full source commit and tree IDs",
            ));
        }
        let receipt = json!({
            "mode": "production", "target": target, "rust_target": triple,
            "target_cpu": cpu, "rustflags": flags, "features": features, "fingerprint": record_hash,
            "source_sha256": format!("{:x}", Sha256::digest(public)), "commit": commit, "tree": tree,
            "payload": "bin/siworld-miner"
        });
        let freeze = read(&input_path(FREEZE_FILE)?, "release target freeze", 4096)?;
        if serde_json::from_slice::<serde_json::Value>(&freeze)
            .ok()
            .as_ref()
            != Some(&receipt)
        {
            return Err(invalid(
                "effective updater build inputs differ from the target freeze",
            ));
        }
        (frame, receipt)
    };
    fs::write(out.join("update-root.bin"), frame)
        .map_err(|_| invalid("cannot embed the update root"))?;
    fs::write(out.join("BUILD-UPDATE-ROOT.json"), format!("{receipt:#}\n"))
        .map_err(|_| invalid("cannot write the update root build receipt"))
}

#[cfg(feature = "linux-update-fixture")]
fn fixture_frame(mode: &str) -> Result<(Vec<u8>, &'static str), String> {
    Ok((
        load_frame(FIXTURE_PUBLIC, FIXTURE_FINGERPRINT, mode)?,
        FIXTURE_FINGERPRINT,
    ))
}

#[cfg(not(feature = "linux-update-fixture"))]
fn fixture_frame(_: &str) -> Result<(Vec<u8>, &'static str), String> {
    Err(invalid("Linux update fixture support is disabled"))
}
