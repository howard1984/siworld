//! Read-only observations of the late resident's own discovery snapshot.

use super::*;
use crate::eng2::resident::mesh_discovery::{Routes, unix_now};
use serde_json::{Value, json};
use std::{fs, io::ErrorKind};

pub(in crate::eng2::resident) fn before(directory: &Path, binding: &Binding) {
    observe(directory, binding, "before");
}

pub(in crate::eng2::resident) fn after(directory: &Path, binding: &Binding) {
    observe(directory, binding, "after");
}

fn observe(directory: &Path, binding: &Binding, phase: &str) {
    let snapshot = match read_snapshot(directory, binding) {
        Ok(value) => value,
        Err(error) => json!({ "status": "unreadable", "reason": error }),
    };
    let receipt = json!({
        "phase": phase,
        "genesis": crate::local::hex(&binding.genesis),
        "same_run_concentrated_inventory": "input_unavailable",
        "snapshot": snapshot,
    });
    eprintln!("endurance_followup_address_book={receipt}");
}

fn read_snapshot(directory: &Path, binding: &Binding) -> Result<Value, String> {
    let path = directory.join("mesh-addresses.bin");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(json!({ "status": "absent" }));
        }
        Err(_) => return Err("address book metadata unavailable".into()),
        Ok(_) => {}
    }

    let config_file = crate::local::regular_read(&directory.join("resident.json"), true, 1 << 20)?;
    let config: Value =
        serde_json::from_reader(config_file).map_err(|_| "resident configuration unreadable")?;
    if config.get("listen") != Some(&Value::Null)
        || config.get("role").and_then(Value::as_str) != Some("ordinary")
        || !config["mesh_simulation_routes"].is_object()
    {
        return Err("expected an outbound-only ordinary rehearsal resident".into());
    }
    let routes = Routes::configured(config.get("mesh_simulation_routes"), None, true)?;
    let maximum = HEADER_BYTES + (VERIFIED_LIMIT + PENDING_LIMIT) * RECORD_BYTES + 32;
    let mut bytes = Vec::new();
    crate::local::regular_read(&path, true, maximum)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "address book read failed")?;
    // Strict decoding makes corruption distinguishable from a valid empty snapshot.
    let book = AddressBook::decode(&bytes, binding, unix_now()?, |address| {
        routes.dial(address).is_some()
    })
    .ok_or("address book checksum, format, or record authentication failed")?;
    let groups: BTreeSet<_> = book
        .verified
        .groups
        .keys()
        .chain(book.pending.groups.keys())
        .collect();
    let max_group = groups
        .iter()
        .map(|&group| {
            book.verified.groups.get(group).copied().unwrap_or_default()
                + book.pending.groups.get(group).copied().unwrap_or_default()
        })
        .max()
        .unwrap_or_default();
    let (verified, pending) = book.counts();
    Ok(json!({
        "status": "decoded",
        "verified": verified,
        "pending": pending,
        "groups": groups.len(),
        "largest_group_entries": max_group,
        "blake3": blake3::hash(&bytes).to_hex().as_str(),
    }))
}
