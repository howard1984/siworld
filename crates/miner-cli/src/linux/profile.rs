use serde::Deserialize;
use serde_json::{Value, json};
use siworld_native_node::{
    eng2::genesis::Genesis,
    identity::{DESCRIPTOR_BYTES, Descriptor},
};
use siworld_native_wallet_core::{hex, hex_array};
use std::{collections::BTreeSet, net::SocketAddr, sync::OnceLock};

pub(super) const PUBLIC_NETWORK_ID: &str =
    "d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f";
pub(super) const NETWORK_NAME: &str = "SIWORLD network";
pub(super) const RAM_GUIDANCE: &str =
    "Recommended installed RAM (fast/light)\n  Miner with embedded node: 16/12 GiB";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    endpoint: SocketAddr,
    fingerprint: String,
    descriptor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    network_id: String,
    address_class: String,
    genesis_id: Option<String>,
    genesis_hex: Option<String>,
    checkpoint_public_keys: Option<[String; 3]>,
    bootstrap: Vec<Peer>,
    #[serde(default)]
    rehearsal: bool,
}

pub(super) struct Sealed {
    pub id: String,
    pub genesis: Vec<u8>,
    pub peers: Vec<Value>,
    pub signed_checkpoint_default: bool,
}

fn profile() -> Result<&'static Profile, String> {
    static PROFILE: OnceLock<Result<Profile, String>> = OnceLock::new();
    PROFILE
        .get_or_init(|| {
            serde_json::from_str(include_str!("public-network.json"))
                .map_err(|_| "Invalid embedded network profile".into())
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub(super) fn network() -> Result<[u8; 32], String> {
    hex_array(&profile()?.network_id)
}

pub(super) fn network_id() -> Result<&'static str, String> {
    Ok(&profile()?.network_id)
}

pub(super) fn sealed() -> Result<&'static Sealed, String> {
    static SEALED: OnceLock<Result<Sealed, String>> = OnceLock::new();
    SEALED.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn load() -> Result<Sealed, String> {
    let profile = profile()?;
    if profile.address_class != "mainnet"
        || (profile.network_id == PUBLIC_NETWORK_ID) == profile.rehearsal
    {
        return Err("Embedded profile has a mismatched network or address class".into());
    }
    let (Some(id), Some(encoded)) = (&profile.genesis_id, &profile.genesis_hex) else {
        return Err("This build has no sealed network profile. Install a package prepared from the approved seal.".into());
    };
    if encoded.len() > 2 * 1024 * 1024 || !encoded.len().is_multiple_of(2) {
        return Err("Invalid embedded genesis length".into());
    }
    let genesis_bytes = encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("Invalid embedded genesis encoding")?;
    let genesis = Genesis::decode(&genesis_bytes).map_err(|_| "Invalid embedded genesis")?;
    if hex(&genesis.id()) != *id
        || genesis.config().network != network()?
        || (!profile.rehearsal && profile.checkpoint_public_keys.is_none())
        || profile.checkpoint_public_keys.as_ref().is_some_and(|keys| {
            *keys
                != genesis
                    .initial_governance()
                    .active_roster()
                    .keys()
                    .each_ref()
                    .map(|key| hex(key))
        })
    {
        return Err(
            "Embedded genesis does not match the sealed network or checkpoint roster".into(),
        );
    }
    if profile.bootstrap.is_empty() || (!profile.rehearsal && profile.bootstrap.len() != 3) {
        return Err("The embedded profile requires pinned bootstrap peers".into());
    }
    let mut fingerprints = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let peers = profile
        .bootstrap
        .iter()
        .map(|peer| {
            if peer.endpoint.port() == 0
                || peer.endpoint.ip().is_unspecified()
                || peer.endpoint.ip().is_multicast()
                || !fingerprints.insert(&peer.fingerprint)
                || !endpoints.insert(peer.endpoint)
            {
                return Err(
                    "Embedded bootstrap endpoints and identities must be valid and distinct",
                );
            }
            let bytes = hex_array::<DESCRIPTOR_BYTES>(&peer.descriptor)
                .map_err(|_| "Invalid embedded peer descriptor encoding")?;
            let descriptor = Descriptor::decode(&bytes, &genesis.peer_binding())
                .map_err(|_| "Embedded peer descriptor does not match the sealed network")?;
            if hex(&descriptor.fingerprint()) != peer.fingerprint {
                return Err("Embedded peer descriptor differs from its pinned identity");
            }
            Ok(json!({
                "endpoint": peer.endpoint, "dial": true, "mesh_seed": true,
                "fingerprint": peer.fingerprint, "descriptor": peer.descriptor,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Sealed {
        id: id.clone(),
        genesis: genesis_bytes,
        peers,
        signed_checkpoint_default: !profile.rehearsal,
    })
}
