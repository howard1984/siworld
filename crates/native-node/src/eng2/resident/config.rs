//! Explicit local endpoints and independently pinned bootstrap identities.

use super::super::connector::RouteAdmission;
use super::super::transport::mesh_upload::UploadBudget;
use super::*;
use crate::{
    identity::{Descriptor, PeerPin},
    p2p::ExpectedPeer,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(super) struct Destination {
    pub endpoint: SocketAddr,
    pub dial: bool,
    pub checkpoint_reference: bool,
    pub expected: ExpectedPeer,
    pub mesh_seed: bool,
}
pub(super) struct Configuration {
    pub role: p2p::Role,
    pub proof_retention: Option<super::super::proof_retention::Policy>,
    #[cfg(any(unix, test))]
    pub checkpoint_worker_budget_bytes: Option<usize>,
    pub listen: Option<SocketAddr>,
    pub mining: bool,
    pub pow_search_threads: Option<usize>,
    #[cfg(target_os = "macos")]
    pub randomx_mode: Option<super::super::producer::mac_mining::Mode>,
    pub peers: Vec<Destination>,
    pub mesh_limits: Option<MeshLimits>,
    pub mesh_upload_budget: UploadBudget,
    pub mesh_legacy_compatibility: bool,
    pub mesh_pinned_only: bool,
    pub mesh_advertise: Option<SocketAddr>,
    pub mesh_port_mapping: bool,
    pub mesh_port_mapping_gateway: Option<std::net::Ipv4Addr>,
    pub mesh_hole_punching: bool,
    pub mesh_peer_scoring: bool,
    #[cfg(unix)]
    pub directory_anchor: Option<Hash>,
    #[cfg(unix)]
    pub directory_lookup_socket: Option<PathBuf>,
    pub mesh_routes: mesh_discovery::Routes,
    pub fixed_relay_peers: BTreeSet<Hash>,
    pub service_relay_peers: BTreeSet<Hash>,
    pub checkpoint_key: Option<PathBuf>,
    pub legacy_checkpoint_peers: BTreeSet<Hash>,
    pub digest: String,
}
#[derive(Clone, Copy)]
pub(super) struct MeshLimits {
    pub inbound: usize,
    pub inbound_ceiling: Option<usize>,
}

impl MeshLimits {
    const MAX_INBOUND: usize = 512;
    pub const OUTBOUND: usize = 8;
    pub const BLOCK_OUTBOUND: usize = 2;

    fn configured(value: Option<&Value>, role: p2p::Role) -> Result<Option<Self>, String> {
        let Some(value) = value else {
            return Ok(None);
        };
        let object = value.as_object().ok_or("mesh limits require an object")?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "inbound" | "inbound_ceiling"))
        {
            return Err("unknown mesh limits field".into());
        }
        let parse_limit = |value: &Value| {
            value
                .as_u64()
                .and_then(|count| usize::try_from(count).ok())
                .filter(|count| *count <= Self::MAX_INBOUND)
                .ok_or("mesh inbound limits must be integers from 0 through 512")
        };
        let inbound = object
            .get("inbound")
            .map(parse_limit)
            .transpose()?
            .unwrap_or(match role {
                p2p::Role::Wallet | p2p::Role::Miner => 16,
                _ => 128,
            });
        let inbound_ceiling = object.get("inbound_ceiling").map(parse_limit).transpose()?;
        Ok(Some(Self {
            inbound,
            inbound_ceiling,
        }))
    }

    pub(super) fn effective_inbound(self, policy_inbound: Option<usize>) -> usize {
        let inbound = policy_inbound.unwrap_or(self.inbound);
        self.inbound_ceiling
            .map_or(inbound, |ceiling| inbound.min(ceiling))
    }
}

fn unhex<const N: usize>(value: &Value) -> Result<[u8; N], String> {
    let text = value
        .as_str()
        .ok_or("missing hexadecimal public configuration field")?;
    if text.len() != N * 2 {
        return Err("public configuration field width differs".into());
    }
    crate::eng2_operations::public_bytes(value, N)?
        .try_into()
        .map_err(|_| "public configuration field width differs".into())
}
fn fixed_relay_role(entry: &Value, local: p2p::Role, streaming: bool) -> Result<bool, String> {
    match entry.get("fixed_relay_role") {
        None => Ok(false),
        Some(Value::String(role))
            if (local == p2p::Role::Miner && role == "service")
                || (matches!(local, p2p::Role::Bootstrap | p2p::Role::Validator)
                    && (role == "miner" || streaming && role == "service")) =>
        {
            Ok(true)
        }
        _ => Err("fixed relay role is not permitted by the local role and genesis profile".into()),
    }
}
fn require_three_direct_push_targets(
    option: Option<&Value>,
    mining: bool,
    streaming: bool,
    selected: usize,
    dialable: usize,
    dialable_total: usize,
) -> Result<(), String> {
    match option {
        None | Some(Value::Bool(false)) => Ok(()),
        Some(Value::Bool(true))
            if mining && streaming && selected == 3 && dialable == 3
                && dialable_total <= peers::MAX_WORKERS => Ok(()),
        Some(Value::Bool(true)) => Err(
            "three direct push targets require streaming mining, exactly three dialable pinned services and capacity for every configured dial".into(),
        ),
        Some(_) => Err("require_three_direct_push_targets requires a boolean".into()),
    }
}
fn checkpoint_reference(entry: &Value) -> Result<bool, String> {
    match entry.get("checkpoint_reference") {
        None => Ok(true),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "peer checkpoint reference selection requires a boolean".into()),
    }
}
/// A separate explicit bound is supported by the Unix checkpoint worker.
/// Unchanged configurations use the existing shared budget.
fn checkpoint_worker_budget(
    value: Option<&Value>,
    supported: bool,
) -> Result<Option<usize>, String> {
    match (value, supported) {
        (None, _) => Ok(None),
        (Some(value), true) => value
            .as_u64()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .filter(|bytes| *bytes > 0)
            .map(Some)
            .ok_or_else(|| "checkpoint worker budget must be positive bytes".into()),
        (Some(_), false) => Err("checkpoint worker budget is unavailable on this platform".into()),
    }
}
#[cfg(unix)]
fn directory_lookup_socket(
    value: Option<&Value>,
    anchor: Option<Hash>,
) -> Result<Option<PathBuf>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if anchor.is_none() {
        return Err("directory lookup socket requires an explicit directory anchor".into());
    }
    let path = value
        .as_str()
        .filter(|path| !path.contains('\0') && !path.ends_with('/'))
        .map(PathBuf::from)
        .ok_or("directory lookup socket requires an absolute filesystem path")?;
    siworld_recipient_directory::wallet_lookup::validate_socket_path(&path)
        .map_err(|error| error.to_string())?;
    Ok(Some(path))
}

const MAX_POW_SEARCH_THREADS: usize = 256;

fn mesh_upload_budget(value: Option<&Value>) -> Result<UploadBudget, String> {
    let Some(value) = value else {
        return Ok(UploadBudget::default());
    };
    let object = value
        .as_object()
        .ok_or("mesh upload budget requires an object")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "bootstrap_per_peer_bytes" | "bootstrap_bytes" | "total_bytes"
        )
    }) {
        return Err("unknown mesh upload budget field".into());
    }
    let parse = |name: &str, default: usize| -> Result<usize, String> {
        object.get(name).map_or(Ok(default), |value| {
            value
                .as_u64()
                .and_then(|bytes| usize::try_from(bytes).ok())
                .ok_or_else(|| format!("mesh upload budget {name} must be an integer byte count"))
        })
    };
    let defaults = UploadBudget::default();
    UploadBudget::new(
        parse(
            "bootstrap_per_peer_bytes",
            defaults.bootstrap_per_peer_bytes,
        )?,
        parse("bootstrap_bytes", defaults.bootstrap_bytes)?,
        parse("total_bytes", defaults.total_bytes)?,
    )
    .map_err(str::to_owned)
}

fn pow_search_threads(
    value: Option<&Value>,
    mining: bool,
    available: usize,
) -> Result<Option<usize>, String> {
    match (value, mining) {
        (None, false) => Ok(None),
        (None, true) => Ok(Some(
            available.saturating_sub(2).clamp(1, MAX_POW_SEARCH_THREADS),
        )),
        (Some(value), true) => value
            .as_u64()
            .and_then(|threads| usize::try_from(threads).ok())
            .filter(|threads| (1..=MAX_POW_SEARCH_THREADS).contains(threads))
            .map(Some)
            .ok_or_else(|| "PoW search threads must be an integer from 1 through 256".into()),
        (Some(_), false) => Err("PoW search threads require enabled mining".into()),
    }
}

// Signed checkpoint acquisition already bounds the number of independently
// pinned sources to four. Use the same bound for every fixed-peer start.
pub const MAX_PINNED_MESH_PEERS: usize = 4;

impl Configuration {
    pub(super) fn pinned_routes(&self) -> Option<BTreeMap<Hash, SocketAddr>> {
        self.mesh_pinned_only.then(|| {
            self.peers
                .iter()
                .map(|peer| (peer.expected.fingerprint(), peer.endpoint))
                .collect()
        })
    }

    pub(super) fn route_admission(&self) -> RouteAdmission {
        match (self.mesh_limits.is_some(), self.mesh_legacy_compatibility) {
            (false, _) => RouteAdmission::Legacy,
            (true, false) => RouteAdmission::Mesh,
            (true, true) => RouteAdmission::MeshWithLegacy,
        }
    }

    pub(super) fn outbound_peers(&self) -> impl Iterator<Item = &Destination> {
        // A long general peer list must not occupy all of a miner's bounded
        // connection workers ahead of its explicit direct-push service routes.
        let primary = |peer: &Destination| {
            self.role == p2p::Role::Miner
                && self
                    .fixed_relay_peers
                    .contains(&peer.expected.fingerprint())
        };
        self.peers
            .iter()
            .filter(move |peer| peer.dial && primary(peer))
            .chain(
                self.peers
                    .iter()
                    .filter(move |peer| peer.dial && !primary(peer)),
            )
    }

    pub fn load(
        directory: &Path,
        path: &Path,
        genesis: &Genesis,
        identity: &NativeIdentity,
    ) -> Result<Self, String> {
        let mut bytes = Vec::new();
        crate::local::regular_read(path, true, 1024 * 1024)?
            .read_to_end(&mut bytes)
            .map_err(|_| "resident peer configuration read failed")?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| "invalid resident peer configuration")?;
        let object = value
            .as_object()
            .ok_or("resident configuration requires an object")?;
        if object.len()
            != 7 + usize::from(object.contains_key("legacy_checkpoint_peers"))
                + usize::from(object.contains_key("proof_retention"))
                + usize::from(object.contains_key("checkpoint_worker_budget_bytes"))
                + usize::from(object.contains_key("pow_search_threads"))
                + usize::from(cfg!(target_os = "macos") && object.contains_key("randomx_mode"))
                + usize::from(object.contains_key("require_three_direct_push_targets"))
                + usize::from(object.contains_key("mesh_limits"))
                + usize::from(object.contains_key("mesh_upload_budget"))
                + usize::from(object.contains_key("mesh_legacy_compatibility"))
                + usize::from(object.contains_key("mesh_pinned_only"))
                + usize::from(object.contains_key("mesh_advertise"))
                + usize::from(object.contains_key("mesh_port_mapping"))
                + usize::from(object.contains_key("mesh_port_mapping_gateway"))
                + usize::from(object.contains_key("mesh_hole_punching"))
                + usize::from(object.contains_key("mesh_peer_scoring"))
                + usize::from(object.contains_key("mesh_simulation_routes"))
                + usize::from(cfg!(unix) && object.contains_key("directory_anchor"))
                + usize::from(cfg!(unix) && object.contains_key("directory_lookup_socket"))
            || value["version"] != 2
            || value["engineering"] != true
        {
            return Err("explicit version 2 engineering configuration required".into());
        }
        let role = match value["role"].as_str() {
            Some("bootstrap") => p2p::Role::Bootstrap,
            Some("validator") => p2p::Role::Validator,
            Some("miner") => p2p::Role::Miner,
            Some("ordinary") => p2p::Role::Wallet,
            _ => {
                return Err(
                    "explicit bootstrap, validator, miner or ordinary role required".into(),
                );
            }
        };
        let mesh_limits = MeshLimits::configured(object.get("mesh_limits"), role)?;
        let mesh_upload_budget = mesh_upload_budget(object.get("mesh_upload_budget"))?;
        let mesh_legacy_compatibility = match object.get("mesh_legacy_compatibility") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) if mesh_limits.is_some() => true,
            _ => {
                return Err(
                    "mesh legacy compatibility requires an explicit boolean in mesh mode".into(),
                );
            }
        };
        let mesh_pinned_only = match object.get("mesh_pinned_only") {
            None => false,
            Some(Value::Bool(true))
                if role == p2p::Role::Miner
                    && mesh_limits.is_some_and(|limits| limits.inbound == 0)
                    && value["listen"].is_null()
                    && value["checkpoint_key"].is_null()
                    && !mesh_legacy_compatibility
                    && !object.contains_key("mesh_simulation_routes") =>
            {
                true
            }
            _ => {
                return Err(
                    "pinned-only mesh requires an outbound-only miner configuration".into(),
                );
            }
        };
        let mining = value["mining"]
            .as_bool()
            .ok_or("explicit mining selection required")?;
        #[cfg(target_os = "macos")]
        let randomx_mode =
            super::super::producer::mac_mining::Mode::parse(object.get("randomx_mode"), mining)?
                .filter(|_| {
                    genesis.config().pow_algorithm() == siworld_core::pow::Algorithm::SiworldRandomX
                });
        let pow_search_threads = pow_search_threads(
            object.get("pow_search_threads"),
            mining,
            std::thread::available_parallelism().map_or(1, usize::from),
        )?;
        let listen = match value.get("listen") {
            Some(Value::Null) => None,
            Some(Value::String(text)) => {
                let endpoint: SocketAddr = text
                    .parse()
                    .map_err(|_| "invalid resident listen endpoint")?;
                if endpoint.port() == 0 || endpoint.ip().is_multicast() {
                    return Err("invalid resident listen endpoint".into());
                }
                Some(endpoint)
            }
            _ => return Err("explicit listener selection required".into()),
        };
        if mining && role != p2p::Role::Miner {
            return Err("mining requires the miner role".into());
        }
        if mesh_limits.is_none() && role == p2p::Role::Miner && listen.is_some() {
            return Err("legacy miner connections are outbound only".into());
        }
        let mesh_routes = mesh_discovery::Routes::configured(
            object.get("mesh_simulation_routes"),
            listen,
            mesh_limits.is_some(),
        )?;
        let mesh_advertise = match object.get("mesh_advertise") {
            None => None,
            Some(Value::String(endpoint)) if mesh_limits.is_some() && listen.is_some() => Some(
                endpoint
                    .parse::<SocketAddr>()
                    .ok()
                    .filter(|address| mesh_routes.accepts_local(*address))
                    .ok_or("mesh advertisement does not match the network scope")?,
            ),
            _ => return Err("mesh advertisement requires mesh mode and a listener".into()),
        };
        let mapping_allowed = mesh_limits.is_some()
            && !mesh_pinned_only
            && !object.contains_key("mesh_simulation_routes")
            && mesh_advertise.is_none()
            && listen.map_or(role == p2p::Role::Miner && mining, |address| {
                address.is_ipv4() && !address.ip().is_loopback()
            });
        let mesh_port_mapping = match object.get("mesh_port_mapping") {
            None => mapping_allowed,
            Some(Value::Bool(enabled)) => *enabled && mapping_allowed,
            _ => return Err("mesh_port_mapping must be a boolean".into()),
        };
        let mesh_port_mapping_gateway = match object.get("mesh_port_mapping_gateway") {
            None => None,
            Some(Value::String(gateway)) if mapping_allowed && listen.is_some() => Some(
                gateway
                    .parse::<std::net::Ipv4Addr>()
                    .ok()
                    .filter(std::net::Ipv4Addr::is_private)
                    .ok_or("port mapping requires an explicitly selected private IPv4 gateway")?,
            ),
            _ => {
                return Err(
                    "port mapping requires an IPv4 mesh listener without another advertisement"
                        .into(),
                );
            }
        };
        let mesh_hole_punching = match object.get("mesh_hole_punching") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true))
                if cfg!(feature = "mesh-optional")
                    && mesh_limits.is_some()
                    && !mesh_pinned_only =>
            {
                true
            }
            _ => return Err(
                "mesh_hole_punching requires mesh discovery and is unavailable in pinned-only mode"
                    .into(),
            ),
        };
        let mesh_peer_scoring = match object.get("mesh_peer_scoring") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) if cfg!(feature = "mesh-optional") && mesh_limits.is_some() => {
                true
            }
            _ => return Err("mesh_peer_scoring requires mesh discovery".into()),
        };
        let checkpoint_key = match value.get("checkpoint_key") {
            Some(Value::Null) => None,
            Some(Value::String(text)) if !text.is_empty() && text.len() <= 2048 => {
                if !matches!(
                    role,
                    p2p::Role::Bootstrap | p2p::Role::Validator | p2p::Role::Miner
                ) {
                    return Err(
                        "only an independently validating node can load an existing checkpoint key"
                            .into(),
                    );
                }
                let requested = Path::new(text);
                Some(if requested.is_absolute() {
                    requested.to_path_buf()
                } else {
                    directory.join(requested)
                })
            }
            _ => return Err("explicit checkpoint key selection required".into()),
        };
        let entries = value["peers"]
            .as_array()
            .ok_or("explicit pinned peers required")?;
        if entries.len() > 16 {
            return Err("resident pinned peer limit".into());
        }
        if mesh_pinned_only && !(1..=MAX_PINNED_MESH_PEERS).contains(&entries.len()) {
            return Err("pinned-only mesh requires one through four peer entries".into());
        }
        let local = identity
            .descriptor()
            .map_err(|_| "local descriptor unavailable")?
            .fingerprint();
        let mut fingerprints = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut peers = Vec::new();
        let mut fixed_relay_peers = BTreeSet::new();
        let mut service_relay_peers = BTreeSet::new();
        for entry in entries {
            let object = entry.as_object().ok_or("invalid resident peer entry")?;
            if object.len()
                != 4 + usize::from(object.contains_key("checkpoint_reference"))
                    + usize::from(object.contains_key("fixed_relay_role"))
                    + usize::from(object.contains_key("mesh_seed"))
            {
                return Err("resident peer configuration fields differ from the schema".into());
            }
            let endpoint: SocketAddr = entry["endpoint"]
                .as_str()
                .ok_or("missing peer endpoint")?
                .parse()
                .map_err(|_| "invalid peer endpoint")?;
            let dial = entry["dial"]
                .as_bool()
                .ok_or("explicit peer dial selection required")?;
            let mesh_seed = match object.get("mesh_seed") {
                None | Some(Value::Bool(false)) => false,
                Some(Value::Bool(true)) if mesh_limits.is_some() && dial => true,
                _ => return Err("mesh seed must be a dialable pinned peer in mesh mode".into()),
            };
            if mesh_pinned_only && (!mesh_seed || object.len() != 5) {
                return Err(
                    "pinned-only mesh requires explicit authenticated mesh destinations".into(),
                );
            }
            if dial && !mesh_seed && mesh_limits.is_some() && !mesh_legacy_compatibility {
                return Err(
                    "legacy outbound peers require explicit mesh legacy compatibility".into(),
                );
            }
            let checkpoint_reference = checkpoint_reference(entry)?;
            let fixed_relay = fixed_relay_role(
                entry,
                role,
                crate::eng2::transport::propagation_profile(genesis),
            )?;
            let passive_fixed_miner = !dial
                && fixed_relay
                && entry["fixed_relay_role"] == "miner"
                && matches!(role, p2p::Role::Bootstrap | p2p::Role::Validator);
            if endpoint.port() == 0
                || endpoint.ip().is_unspecified()
                || endpoint.ip().is_multicast()
                || !mesh_routes.accepts_pin(endpoint)
                || mesh_pinned_only
                    && (endpoint.ip() == std::net::Ipv4Addr::BROADCAST
                        || endpoint.ip() != endpoint.ip().to_canonical()
                        || matches!(endpoint, SocketAddr::V6(addr) if addr.scope_id() != 0))
                || (!passive_fixed_miner && !endpoints.insert(endpoint))
            {
                return Err("invalid or duplicate peer endpoint".into());
            }
            let fingerprint = unhex::<32>(&entry["fingerprint"])?;
            if fingerprint == local || !fingerprints.insert(fingerprint) {
                return Err("duplicate or local peer fingerprint".into());
            }
            let descriptor = Descriptor::decode(
                &unhex::<{ crate::identity::DESCRIPTOR_BYTES }>(&entry["descriptor"])?,
                &genesis.peer_binding(),
            )
            .map_err(|_| "peer descriptor rejected")?;
            let pin = if mesh_pinned_only {
                // This private operator-supplied configuration is the trust
                // source. A descriptor from the network never supplies a pin.
                if descriptor.fingerprint() != fingerprint {
                    return Err("configured peer descriptor differs from its fingerprint".into());
                }
                PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding())
            } else {
                PeerPin::load(directory, fingerprint, &genesis.peer_binding())
            }
            .map_err(|_| "independently checked peer pin required")?;
            let expected =
                ExpectedPeer::from_pinned_descriptor(genesis.peer_binding(), descriptor, pin)
                    .map_err(|_| "configured peer identity differs from pin")?;
            if fixed_relay {
                fixed_relay_peers.insert(fingerprint);
                if entry["fixed_relay_role"] == "service"
                    && matches!(role, p2p::Role::Bootstrap | p2p::Role::Validator)
                {
                    service_relay_peers.insert(fingerprint);
                }
            }
            peers.push(Destination {
                endpoint,
                dial,
                checkpoint_reference,
                expected,
                mesh_seed,
            });
        }
        require_three_direct_push_targets(
            object.get("require_three_direct_push_targets"),
            mining,
            crate::eng2::transport::propagation_profile(genesis),
            fixed_relay_peers.len(),
            peers
                .iter()
                .filter(|peer| {
                    peer.dial && fixed_relay_peers.contains(&peer.expected.fingerprint())
                })
                .count(),
            peers.iter().filter(|peer| peer.dial).count(),
        )?;
        let mut legacy_checkpoint_peers = BTreeSet::new();
        if let Some(entries) = object.get("legacy_checkpoint_peers") {
            let entries = entries
                .as_array()
                .ok_or("legacy checkpoint peers require an array")?;
            if entries.len() > 16 {
                return Err("legacy checkpoint peer limit".into());
            }
            // This set only suppresses incompatible advertisements after peer
            // authentication. Configured destinations still require PeerPins.
            for entry in entries {
                let fingerprint = unhex::<32>(entry)?;
                if fingerprint == local || !legacy_checkpoint_peers.insert(fingerprint) {
                    return Err("duplicate or local legacy checkpoint peer".into());
                }
            }
        }
        let proof_retention =
            super::super::proof_retention::configured(object.get("proof_retention"), role)?;
        let worker_budget =
            checkpoint_worker_budget(object.get("checkpoint_worker_budget_bytes"), cfg!(unix))?;
        #[cfg(not(any(unix, test)))]
        let _ = worker_budget;
        #[cfg(unix)]
        let directory_anchor = object.get("directory_anchor").map(unhex).transpose()?;
        #[cfg(unix)]
        let directory_lookup_socket =
            directory_lookup_socket(object.get("directory_lookup_socket"), directory_anchor)?;
        Ok(Self {
            role,
            proof_retention,
            #[cfg(any(unix, test))]
            checkpoint_worker_budget_bytes: worker_budget,
            listen,
            mining,
            pow_search_threads,
            #[cfg(target_os = "macos")]
            randomx_mode,
            peers,
            mesh_limits,
            mesh_upload_budget,
            mesh_legacy_compatibility,
            mesh_pinned_only,
            mesh_advertise,
            mesh_port_mapping,
            mesh_port_mapping_gateway,
            mesh_hole_punching,
            mesh_peer_scoring,
            #[cfg(unix)]
            directory_anchor,
            #[cfg(unix)]
            directory_lookup_socket,
            mesh_routes,
            checkpoint_key,
            fixed_relay_peers,
            service_relay_peers,
            legacy_checkpoint_peers,
            digest: crate::local::hex(&Sha256::digest(&bytes)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_upload_budget_defaults_and_partial_fields_preserve_existing_limits() {
        let defaults = UploadBudget::default();
        assert_eq!(mesh_upload_budget(None).unwrap(), defaults);
        assert_eq!(mesh_upload_budget(Some(&json!({}))).unwrap(), defaults);
        let partial = mesh_upload_budget(Some(&json!({"total_bytes": 128 * 1024 * 1024}))).unwrap();
        assert_eq!(
            partial.bootstrap_per_peer_bytes,
            defaults.bootstrap_per_peer_bytes
        );
        assert_eq!(partial.bootstrap_bytes, defaults.bootstrap_bytes);
        assert_eq!(partial.total_bytes, 128 * 1024 * 1024);
        assert_eq!(
            mesh_upload_budget(Some(&json!({
                "bootstrap_per_peer_bytes": 32 * 1024 * 1024,
                "bootstrap_bytes": 256 * 1024 * 1024,
                "total_bytes": 384 * 1024 * 1024
            })))
            .unwrap(),
            UploadBudget::new(32 * 1024 * 1024, 256 * 1024 * 1024, 384 * 1024 * 1024).unwrap()
        );
    }

    #[test]
    fn mesh_upload_budget_rejects_invalid_types_ordering_and_unknown_fields() {
        for value in [
            json!(false),
            json!(null),
            json!([]),
            json!({"window_seconds":60}),
        ] {
            assert!(mesh_upload_budget(Some(&value)).is_err());
        }
        for name in ["bootstrap_per_peer_bytes", "bootstrap_bytes", "total_bytes"] {
            for invalid in [json!(0), json!(-1), json!(1.5), json!("64"), Value::Null] {
                let mut value = json!({});
                value[name] = invalid;
                assert!(mesh_upload_budget(Some(&value)).is_err(), "{name}");
            }
        }
        for values in [(2, 1, 3), (1, 3, 2)] {
            assert!(
                mesh_upload_budget(Some(&json!({
                    "bootstrap_per_peer_bytes":values.0,
                    "bootstrap_bytes":values.1,
                    "total_bytes":values.2
                })))
                .is_err()
            );
        }
        #[cfg(target_pointer_width = "32")]
        assert!(mesh_upload_budget(Some(&json!({"total_bytes":u64::MAX}))).is_err());
    }

    #[test]
    fn mesh_inbound_ceiling_can_only_reduce_policy_capacity() {
        let limits = MeshLimits::configured(
            Some(&json!({"inbound": 4, "inbound_ceiling": 4})),
            p2p::Role::Miner,
        )
        .unwrap()
        .unwrap();
        assert_eq!(limits.effective_inbound(None), 4);
        assert_eq!(limits.effective_inbound(Some(128)), 4);
        assert_eq!(limits.effective_inbound(Some(2)), 2);
        assert!(
            MeshLimits::configured(Some(&json!({"inbound_ceiling": 513})), p2p::Role::Miner,)
                .is_err()
        );
    }

    #[test]
    fn mesh_limits_are_opt_in_and_validate_the_inbound_bound() {
        assert!(
            MeshLimits::configured(None, p2p::Role::Miner)
                .unwrap()
                .is_none()
        );
        for (role, default) in [(p2p::Role::Miner, 16), (p2p::Role::Bootstrap, 128)] {
            for (config, limit) in [
                (json!({}), default),
                (json!({"inbound": 0}), 0),
                (json!({"inbound": 512}), 512),
            ] {
                assert_eq!(
                    MeshLimits::configured(Some(&config), role)
                        .unwrap()
                        .unwrap()
                        .inbound,
                    limit
                );
            }
        }
        for config in [
            json!(false),
            json!({"inbound": 513}),
            json!({"inbound": -1}),
            json!({"outbound": 8}),
        ] {
            assert!(MeshLimits::configured(Some(&config), p2p::Role::Bootstrap).is_err());
        }
    }

    #[test]
    fn mining_workers_default_to_effective_parallelism_minus_one_and_validate_overrides() {
        assert_eq!(pow_search_threads(None, true, 1).unwrap(), Some(1));
        assert_eq!(pow_search_threads(None, true, 2).unwrap(), Some(1));
        assert_eq!(pow_search_threads(None, true, 3).unwrap(), Some(1));
        assert_eq!(pow_search_threads(None, true, 16).unwrap(), Some(14));
        assert_eq!(pow_search_threads(None, true, 512).unwrap(), Some(256));
        assert_eq!(pow_search_threads(None, false, 16).unwrap(), None);
        assert_eq!(
            pow_search_threads(Some(&json!(2)), true, 16).unwrap(),
            Some(2)
        );
        assert!(pow_search_threads(Some(&json!(1)), false, 16).is_err());
        for value in [json!(0), json!(257), json!(1.2), json!("4"), Value::Null] {
            assert!(pow_search_threads(Some(&value), true, 16).is_err());
        }
    }

    #[test]
    fn direct_push_gate_requires_three_dialable_streaming_targets() {
        let enabled = Value::Bool(true);
        assert!(require_three_direct_push_targets(Some(&enabled), true, true, 3, 3, 8).is_ok());
        assert!(require_three_direct_push_targets(None, false, false, 0, 0, 0).is_ok());
        for (mining, streaming, selected, dialable, dialable_total) in [
            (true, true, 2, 2, 8),
            (true, true, 3, 2, 8),
            (true, true, 4, 4, 8),
            (true, true, 3, 3, 9),
            (true, false, 3, 3, 8),
            (false, true, 3, 3, 8),
        ] {
            assert!(
                require_three_direct_push_targets(
                    Some(&enabled),
                    mining,
                    streaming,
                    selected,
                    dialable,
                    dialable_total,
                )
                .is_err()
            );
        }
        assert!(
            require_three_direct_push_targets(Some(&Value::Null), true, true, 3, 3, 8).is_err()
        );
    }

    #[test]
    fn checkpoint_worker_budget_requires_positive_bytes_and_platform_support() {
        assert_eq!(checkpoint_worker_budget(None, true).unwrap(), None);
        assert_eq!(checkpoint_worker_budget(None, false).unwrap(), None);
        assert!(checkpoint_worker_budget(Some(&json!(0)), true).is_err());
        assert!(checkpoint_worker_budget(Some(&json!(-1)), true).is_err());
        assert!(checkpoint_worker_budget(Some(&Value::Null), true).is_err());
        assert!(checkpoint_worker_budget(Some(&json!(128)), false).is_err());
        assert_eq!(
            checkpoint_worker_budget(Some(&json!(128)), true).unwrap(),
            Some(128)
        );
    }

    #[test]
    fn relay_roles_are_explicit_opposite_roles_and_unknown_values_fail_closed() {
        assert!(!fixed_relay_role(&json!({}), p2p::Role::Miner, false).unwrap());
        assert!(
            fixed_relay_role(
                &json!({"fixed_relay_role":"service"}),
                p2p::Role::Miner,
                false
            )
            .unwrap()
        );
        assert!(
            fixed_relay_role(
                &json!({"fixed_relay_role":"miner"}),
                p2p::Role::Validator,
                false
            )
            .unwrap()
        );
        for value in [Value::Null, json!(true), json!("validator"), json!("miner")] {
            assert!(
                fixed_relay_role(&json!({"fixed_relay_role":value}), p2p::Role::Miner, false)
                    .is_err()
            );
        }
        assert!(
            fixed_relay_role(
                &json!({"fixed_relay_role":"miner"}),
                p2p::Role::Wallet,
                false
            )
            .is_err()
        );
    }
    #[test]
    fn service_forwarding_requires_the_distinct_genesis_profile() {
        for local in [p2p::Role::Bootstrap, p2p::Role::Validator] {
            let entry = json!({"fixed_relay_role": "service"});
            assert!(fixed_relay_role(&entry, local, false).is_err());
            assert!(fixed_relay_role(&entry, local, true).unwrap());
        }
        assert!(
            fixed_relay_role(
                &json!({"fixed_relay_role":"service"}),
                p2p::Role::Wallet,
                true
            )
            .is_err()
        );
    }
    #[test]
    fn checkpoint_reference_selection_preserves_existing_peers_and_rejects_ambiguous_values() {
        assert!(checkpoint_reference(&json!({})).unwrap());
        assert!(checkpoint_reference(&json!({"checkpoint_reference": true})).unwrap());
        assert!(!checkpoint_reference(&json!({"checkpoint_reference": false})).unwrap());
        for value in [Value::Null, json!(0), json!("false"), json!([])] {
            assert!(checkpoint_reference(&json!({"checkpoint_reference": value})).is_err());
        }
    }
}
