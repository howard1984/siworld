use rustix::{
    fs::{CWD, OFlags, RenameFlags, open, renameat_with},
    process::geteuid,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use siworld_miner_platform::hardware::{MAX_SEARCH_THREADS, available_cpus, search_threads};
use siworld_native_node::{
    eng2::{proof_retention::DEFAULT_MINER_BLOCKS, resident},
    producer::MiningSettings,
    service,
    state::RewardMode,
};
use siworld_native_wallet_core::hex_array;

use super::{
    mode::{MinerRandomxMode, MiningMode},
    profile, receiving, supervisor,
};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, IsTerminal, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const CONFIG: &str = "miner.json";
const GENESIS_ONLY: &str = "genesis-only";
const MAX_CONFIG: usize = 8192;
const MAX_NETWORK_INPUT: usize = 1024 * 1024;
pub(super) const REWARD_REQUIRED: &str = "Reward mode is required. Run siworld-miner start in a terminal, or set it with siworld-miner config reward-mode voyager (or holder --confirm-holder).";
pub(super) const FIRST_START_REQUIRED: &str = "First start requires an explicit reward mode and receiving address. Run siworld-miner start in a terminal, or use siworld-miner config init ADDRESS --reward-mode voyager (or holder --confirm-holder).";
const GIB: u64 = 1024 * 1024 * 1024;
const MIN_LIGHT_MEMORY_BYTES: u64 = 10 * GIB;
pub(super) const DEFAULT_FAST_MEMORY_BYTES: u64 = 12 * GIB;
const HOLDER_LOCK: &str = "The locked portion cannot be unlocked early.";
pub(super) const REWARD_HELP: &str = "Voyager: 75% of the miner's base allocation becomes available after 24 blocks.\n\
  5% is burned and 20% goes to the Holder pool.\n\
Holder: 60% plus 1/4,032 of the previous Holder pool balance becomes available after 24 blocks.\n\
  40% unlocks at 52,560 / 105,120 / 157,680 / 210,240 blocks on the standard schedule\n\
  (about 6 / 12 / 18 / 24 months at a five-minute target). Locked amounts cannot unlock early.\n\
  The split uses integer atoms. Changing modes affects future blocks only.";
const DEFAULT_INBOUND: usize = 32;
const DEFAULT_LISTENER: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 40201));
const P2P_PREFERENCES: &str = "p2p.json";
const INBOUND_HELP: &str = "Inbound P2P helps peers sync. By default the miner listens on TCP port 40201. Use config inbound off to save an outbound-only preference.";
pub(super) const INBOUND_STATUS_HINT: &str = "Inbound P2P helps peers sync. Use config inbound on to enable it on the next start, or review your startup flags.";
pub(super) const NODE_DIR: &str = "node";
pub(super) const RESIDENT_CONFIG: &str = "resident-config.json";
const P2P_RUN_CONFIG: &str = "resident-p2p-run.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub(super) genesis: String,
    #[serde(default, alias = "reward", skip_serializing_if = "Option::is_none")]
    reward_mode: Option<String>,
    #[serde(default)]
    address: String,
    resolved_full: Option<String>,
    pub(super) threads: Option<usize>,
    #[serde(default, rename = "padding_workers", skip_serializing)]
    _legacy_padding_workers: Option<usize>,
    #[serde(default)]
    fast_memory_bytes: Option<u64>,
    #[serde(default)]
    pub(super) randomx_mode: MinerRandomxMode,
}

impl Settings {
    pub(super) fn configured_reward_mode(&self) -> Result<Option<RewardMode>, String> {
        self.reward_mode
            .as_deref()
            .map(parse_reward_mode)
            .transpose()
    }

    fn reward_mode(&self) -> Result<RewardMode, String> {
        self.configured_reward_mode()?
            .ok_or_else(|| REWARD_REQUIRED.into())
    }

    pub(super) fn fast_memory_bytes(&self) -> u64 {
        self.fast_memory_bytes
            .unwrap_or_default()
            .max(DEFAULT_FAST_MEMORY_BYTES)
    }

    pub(super) fn check_start_memory(&self, available: Option<u64>) -> Result<(), String> {
        let (selection, _) = self
            .randomx_mode
            .select(available, Some(self.fast_memory_bytes()));
        let (mode, minimum) = if matches!(selection, MiningMode::Fast) {
            ("Fast", DEFAULT_FAST_MEMORY_BYTES)
        } else {
            ("Light", MIN_LIGHT_MEMORY_BYTES)
        };
        let available = available.ok_or_else(|| {
            format!(
                "Cannot determine effective available memory. RandomX {mode} requires at least {} GiB to start.",
                minimum / GIB
            )
        })?;
        if available < minimum {
            return Err(format!(
                "Insufficient effective available memory for RandomX {mode}: {} MiB available, {} GiB required to start.",
                available / (1024 * 1024),
                minimum / GIB
            ));
        }
        Ok(())
    }

    pub(super) fn new(sealed: &profile::Sealed) -> Self {
        Self {
            genesis: sealed.id.clone(),
            reward_mode: None,
            address: String::new(),
            resolved_full: None,
            threads: None,
            _legacy_padding_workers: None,
            fast_memory_bytes: None,
            randomx_mode: MinerRandomxMode::Auto,
        }
    }

    fn genesis_id(&self) -> Result<[u8; 32], String> {
        hex_array(&self.genesis).map_err(|_| "Invalid configured genesis ID".into())
    }

    pub(super) fn has_address(&self) -> bool {
        !self.address.is_empty()
    }

    fn receiving_bytes(&self) -> Result<[u8; 1232], String> {
        receiving::resolve(
            &self.address,
            self.resolved_full.as_deref(),
            profile::network()?,
            self.genesis_id()?,
        )
    }

    pub(super) fn address_summary(&self) -> Result<String, String> {
        self.receiving_bytes()?;
        Ok(address_summary(&self.address))
    }

    pub(super) fn short_address(&self) -> Result<String, String> {
        Ok(receiving::short(
            self.genesis_id()?,
            &self.receiving_bytes()?,
        ))
    }

    fn recipient(&self) -> Result<native::encryption::PaymentAddress, String> {
        let raw = self.receiving_bytes()?;
        let owner = native::codec::decode_digest(raw[..48].try_into().expect("fixed owner"))
            .map_err(|_| "Invalid receiving address owner")?;
        native::encryption::PaymentAddress::new(
            owner,
            raw[48..]
                .try_into()
                .expect("fixed public encapsulation key"),
        )
        .map_err(|_| "Invalid receiving address".into())
    }

    pub(super) fn mining_settings(&self) -> Result<MiningSettings, String> {
        Ok(MiningSettings {
            mode: self.reward_mode()?,
            recipient: self.recipient()?,
        })
    }

    pub(super) fn validate(&self, path: &Path, sealed: &profile::Sealed) -> Result<(), String> {
        self.validate_options()?;
        if self.has_address() {
            self.recipient()?;
        } else if self.resolved_full.is_some() {
            return Err(receiving::ADDRESS_REQUIRED.into());
        }
        self.validate_chain(path, sealed)
    }

    fn validate_options(&self) -> Result<(), String> {
        self.configured_reward_mode()?;
        search_threads(available_cpus(), self.threads)?;
        check_fast_memory_bytes(self.fast_memory_bytes)
    }

    fn validate_chain(&self, path: &Path, sealed: &profile::Sealed) -> Result<(), String> {
        if self.genesis != sealed.id {
            return Err("This instance belongs to a different chain. Use a separate SIWORLD_MINER_HOME for the public network.".into());
        }
        let _ = resident::load_genesis(&path.join(NODE_DIR), &sealed.id).map_err(
            |_| "The installed genesis differs from the sealed public genesis or cannot be read.",
        )?;
        let resident: Value = read_json(
            &path.join(NODE_DIR).join(RESIDENT_CONFIG),
            MAX_NETWORK_INPUT,
            true,
        )?;
        if resident["role"] != "miner"
            || resident["mining"] != true
            || !resident["listen"].is_null()
            || !resident["checkpoint_key"].is_null()
        {
            return Err("The miner requires its sealed bootstrap configuration without a listener or checkpoint signing key.".into());
        }
        if resident != mesh_configuration(sealed) {
            return Err(
                "The resident configuration differs from the sealed mesh profile. Initialize a separate miner directory for this package.".into(),
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedPeersFile {
    version: u32,
    network_id: String,
    genesis_id: String,
    peers: Vec<PinnedPeer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedPeer {
    endpoint: SocketAddr,
    fingerprint: String,
    descriptor: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct P2pPreferences {
    inbound: bool,
}

pub(super) fn inbound_enabled(path: &Path) -> Result<bool, String> {
    let path = path.join(P2P_PREFERENCES);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err("Cannot inspect the miner P2P preferences".into()),
        Ok(_) => read_json::<P2pPreferences>(&path, MAX_CONFIG, true)
            .map(|preferences| preferences.inbound)
            .map_err(|error| format!("Cannot read miner P2P preferences: {error}")),
    }
}

fn save_inbound(path: &Path, inbound: bool) -> Result<(), String> {
    // Keep miner.json and the sealed bootstrap profile readable after rollback.
    let preferences = P2pPreferences { inbound };
    let value =
        serde_json::to_value(preferences).map_err(|_| "Cannot serialize miner P2P preferences")?;
    service::atomic_json(&path.join(P2P_PREFERENCES), &value)
}

#[derive(Default)]
pub(super) struct P2pOptions {
    listen: Option<SocketAddr>,
    no_listen: bool,
    inbound_limit: Option<usize>,
    advertise: Option<SocketAddr>,
    router: Option<Ipv4Addr>,
    no_port_mapping: bool,
    peer_scoring: bool,
    pinned_peers: Option<PathBuf>,
    directory_anchor: Option<[u8; 32]>,
}

impl P2pOptions {
    pub(super) fn take(&mut self, args: &mut &[&str]) -> Result<(), String> {
        if let ["--no-p2p-listen", rest @ ..] = *args {
            if self.no_listen {
                return Err("Repeated --no-p2p-listen".into());
            }
            self.no_listen = true;
            *args = rest;
            return Ok(());
        }
        if let ["--no-port-mapping", rest @ ..] = *args {
            if self.no_port_mapping {
                return Err("Repeated --no-port-mapping".into());
            }
            self.no_port_mapping = true;
            *args = rest;
            return Ok(());
        }
        if let ["--peer-scoring", rest @ ..] = *args {
            if self.peer_scoring {
                return Err("Repeated --peer-scoring".into());
            }
            self.peer_scoring = true;
            *args = rest;
            return Ok(());
        }
        let [flag, value, rest @ ..] = *args else {
            return Err("P2P option requires a value".into());
        };
        match *flag {
            "--directory-anchor" if self.directory_anchor.is_none() => {
                use siworld_native_wallet_core::{hex, hex_array};
                let anchor = hex_array::<32>(value).map_err(|_| "Invalid directory public key")?;
                if hex(&anchor) != *value {
                    return Err("Invalid directory public key".into());
                }
                self.directory_anchor = Some(anchor);
            }
            "--pinned-peers" if self.pinned_peers.is_none() => {
                self.pinned_peers = Some(PathBuf::from(value));
            }
            "--p2p-listen" if self.listen.is_none() => {
                self.listen = Some(
                    value
                        .parse::<SocketAddr>()
                        .ok()
                        .filter(|address| {
                            address.port() >= 1024
                                && !address.ip().is_loopback()
                                && !address.ip().is_multicast()
                        })
                        .ok_or(
                            "Use a non-loopback TCP listener with a port from 1024 through 65535",
                        )?,
                );
            }
            "--p2p-inbound-limit" if self.inbound_limit.is_none() => {
                self.inbound_limit = Some(
                    value
                        .parse::<usize>()
                        .ok()
                        .filter(|count| *count <= resident::MAX_LINUX_MINER_INBOUND)
                        .ok_or("P2P inbound limit must be an integer from 0 through 256")?,
                );
            }
            "--p2p-advertise" if self.advertise.is_none() => {
                self.advertise = Some(value.parse().map_err(|_| "Invalid public P2P endpoint")?);
            }
            "--p2p-router" if self.router.is_none() => {
                self.router = Some(
                    value
                        .parse::<Ipv4Addr>()
                        .ok()
                        .filter(Ipv4Addr::is_private)
                        .ok_or("Specify a private IPv4 address for the local router")?,
                );
            }
            _ => return Err("Invalid or repeated P2P option. Use --help.".into()),
        }
        *args = rest;
        Ok(())
    }

    pub(super) fn validate(&self, inbound_enabled: bool) -> Result<(), String> {
        if self.pinned_peers.is_some()
            && (self.listen.is_some()
                || self.inbound_limit.is_some()
                || self.advertise.is_some()
                || self.router.is_some())
        {
            return Err("--pinned-peers requires outbound-only P2P".into());
        }
        if self.peer_scoring && self.pinned_peers.is_some() {
            return Err("--peer-scoring requires P2P discovery".into());
        }
        if self.no_port_mapping && self.router.is_some() {
            return Err("--no-port-mapping conflicts with --p2p-router".into());
        }
        if self.advertise.is_some() && self.router.is_some() {
            return Err("Select either public P2P advertisement or router mapping".into());
        }
        if self.no_listen && self.listen.is_some() {
            return Err("--no-p2p-listen conflicts with --p2p-listen".into());
        }
        let listener = self.listener(inbound_enabled);
        if listener.is_none() && self.inbound_limit.is_some_and(|limit| limit != 0) {
            return Err("A positive P2P inbound limit requires an active listener".into());
        }
        if listener.is_none() && (self.advertise.is_some() || self.router.is_some()) {
            return Err(
                "Public P2P advertisement and router mapping require an active listener".into(),
            );
        }
        if self.router.is_some() && listener.is_some_and(|(listen, _)| !listen.is_ipv4()) {
            return Err("Router mapping requires an IPv4 P2P listener".into());
        }
        Ok(())
    }

    fn listener(&self, inbound_enabled: bool) -> Option<(SocketAddr, usize)> {
        let limit = self.inbound_limit.unwrap_or(DEFAULT_INBOUND);
        if self.no_listen || self.pinned_peers.is_some() || limit == 0 {
            return None;
        }
        // Earlier packages documented --no-port-mapping alone as outbound-only.
        self.listen
            .or_else(|| (inbound_enabled && !self.no_port_mapping).then_some(DEFAULT_LISTENER))
            .map(|address| (address, limit))
    }

    fn configure_network(&self, value: &mut Value, inbound_enabled: bool) {
        let listener = self.listener(inbound_enabled);
        if let Some((listen, limit)) = listener {
            value["listen"] = json!(listen);
            value["mesh_limits"] = json!({"inbound": limit, "inbound_ceiling": limit});
        }
        if self.no_port_mapping || listener.is_none() {
            value["mesh_port_mapping"] = json!(false);
        }
        if self.peer_scoring {
            value["mesh_peer_scoring"] = json!(true);
        }
    }

    pub(super) fn configuration(
        &self,
        node: &Path,
        sealed: &profile::Sealed,
        inbound_enabled: bool,
    ) -> Result<PathBuf, String> {
        self.validate(inbound_enabled)?;
        let mut value = mesh_configuration(sealed);
        if let Some(anchor) = self.directory_anchor {
            let socket = siworld_recipient_directory::wallet_lookup::prepare_runtime_socket(
                node,
                geteuid().as_raw(),
            )
            .map_err(|error| format!("Directory lookup socket setup failed: {error}"))?;
            let socket = socket
                .to_str()
                .ok_or("Directory lookup socket path must be UTF-8")?;
            value["directory_anchor"] = json!(siworld_native_wallet_core::hex(&anchor));
            value["directory_lookup_socket"] = json!(socket);
        }
        if let Some(file) = &self.pinned_peers {
            let selected: PinnedPeersFile = read_json(file, MAX_NETWORK_INPUT, true)?;
            if selected.version != 1
                || selected.network_id != profile::network_id()?
                || selected.genesis_id != sealed.id
            {
                return Err(
                    "Pinned peers file must be version 1 and match the sealed network and genesis"
                        .into(),
                );
            }
            if !(1..=resident::MAX_PINNED_MESH_PEERS).contains(&selected.peers.len()) {
                return Err("Pinned peers file must specify one through four peers".into());
            }
            value["mesh_pinned_only"] = json!(true);
            value["peers"] = Value::Array(
                selected
                    .peers
                    .into_iter()
                    .map(|peer| {
                        json!({
                            "endpoint": peer.endpoint,
                            "fingerprint": peer.fingerprint,
                            "descriptor": peer.descriptor,
                            "dial": true,
                            "mesh_seed": true,
                        })
                    })
                    .collect(),
            );
        }
        self.configure_network(&mut value, inbound_enabled);
        if let Some(advertise) = self.advertise {
            value["mesh_advertise"] = json!(advertise);
        }
        if let Some(router) = self.router {
            value["mesh_port_mapping_gateway"] = json!(router);
        }
        let path = node.join(P2P_RUN_CONFIG);
        service::atomic_json(&path, &value)?;
        if let Err(error) = resident::validate_linux_miner(node, &path, &sealed.id) {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        Ok(path)
    }

    pub(super) fn bootstrap_configuration(&self, node: &Path, run: &Path) -> PathBuf {
        if self.pinned_peers.is_some() {
            run.to_owned()
        } else {
            node.join(RESIDENT_CONFIG)
        }
    }

    pub(super) fn show_start(&self, inbound_enabled: bool) {
        if self.pinned_peers.is_some() {
            eprintln!("P2P fixed peers only. Public discovery is disabled.");
        }
        if let Some((listen, limit)) = self.listener(inbound_enabled) {
            let verification =
                if self.advertise.is_some() || (!self.no_port_mapping && listen.is_ipv4()) {
                    "awaiting authenticated callback"
                } else {
                    "advertisement disabled"
                };
            eprintln!(
                "P2P TCP port {} with up to {limit} inbound peers ({verification}).",
                listen.port()
            );
        }
    }
}

pub(super) fn active_directory_socket(
    node: &Path,
    digest: &str,
) -> Result<Option<PathBuf>, String> {
    use sha2::{Digest, Sha256};

    let path = node.join(P2P_RUN_CONFIG);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Cannot inspect the resident run configuration".into()),
        Ok(_) => {}
    }
    let bytes = read_bytes(&path, MAX_NETWORK_INPUT, true)?;
    if siworld_native_wallet_core::hex(&Sha256::digest(&bytes)) != digest {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "Cannot read the resident run configuration")?;
    Ok(value["directory_lookup_socket"].as_str().map(PathBuf::from))
}

#[derive(Default)]
pub(super) struct RunOverrides<'a> {
    address: Option<&'a str>,
    contact: Option<&'a str>,
    threads: Option<Option<usize>>,
}

impl<'a> RunOverrides<'a> {
    pub(super) fn take(&mut self, args: &mut &'a [&'a str]) -> Result<(), String> {
        let [flag, value, rest @ ..] = *args else {
            return Err("Start option requires a value".into());
        };
        if value.starts_with("--") {
            return Err(format!("Start option {flag} requires a value"));
        }
        match *flag {
            "--address" if self.address.is_none() => self.address = Some(value),
            "--contact" if self.contact.is_none() => self.contact = Some(value),
            "--threads" if self.threads.is_none() => self.threads = Some(parse_threads(value)?),
            _ => return Err("Invalid or repeated start option. Use --help.".into()),
        }
        *args = rest;
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.address.is_none() && self.contact.is_none() && self.threads.is_none()
    }

    pub(super) fn apply(&self, settings: &mut Settings) -> Result<(), String> {
        if let Some(address) = self.address {
            if self.contact.is_some() || address != settings.address {
                settings.resolved_full = read_contact(self.contact, settings.genesis_id()?)?;
            }
            settings.address = address.into();
        } else if self.contact.is_some() {
            return Err("--contact requires --address on start".into());
        }
        if let Some(threads) = self.threads {
            settings.threads = threads;
        }
        Ok(())
    }
}

pub(super) fn verify_file(file: &File, private: bool) -> Result<(), String> {
    let metadata = file.metadata().map_err(|_| "Cannot inspect input file")?;
    if !metadata.is_file()
        || private
            && (metadata.uid() != geteuid().as_raw()
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0)
    {
        return Err(
            "Input must be a regular file with the required ownership and permissions".into(),
        );
    }
    Ok(())
}

fn read_bytes(path: &Path, max: usize, private: bool) -> Result<Vec<u8>, String> {
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "Cannot open input file")?,
    );
    verify_file(&file, private)?;
    let mut bytes = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read input file")?;
    if bytes.is_empty() || bytes.len() > max {
        return Err("Input file exceeds its size limit or is empty".into());
    }
    Ok(bytes)
}

pub(super) fn read_json<T: DeserializeOwned>(
    path: &Path,
    max: usize,
    private: bool,
) -> Result<T, String> {
    serde_json::from_slice(&read_bytes(path, max, private)?)
        .map_err(|_| "Invalid JSON configuration".into())
}

pub(super) fn read(path: &Path) -> Result<Settings, String> {
    let settings: Settings = read_json(&path.join(CONFIG), MAX_CONFIG, true)?;
    check_threads(settings.threads)?;
    check_fast_memory_bytes(settings.fast_memory_bytes)?;
    settings.configured_reward_mode()?;
    Ok(settings)
}

fn parse_reward_mode(text: &str) -> Result<RewardMode, String> {
    RewardMode::from_name(text).map_err(|_| "Reward mode must be voyager or holder".into())
}

pub(super) fn reward_label(mode: RewardMode) -> &'static str {
    match mode {
        RewardMode::Voyager => "Voyager",
        RewardMode::Holder => "Holder",
    }
}

fn prompt_line(
    input: &mut impl BufRead,
    out: &mut impl Write,
    prompt: &str,
) -> Result<String, String> {
    out.write_all(prompt.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| "Cannot write setup prompt")?;
    let mut line = String::new();
    if input
        .read_line(&mut line)
        .map_err(|_| "Cannot read setup input")?
        == 0
    {
        return Err("Setup canceled".into());
    }
    Ok(line.trim().to_owned())
}

fn confirm_holder(input: &mut impl BufRead, out: &mut impl Write) -> Result<(), String> {
    let answer = prompt_line(input, out, &format!("{HOLDER_LOCK} Use Holder? [y/N] "))?;
    if accepted(&answer) {
        Ok(())
    } else {
        Err("Holder selection canceled".into())
    }
}

fn prompt_reward_mode(
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<RewardMode, String> {
    writeln!(out, "{REWARD_HELP}").map_err(|_| "Cannot write setup prompt")?;
    loop {
        let answer = prompt_line(input, out, "Reward mode [voyager/holder] (required): ")?;
        match answer.to_ascii_lowercase().as_str() {
            "voyager" => return Ok(RewardMode::Voyager),
            "holder" => {
                confirm_holder(input, out)?;
                return Ok(RewardMode::Holder);
            }
            _ => writeln!(out, "Enter Voyager or Holder.")
                .map_err(|_| "Cannot write setup prompt")?,
        }
    }
}

fn accepted(answer: &str) -> bool {
    matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")
}

fn address_summary(address: &str) -> String {
    // The codec only accepts ASCII, so these byte boundaries are character boundaries.
    format!("{}…{}", &address[..12], &address[address.len() - 8..])
}

fn prompt_setup(
    mut settings: Settings,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<Settings, String> {
    let mode = match settings.configured_reward_mode()? {
        Some(mode) => {
            writeln!(out, "Reward mode: {}", reward_label(mode))
                .map_err(|_| "Cannot write setup prompt")?;
            mode
        }
        None => prompt_reward_mode(input, out)?,
    };
    let genesis = settings.genesis_id()?;
    loop {
        let prompt = if settings.has_address() {
            "Receiving address (sivf1 or si1p, Enter keeps the configured address): "
        } else {
            "Receiving address (sivf1 or si1p): "
        };
        let address = prompt_line(input, out, prompt)?;
        if !address.is_empty() {
            settings.address = address;
            settings.resolved_full = None;
        }
        if receiving::is_short(&settings.address) && settings.resolved_full.is_none() {
            if let Err(error) = receiving::parse_short(&settings.address) {
                writeln!(out, "{error}").map_err(|_| "Cannot write address error")?;
                settings.address.clear();
                continue;
            }
            writeln!(out, "{}", receiving::SHORT_CONTACT)
                .map_err(|_| "Cannot write setup prompt")?;
            let file = prompt_line(
                input,
                out,
                "Contact file path (Enter to paste a full address): ",
            )?;
            if file.is_empty() {
                settings.address.clear();
                continue;
            }
            match read_contact(Some(&file), genesis) {
                Ok(full) => settings.resolved_full = full,
                Err(error) => {
                    writeln!(out, "{error}").map_err(|_| "Cannot write address error")?;
                    settings.address.clear();
                    continue;
                }
            }
        }
        let summary = match settings.address_summary() {
            Ok(summary) => summary,
            Err(error) => {
                writeln!(out, "{error}").map_err(|_| "Cannot write address error")?;
                settings.address.clear();
                settings.resolved_full = None;
                continue;
            }
        };
        writeln!(
            out,
            "
Check your mining setup
  Network: {}
  Receiving address: {summary}
  Reward mode: {}
  {INBOUND_HELP}",
            profile::NETWORK_NAME,
            reward_label(mode)
        )
        .map_err(|_| "Cannot write setup summary")?;
        let answer = prompt_line(input, out, "Save and start mining? [y/N] ")?;
        if !accepted(&answer) {
            return Err("Setup canceled".into());
        }
        settings.reward_mode = Some(mode.name().into());
        return Ok(settings);
    }
}

pub(super) fn prepare_start(
    path: &Path,
    sealed: &profile::Sealed,
    overrides: &RunOverrides,
    interactive: bool,
) -> Result<(bool, Option<supervisor::Supervisor>), String> {
    if super::configured_root(path)? {
        let settings = read(path)?;
        settings.validate_chain(path, sealed)?;
        if interactive && (settings.configured_reward_mode()?.is_none() || !settings.has_address())
        {
            let _lease = service::Lease::acquire(path)?;
            let mut settings = read(path)?;
            overrides.apply(&mut settings)?;
            let settings =
                prompt_setup(settings, &mut io::stdin().lock(), &mut io::stderr().lock())?;
            save(path, &settings, sealed)?;
            return Ok((true, None));
        }
        let mut settings = settings;
        overrides.apply(&mut settings)?;
        settings.validate_options()?;
        settings.mining_settings()?;
        return Ok((false, None));
    }
    let mut settings = Settings::new(sealed);
    overrides.apply(&mut settings)?;
    if interactive {
        settings = prompt_setup(settings, &mut io::stdin().lock(), &mut io::stderr().lock())?;
    }
    settings.mining_settings()?;
    Ok((true, Some(initialize(path, &settings, sealed, None)?)))
}

fn select_configured_reward(text: &str, confirmed: bool) -> Result<String, String> {
    let mode = parse_reward_mode(text)?;
    if mode == RewardMode::Holder && !confirmed {
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Err(format!(
                "{HOLDER_LOCK} Pass --confirm-holder to acknowledge this."
            ));
        }
        confirm_holder(&mut io::stdin().lock(), &mut io::stderr().lock())?;
    } else if mode != RewardMode::Holder && confirmed {
        return Err("--confirm-holder requires Holder mode".into());
    }
    Ok(mode.name().into())
}

fn save(path: &Path, settings: &Settings, sealed: &profile::Sealed) -> Result<(), String> {
    settings.validate(path, sealed)?;
    service::atomic_json(
        &path.join(CONFIG),
        &serde_json::to_value(settings).map_err(|_| "Miner configuration serialization failed")?,
    )
}

fn private_directory(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| "Cannot create private miner directory".into())
}

pub(super) fn check_root(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "Miner is unconfigured. Run siworld-miner start or configure a public receiving address.")?;
    if !metadata.is_dir() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err("Miner data directory must be owned by the current user and private".into());
    }
    Ok(())
}

pub(super) fn open_log(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32 | OFlags::NONBLOCK.bits() as i32)
        .open(path.join("miner.log"))
        .map_err(|_| "Cannot open private miner.log")?;
    verify_file(&file, true)?;
    Ok(file)
}

fn private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "Cannot create miner input file")?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "Cannot save miner input file".into())
}

fn read_contact(file: Option<&str>, genesis: [u8; 32]) -> Result<Option<String>, String> {
    file.map(|file| {
        let bytes = read_bytes(Path::new(file), 4096, false)
            .map_err(|error| format!("Cannot read wallet contact file: {error}"))?;
        receiving::contact_full(&bytes, profile::network()?, genesis)
    })
    .transpose()
}

fn check_threads(threads: Option<usize>) -> Result<(), String> {
    if threads.is_some_and(|threads| !(1..=MAX_SEARCH_THREADS).contains(&threads)) {
        return Err("Search threads must be an integer from 1 through 256".into());
    }
    Ok(())
}

fn parse_threads(text: &str) -> Result<Option<usize>, String> {
    if text == "auto" {
        return Ok(None);
    }
    let threads = Some(
        text.parse()
            .map_err(|_| "Specify auto or an integer from 1 through 256")?,
    );
    check_threads(threads)?;
    Ok(threads)
}

fn mesh_configuration(sealed: &profile::Sealed) -> Value {
    json!({
        "version": 2, "engineering": true, "role": "miner", "mining": true,
        "listen": null, "checkpoint_key": null, "peers": sealed.peers,
        "mesh_limits": {"inbound": 0},
        "proof_retention": {"enabled": true, "miner_blocks": DEFAULT_MINER_BLOCKS},
    })
}

/// The marker keeps miner.json readable by earlier releases after rollback.
pub(super) fn genesis_only(path: &Path) -> Result<bool, String> {
    let marker = path.join(GENESIS_ONLY);
    match fs::symlink_metadata(&marker) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(_) if read_bytes(&marker, 16, true)? == b"genesis\n" => Ok(true),
        _ => Err(
            "Cannot read the explicit genesis startup preference. Existing data was preserved."
                .into(),
        ),
    }
}

fn initialize(
    path: &Path,
    settings: &Settings,
    sealed: &profile::Sealed,
    chain_source: Option<&str>,
) -> Result<supervisor::Supervisor, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err("Miner data directory already exists".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("Cannot inspect miner data directory".into()),
    }
    settings.validate_options()?;
    if settings.has_address() {
        settings.recipient()?;
    } else if settings.resolved_full.is_some() {
        return Err(receiving::ADDRESS_REQUIRED.into());
    }
    let parent = path.parent().ok_or("Miner parent directory unavailable")?;
    fs::create_dir_all(parent).map_err(|_| "Cannot create miner parent directory")?;
    // An interrupted setup leaves its directory, also where every start has the
    // same process ID.
    let staging = (0..1000)
        .map(|count| {
            parent.join(format!(
                ".siworld-miner-init-{}-{count}",
                std::process::id()
            ))
        })
        .find(|staging| staging.symlink_metadata().is_err())
        .ok_or("Remove the unfinished .siworld-miner-init directories")?;
    private_directory(&staging)?;
    let result = (|| {
        // The lock moves with the directory, so no other start comes between.
        let lock = supervisor::Supervisor::acquire(&staging)?;
        let node = staging.join(NODE_DIR);
        private_directory(&node)?;
        private_file(&node.join("genesis.bin"), &sealed.genesis)?;
        resident::initialize_identity(&node, &settings.genesis)?;
        let descriptor_file = staging.join("pin-input.json");
        for peer in &sealed.peers {
            let fingerprint = peer["fingerprint"]
                .as_str()
                .ok_or("Peer fingerprint missing")?;
            service::atomic_json(
                &descriptor_file,
                &json!({
                    "version": siworld_native_node::identity::VERSION,
                    "fingerprint": fingerprint,
                    "descriptor": peer["descriptor"],
                }),
            )?;
            resident::pin_peer(&node, &descriptor_file, fingerprint, &settings.genesis)?;
        }
        fs::remove_file(&descriptor_file).map_err(|_| "Cannot remove temporary peer pin input")?;
        let configuration = node.join(RESIDENT_CONFIG);
        let bytes = serde_json::to_vec(&mesh_configuration(sealed))
            .map_err(|_| "Invalid resident configuration")?;
        if bytes.len() > MAX_NETWORK_INPUT {
            return Err("Resident configuration exceeds its size limit".into());
        }
        private_file(&configuration, &bytes)?;
        resident::validate_linux_miner(&node, &configuration, &settings.genesis)?;
        service::atomic_json(
            &staging.join(CONFIG),
            &serde_json::to_value(settings)
                .map_err(|_| "Miner configuration serialization failed")?,
        )?;
        if chain_source == Some("genesis") {
            private_file(&staging.join(GENESIS_ONLY), b"genesis\n")?;
        }
        let from_checkpoint = chain_source.map_or(sealed.signed_checkpoint_default, |source| {
            source == "checkpoint"
        });
        if !from_checkpoint {
            resident::initialize_store(&node, &settings.genesis)?;
        }
        renameat_with(CWD, &staging, CWD, path, RenameFlags::NOREPLACE)
            .map_err(|_| "Cannot install miner configuration. The destination must be new.")?;
        Ok(lock)
    })();
    if result.is_err() {
        fs::remove_dir_all(&staging)
            .map_err(|_| "Cannot clear failed initialization staging directory")?;
    }
    result
}

fn check_fast_memory_bytes(bytes: Option<u64>) -> Result<(), String> {
    if bytes == Some(0) {
        return Err("Fast-mode memory threshold must be positive bytes".into());
    }
    Ok(())
}

fn parse_fast_memory_bytes(text: &str) -> Result<Option<u64>, String> {
    let bytes = (!matches!(text, "default" | "unset")).then(|| text.parse().unwrap_or(0));
    check_fast_memory_bytes(bytes)?;
    Ok(bytes)
}

fn parse_randomx_mode(text: &str) -> Result<MinerRandomxMode, String> {
    match text {
        "auto" => Ok(MinerRandomxMode::Auto),
        "fast" => Ok(MinerRandomxMode::Fast),
        "light" => Ok(MinerRandomxMode::Light),
        _ => Err("RandomX mode must be auto, fast, or light".into()),
    }
}

pub(super) fn run(path: &Path, args: &[&str]) -> Result<(), String> {
    if let ["--help" | "-h"] = args {
        super::print_help();
        return Ok(());
    }
    if args == ["verify-network"] {
        let sealed = profile::sealed()?;
        println!(
            "Network: {}\nGenesis: {}\nVerified bootstrap records: {}",
            profile::network_id()?,
            sealed.id,
            sealed.peers.len()
        );
        return Ok(());
    }
    if let ["init", tail @ ..] = args {
        let (address, mut options) = match tail {
            [address, rest @ ..] if !address.starts_with("--") => (*address, rest),
            _ => ("", tail),
        };
        let mut reward = None;
        let mut contact = None;
        let mut threads = None;
        let mut chain_source = None;
        let mut fast_memory_bytes = None;
        let mut randomx_mode = None;
        let mut confirmed = false;
        while !options.is_empty() {
            if let ["--confirm-holder", rest @ ..] = options {
                if confirmed {
                    return Err("Repeated --confirm-holder".into());
                }
                confirmed = true;
                options = rest;
                continue;
            }
            let [flag, value, rest @ ..] = options else {
                return Err("Configuration option requires a value".into());
            };
            match [*flag, *value] {
                ["--reward-mode", mode] if reward.is_none() => reward = Some(mode),
                ["--contact", file] if contact.is_none() => contact = Some(file),
                ["--threads", text] if threads.is_none() => threads = Some(parse_threads(text)?),
                ["--fast-memory-bytes", text] if fast_memory_bytes.is_none() => {
                    fast_memory_bytes = Some(parse_fast_memory_bytes(text)?);
                }
                ["--randomx-mode", text] if randomx_mode.is_none() => {
                    randomx_mode = Some(parse_randomx_mode(text)?);
                }
                ["--chain-source", source @ ("genesis" | "checkpoint")]
                    if chain_source.is_none() =>
                {
                    chain_source = Some(source);
                }
                _ => return Err("Invalid initialization option. Use --help.".into()),
            }
            options = rest;
        }
        if confirmed && reward.is_none() {
            return Err("--confirm-holder requires Holder mode".into());
        }
        let sealed = profile::sealed()?;
        let settings = Settings {
            genesis: sealed.id.clone(),
            reward_mode: reward
                .map(|mode| select_configured_reward(mode, confirmed))
                .transpose()?,
            address: address.into(),
            resolved_full: read_contact(contact, hex_array(&sealed.id)?)?,
            threads: threads.flatten(),
            _legacy_padding_workers: None,
            fast_memory_bytes: fast_memory_bytes.flatten(),
            randomx_mode: randomx_mode.unwrap_or_default(),
        };
        drop(initialize(path, &settings, sealed, chain_source)?);
        println!("Miner configuration saved.");
        println!("{INBOUND_HELP}");
        return Ok(());
    }
    let sealed = profile::sealed()?;
    if let ["address", text, rest @ ..] = args
        && matches!(rest, [] | ["--contact", _])
        && !super::configured_root(path)?
    {
        let mut settings = Settings::new(sealed);
        settings.address = (*text).into();
        settings.resolved_full = read_contact(rest.get(1).copied(), settings.genesis_id()?)?;
        drop(initialize(path, &settings, sealed, None)?);
        println!("Miner configuration saved.");
        return Ok(());
    }
    check_root(path)?;
    if args == ["identity"] {
        let settings = read(path)?;
        settings.validate_chain(path, sealed)?;
        println!(
            "{}",
            resident::public_identity(&path.join(NODE_DIR), &settings.genesis)?
        );
        return Ok(());
    }
    if args.is_empty() {
        let settings = read(path)?;
        settings.validate_chain(path, sealed)?;
        println!(
            "Genesis: {}\nReward mode: {}\nSearch threads: {}\nRandomX preference: {}\nFast-mode memory threshold (bytes): {}\nReceiving address: {}\nInbound P2P preference: {}",
            settings.genesis,
            settings
                .configured_reward_mode()?
                .map_or("unconfigured", reward_label),
            settings
                .threads
                .map(|threads| threads.to_string())
                .unwrap_or_else(|| "auto".into()),
            settings.randomx_mode.name(),
            settings.fast_memory_bytes(),
            if settings.has_address() {
                settings.address_summary()?
            } else {
                "unconfigured".into()
            },
            if inbound_enabled(path)? { "on" } else { "off" },
        );
        return Ok(());
    }
    let _lease = service::Lease::acquire(path)?;
    let mut settings = read(path)?;
    match args {
        ["inbound", setting] => {
            let inbound = match *setting {
                "on" => true,
                "off" => false,
                _ => return Err("Use siworld-miner config inbound on or off".into()),
            };
            settings.validate_chain(path, sealed)?;
            save_inbound(path, inbound)?;
            println!("Inbound P2P preference saved for the next start.");
            return Ok(());
        }
        ["bootstrap", policy] | ["bootstrap", policy, "--resume"] => {
            settings.validate_chain(path, sealed)?;
            let node = path.join(NODE_DIR);
            let result = resident::bootstrap_signed(
                &node,
                &node.join(RESIDENT_CONFIG),
                Path::new(policy),
                &settings.genesis,
                args.len() == 3,
            )?;
            println!("{result}");
            return Ok(());
        }
        ["threads", text] => settings.threads = parse_threads(text)?,
        ["fast-memory-bytes", text] => settings.fast_memory_bytes = parse_fast_memory_bytes(text)?,
        ["randomx-mode", text] => settings.randomx_mode = parse_randomx_mode(text)?,
        ["reward-mode" | "mode", text] | ["reward-mode" | "mode", text, "--confirm-holder"] => {
            settings.reward_mode = Some(select_configured_reward(text, args.len() == 3)?);
        }
        ["address", text] | ["address", text, "--contact", _] => {
            settings.address = (*text).into();
            settings.resolved_full = read_contact(args.get(3).copied(), settings.genesis_id()?)?;
        }
        _ => return Err("Invalid configuration command. Use --help.".into()),
    }
    save(path, &settings, sealed)?;
    println!("Miner configuration saved.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_genesis_preference_is_read_without_changing_legacy_config() {
        let path =
            std::env::temp_dir().join(format!("siworld-genesis-pref-{}", std::process::id()));
        private_directory(&path).unwrap();
        assert!(!genesis_only(&path).unwrap());
        let marker = path.join(GENESIS_ONLY);
        private_file(&marker, b"genesis\n").unwrap();
        assert!(genesis_only(&path).unwrap());
        fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink("miner.json", &marker).unwrap();
        assert!(genesis_only(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn generated_config_requires_outbound_mesh_and_explicit_proof_retention() {
        let peer = json!({"dial": true, "mesh_seed": true, "endpoint": "127.0.0.1:40113",
            "fingerprint": "fixture", "descriptor": "fixture"});
        let sealed = profile::Sealed {
            id: "fixture".into(),
            genesis: vec![],
            peers: vec![peer.clone()],
            signed_checkpoint_default: false,
        };
        let configuration = mesh_configuration(&sealed);
        assert_eq!(configuration["role"], "miner");
        assert_eq!(configuration["mesh_limits"]["inbound"], 0);
        assert!(configuration["listen"].is_null());
        assert_eq!(configuration["peers"], json!([peer]));
        assert_eq!(
            configuration["proof_retention"],
            json!({"enabled": true, "miner_blocks": 96})
        );
    }

    #[test]
    fn p2p_default_applies_to_missing_preferences_and_persists_explicit_opt_out() {
        let path = std::env::temp_dir().join(format!("siworld-p2p-pref-{}", std::process::id()));
        private_directory(&path).unwrap();
        let old_settings = br#"{"genesis":"fixture","address":"legacy"}"#;
        private_file(&path.join(CONFIG), old_settings).unwrap();

        let project = |options: &P2pOptions, enabled| {
            let mut run = json!({"listen": null, "mesh_limits": {"inbound": 0}});
            options.validate(enabled).unwrap();
            options.configure_network(&mut run, enabled);
            run
        };
        assert!(inbound_enabled(&path).unwrap());
        let defaults = project(&P2pOptions::default(), inbound_enabled(&path).unwrap());
        assert_eq!(defaults["listen"], "0.0.0.0:40201");
        assert_eq!(
            defaults["mesh_limits"],
            json!({"inbound": 32, "inbound_ceiling": 32})
        );
        assert!(defaults.get("mesh_port_mapping").is_none());

        save_inbound(&path, false).unwrap();
        let enabled = inbound_enabled(&path).unwrap();
        assert!(!enabled);
        let disabled = project(&P2pOptions::default(), enabled);
        assert!(disabled["listen"].is_null());
        assert_eq!(disabled["mesh_limits"]["inbound"], 0);
        assert_eq!(disabled["mesh_port_mapping"], false);
        assert_eq!(fs::read(path.join(CONFIG)).unwrap(), old_settings);
        save_inbound(&path, true).unwrap();
        assert!(inbound_enabled(&path).unwrap());

        fs::remove_file(path.join(P2P_PREFERENCES)).unwrap();
        std::os::unix::fs::symlink(CONFIG, path.join(P2P_PREFERENCES)).unwrap();
        assert!(inbound_enabled(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn p2p_listening_and_router_opt_outs_apply_independently() {
        let mut options = P2pOptions::default();
        options.take(&mut &["--no-port-mapping"][..]).unwrap();
        let mut run = json!({"listen": null, "mesh_limits": {"inbound": 0}});
        options.configure_network(&mut run, true);
        assert!(run["listen"].is_null());
        assert_eq!(run["mesh_port_mapping"], false);
        options
            .take(&mut &["--p2p-listen", "0.0.0.0:40201"][..])
            .unwrap();
        options.configure_network(&mut run, true);
        assert_eq!(run["listen"], "0.0.0.0:40201");
        assert_eq!(run["mesh_port_mapping"], false);

        let mut options = P2pOptions::default();
        options.take(&mut &["--no-p2p-listen"][..]).unwrap();
        assert!(options.take(&mut &["--no-p2p-listen"][..]).is_err());
        assert_eq!(options.listener(true), None);
        options
            .take(&mut &["--p2p-listen", "0.0.0.0:40202"][..])
            .unwrap();
        assert!(options.validate(true).is_err());

        let mut options = P2pOptions::default();
        options
            .take(&mut &["--p2p-listen", "0.0.0.0:40202"][..])
            .unwrap();
        options.validate(false).unwrap();
        assert_eq!(
            options.listener(false),
            Some(("0.0.0.0:40202".parse().unwrap(), 32))
        );

        let mut options = P2pOptions::default();
        options
            .take(&mut &["--p2p-inbound-limit", "0"][..])
            .unwrap();
        options.validate(true).unwrap();
        assert_eq!(options.listener(true), None);

        let mut options = P2pOptions::default();
        options
            .take(&mut &["--pinned-peers", "peers.json"][..])
            .unwrap();
        options.validate(true).unwrap();
        assert_eq!(options.listener(true), None);
    }

    #[test]
    fn p2p_advertisement_requires_an_active_listener() {
        let mut options = P2pOptions::default();
        options.validate(true).unwrap();
        options
            .take(&mut &["--p2p-advertise", "1.1.1.1:40201"][..])
            .unwrap();
        assert!(options.validate(false).is_err());
        options
            .take(&mut &["--p2p-listen", "0.0.0.0:40201"][..])
            .unwrap();
        options.validate(true).unwrap();
        options
            .take(&mut &["--p2p-router", "192.168.1.1"][..])
            .unwrap();
        assert!(options.validate(true).is_err());

        let mut options = P2pOptions::default();
        assert!(
            options
                .take(&mut &["--p2p-listen", "127.0.0.1:40201"][..])
                .is_err()
        );
        assert!(options.take(&mut &["--p2p-router", "1.1.1.1"][..]).is_err());
        options
            .take(&mut &["--p2p-router", "192.168.1.1"][..])
            .unwrap();
        options
            .take(&mut &["--p2p-listen", "[::]:40201"][..])
            .unwrap();
        assert!(options.validate(true).is_err());
    }

    #[test]
    fn listener_limits_apply_to_the_generated_run_configuration() {
        let sealed = profile::Sealed {
            id: "fixture".into(),
            genesis: vec![],
            peers: vec![],
            signed_checkpoint_default: false,
        };
        for (argument, expected) in [
            (None, 32),
            (Some("0"), 0),
            (Some("1"), 1),
            (Some("48"), 48),
            (Some("64"), 64),
            (Some("125"), 125),
            (Some("256"), 256),
        ] {
            let mut options = P2pOptions::default();
            options
                .take(&mut &["--p2p-listen", "0.0.0.0:40201"][..])
                .unwrap();
            if let Some(argument) = argument {
                options
                    .take(&mut &["--p2p-inbound-limit", argument][..])
                    .unwrap();
            }
            options.validate(true).unwrap();
            let mut value = mesh_configuration(&sealed);
            options.configure_network(&mut value, true);
            assert_eq!(value["mesh_limits"]["inbound"], expected);
            assert_eq!(value["listen"].is_null(), expected == 0);
            if expected > 0 {
                assert_eq!(value["mesh_limits"]["inbound_ceiling"], expected);
                assert!(value.get("mesh_port_mapping").is_none());
            } else {
                assert_eq!(value["mesh_port_mapping"], false);
            }
        }
        for argument in ["-1", "257", "3.5"] {
            let mut options = P2pOptions::default();
            assert!(
                options
                    .take(&mut &["--p2p-inbound-limit", argument][..])
                    .is_err()
            );
        }
        let mut options = P2pOptions::default();
        options
            .take(&mut &["--p2p-inbound-limit", "32"][..])
            .unwrap();
        options.validate(true).unwrap();
        assert!(options.validate(false).is_err());
    }

    #[test]
    fn pinned_peers_reject_listening_advertisement_and_router_options() {
        for option in [
            ["--p2p-listen", "0.0.0.0:40201"],
            ["--p2p-advertise", "8.8.8.8:40201"],
            ["--p2p-router", "192.168.1.1"],
        ] {
            let mut options = P2pOptions::default();
            options
                .take(&mut &["--pinned-peers", "peers.json"][..])
                .unwrap();
            options.validate(true).unwrap();
            options.take(&mut &option[..]).unwrap();
            assert!(options.validate(true).is_err());
        }
    }

    #[test]
    fn no_port_mapping_consumes_no_value_and_conflicts_only_with_explicit_router() {
        let mut options = P2pOptions::default();
        let mut args = &["--no-port-mapping", "--pinned-peers", "peers.json"][..];
        options.take(&mut args).unwrap();
        assert_eq!(args, &["--pinned-peers", "peers.json"]);
        options.take(&mut args).unwrap();
        assert!(args.is_empty());
        assert!(options.validate(true).is_ok());
        assert!(options.take(&mut &["--no-port-mapping"][..]).is_err());

        let mut options = P2pOptions::default();
        options
            .take(&mut &["--p2p-listen", "0.0.0.0:40201"][..])
            .unwrap();
        options
            .take(&mut &["--p2p-router", "192.168.1.1"][..])
            .unwrap();
        options.validate(true).unwrap();
        options.take(&mut &["--no-port-mapping"][..]).unwrap();
        assert!(options.validate(true).is_err());
    }

    #[test]
    fn peer_scoring_is_opt_in_and_excluded_from_pinned_mode() {
        let mut options = P2pOptions::default();
        let mut value = json!({});
        options.configure_network(&mut value, true);
        assert!(value.get("mesh_peer_scoring").is_none());

        options.take(&mut &["--peer-scoring"][..]).unwrap();
        assert!(options.validate(true).is_ok());
        options.configure_network(&mut value, true);
        assert_eq!(value["mesh_peer_scoring"], true);
        assert!(options.take(&mut &["--peer-scoring"][..]).is_err());

        options
            .take(&mut &["--pinned-peers", "peers.json"][..])
            .unwrap();
        assert!(options.validate(true).is_err());
    }

    #[test]
    fn selection_respects_thread_and_memory_bounds() {
        assert_eq!(parse_threads("25").unwrap(), Some(25));
        assert!(parse_threads("0").is_err() && parse_threads("257").is_err());
        assert_eq!(parse_fast_memory_bytes("12345").unwrap(), Some(12_345));
        assert_eq!(parse_fast_memory_bytes("unset").unwrap(), None);
        for invalid in ["0", "-1", "4GB", "18446744073709551616"] {
            assert!(parse_fast_memory_bytes(invalid).is_err());
        }
    }

    #[test]
    fn automatic_randomx_mode_uses_the_effective_memory_boundary() {
        let threshold = Some(DEFAULT_FAST_MEMORY_BYTES);
        for (available, reason) in [
            (
                Some(DEFAULT_FAST_MEMORY_BYTES - 1),
                "below_fast_mode_threshold",
            ),
            (None, "available_memory_unavailable"),
        ] {
            let (mode, actual) = MinerRandomxMode::Auto.select(available, threshold);
            assert!(matches!(mode, MiningMode::Light));
            assert_eq!(actual, reason);
        }

        let (mode, reason) = MinerRandomxMode::Auto.select(threshold, threshold);
        assert!(matches!(mode, MiningMode::Fast));
        assert_eq!(reason, "fast_mode_threshold_met");

        let (mode, reason) = MinerRandomxMode::Light.select(threshold, threshold);
        assert!(matches!(mode, MiningMode::Light));
        assert_eq!(reason, "manual_light");

        let (mode, reason) = MinerRandomxMode::Fast.select(None, threshold);
        assert!(matches!(mode, MiningMode::Fast));
        assert_eq!(reason, "manual_fast");
    }

    #[test]
    fn startup_memory_admission_enforces_selected_mode_minimum() {
        let mut settings: Settings = serde_json::from_value(json!({"genesis": "fixture"})).unwrap();
        for (mode, minimum, name) in [
            (MinerRandomxMode::Auto, MIN_LIGHT_MEMORY_BYTES, "Light"),
            (MinerRandomxMode::Light, MIN_LIGHT_MEMORY_BYTES, "Light"),
            (MinerRandomxMode::Fast, DEFAULT_FAST_MEMORY_BYTES, "Fast"),
        ] {
            settings.randomx_mode = mode;
            let message = settings.check_start_memory(Some(minimum - 1)).unwrap_err();
            assert!(message.contains(&format!("RandomX {name}")));
            assert!(message.contains(&format!("{} GiB required", minimum / GIB)));
            assert!(settings.check_start_memory(Some(minimum)).is_ok());
            assert!(
                settings
                    .check_start_memory(None)
                    .unwrap_err()
                    .contains("Cannot determine effective available memory")
            );
        }
        settings.randomx_mode = MinerRandomxMode::Auto;
        settings.fast_memory_bytes = Some(8 * GIB);
        assert_eq!(settings.fast_memory_bytes(), DEFAULT_FAST_MEMORY_BYTES);
        assert!(settings.check_start_memory(Some(11 * GIB)).is_ok());
        settings.fast_memory_bytes = Some(14 * GIB);
        assert_eq!(settings.fast_memory_bytes(), 14 * GIB);
    }

    #[test]
    fn older_configuration_preserves_mining_preferences() {
        let legacy: Settings = serde_json::from_value(json!({
            "genesis": "fixture", "reward": "voyager", "address": "fixture",
            "resolved_full": null, "threads": null,
        }))
        .unwrap();
        assert_eq!(legacy.fast_memory_bytes(), DEFAULT_FAST_MEMORY_BYTES);
        assert_eq!(legacy.randomx_mode, MinerRandomxMode::Auto);
        assert_eq!(legacy.reward_mode().unwrap(), RewardMode::Voyager);
        let mut explicit = serde_json::to_value(&legacy).unwrap();
        assert_eq!(explicit["reward_mode"], "voyager");
        assert!(explicit.get("reward").is_none());
        explicit["fast_memory_bytes"] = Value::Null;
        let explicit: Settings = serde_json::from_value(explicit).unwrap();
        assert_eq!(explicit.fast_memory_bytes(), DEFAULT_FAST_MEMORY_BYTES);
        let mut explicit = serde_json::to_value(explicit).unwrap();
        explicit["randomx_mode"] = json!("light");
        explicit["fast_memory_bytes"] = json!(4_000_000_000_u64);
        let explicit: Settings = serde_json::from_value(explicit).unwrap();
        assert_eq!(explicit.fast_memory_bytes(), DEFAULT_FAST_MEMORY_BYTES);
        assert_eq!(explicit.randomx_mode, MinerRandomxMode::Light);
    }

    #[test]
    fn missing_reward_mode_is_editable_but_cannot_start_mining() {
        let mut config = json!({"genesis": "fixture", "address": "fixture"});
        let settings: Settings = serde_json::from_value(config.clone()).unwrap();
        assert_eq!(settings.configured_reward_mode().unwrap(), None);
        assert_eq!(
            settings.mining_settings().err().as_deref(),
            Some(REWARD_REQUIRED)
        );
        assert!(
            serde_json::to_value(settings)
                .unwrap()
                .get("reward_mode")
                .is_none()
        );

        config["reward_mode"] = json!("holder");
        let settings: Settings = serde_json::from_value(config.clone()).unwrap();
        assert_eq!(settings.reward_mode().unwrap(), RewardMode::Holder);
        config["reward_mode"] = json!("automatic");
        let settings: Settings = serde_json::from_value(config).unwrap();
        assert!(settings.reward_mode().is_err());
    }

    #[test]
    fn first_launch_requires_explicit_mode_and_holder_confirmation() {
        let mut output = Vec::new();
        let mut choose = |input: &[u8]| prompt_reward_mode(&mut &input[..], &mut output);
        assert!(choose(b"\n").is_err());
        assert_eq!(choose(b"\nVoyager\n").unwrap(), RewardMode::Voyager);
        assert_eq!(choose(b"bad\nHolder\nyes\n").unwrap(), RewardMode::Holder);
        assert!(choose(b"holder\n\n").is_err());
        assert!(choose(b"holder\n").is_err());
        assert!(choose(b"").is_err());
        let written = String::from_utf8(output).unwrap();
        assert!(written.contains(HOLDER_LOCK));
        assert!(written.contains("Enter Voyager or Holder"));
    }

    fn sample() -> ([u8; 32], [u8; 1232], String, String) {
        let genesis = [1; 32];
        let mut raw = [0; 1232];
        raw[0] = 2;
        let short = receiving::short(genesis, &raw);
        let full =
            siworld_native_wallet_core::address::full(profile::network().unwrap(), &raw).unwrap();
        (genesis, raw, short, full)
    }

    #[test]
    fn receiving_address_uses_the_shared_sivault_v2_vector() {
        use siworld_native_wallet_core::address;
        let (genesis, raw, short, full) = sample();
        let network = profile::network().unwrap();
        assert_eq!(
            short,
            "si1pm7fsphy3c868xclak3xd8xj9fnvrgumpt4mafwhd392hdwgcqz0qvtap8m"
        );
        assert_eq!(receiving::resolve(&full, None, network, genesis), Ok(raw));
        assert_eq!(
            receiving::resolve(&short, Some(&full), network, genesis),
            Ok(raw)
        );
        assert_eq!(
            receiving::resolve(&short, None, network, genesis).unwrap_err(),
            receiving::SHORT_CONTACT
        );
        assert!(receiving::resolve(&short, Some(&full), network, [2; 32]).is_err());
        let mut descriptor = vec![2, 0];
        descriptor.extend(genesis);
        descriptor.extend(raw);
        assert_eq!(
            receiving::contact_full(&descriptor, network, genesis),
            Ok(full.clone())
        );
        assert!(receiving::contact_full(&descriptor, network, [2; 32]).is_err());
        let mut another = raw;
        another[0] = 3;
        let substituted = address::full(network, &another).unwrap();
        assert!(receiving::resolve(&short, Some(&substituted), network, genesis).is_err());
        let wrong_network = address::full([7; 32], &raw).unwrap();
        assert!(receiving::resolve(&wrong_network, None, network, genesis).is_err());
        assert!(receiving::resolve("tsi1p", None, network, genesis).is_err());
        for mut corrupt in [short.into_bytes(), full.into_bytes()] {
            let index = corrupt.len() - 2;
            corrupt[index] = if corrupt[index] == b'a' { b'b' } else { b'a' };
            let corrupt = String::from_utf8(corrupt).unwrap();
            assert!(
                receiving::resolve(&corrupt, None, network, genesis)
                    .unwrap_err()
                    .contains("checksum")
            );
        }
    }

    #[test]
    fn receiving_wizard_requires_confirmation_and_prompts_in_order() {
        use siworld_native_wallet_core::hex;
        let (genesis, _, short, full) = sample();
        let profile = profile::Sealed {
            id: hex(&genesis),
            genesis: vec![],
            peers: Vec::new(),
            signed_checkpoint_default: false,
        };
        let mut output = Vec::new();
        let input = format!("holder\ny\n{short}\n\n{full}\nY\n");
        let settings =
            prompt_setup(Settings::new(&profile), &mut input.as_bytes(), &mut output).unwrap();
        assert_eq!(settings.reward_mode(), Ok(RewardMode::Holder));
        assert_eq!(settings.address, full);
        let written = String::from_utf8(output).unwrap();
        let ordered = [
            "Reward mode [",
            HOLDER_LOCK,
            "Receiving address (",
            receiving::SHORT_CONTACT,
            "Check your mining setup",
            profile::NETWORK_NAME,
            "Reward mode: Holder",
            "Save and start mining?",
        ];
        let mut remaining = written.as_str();
        for expected in ordered {
            remaining = remaining.split_once(expected).unwrap().1;
        }
        let input = format!("voyager\n{full}\nn\n");
        assert!(
            prompt_setup(
                Settings::new(&profile),
                &mut input.as_bytes(),
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
