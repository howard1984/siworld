use super::*;
use crate::identity::PeerPin;
use std::io::Write;

#[cfg(unix)]
#[test]
fn a_miner_restores_checkpoints_outside_the_shared_memory_budget() {
    assert_eq!(
        checkpoint_worker_bytes(None, true),
        Some(MINER_CHECKPOINT_BYTES as usize)
    );
    assert_eq!(checkpoint_worker_bytes(None, false), None);
    assert_eq!(checkpoint_worker_bytes(Some(128), true), Some(128));
    // Values reported by a miner at height 5,874 whose restoration never finished.
    let shared = p2p::Budget::new(MEMORY_BYTES);
    let _used = shared.reserve(524_926_413).unwrap();
    assert!(shared.reserve(604_995_904).is_err());
    let separate = p2p::Budget::new(checkpoint_worker_bytes(None, true).unwrap());
    assert!(separate.reserve(604_995_904).is_ok());
}

#[test]
fn native_status_publishes_r3_hashrate_windows() {
    let mut production = ProductionStatus::default();
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let rates_at = |production: &ProductionStatus, second| {
        let mut status = json!({});
        production.publish_hashrate(&mut status, at(second));
        status
    };
    assert_eq!(
        rates_at(&production, 0),
        json!({
            "pow_hashes_per_second": null, "pow_hashes_per_second_1m": null,
            "pow_hashes_per_second_10m": null
        })
    );

    production
        .record_pow(at(1), Duration::from_secs(1), 100)
        .unwrap();
    production
        .record_pow(at(59), Duration::from_secs(2), 600)
        .unwrap();
    production
        .record_pow(at(60), Duration::from_secs(1), 0)
        .unwrap();
    assert_eq!(
        rates_at(&production, 59),
        json!({
            "pow_hashes_per_second": 300, "pow_hashes_per_second_1m": null,
            "pow_hashes_per_second_10m": null
        })
    );
    assert_eq!(
        rates_at(&production, 60),
        json!({
            "pow_hashes_per_second": 300, "pow_hashes_per_second_1m": 233,
            "pow_hashes_per_second_10m": null
        })
    );
    assert_eq!(rates_at(&production, 89)["pow_hashes_per_second"], 300);
    assert!(rates_at(&production, 90)["pow_hashes_per_second"].is_null());
    assert!(rates_at(&production, 119)["pow_hashes_per_second_1m"].is_null());

    production
        .record_pow(at(600), Duration::from_secs(1), 900)
        .unwrap();
    assert_eq!(
        rates_at(&production, 600),
        json!({
            "pow_hashes_per_second": 900, "pow_hashes_per_second_1m": 900,
            "pow_hashes_per_second_10m": 400
        })
    );
    assert_eq!(production.pow_attempts, 1_600);
}

#[test]
fn diagnostic_size_fallback_preserves_original_status() {
    let original = json!({"ready":true,"native_accept_observation":{"enabled":true},"payload":"x".repeat(65_400)});
    let mut value = original.clone();
    value["peer_round_observation"] = json!({"rounds":["x".repeat(40_000)]});
    value["native_accept_observation"]["recent"] = json!(["x".repeat(10_000)]);
    bound_status_observations(&mut value, &original["native_accept_observation"]);
    assert_eq!(value, original);
    let mut detail = json!({"rounds":["x".repeat(20_000),"y".repeat(20_000)]});
    bound_observation(&mut detail, "rounds", 24 * 1024);
    assert!(status_bytes(&detail) <= 24 * 1024);
    assert_eq!(detail["omitted_by_byte_limit"], 1);
    assert!(
        peers::diagnostic_storage_bytes()
            + super::super::accept_observation::diagnostic_storage_bytes()
            <= 32 * 1024
    );
    eprintln!(
        "diagnostic_layout_bytes peers={} admission_and_transport={}",
        peers::diagnostic_storage_bytes(),
        super::super::accept_observation::diagnostic_storage_bytes()
    );
}

pub(super) fn directory() -> PathBuf {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).unwrap();
    let directory = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("eng2-resident-{}", crate::local::hex(&entropy)));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory).unwrap();
    directory
}
fn write(path: &Path, bytes: &[u8]) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap().write_all(bytes).unwrap();
}
fn genesis() -> Genesis {
    let state = super::super::snapshot::tests::bootstrap();
    Genesis::seal(
        state.chain.config.clone(),
        state.governance.clone(),
        super::super::genesis::FeeMode::LegacyMiner,
    )
    .unwrap()
}
#[test]
fn windows_runtime_requires_outbound_nonsigning_miner_and_authenticated_import() {
    assert!(check_windows_configuration(true, p2p::Role::Miner, false, false).is_ok());
    for role in [
        p2p::Role::Bootstrap,
        p2p::Role::Validator,
        p2p::Role::Wallet,
    ] {
        assert!(check_windows_configuration(true, role, false, false).is_err());
    }
    assert!(check_windows_configuration(true, p2p::Role::Miner, true, false).is_err());
    assert!(check_windows_configuration(true, p2p::Role::Miner, false, true).is_err());
    for prefix in [None, Some(0)] {
        assert!(check_windows_admission(true, prefix).is_err());
    }
    for prefix in [1, 11, 13, 71, 72, 73] {
        assert!(check_windows_admission(true, Some(prefix)).is_ok());
    }
    assert!(check_windows_admission(false, None).is_ok());
}
#[test]
fn explicit_identity_initialization_binds_genesis_and_never_overwrites() {
    let directory = directory();
    let genesis = genesis();
    let expected = crate::local::hex(&genesis.id());
    write(&directory.join("genesis.bin"), &genesis.encode().unwrap());
    assert!(initialize_identity(&directory, &"0".repeat(64)).is_err());
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    let receipt = initialize_identity(&directory, &expected).unwrap();
    assert_eq!(receipt.as_object().unwrap().len(), 3);
    let descriptor = crate::identity::Descriptor::decode(
        &crate::eng2_operations::public_bytes(
            &receipt["descriptor"],
            crate::identity::DESCRIPTOR_BYTES,
        )
        .unwrap(),
        &genesis.peer_binding(),
    )
    .unwrap();
    assert_eq!(descriptor.binding(), genesis.peer_binding());
    assert_eq!(
        receipt["fingerprint"],
        crate::local::hex(&descriptor.fingerprint())
    );
    assert!(NativeIdentity::load(&directory, &p2p::Binding::new(genesis.config())).is_err());
    assert!(initialize_identity(&directory, &expected).is_err());
    assert_eq!(
        public_identity(&directory, &expected).unwrap()["fingerprint"],
        receipt["fingerprint"]
    );
    assert!(!directory.join("chain.redb").exists());
    fs::remove_dir_all(directory).unwrap();
}
#[test]
fn explicit_store_initialization_never_regenerates_a_missing_identity() {
    let directory = directory();
    let genesis = genesis();
    let expected = crate::local::hex(&genesis.id());
    write(&directory.join("genesis.bin"), &genesis.encode().unwrap());
    assert!(initialize_store(&directory, &expected).is_err());
    assert!(!directory.join("chain.redb").exists());
    assert!(!directory.join("native-peer-identity.secret").exists());
    assert!(run(&directory, &directory.join("missing-peers.json"), &expected).is_err());
    assert!(!directory.join("native-peer-identity.secret").exists());
    assert!(!directory.join("chain.redb").exists());
    assert!(load_genesis(&directory, &"0".repeat(64)).is_err());
    initialize_identity(&directory, &expected).unwrap();
    initialize_store(&directory, &expected).unwrap();
    assert_eq!(restart_check(&directory, &expected).unwrap()["height"], 0);
    assert!(initialize_store(&directory, &expected).is_err());
    fs::remove_dir_all(directory).unwrap();
}
#[test]
fn miner_configuration_is_outbound_only_with_explicit_existing_signer_selection() {
    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let configuration = directory.join("peers.json");
    let mut value = json!({"version":2,"engineering":true,"role":"miner","listen":"127.0.0.1:1","mining":true,"peers":[],"checkpoint_key":null});
    write(&configuration, &serde_json::to_vec(&value).unwrap());
    assert!(config::Configuration::load(&directory, &configuration, &genesis, &identity).is_err());
    value["listen"] = Value::Null;
    value["checkpoint_key"] = Value::String("missing.secret".into());
    service::atomic_json(&configuration, &value).unwrap();
    let selected =
        config::Configuration::load(&directory, &configuration, &genesis, &identity).unwrap();
    assert_eq!(
        selected.checkpoint_key,
        Some(directory.join("missing.secret"))
    );
    // Selection is separate from loading. The requested signer is checked by
    // Host against the actual locally validated governance roster at startup.
    value.as_object_mut().unwrap().remove("checkpoint_key");
    service::atomic_json(&configuration, &value).unwrap();
    assert!(config::Configuration::load(&directory, &configuration, &genesis, &identity).is_err());
    value["checkpoint_key"] = Value::Null;
    service::atomic_json(&configuration, &value).unwrap();
    let loaded =
        config::Configuration::load(&directory, &configuration, &genesis, &identity).unwrap();
    assert!(loaded.listen.is_none() && loaded.mining);
    drop(identity);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn resident_configuration_applies_upload_budget_to_the_shared_network() {
    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let path = directory.join("peers.json");
    let mut value = json!({
        "version":2,"engineering":true,"role":"ordinary","listen":null,
        "mining":false,"peers":[],"checkpoint_key":null
    });
    service::atomic_json(&path, &value).unwrap();
    let original = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert_eq!(
        original.mesh_upload_budget,
        super::super::transport::mesh_upload::UploadBudget::default()
    );
    value["mesh_upload_budget"] = json!({
        "bootstrap_per_peer_bytes":32,"bootstrap_bytes":256,"total_bytes":384
    });
    service::atomic_json(&path, &value).unwrap();
    let configured = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert_ne!(original.digest, configured.digest);
    let network =
        peers::NetworkStatus::new([]).with_mesh_upload_budget(configured.mesh_upload_budget);
    assert_eq!(network.upload_observation().unwrap().limit_bytes, 384);
    drop(identity);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn directory_lookup_socket_configuration_requires_an_explicit_anchor_and_absolute_path() {
    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let configuration = directory.join("peers.json");
    let mut value = json!({
        "version": 2, "engineering": true, "role": "ordinary", "listen": null,
        "mining": false, "peers": [], "checkpoint_key": null
    });
    let load = |value: &Value| {
        service::atomic_json(&configuration, value).unwrap();
        config::Configuration::load(&directory, &configuration, &genesis, &identity)
    };
    assert!(load(&value).unwrap().directory_lookup_socket.is_none());

    let socket = PathBuf::from("/tmp/lookup.sock");
    value["directory_lookup_socket"] = json!(socket);
    assert!(load(&value).is_err());
    value["directory_anchor"] = json!("11".repeat(32));
    assert_eq!(load(&value).unwrap().directory_lookup_socket, Some(socket));

    value["directory_lookup_socket"] = json!(format!("/{}.sock", "x".repeat(128)));
    assert!(
        load(&value)
            .err()
            .unwrap()
            .contains("exceeds the Unix socket limit")
    );

    for invalid in [
        Value::Null,
        json!(4),
        json!("relative.sock"),
        json!("/"),
        json!("/a/b/"),
    ] {
        value["directory_lookup_socket"] = invalid;
        assert!(load(&value).is_err());
    }
    drop(identity);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn mesh_port_mapping_defaults_on_for_miners_and_yields_to_explicit_outbound_modes() {
    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let configuration = directory.join("peers.json");
    let mut value = json!({
        "version": 2, "engineering": true, "role": "miner",
        "listen": null, "mining": true, "peers": [], "checkpoint_key": null,
        "mesh_limits": {"inbound": 0}
    });
    let load = |value: &Value| {
        service::atomic_json(&configuration, value).unwrap();
        config::Configuration::load(&directory, &configuration, &genesis, &identity)
    };
    assert!(load(&value).unwrap().mesh_port_mapping);
    value["mesh_port_mapping"] = json!(false);
    let mut disabled = load(&value).unwrap();
    let preparation = mesh_port_mapping::prepare(&mut disabled);
    assert!(preparation.listener.is_none() && matches!(preparation.router, Ok(None)));
    value["mesh_port_mapping"] = json!("false");
    assert!(load(&value).is_err());

    value["mesh_port_mapping"] = json!(true);
    value["mesh_simulation_routes"] = json!({});
    let mut isolated = load(&value).unwrap();
    assert!(!isolated.mesh_port_mapping);
    let preparation = mesh_port_mapping::prepare(&mut isolated);
    assert!(preparation.listener.is_none() && matches!(preparation.router, Ok(None)));
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn mesh_port_mapping_is_enabled_for_reachable_services_and_disabled_for_loopback_or_pinned_modes() {
    use std::net::{Ipv4Addr, SocketAddrV4};

    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let configuration = directory.join("peers.json");
    let load = |value: &Value| {
        service::atomic_json(&configuration, value).unwrap();
        config::Configuration::load(&directory, &configuration, &genesis, &identity)
    };
    let mut value = json!({
        "version": 2, "engineering": true, "role": "validator",
        "listen": SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9000).to_string(),
        "mining": false, "peers": [], "checkpoint_key": null,
        "mesh_limits": {"inbound": 32}
    });
    assert!(load(&value).unwrap().mesh_port_mapping);
    value["listen"] = json!("127.0.0.1:9000");
    assert!(!load(&value).unwrap().mesh_port_mapping);
    drop(identity);
    fs::remove_dir_all(directory).unwrap();
}
#[cfg(unix)]
#[test]
fn pinned_outbound_only_miner_can_be_selected_as_lane_identity_without_checkpoint_reference() {
    let directory = directory();
    let miner_directory = super::tests::directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let miner = NativeIdentity::initialize(&miner_directory, genesis.peer_binding()).unwrap();
    let descriptor = miner.descriptor().unwrap();
    let miner_path = miner_directory.join("peers.json");
    let miner_configuration = json!({"version":2,"engineering":true,"role":"miner","listen":null,
        "mining":false,"checkpoint_key":null,"peers":[]});
    service::atomic_json(&miner_path, &miner_configuration).unwrap();
    let miner_config =
        config::Configuration::load(&miner_directory, &miner_path, &genesis, &miner).unwrap();
    assert_eq!(miner_config.role, p2p::Role::Miner);
    assert!(miner_config.listen.is_none());

    let path = directory.join("peers.json");
    let mut value = json!({"version":2,"engineering":true,"role":"validator","listen":null,
    "mining":false,"checkpoint_key":null,"peers":[{
        "endpoint":"127.0.0.1:9000","dial":false,"checkpoint_reference":false,
        "fingerprint":crate::local::hex(&descriptor.fingerprint()),
        "descriptor":crate::local::hex(&descriptor.encode())
    }]});
    service::atomic_json(&path, &value).unwrap();
    assert!(config::Configuration::load(&directory, &path, &genesis, &identity).is_err());
    PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding())
        .unwrap()
        .persist(&directory)
        .unwrap();
    let selected = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert_eq!(selected.peers.len(), 1);
    let peer = &selected.peers[0];
    assert!(!peer.dial && !peer.checkpoint_reference);
    assert!(peer.expected.independently_pinned());
    assert_eq!(peer.expected.descriptor(), &descriptor);
    value["peers"][0]
        .as_object_mut()
        .unwrap()
        .remove("checkpoint_reference");
    service::atomic_json(&path, &value).unwrap();
    let original = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert!(original.peers[0].checkpoint_reference);
    assert_ne!(selected.digest, original.digest);
    drop(identity);
    drop(miner);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_dir_all(miner_directory).unwrap();
}

#[test]
fn passive_fixed_miner_reference_shares_endpoint_without_becoming_an_outbound_destination() {
    let directory = directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let mut identities = Vec::new();
    let mut identity_directories = Vec::new();
    for _ in 0..3 {
        let path = super::tests::directory();
        identities.push(NativeIdentity::initialize(&path, genesis.peer_binding()).unwrap());
        identity_directories.push(path);
    }
    let entry = |index: usize, endpoint: &str, dial: bool| {
        let descriptor = identities[index].descriptor().unwrap();
        json!({"endpoint":endpoint,"dial":dial,
            "fingerprint":crate::local::hex(&descriptor.fingerprint()),
            "descriptor":crate::local::hex(&descriptor.encode())})
    };
    let old = entry(0, "127.0.0.1:9000", true);
    let mut miner = entry(1, "127.0.0.1:9000", false);
    miner["fixed_relay_role"] = json!("miner");
    miner["checkpoint_reference"] = json!(false);
    let active = entry(2, "127.0.0.1:9001", true);
    for index in [0, 2] {
        PeerPin::from_trusted_descriptor(
            &identities[index].descriptor().unwrap(),
            &genesis.peer_binding(),
        )
        .unwrap()
        .persist(&directory)
        .unwrap();
    }
    let path = directory.join("peers.json");
    let load = |role: &str, peers: Vec<Value>| {
        service::atomic_json(
            &path,
            &json!({"version":2,"engineering":true,"role":role,"listen":null,
                "mining":false,"checkpoint_key":null,"peers":peers}),
        )
        .unwrap();
        config::Configuration::load(&directory, &path, &genesis, &identity)
    };
    assert!(
        load(
            "validator",
            vec![old.clone(), miner.clone(), active.clone()]
        )
        .is_err()
    );
    PeerPin::from_trusted_descriptor(
        &identities[1].descriptor().unwrap(),
        &genesis.peer_binding(),
    )
    .unwrap()
    .persist(&directory)
    .unwrap();
    for role in ["validator", "bootstrap"] {
        for entries in [
            vec![old.clone(), miner.clone(), active.clone()],
            vec![miner.clone(), active.clone(), old.clone()],
        ] {
            let loaded = load(role, entries).unwrap();
            assert_eq!(loaded.peers.len(), 3);
            assert!(loaded.peers.iter().any(|peer| {
                peer.expected.fingerprint() == identities[0].descriptor().unwrap().fingerprint()
                    && peer.dial
                    && peer.checkpoint_reference
            }));
            assert!(
                loaded
                    .fixed_relay_peers
                    .contains(&identities[1].descriptor().unwrap().fingerprint())
            );
            // Both ordinary connections and optional header/body lanes use
            // this exact destination iterator before constructing a dial job.
            let outbound: std::collections::BTreeSet<_> = loaded
                .outbound_peers()
                .map(|peer| peer.expected.fingerprint())
                .collect();
            assert_eq!(
                outbound,
                [
                    identities[0].descriptor().unwrap().fingerprint(),
                    identities[2].descriptor().unwrap().fingerprint()
                ]
                .into_iter()
                .collect()
            );
        }
    }
    let mut duplicate_dial = miner.clone();
    duplicate_dial["dial"] = json!(true);
    assert!(load("validator", vec![old.clone(), duplicate_dial]).is_err());
    let mut ordinary = miner.clone();
    ordinary.as_object_mut().unwrap().remove("fixed_relay_role");
    assert!(load("validator", vec![old.clone(), ordinary.clone()]).is_err());
    let mut service = ordinary;
    service["fixed_relay_role"] = json!("service");
    assert!(load("miner", vec![old.clone(), service]).is_err());
    let mut duplicate_identity = miner.clone();
    duplicate_identity["fingerprint"] = old["fingerprint"].clone();
    duplicate_identity["descriptor"] = old["descriptor"].clone();
    assert!(load("validator", vec![old.clone(), duplicate_identity]).is_err());
    let mut mismatched_role = miner.clone();
    mismatched_role["fixed_relay_role"] = json!("service");
    assert!(load("validator", vec![old.clone(), mismatched_role]).is_err());
    let mut mismatched_descriptor = miner;
    mismatched_descriptor["descriptor"] = active["descriptor"].clone();
    assert!(load("validator", vec![old, mismatched_descriptor]).is_err());
    drop(identities);
    drop(identity);
    fs::remove_dir_all(directory).unwrap();
    for path in identity_directories {
        fs::remove_dir_all(path).unwrap();
    }
}
#[test]
fn mesh_configuration_requires_explicit_legacy_compatibility() {
    use crate::eng2::connector::RouteAdmission;

    let directory = directory();
    let remote_directory = super::tests::directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let remote = NativeIdentity::initialize(&remote_directory, genesis.peer_binding()).unwrap();
    let descriptor = remote.descriptor().unwrap();
    PeerPin::from_trusted_descriptor(&descriptor, &genesis.peer_binding())
        .unwrap()
        .persist(&directory)
        .unwrap();
    let path = directory.join("peers.json");
    let load = |value: &Value| {
        service::atomic_json(&path, value).unwrap();
        config::Configuration::load(&directory, &path, &genesis, &identity)
    };
    let mut value = json!({
        "version":2,"engineering":true,"role":"validator","listen":null,
        "mining":false,"checkpoint_key":null,"mesh_limits":{},"peers":[
            {"endpoint":"127.0.0.1:9000","dial":false,
             "fingerprint":crate::local::hex(&descriptor.fingerprint()),
             "descriptor":crate::local::hex(&descriptor.encode())}
        ]
    });
    assert_eq!(
        load(&value).unwrap().route_admission(),
        RouteAdmission::Mesh
    );
    value["peers"][0]["dial"] = json!(true);
    assert!(load(&value).is_err());
    value["mesh_legacy_compatibility"] = json!(false);
    assert!(load(&value).is_err());
    value["peers"][0]["mesh_seed"] = json!(true);
    assert_eq!(
        load(&value).unwrap().route_admission(),
        RouteAdmission::Mesh
    );
    value["peers"][0]["mesh_seed"] = json!(false);
    value["mesh_legacy_compatibility"] = json!(true);
    assert_eq!(
        load(&value).unwrap().route_admission(),
        RouteAdmission::MeshWithLegacy
    );
    value["mesh_legacy_compatibility"] = json!("true");
    assert!(load(&value).is_err());

    drop(identity);
    drop(remote);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_dir_all(remote_directory).unwrap();
}

#[cfg(unix)]
#[test]
fn legacy_checkpoint_routing_only_selects_advertisements_without_peer_admission() {
    let directory = directory();
    let remote_directory = super::tests::directory();
    let genesis = genesis();
    let identity = NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap();
    let remote = NativeIdentity::initialize(&remote_directory, genesis.peer_binding()).unwrap();
    let descriptor = remote.descriptor().unwrap();
    let fingerprint = crate::local::hex(&descriptor.fingerprint());
    let path = directory.join("peers.json");
    let mut value = json!({"version":2,"engineering":true,"role":"validator","listen":null,"mining":false,"checkpoint_key":null,"peers":[]});
    service::atomic_json(&path, &value).unwrap();
    let current = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert!(current.legacy_checkpoint_peers.is_empty());
    value["legacy_checkpoint_peers"] = json!([fingerprint]);
    service::atomic_json(&path, &value).unwrap();
    let pin_path = directory.join(format!("peer-{fingerprint}.pin"));
    assert!(!pin_path.exists());
    let legacy = config::Configuration::load(&directory, &path, &genesis, &identity).unwrap();
    assert!(
        legacy
            .legacy_checkpoint_peers
            .contains(&descriptor.fingerprint())
    );
    assert!(!pin_path.exists());
    // Ingress routing must not add readiness references or outbound destinations.
    assert_eq!(legacy.peers.len(), current.peers.len());
    assert!(legacy.peers.is_empty());
    assert_ne!(legacy.digest, current.digest);
    value["peers"] = json!([{
        "endpoint":"127.0.0.1:9000", "dial":false, "fingerprint":fingerprint,
        "descriptor":crate::local::hex(&descriptor.encode())
    }]);
    service::atomic_json(&path, &value).unwrap();
    assert!(config::Configuration::load(&directory, &path, &genesis, &identity).is_err());
    value["peers"] = json!([]);
    for invalid in [
        Value::Null,
        json!(true),
        json!(["bad"]),
        json!([fingerprint, fingerprint]),
        json!([crate::local::hex(
            &identity.descriptor().unwrap().fingerprint()
        )]),
        Value::Array(
            (0u8..17)
                .map(|index| json!(crate::local::hex(&[index; 32])))
                .collect(),
        ),
    ] {
        value["legacy_checkpoint_peers"] = invalid;
        service::atomic_json(&path, &value).unwrap();
        assert!(config::Configuration::load(&directory, &path, &genesis, &identity).is_err());
    }
    drop(identity);
    drop(remote);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_dir_all(remote_directory).unwrap();
}
#[cfg(unix)]
#[test]
fn observer_resident_starts_from_committed_state_and_stops_only_its_selected_run() {
    let directory = directory();
    let genesis = genesis();
    let expected = crate::local::hex(&genesis.id());
    write(&directory.join("genesis.bin"), &genesis.encode().unwrap());
    drop(NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap());
    initialize_store(&directory, &expected).unwrap();
    // The first salted verifier construction is intentionally expensive. Warm
    // the process-local verification key before measuring resident readiness.
    NativeVerifier::for_genesis(&genesis).unwrap();
    let configuration = directory.join("peers.json");
    write(&configuration,&serde_json::to_vec(&json!({"version":2,"engineering":true,"role":"ordinary","listen":null,"mining":false,"peers":[],"checkpoint_key":null})).unwrap());
    let thread_directory = directory.clone();
    let thread_expected = expected.clone();
    let worker =
        std::thread::spawn(move || run(&thread_directory, &configuration, &thread_expected));
    let started = Instant::now();
    let mut selected = None;
    while started.elapsed() < Duration::from_secs(15) {
        if let Ok(status) = service::exported_status(&directory) {
            assert_eq!(status["height"], 0);
            assert_eq!(status["ready"], false);
            assert_eq!(status["connections"], 0);
            assert_eq!(status["historical_proof_replay"], false);
            if status["phase"] == "networking" {
                selected = Some(status["run_id"].as_str().unwrap().to_owned());
                break;
            }
        }
        assert!(
            !worker.is_finished(),
            "observer exited before exporting its run"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let selected = selected.expect("observer did not export a ready control record");
    assert!(service::request_stop_expected(&directory, &"0".repeat(64)).is_err());
    service::request_stop_expected(&directory, &selected).unwrap();
    worker.join().unwrap().unwrap();
    assert_eq!(
        service::exported_status(&directory).unwrap()["phase"],
        "stopped"
    );
    assert_eq!(restart_check(&directory, &expected).unwrap()["height"], 0);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn three_residents_complete_live_rounds_and_outbound_miner_restarts_without_replay() {
    three_resident_loopback(false);
}

#[cfg(unix)]
#[test]
fn pinned_mesh_only_uses_configured_peers_and_recovers_from_disconnects() {
    three_resident_loopback(true);
}

#[cfg(unix)]
fn three_resident_loopback(pinned_only: bool) {
    use crate::identity::PeerPin;
    use std::{net::TcpListener, thread::JoinHandle};
    struct Running {
        directory: PathBuf,
        worker: Option<JoinHandle<Result<(), String>>>,
    }
    impl Running {
        fn start(directory: &Path, expected: &str) -> Self {
            let path = directory.to_owned();
            let id = expected.to_owned();
            let worker = std::thread::Builder::new()
                .name("resident-loopback-fixture".into())
                .stack_size(16 * 1024 * 1024)
                .spawn(move || run(&path, &path.join("peers.json"), &id))
                .unwrap();
            Self {
                directory: directory.to_owned(),
                worker: Some(worker),
            }
        }
        fn ready(&self, minimum_connections: u64) -> Value {
            let value = self.wait(|value| {
                value["ready"] == true
                    && value["connections"]
                        .as_u64()
                        .is_some_and(|count| count >= minimum_connections)
            });
            assert_eq!(value["height"], 0);
            assert_eq!(value["historical_proof_replay"], false);
            assert!(value["connections"].as_u64().unwrap() > 0);
            assert!(value["completed_rounds"].as_u64().unwrap() > 0);
            value
        }
        fn wait(&self, predicate: impl Fn(&Value) -> bool) -> Value {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(120) {
                if let Ok(value) = service::exported_status(&self.directory)
                    && value["phase"] != "stopped"
                    && predicate(&value)
                {
                    return value;
                }
                assert!(
                    !self.worker.as_ref().unwrap().is_finished(),
                    "resident exited before a live round"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            let status = service::exported_status(&self.directory).unwrap_or(Value::Null);
            panic!(
                "resident did not complete a fresh loopback round: phase={}, connections={}, ready_reason={}",
                status["phase"], status["connections"], status["ready_reason_code"]
            );
        }
        fn stop(&mut self) {
            if let Ok(status) = service::exported_status(&self.directory)
                && status["phase"] != "stopped"
            {
                service::request_stop_expected(&self.directory, status["run_id"].as_str().unwrap())
                    .unwrap();
            }
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap().unwrap();
            }
        }
    }
    impl Drop for Running {
        fn drop(&mut self) {
            let Some(worker) = self.worker.take() else {
                return;
            };
            let mut requested = false;
            for _ in 0..100 {
                if worker.is_finished() {
                    break;
                }
                if let Ok(status) = service::exported_status(&self.directory)
                    && let Some(run) = status["run_id"].as_str()
                {
                    requested = service::request_stop_expected(&self.directory, run).is_ok();
                    if requested {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if requested || worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
    let genesis = genesis();
    // Initialize the shared verification keys outside the resident startup window.
    let prewarm_started = Instant::now();
    NativeVerifier::for_genesis(&genesis).expect("prewarm loopback verifier");
    eprintln!(
        "loopback_verifier_prewarm_ms={}",
        prewarm_started.elapsed().as_millis()
    );
    let expected = crate::local::hex(&genesis.id());
    let directories = [directory(), directory(), directory()];
    let descriptors = directories.each_ref().map(|directory| {
        write(&directory.join("genesis.bin"), &genesis.encode().unwrap());
        let identity = NativeIdentity::initialize(directory, genesis.peer_binding()).unwrap();
        let descriptor = identity.descriptor().unwrap();
        drop(identity);
        initialize_store(directory, &expected).unwrap();
        descriptor
    });
    let listeners = [
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let forbidden = TcpListener::bind("127.0.0.1:0").unwrap();
    forbidden.set_nonblocking(true).unwrap();
    let endpoints = listeners
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    for (index, directory) in directories.iter().enumerate() {
        let mut peers = Vec::new();
        for other in 0..2 {
            if other == index {
                continue;
            }
            let descriptor = &descriptors[other];
            if !pinned_only {
                PeerPin::from_trusted_descriptor(descriptor, &genesis.peer_binding())
                    .unwrap()
                    .persist(directory)
                    .unwrap();
            }
            if pinned_only && index != 2 {
                continue;
            }
            let mut entry = json!({"endpoint":endpoints[other].to_string(),"dial":true,"fingerprint":crate::local::hex(&descriptor.fingerprint()),"descriptor":crate::local::hex(&descriptor.encode())});
            if pinned_only {
                entry["mesh_seed"] = json!(true);
            }
            peers.push(entry);
        }
        let mut configuration = json!({"version":2,"engineering":true,"role":if index==2 {"miner"} else {"validator"},"listen":if index==2 {Value::Null} else {Value::String(endpoints[index].to_string())},"mining":false,"peers":peers,"checkpoint_key":null});
        if pinned_only {
            configuration["mesh_limits"] = json!({"inbound": if index == 2 {0} else {8}});
            if index == 2 {
                configuration["mesh_pinned_only"] = json!(true);
                let identity = NativeIdentity::load(directory, &genesis.peer_binding()).unwrap();
                let config_path = directory.join("invalid-pinned.json");
                for (field, entry) in [
                    ("endpoint", json!("localhost:18888")),
                    (
                        "fingerprint",
                        json!(crate::local::hex(&descriptors[0].fingerprint())),
                    ),
                    (
                        "descriptor",
                        json!(crate::local::hex(&descriptors[2].encode())),
                    ),
                ] {
                    let mut invalid = configuration.clone();
                    invalid["peers"][1][field] = entry;
                    write(&config_path, &serde_json::to_vec(&invalid).unwrap());
                    assert!(
                        config::Configuration::load(directory, &config_path, &genesis, &identity)
                            .is_err()
                    );
                    fs::remove_file(&config_path).unwrap();
                }
                let loaded = directory.join("pinned.json");
                write(&loaded, &serde_json::to_vec(&configuration).unwrap());
                let config =
                    config::Configuration::load(directory, &loaded, &genesis, &identity).unwrap();
                let engine = super::super::execution::Engine::new(
                    Genesis::decode(&genesis.encode().unwrap()).unwrap(),
                    limits().chain,
                )
                .unwrap();
                let connector = super::super::connector::Connector::new(
                    Arc::new(Genesis::decode(&genesis.encode().unwrap()).unwrap()),
                    Arc::new(identity),
                    config
                        .peers
                        .iter()
                        .map(|peer| peer.expected.clone())
                        .collect(),
                    p2p::Budget::new(8 * 1024 * 1024),
                    engine.body_policy(),
                )
                .unwrap()
                .with_pinned_routes(config.pinned_routes());
                let peer = &config.peers[0];
                let no_dial = |result: Result<_, p2p::Error>| {
                    assert!(matches!(result, Err(p2p::Error::Unconfigured)));
                };
                let cancel = p2p::Cancellation::default;
                no_dial(connector.connect_seed(
                    forbidden.local_addr().unwrap(),
                    peer.expected.clone(),
                    p2p::Role::Miner,
                    cancel(),
                ));
                no_dial(connector.connect_renewal(
                    forbidden.local_addr().unwrap(),
                    peer.expected.clone(),
                    p2p::Role::Miner,
                    cancel(),
                ));
                no_dial(connector.introduce(
                    peer.endpoint,
                    peer.expected.clone(),
                    p2p::Role::Miner,
                    cancel(),
                ));
                // A valid configured identity cannot be used at the other allowed endpoint.
                no_dial(connector.connect_seed(
                    config.peers[1].endpoint,
                    peer.expected.clone(),
                    p2p::Role::Miner,
                    cancel(),
                ));
                assert_eq!(
                    forbidden.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        }
        write(
            &directory.join("peers.json"),
            &serde_json::to_vec(&configuration).unwrap(),
        );
    }
    drop(listeners);
    let initial_start = Instant::now();
    let mut services = [
        Running::start(&directories[0], &expected),
        Running::start(&directories[1], &expected),
    ];
    let mut miner = Running::start(&directories[2], &expected);
    if !pinned_only {
        services[0].ready(1);
        services[1].ready(1);
    }
    let before = miner.ready(2);
    eprintln!(
        "loopback_initial_two_neighbor_ready_ms={}",
        initial_start.elapsed().as_millis()
    );
    assert_eq!(before["inbound_listener"], false);
    assert_eq!(before["mining_enabled"], false);
    if pinned_only {
        let observation = &before["peer_round_observation"];
        assert!(observation.get("mesh_discovery").is_none());
        assert_eq!(observation["pinned_only"]["configured"], 2);
        assert_eq!(observation["pinned_only"]["connected"], 2);
        assert_eq!(observation["mesh_sessions"]["reserved"], 2);
        services[0].stop();
        miner.wait(|status| status["ready"] == true && status["connections"] == 1);
        services[1].stop();
        let offline = miner.wait(|status| status["connections"] == 0 && status["ready"] == false);
        assert_eq!(
            offline["peer_round_observation"]["pinned_only"]["reason"],
            "pinned_peers_unavailable"
        );
        let replacement_dir = self::directory();
        write(
            &replacement_dir.join("genesis.bin"),
            &genesis.encode().unwrap(),
        );
        NativeIdentity::initialize(&replacement_dir, genesis.peer_binding()).unwrap();
        initialize_store(&replacement_dir, &expected).unwrap();
        let replacement_config = json!({
            "version": 2, "engineering": true, "role": "validator",
            "listen": endpoints[0], "mining": false, "checkpoint_key": null,
            "peers": [], "mesh_limits": {"inbound": 8},
        });
        write(
            &replacement_dir.join("peers.json"),
            &serde_json::to_vec(&replacement_config).unwrap(),
        );
        let mut replacement = Running::start(&replacement_dir, &expected);
        replacement.wait(|status| {
            let exit = &status["peer_round_observation"]["last_worker_exit"];
            exit["code"] == "peer_authentication_unavailable" && exit["outbound"] == false
        });
        miner.wait(|status| status["connections"] == 0 && status["ready"] == false);
        replacement.stop();
        fs::remove_dir_all(replacement_dir).unwrap();
        services[0] = Running::start(&directories[0], &expected);
        services[1] = Running::start(&directories[1], &expected);
        assert_eq!(miner.ready(2)["tip"], before["tip"]);
        assert_eq!(
            forbidden.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    miner.stop();
    assert_eq!(
        restart_check(&directories[2], &expected).unwrap()["height"],
        0
    );
    let mut restarted = Running::start(&directories[2], &expected);
    let after = restarted.ready(2);
    assert_ne!(before["run_id"], after["run_id"]);
    assert_eq!(before["tip"], after["tip"]);
    restarted.stop();
    for service in &mut services {
        service.stop();
    }
    for directory in directories {
        fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn private_submission_reaches_native_driver_and_rejects_synthetic_proofs() {
    use std::io::Read;
    use std::os::unix::{fs::DirBuilderExt, net::UnixStream};
    // Unix socket paths have a smaller bound than ordinary filesystem paths.
    let mut entropy = [0u8; 8];
    getrandom::fill(&mut entropy).unwrap();
    let path = Path::new("/tmp")
        .canonicalize()
        .unwrap()
        .join(format!("eng2-ipc-{}", crate::local::hex(&entropy)));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let genesis = genesis();
    let expected = crate::local::hex(&genesis.id());
    write(&path.join("genesis.bin"), &genesis.encode().unwrap());
    drop(NativeIdentity::initialize(&path, genesis.peer_binding()).unwrap());
    initialize_store(&path, &expected).unwrap();
    let store = Store::resume_existing(&path.join("chain.redb"), genesis, limits().chain).unwrap();
    let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();
    let owner = Arc::new(Mutex::new(Driver::new(store, verifier, limits()).unwrap()));
    let (head, packet) = {
        let driver = owner.lock().unwrap();
        let head = driver.head().unwrap();
        let mut transaction =
            crate::fixtures::candidate(driver.engine().state().chain(), 2_500_000)
                .transactions
                .remove(0);
        transaction.record.fee_commit = native::codec::encode_digest(
            &native::multi_asset::Hasher::new()
                .fee_commit(0, &[native::multi_asset::F::default(); 8]),
        );
        let sidecar = crate::wire::Sidecar {
            transaction_id: transaction.record.statement_id(&head.network),
            fee: 0,
            blind: [0; 8],
        };
        (
            head,
            crate::runtime::encode_gossip(
                &transaction,
                &sidecar,
                &driver.engine().state().network(),
            )
            .unwrap(),
        )
    };
    assert!(
        submission::Owner::submit(
            owner.as_ref(),
            &packet,
            &p2p::Deadline::new(Duration::from_secs(10))
        )
        .unwrap_err()
        .contains("admission rejected")
    );
    let socket_path = path.join("submit.sock");
    let budget = p2p::Budget::new(8 * 1024 * 1024);
    let before = budget.available().unwrap();
    let socket = submission::Socket::bind(&socket_path, budget.clone(), owner.clone()).unwrap();
    let mut stream = UnixStream::connect(&socket_path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[3]).unwrap();
    stream
        .write_all(&((packet.len() - 4) as u32).to_le_bytes())
        .unwrap();
    stream.write_all(&packet[4..]).unwrap();
    let mut response = [0; 5];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(response[0], 1);
    let mut body = vec![0; u32::from_le_bytes(response[1..].try_into().unwrap()) as usize];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"error":"Native public-data request unavailable."})
    );
    drop(stream);
    drop(socket);
    assert!(!socket_path.exists());
    assert_eq!(budget.available().unwrap(), before);
    let driver = owner.lock().unwrap();
    assert_eq!(driver.head().unwrap(), head);
    assert!(driver.transaction_ids().is_empty());
    drop(driver);
    drop(owner);
    fs::remove_dir_all(path).unwrap();
}

#[cfg(unix)]
#[test]
#[ignore = "requires an explicitly supplied owner-local native rehearsal fixture"]
fn actual_native_block_relays_between_residents_and_restarts_without_replay() {
    use crate::eng2::{
        body::Body,
        header::{HEADER_BYTES, Header},
        state_components::Limits,
        store::Store,
    };
    use crate::identity::PeerPin;
    use redb::{ReadableDatabase, TableDefinition};
    use std::{net::TcpListener, thread::JoinHandle};
    assert!(std::env::var_os("GITHUB_ACTIONS").is_none());
    assert!(!matches!(
        std::env::var("CI").as_deref(),
        Ok("true") | Ok("1")
    ));
    let source = PathBuf::from(
        std::env::var_os("SIWORLD_ENG2_NATIVE_FIXTURE")
            .expect("set an existing synthetic native fixture"),
    );
    assert!(source.is_absolute());
    assert_eq!(source.canonicalize().unwrap(), source);
    for name in ["genesis.bin", "chain.redb"] {
        assert!(
            fs::symlink_metadata(source.join(name))
                .unwrap()
                .file_type()
                .is_file()
        );
    }
    // Read exactly the public genesis and first canonical record. No custody
    // file is opened, copied, inspected or needed by this qualification.
    let genesis_bytes = fs::read(source.join("genesis.bin")).unwrap();
    let genesis = Genesis::decode(&genesis_bytes).unwrap();
    let record = {
        let database = redb::ReadOnlyDatabase::open(source.join("chain.redb")).unwrap();
        let transaction = database.begin_read().unwrap();
        let table = transaction
            .open_table(TableDefinition::<u64, &[u8]>::new(
                "eng2-canonical-blocks-v1",
            ))
            .unwrap();
        table.get(1).unwrap().unwrap().value().to_vec()
    };
    let header = Header::decode(&record[..HEADER_BYTES], &genesis.config().network).unwrap();
    assert_eq!(header.height, 1);
    let limits = Limits {
        max_leaves: 1_000_000,
        max_nullifiers: 1_000_000,
        max_component_bytes: 64 * 1024 * 1024,
    };
    let policy =
        super::super::execution::Engine::new(Genesis::decode(&genesis_bytes).unwrap(), limits)
            .unwrap()
            .body_policy();
    let body = Body::decode(&record[HEADER_BYTES..], header.network, 1, policy).unwrap();
    assert_eq!(body.commitment(policy).unwrap(), header.body_commitment);
    let directories = [directory(), directory()];
    let descriptors = directories.each_ref().map(|path| {
        write(&path.join("genesis.bin"), &genesis_bytes);
        let identity = NativeIdentity::initialize(path, genesis.peer_binding()).unwrap();
        let descriptor = identity.descriptor().unwrap();
        drop(identity);
        initialize_store(path, &crate::local::hex(&genesis.id())).unwrap();
        descriptor
    });
    let seed_started = Instant::now();
    {
        let store = Store::resume_existing(
            &directories[0].join("chain.redb"),
            Genesis::decode(&genesis_bytes).unwrap(),
            limits,
        )
        .unwrap();
        let verifier = NativeVerifier::for_genesis(store.engine().genesis()).unwrap();
        let mut driver =
            super::super::driver::Driver::new(store, verifier, super::limits()).unwrap();
        let committed = driver.accept(&header, &body).unwrap();
        assert_eq!(committed.id(), header.id().unwrap());
    }
    let seed_accept_ms = seed_started.elapsed().as_millis().to_string();
    drop(body);
    drop(record);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    PeerPin::from_trusted_descriptor(&descriptors[0], &genesis.peer_binding())
        .unwrap()
        .persist(&directories[1])
        .unwrap();
    let service_config = json!({"version":2,"engineering":true,"role":"validator","listen":endpoint.to_string(),"mining":false,"peers":[],"checkpoint_key":null});
    let miner_config = json!({"version":2,"engineering":true,"role":"miner","listen":null,"mining":false,"peers":[{"endpoint":endpoint.to_string(),"dial":true,"fingerprint":crate::local::hex(&descriptors[0].fingerprint()),"descriptor":crate::local::hex(&descriptors[0].encode())}],"checkpoint_key":null});
    for (path, value) in directories.iter().zip([service_config, miner_config]) {
        write(
            &path.join("peers.json"),
            &serde_json::to_vec(&value).unwrap(),
        );
    }
    drop(listener);
    struct Running {
        path: PathBuf,
        worker: Option<JoinHandle<Result<(), String>>>,
    }
    impl Running {
        fn start(path: &Path, expected: &str) -> Self {
            let owned = path.to_owned();
            let id = expected.to_owned();
            let worker = std::thread::spawn(move || run(&owned, &owned.join("peers.json"), &id));
            Self {
                path: path.to_owned(),
                worker: Some(worker),
            }
        }
        fn accepted(&self, expected: Hash) -> Value {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(120) {
                if let Ok(status) = service::exported_status(&self.path)
                    && status["phase"] != "stopped"
                    && status["height"] == 1
                    && status["ready"] == true
                {
                    assert_eq!(status["tip"], crate::local::hex(&expected));
                    assert_eq!(status["historical_proof_replay"], false);
                    assert_eq!(status["mining_enabled"], false);
                    assert!(status["completed_rounds"].as_u64().unwrap() > 0);
                    return status;
                }
                assert!(
                    !self.worker.as_ref().unwrap().is_finished(),
                    "resident exited before actual native relay"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("resident did not accept the supplied native block");
        }
        fn stop(&mut self) {
            if let Some(worker) = self.worker.take() {
                if !worker.is_finished() {
                    let status = service::exported_status(&self.path).unwrap();
                    service::request_stop_expected(&self.path, status["run_id"].as_str().unwrap())
                        .unwrap();
                }
                worker.join().unwrap().unwrap();
            }
        }
    }
    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(worker) = self.worker.take() {
                if let Ok(status) = service::exported_status(&self.path)
                    && let Some(run) = status["run_id"].as_str()
                {
                    let _ = service::request_stop_expected(&self.path, run);
                }
                let _ = worker.join();
            }
        }
    }
    let expected = crate::local::hex(&genesis.id());
    let relay_started = Instant::now();
    let mut service = Running::start(&directories[0], &expected);
    let mut miner = Running::start(&directories[1], &expected);
    let before = miner.accepted(header.id().unwrap());
    service.accepted(header.id().unwrap());
    let relay_ms = relay_started.elapsed().as_millis().to_string();
    assert_eq!(before["inbound_listener"], false);
    miner.stop();
    let restart_started = Instant::now();
    assert_eq!(
        restart_check(&directories[1], &expected).unwrap()["height"],
        1
    );
    let restart_ms = restart_started.elapsed().as_millis().to_string();
    let mut restarted = Running::start(&directories[1], &expected);
    let after = restarted.accepted(header.id().unwrap());
    assert_ne!(before["run_id"], after["run_id"]);
    restarted.stop();
    service.stop();
    let receipt = json!({"version":1,"native_block_height":1,"native_block_id":crate::local::hex(&header.id().unwrap()),"body_bytes":header_body_size(&directories[0],&genesis_bytes,limits),"seed_native_accept_ms":seed_accept_ms,"encrypted_relay_to_ready_ms":relay_ms,"authenticated_restart_check_ms":restart_ms,"native_proofs_generated":0,"historical_replay_on_start":false,"mining_enabled":false,"result":"passed"});
    if let Some(path) = std::env::var_os("SIWORLD_ENG2_RELAY_RECEIPT") {
        write(
            Path::new(&path),
            &serde_json::to_vec_pretty(&receipt).unwrap(),
        );
    }
    eprintln!("{}", serde_json::to_string(&receipt).unwrap());
    for path in directories {
        fs::remove_dir_all(path).unwrap();
    }

    fn header_body_size(path: &Path, genesis: &[u8], limits: Limits) -> usize {
        Store::resume_existing(
            &path.join("chain.redb"),
            Genesis::decode(genesis).unwrap(),
            limits,
        )
        .unwrap()
        .block_size(1)
        .unwrap()
    }
}

#[test]
fn unavailable_status_replaces_stale_ready_without_claiming_a_head() {
    let directory = directory();
    service::atomic_json(
        &directory.join(service::STATUS_FILE),
        &json!({"ready":true,"height":123}),
    )
    .unwrap();
    let accounting = json!({"expected_hits": 1.5, "canonical_accepted": null, "unresolved": 1});
    export_unavailable_status(
        &directory,
        "test-run",
        Instant::now(),
        2,
        Some(3),
        accounting.clone(),
    )
    .unwrap();
    let value: Value =
        serde_json::from_slice(&fs::read(directory.join(service::STATUS_FILE)).unwrap()).unwrap();
    assert_eq!(value["pow_attempts"], 3);
    assert_eq!(value["mining_accounting"], accounting);
    assert_eq!(value["ready"], false);
    assert_eq!(value["state_available"], false);
    assert_eq!(value["height"], Value::Null);
    assert_eq!(value["reorganization_alarm"], "canonical_state_unavailable");
    assert_eq!(value["ready_reason_code"], "canonical_state_unavailable");
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn readiness_reason_preserves_owner_and_observer_gates_ahead_of_peer_diagnostics() {
    use super::super::checkpoint_observer::{
        Observer,
        tests::{synthetic_current_conflict, synthetic_pending_authorization},
    };
    use super::peers::PeerReadiness;
    let healthy = Observer::default();
    assert_eq!(
        resident_readiness(true, "ready", &healthy, false, PeerReadiness::Ready),
        (true, "ready")
    );
    assert_eq!(
        resident_readiness(
            true,
            "ready",
            &healthy,
            false,
            PeerReadiness::NoConnectedPeers
        ),
        (false, "no_connected_peers")
    );
    let hard = synthetic_current_conflict();
    assert_eq!(
        resident_readiness(true, "ready", &hard, false, PeerReadiness::Ready),
        (false, "checkpoint_current_quorum_conflict")
    );
    let pending = synthetic_pending_authorization();
    assert_eq!(
        resident_readiness(true, "ready", &pending, false, PeerReadiness::Ready),
        (false, "checkpoint_authorization_pending")
    );
    for observer in [&hard, &pending] {
        assert!(observer.conflicted());
        assert_eq!(
            resident_readiness(true, "ready", observer, true, PeerReadiness::Ready),
            (true, "ready"),
        );
        assert_eq!(
            resident_readiness(
                true,
                "ready",
                observer,
                true,
                PeerReadiness::NoConnectedPeers
            ),
            (false, "no_connected_peers"),
        );
    }
    for reason in [
        "manual_recovery_required",
        "applying_validated_branch",
        "waiting_for_shared_byte_budget",
        "resuming_best_branch",
    ] {
        assert_eq!(
            resident_readiness(false, reason, &hard, false, PeerReadiness::NoConnectedPeers),
            (false, reason)
        );
    }
    assert_eq!(
        resident_readiness(false, "ready", &healthy, false, PeerReadiness::Ready),
        (false, "canonical_state_unavailable")
    );
}

#[test]
fn production_failure_retains_the_first_stable_alarm() {
    let mut status = ProductionStatus::default();
    assert!(status.failure.is_none());
    assert!(status.error.is_none());
    status.fail(production::Failure::ProductionControl);
    status.fail(production::Failure::ProverInit);
    assert_eq!(status.failure, Some(production::Failure::ProductionControl));
    assert_eq!(status.error, Some("native_production_failed"));
    assert_eq!(status.phase, "networking");
}

#[test]
fn checkpoint_archive_admission_covers_retained_generation_overlap() {
    use super::super::runtime_export::archive_work::ArchiveWork;

    let archive_bytes = 31_881_389;
    let retained_bytes = 287_993_906;
    let requested_bytes = 2 * archive_bytes + 8 * 1024 * 1024;
    let previous_maximum = retained_bytes + requested_bytes - 1;
    let previous = p2p::Budget::new(previous_maximum);
    let retained = previous.reserve(retained_bytes).unwrap();
    let rejected = ArchiveWork::reserve(archive_bytes, 0, &previous);
    assert!(rejected.is_err());
    assert_eq!(
        previous.available().unwrap(),
        previous_maximum - retained_bytes
    );
    drop(retained);
    assert_eq!(previous.available().unwrap(), previous_maximum);

    let budget = p2p::Budget::new(MEMORY_BYTES);
    let retained = budget.reserve(retained_bytes).unwrap();
    let accepted = ArchiveWork::reserve(archive_bytes, 0, &budget);
    let workspace = accepted.unwrap();
    assert_eq!(
        budget.available().unwrap(),
        MEMORY_BYTES - retained_bytes - requested_bytes
    );
    assert!(
        budget
            .reserve(MEMORY_BYTES - retained_bytes - requested_bytes + 1)
            .is_err()
    );
    drop(workspace);
    assert_eq!(budget.available().unwrap(), MEMORY_BYTES - retained_bytes);
    drop(retained);
    assert_eq!(budget.available().unwrap(), MEMORY_BYTES);
}

#[test]
fn restart_state_digest_binds_every_complete_component_and_context() {
    let components: [Vec<u8>; 11] = std::array::from_fn(|index| vec![index as u8; index + 1]);
    let original = hash_restart_components([1; 32], 347, [2; 32], &components);
    for index in 0..components.len() {
        let mut changed = components.clone();
        changed[index][0] ^= 1;
        assert_ne!(
            original,
            hash_restart_components([1; 32], 347, [2; 32], &changed)
        );
    }
    assert_ne!(
        original,
        hash_restart_components([3; 32], 347, [2; 32], &components)
    );
    assert_ne!(
        original,
        hash_restart_components([1; 32], 348, [2; 32], &components)
    );
    assert_ne!(
        original,
        hash_restart_components([1; 32], 347, [3; 32], &components)
    );
    let mut left = components.clone();
    left[0] = vec![1];
    left[1] = vec![2, 3];
    let mut right = left.clone();
    right[0] = vec![1, 2];
    right[1] = vec![3];
    assert_ne!(
        hash_restart_components([1; 32], 347, [2; 32], &left),
        hash_restart_components([1; 32], 347, [2; 32], &right)
    );
}

#[cfg(unix)]
#[test]
fn authenticated_restart_preserves_complete_state_digest_and_existing_identity() {
    let directory = directory();
    let genesis = genesis();
    let expected = crate::local::hex(&genesis.id());
    write(&directory.join("genesis.bin"), &genesis.encode().unwrap());
    drop(NativeIdentity::initialize(&directory, genesis.peer_binding()).unwrap());
    initialize_store(&directory, &expected).unwrap();
    let identity = public_identity(&directory, &expected).unwrap();
    let first = restart_check(&directory, &expected).unwrap();
    let second = restart_check(&directory, &expected).unwrap();
    assert_eq!(first["state_sha256"], second["state_sha256"]);
    assert_eq!(first["state_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(first["authenticated_restart"], "passed");
    assert_eq!(second["historical_proof_replay"], false);
    assert_eq!(first["pruned_through"], 0);
    assert_eq!(
        identity["fingerprint"],
        public_identity(&directory, &expected).unwrap()["fingerprint"]
    );
    fs::remove_dir_all(directory).unwrap();
}
