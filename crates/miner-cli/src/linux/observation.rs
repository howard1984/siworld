use serde_json::{Value, json};

pub(super) fn project(exported: Option<&Value>, live: bool, now: u64) -> Value {
    let value = exported.unwrap_or(&Value::Null);
    let last_phase = value["phase"].as_str();
    let current = live
        && value["updated_unix_ms"].as_u64().is_some_and(|updated| {
            updated <= now.saturating_add(1000) && now.saturating_sub(updated) <= 15_000
        });
    let clean = !live && last_phase == Some("stopped");
    let phase = if current || clean {
        last_phase.unwrap_or("unknown")
    } else {
        match (live, last_phase) {
            (true, None) => "starting",
            (true, Some(_)) => "stale",
            (false, Some(_)) => "exited",
            (false, None) => "stopped",
        }
    };
    let discovery = &value["peer_round_observation"]["mesh_discovery"];
    let diversity = &discovery["neighbor_diversity"];
    let pinned = &value["peer_round_observation"]["pinned_only"];
    let chain_known = (current || clean) && value["state_available"] == true;
    json!({
        "phase": phase,
        "running": live,
        "ready": current && value["ready"] == true,
        "mining_hold_code": if current || clean { &value["mining_hold_code"] } else { &Value::Null },
        "ready_reason": if current { &value["ready_reason_code"] } else { &Value::Null },
        "sync_status": if current { &value["sync_status"] } else { &Value::Null },
        "connections": if current { &value["connections"] } else { &Value::Null },
        "mesh_upload": if current { project_upload(&value["mesh_upload"]) } else { Value::Null },
        "p2p_listener_hint": if current && !pinned.is_object() && discovery.is_object()
            && value["inbound_listener"] == false
        {
            Some(super::config::INBOUND_STATUS_HINT)
        } else {
            None
        },
        "p2p": if current && pinned.is_object() { json!({
            "mode": "pinned_only",
            "listening": false,
            "inbound_limit": 0,
            "inbound_connections": &value["inbound_connections"],
            "externally_reachable": false,
            "discovery_enabled": false,
            "peer_scoring_enabled": false,
            "port_mapping_enabled": false,
            "port_mapping_protocol": null,
            "port_mapping_lease": false,
            "port_mapping_reachable": false,
            "port_mapping_failure_code": null,
            "configured_peers": &pinned["configured"],
            "connected_peers": &pinned["connected"],
            "reason": &pinned["reason"],
        }) } else if current && discovery.is_object() { json!({
            "listening": &value["inbound_listener"],
            "listen_port": &discovery["listen_port"],
            "peer_scoring_enabled": discovery["optional_features"]["peer_scoring"] == true,
            "neighbor_diversity": json!({
                "warning": &diversity["warning"],
                "recent_full_neighbors": &diversity["recent_full_neighbors"],
                "network_groups": &diversity["network_groups"],
                "recovery_checks": &diversity["recovery_checks"],
                "recovery": &diversity["recovery"],
            }),
            "inbound_limit": &discovery["inbound_limit"],
            "inbound_connections": &value["inbound_connections"],
            "externally_reachable": &discovery["reachable"],
            "advertisement_enabled": &discovery["advertisement_enabled"],
            "callback_verified": &discovery["reachable"],
            "port_mapping_enabled": &discovery["port_mapping_enabled"],
            "port_mapping_protocol": &discovery["port_mapping_protocol"],
            "port_mapping_lease": &discovery["port_mapping_lease"],
            "port_mapping_reachable": &discovery["port_mapping_reachable"],
            "port_mapping_failure_code": &discovery["port_mapping_failure_code"],
            "port_mapping_external_port": &discovery["port_mapping_external_port"],
        }) } else { Value::Null },
        "local_height": if chain_known { &value["height"] } else { &Value::Null },
        "tip": if chain_known { &value["tip"] } else { &Value::Null },
        "run_id": if current || clean { &value["run_id"] } else { &Value::Null },
        "hashrate": if current { json!({
            "current_hps": &value["pow_hashes_per_second"],
            "one_minute_hps": &value["pow_hashes_per_second_1m"],
            "ten_minutes_hps": &value["pow_hashes_per_second_10m"],
        }) } else { Value::Null },
        "pow_attempts": if current || clean { &value["pow_attempts"] } else { &Value::Null },
        "mining_accounting": if current || clean { &value["mining_accounting"] } else { &Value::Null },
        "threads": if current || clean { &value["pow_search_threads"] } else { &Value::Null },
        "randomx_mode": if current || clean { &value["pow_mode"] } else { &Value::Null },
        "template_timing": if current || clean { &value["template_timing"] } else { &Value::Null },
        "session_mined_blocks": if current || clean { &value["mined_blocks"] } else { &Value::Null },
        "session_last_mined_height": if current || clean { &value["last_mined_height"] } else { &Value::Null },
        "last_mined_unix_ms": if current || clean { &value["last_mined_unix_ms"] } else { &Value::Null },
        "checkpoint_effective_height": if chain_known { &value["checkpoint_effective_height"] } else { &Value::Null },
        "stall_alarm": if current { &value["pow_stall"] } else { &Value::Null },
        "watchdog_restarts": if current || clean { &value["pow_restarts"] } else { &Value::Null },
        "watchdog_waiting_for_worker": if current { &value["pow_restart_waiting_for_worker"] } else { &Value::Null },
        "proof_retention": if current || clean { &value["proof_retention"] } else { &Value::Null },
        "production_failure": if current || clean { &value["production_failure_code"] } else { &Value::Null },
    })
}

fn project_upload(upload: &Value) -> Value {
    if !upload.is_object() {
        return Value::Null;
    }
    json!({
        "served_bytes": upload["served_bytes"].as_u64(),
        "used_bytes": upload["used_bytes"].as_u64(),
        "limit_bytes": upload["limit_bytes"].as_u64(),
        "window_seconds": upload["window_seconds"].as_u64(),
        "recent_block_served_bytes": upload["recent_block_served_bytes"].as_u64(),
        "bootstrap_served_bytes": upload["bootstrap_served_bytes"].as_u64(),
    })
}

pub(super) fn field(value: &Value) -> String {
    match value {
        Value::Null => "unavailable".into(),
        Value::String(text) => text.chars().filter(|ch| !ch.is_control()).collect(),
        other => other.to_string(),
    }
}

pub(super) fn gib(value: &Value) -> String {
    value.as_u64().map_or_else(
        || "unavailable".into(),
        |bytes| {
            let mib = bytes / (1024 * 1024);
            format!("{}.{:02} GiB", mib / 1024, mib % 1024 * 100 / 1024)
        },
    )
}

pub(super) fn selection_reason(reason: &Value) -> &'static str {
    match reason.as_str() {
        Some("fast_mode_threshold_met") => "available memory meets the fast-mode threshold",
        Some("below_fast_mode_threshold") => "available memory is below the fast-mode threshold",
        Some("fast_mode_threshold_unconfigured") => {
            "the fast-mode memory threshold is unconfigured"
        }
        Some("manual_fast") => "fast mode was selected in configuration",
        Some("manual_light") => "light mode was selected in configuration",
        Some("available_memory_unavailable") => "available memory could not be determined",
        _ => "unavailable",
    }
}

pub(super) fn reward_line(status: &Value) -> String {
    let mode = status["reward_mode"]
        .as_str()
        .and_then(|text| siworld_native_node::state::RewardMode::from_name(text).ok())
        .map_or("unconfigured", super::config::reward_label);
    format!("Reward mode: {mode}")
}

pub(super) fn mining_hold_hint(status: &Value) -> Option<&'static str> {
    match status["mining_hold_code"].as_str()? {
        "mandatory_update_required" => {
            Some("Mining paused. A required update is due. Run siworld-miner update.")
        }
        "update_policy_unavailable" => Some(
            "Mining paused. Update policy could not be verified. Check the update state and run siworld-miner update --check.",
        ),
        _ => None,
    }
}

pub(super) fn search_rates(status: &Value) -> [String; 3] {
    if mining_hold_hint(status).is_some() {
        return ["paused".into(), "paused".into(), "paused".into()];
    }
    let rates = &status["hashrate"];
    let render = |field: &str| match rates[field].as_u64() {
        Some(0) => "<1 H/s".into(),
        Some(rate) => format!("{rate} H/s"),
        None if status["running"] != true || status["phase"] == "stale" => "unavailable".into(),
        None if field == "current_hps" && status["pow_attempts"].as_u64().unwrap_or(0) > 0 => {
            "no recent search".into()
        }
        None => "collecting samples".into(),
    };
    [
        render("current_hps"),
        render("one_minute_hps"),
        render("ten_minutes_hps"),
    ]
}

pub(super) fn p2p_line(status: &Value) -> Option<String> {
    let p2p = &status["p2p"];
    if p2p["mode"] == "pinned_only" {
        let connected = field(&p2p["connected_peers"]);
        let configured = field(&p2p["configured_peers"]);
        let unavailable = if p2p["reason"] == "pinned_peers_unavailable" {
            " (no pinned peers connected)"
        } else {
            ""
        };
        return Some(format!(
            "Pinned P2P peers: {connected}/{configured}{unavailable}"
        ));
    }
    if p2p["port_mapping_enabled"] == true {
        let port = p2p["listen_port"].as_u64().map_or_else(
            || "P2P port mapping".into(),
            |port| format!("P2P TCP port {port} mapping"),
        );
        let state = if p2p["port_mapping_reachable"] == true {
            "callback verified"
        } else if p2p["port_mapping_lease"] == true {
            "lease active, reachability unverified"
        } else {
            "no active lease"
        };
        let detail = p2p["port_mapping_protocol"]
            .as_str()
            .into_iter()
            .chain(p2p["port_mapping_failure_code"].as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(if detail.is_empty() {
            format!("{port}: {state}")
        } else {
            format!("{port}: {state} ({detail})")
        });
    }
    let port = p2p["listen_port"].as_u64()?;
    let verification = if p2p["callback_verified"] == true {
        "callback verified"
    } else if p2p["advertisement_enabled"] == true {
        "awaiting callback"
    } else {
        "advertisement disabled"
    };
    Some(format!("P2P TCP port {port} ({verification})"))
}

pub(super) fn reachability_line(status: &Value) -> &'static str {
    let p2p = &status["p2p"];
    match p2p["listening"].as_bool() {
        Some(false) => "Connections from other nodes: off (outbound only)",
        Some(true) if p2p["externally_reachable"] == true => {
            "Connections from other nodes: open to the internet (verified)"
        }
        Some(true)
            if p2p["inbound_connections"]
                .as_u64()
                .is_some_and(|count| count > 0) =>
        {
            "Connections from other nodes: connected; internet unverified"
        }
        Some(true) => "Connections from other nodes: listening; internet unverified",
        None if status["running"] == false => "Connections from other nodes: miner stopped",
        None => "Connections from other nodes: waiting for current status",
    }
}

pub(super) fn render(status: &Value) -> String {
    let [current, minute, ten_minutes] = search_rates(status);
    let hardware = &status["hardware"];
    let reason = selection_reason(&status["randomx_selection_reason"]);
    let recommended = selection_reason(&hardware["mode_reason"]);
    let mut report = format!(
        "{}\nState: {}\nSearch hashrate (current / 1 min / 10 min): {current} / {minute} / {ten_minutes}\nSearch threads: {}\nRandomX mode: {} ({reason})\nCPU: {} ({} physical / {} logical)\nMemory (total / OS available / effective available): {} / {} / {}\nMiner RSS: {}\nRecommended: {} search threads (maximum {}), {} mode ({recommended})\nLocal height: {}\nSync status: {}\nConnected peers: {}\nBlocks mined this run: {}\nLast mined block timestamp (Unix ms): {}\nEffective checkpoint height: {}\nReceiving short address: {}\nStall alarm: {}\nWatchdog restarts: {}\nProduction failure: {}\n",
        reward_line(status),
        field(&status["phase"]),
        field(&status["threads"]),
        field(&status["randomx_mode"]),
        field(&hardware["cpu_model"]),
        field(&hardware["physical_cores"]),
        field(&hardware["logical_cores"]),
        gib(&hardware["total_memory_bytes"]),
        gib(&hardware["available_memory_bytes"]),
        gib(&hardware["effective_available_memory_bytes"]),
        gib(&status["miner_rss_bytes"]),
        field(&hardware["recommended_threads"]),
        field(&hardware["maximum_threads"]),
        field(&hardware["recommended_mode"]),
        field(&status["local_height"]),
        field(&status["sync_status"]),
        field(&status["connections"]),
        field(&status["session_mined_blocks"]),
        field(&status["last_mined_unix_ms"]),
        field(&status["checkpoint_effective_height"]),
        field(&status["receiving_short_address"]),
        field(&status["stall_alarm"]),
        field(&status["watchdog_restarts"]),
        field(&status["production_failure"]),
    );
    let p2p = &status["p2p"];
    if p2p.is_object() {
        let inbound = field(&p2p["inbound_connections"]);
        let limit = field(&p2p["inbound_limit"]);
        report.push_str(&format!("Inbound peers: {inbound}/{limit}\n"));
    }
    if let Some(hint) = mining_hold_hint(status) {
        report.push_str(hint);
        report.push('\n');
    }
    report.push_str(reachability_line(status));
    report.push('\n');
    if let Some(hint) = status["p2p_listener_hint"].as_str() {
        report.push_str(hint);
        report.push('\n');
    }
    if let Some(warning) = p2p["neighbor_diversity"]["warning"].as_str() {
        let reason = match warning {
            "few_neighbors" => "too few recently active full peers",
            "concentrated_network_groups" => {
                "full peers are concentrated in too few network groups"
            }
            _ => "peer diversity below threshold",
        };
        report.push_str(&format!("P2P diversity warning: {reason}\n"));
    }
    if let Some(p2p) = p2p_line(status) {
        report.push_str(&p2p);
        report.push('\n');
    }
    let upload = &status["mesh_upload"];
    if upload.is_object() {
        report.push_str(&format!(
            "P2P data served: {} B (recent blocks {} B, signed bootstrap {} B)\nP2P upload budget: {}/{} B in {} s\n",
            field(&upload["served_bytes"]),
            field(&upload["recent_block_served_bytes"]),
            field(&upload["bootstrap_served_bytes"]),
            field(&upload["used_bytes"]),
            field(&upload["limit_bytes"]),
            field(&upload["window_seconds"]),
        ));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_hold_keeps_ready_state_and_labels_search_paused() {
        let frame = json!({
            "phase": "update_paused", "updated_unix_ms": 1000, "ready": true,
            "state_available": true, "height": 120, "pow_attempts": 200,
            "mining_hold_code": "mandatory_update_required",
        });
        let status = project(Some(&frame), true, 1000);
        assert_eq!(status["ready"], true);
        assert_eq!(status["pow_attempts"], 200);
        assert_eq!(search_rates(&status), ["paused", "paused", "paused"]);
        assert!(render(&status).contains("Run siworld-miner update."));
    }

    #[test]
    fn inbound_status_reports_authenticated_connections_and_verified_reachability() {
        let mut frame = json!({
            "phase": "ready", "updated_unix_ms": 1000, "inbound_listener": true,
            "connections": 7, "inbound_connections": 6,
            "peer_round_observation": {"mesh_discovery": {
                "inbound_limit": 32, "listen_port": 40201, "reachable": false,
                "port_mapping_enabled": true, "port_mapping_lease": true
            }}
        });
        let status = project(Some(&frame), true, 1000);
        assert_eq!(status["connections"], 7);
        assert_eq!(status["p2p"]["inbound_connections"], 6);
        assert_eq!(status["p2p"]["inbound_limit"], 32);
        assert_eq!(status["p2p"]["externally_reachable"], false);
        assert!(status["p2p_listener_hint"].is_null());
        assert!(render(&status).contains("Inbound peers: 6/32"));
        assert!(render(&status).contains("P2P TCP port 40201 mapping:"));
        assert!(render(&status).contains("connected; internet unverified"));

        frame["inbound_connections"] = json!(0);
        let waiting = project(Some(&frame), true, 1000);
        assert!(render(&waiting).contains("listening; internet unverified"));
        frame["peer_round_observation"]["mesh_discovery"]["reachable"] = json!(true);
        assert!(
            render(&project(Some(&frame), true, 1000)).contains("open to the internet (verified)")
        );

        frame["inbound_listener"] = json!(false);
        let disabled = project(Some(&frame), true, 1000);
        assert!(disabled["p2p_listener_hint"].is_string());
        assert!(render(&disabled).contains("off (outbound only)"));
        let stale = project(Some(&frame), true, 17000);
        assert!(stale["p2p"].is_null());
        assert!(render(&stale).contains("waiting for current status"));
    }

    #[test]
    fn initial_status_waits_for_network_diagnostics_before_reporting_reachability() {
        let frame = json!({"phase": "starting", "updated_unix_ms": 1000, "inbound_listener": true});
        let starting = project(Some(&frame), true, 1000);
        assert!(starting["p2p"].is_null());
        assert!(render(&starting).contains("waiting for current status"));
        assert!(render(&project(None, false, 1000)).contains("miner stopped"));
    }

    #[test]
    fn status_reports_peer_scoring_and_bounded_diversity_diagnostics() {
        let frame = json!({
            "phase": "ready", "updated_unix_ms": 1000,
            "peer_round_observation": {"mesh_discovery": {
                "optional_features": {"peer_scoring": true},
                "neighbor_diversity": {
                    "warning": "concentrated_network_groups", "recent_full_neighbors": 2,
                    "network_groups": 1, "recovery_checks": 3, "recovery": "at_capacity",
                    "endpoint": "192.0.2.1:40201"
                }
            }}
        });
        let status = project(Some(&frame), true, 1000);
        assert_eq!(status["p2p"]["peer_scoring_enabled"], true);
        assert_eq!(status["p2p"]["neighbor_diversity"]["network_groups"], 1);
        assert_eq!(
            status["p2p"]["neighbor_diversity"]["recovery"],
            "at_capacity"
        );
        assert!(!status.to_string().contains("192.0.2.1"));
        assert!(render(&status).contains("full peers are concentrated"));
        assert!(project(Some(&frame), true, 17000)["p2p"].is_null());
    }

    #[test]
    fn template_timing_is_exposed_only_for_the_current_or_clean_run() {
        let mut frame = json!({
            "phase": "mining", "updated_unix_ms": 1000,
            "template_timing": {
                "parent_id": "01".repeat(32), "template_height": 12,
                "stages_us": {"prepare_work_to_first_hash_us": 91}
            }
        });
        assert_eq!(
            project(Some(&frame), true, 1000)["template_timing"],
            frame["template_timing"]
        );
        assert!(project(Some(&frame), true, 17000)["template_timing"].is_null());
        frame["phase"] = json!("stopped");
        assert_eq!(
            project(Some(&frame), false, 17000)["template_timing"],
            frame["template_timing"]
        );
    }

    #[test]
    fn mining_accounting_is_exposed_for_the_current_or_clean_run() {
        let mut frame = json!({
            "phase": "mining", "updated_unix_ms": 1000,
            "mining_accounting": {"expected_hits": 2.5, "local_produced": 2, "canonical_accepted": 1, "discarded": 1}
        });
        assert_eq!(
            project(Some(&frame), true, 1000)["mining_accounting"],
            frame["mining_accounting"]
        );
        assert!(project(Some(&frame), true, 17000)["mining_accounting"].is_null());
        frame["phase"] = json!("stopped");
        assert_eq!(
            project(Some(&frame), false, 17000)["mining_accounting"],
            frame["mining_accounting"]
        );
    }

    #[test]
    fn mesh_rates_preserve_units_warmup_and_stale_status() {
        let mut frame = json!({
            "phase": "mining", "state_available": true, "height": 10, "ready": true,
            "updated_unix_ms": 10_000, "pow_search_threads": 2, "pow_mode": "light",
            "pow_attempts": 0, "pow_hashes_per_second": null, "pow_hashes_per_second_1m": null,
            "pow_hashes_per_second_10m": null,
        });
        assert_eq!(
            search_rates(&project(Some(&frame), true, 10_000)),
            ["collecting samples"; 3]
        );
        frame["pow_attempts"] = json!(500);
        frame["pow_hashes_per_second"] = json!(1200);
        frame["pow_hashes_per_second_1m"] = json!(1150);
        let current = project(Some(&frame), true, 10_000);
        assert_eq!(
            search_rates(&current),
            ["1200 H/s", "1150 H/s", "collecting samples"]
        );
        assert_eq!(current["randomx_mode"], "light");
        frame["pow_hashes_per_second"] = Value::Null;
        frame["pow_hashes_per_second_10m"] = json!(1100);
        assert_eq!(
            search_rates(&project(Some(&frame), true, 10_000)),
            ["no recent search", "1150 H/s", "1100 H/s"]
        );
        assert_eq!(
            search_rates(&project(Some(&frame), true, 26_000)),
            ["unavailable"; 3]
        );
        frame["phase"] = json!("stopped");
        let stopped = project(Some(&frame), false, 26_000);
        assert_eq!(stopped["local_height"], 10);
        assert_eq!(search_rates(&stopped), ["unavailable"; 3]);
    }

    #[test]
    fn upload_status_uses_fresh_public_counters_and_preserves_zero() {
        let now = 30_000;
        let mut native = json!({"updated_unix_ms": now, "phase": "networking"});
        assert!(project(Some(&native), true, now)["mesh_upload"].is_null());
        native["mesh_upload"] = json!({
            "served_bytes": 0, "used_bytes": 8, "limit_bytes": 64, "window_seconds": 60,
            "recent_block_served_bytes": 0, "bootstrap_served_bytes": 0,
            "endpoint": "192.0.2.1:9000",
        });
        let status = project(Some(&native), true, now);
        let upload = &status["mesh_upload"];
        assert_eq!(upload["served_bytes"], 0);
        assert_eq!(upload["used_bytes"], 8);
        assert_eq!(upload["limit_bytes"], 64);
        assert_eq!(upload["window_seconds"], 60);
        assert!(upload.get("endpoint").is_none());
        let report = render(&status);
        assert!(report.contains("P2P data served: 0 B (recent blocks 0 B, signed bootstrap 0 B)"));
        assert!(report.contains("P2P upload budget: 8/64 B in 60 s"));
        assert!(!report.contains("192.0.2.1"));

        native["mesh_upload"]["served_bytes"] = json!(18);
        native["mesh_upload"]["recent_block_served_bytes"] = json!(13);
        native["mesh_upload"]["bootstrap_served_bytes"] = json!(5);
        let report = render(&project(Some(&native), true, now));
        assert!(
            report.contains("P2P data served: 18 B (recent blocks 13 B, signed bootstrap 5 B)")
        );

        let stale = project(Some(&native), true, now + 15_001);
        assert!(stale["mesh_upload"].is_null());
        assert!(!render(&stale).contains("P2P data served:"));
        assert!(project(Some(&native), false, now)["mesh_upload"].is_null());
    }
}
