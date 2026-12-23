// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What `grdr status` prints from a daemon `Status` reply.

use std::process::ExitCode;

use grdr_wire::messages::{DaemonHealthSummary, WireEnforcementMode};
use grdr_wire::peer_auth::Profile;
use serde::Serialize;

use super::{CLI_API_VERSION, CliEnvelope};
use crate::brand::brand_paths;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum SubsystemHealthState {
    Running,
    Stopped,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusPayload<'a> {
    profile: &'static str,
    pid: u32,
    floor_digest: &'a str,
    degraded_reason: &'a str,
    key_custody_tier: &'a str,
    daemon_version: Option<&'a str>,
    enforcement_mode: Option<&'static str>,
    stale_bundle: Option<bool>,
    kill_switch_active: bool,
    active_pack_ids: &'a [String],
    engine: SubsystemHealthState,
    uplink: SubsystemHealthState,
    updater: SubsystemHealthState,
    spool_bytes: u64,
    gap_count: u64,
    rss_bytes: u64,
    receipts_total: u64,
    details: serde_json::Value,
}

fn extract_updater_status(updater_alive: bool, details: &serde_json::Value) -> String {
    if updater_alive {
        "running".to_owned()
    } else if let Some(code) = details
        .get("updater_journal_key_error")
        .and_then(|v| v.as_str())
    {
        format!("stopped ({code})")
    } else {
        "stopped".to_owned()
    }
}

fn extract_key_custody_tier(details: &serde_json::Value) -> &str {
    details
        .get("key_custody_tier")
        .and_then(|v| v.as_str())
        .or_else(|| {
            details
                .get("device_key")
                .and_then(|dk| dk.get("custody_tier"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("unknown")
}

fn enforcement_mode_label(health: &DaemonHealthSummary) -> Option<&'static str> {
    WireEnforcementMode::try_from(health.enforcement_mode)
        .ok()?
        .to_model()
        .map(grdr_model::Mode::label)
}

fn bundle_label(stale_bundle: Option<bool>) -> &'static str {
    match stale_bundle {
        Some(true) => "stale",
        Some(false) => "current",
        None => "unknown",
    }
}

fn subsystem_state(alive: bool) -> SubsystemHealthState {
    if alive {
        SubsystemHealthState::Running
    } else {
        SubsystemHealthState::Stopped
    }
}

pub(super) fn print_status_success(
    json: bool,
    profile: Profile,
    health: &DaemonHealthSummary,
    details: serde_json::Value,
) -> ExitCode {
    let profile_label = match profile {
        Profile::Protected => "protected",
        Profile::User => "user",
        Profile::Inherited => "inherited",
    };
    let key_custody_tier = extract_key_custody_tier(&details);
    if json {
        let env = CliEnvelope {
            api_version: CLI_API_VERSION,
            kind: "daemon.status",
            data: StatusPayload {
                profile: profile_label,
                pid: health.pid,
                floor_digest: &health.floor_digest,
                degraded_reason: &health.degraded_reason,
                key_custody_tier,
                daemon_version: health.daemon_version.as_deref(),
                enforcement_mode: enforcement_mode_label(health),
                stale_bundle: health.stale_bundle,
                kill_switch_active: health.kill_switch_active,
                active_pack_ids: &health.active_pack_ids,
                engine: subsystem_state(health.engine_alive),
                uplink: subsystem_state(health.uplink_alive),
                updater: subsystem_state(health.updater_alive),
                spool_bytes: health.spool_bytes,
                gap_count: health.gap_count,
                rss_bytes: health.rss_bytes,
                receipts_total: health.receipts_total,
                details: details.clone(),
            },
        };
        match serde_json::to_string_pretty(&env) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("GRDR-CLI-0004: failed serializing daemon status JSON: {err}");
                return crate::cli_term::ExitStatusCode::NegativeAnswer.into_exit_code();
            }
        }
        return ExitCode::SUCCESS;
    }
    let brand_short = brand_paths().map_or(grdr_strings::BRAND_SHORT_NAME, |p| p.short_name);
    let device_id = details
        .get("device_id")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let hostname = details
        .get("hostname")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let epoch = details.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0);
    let packs_count = details
        .get("packs_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let grants_count = details
        .get("grants_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let uplink_state = details
        .get("uplink")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let agent_count = details
        .get("discovery")
        .and_then(|d| d.get("agents"))
        .and_then(|a| a.as_array())
        .map_or(0, Vec::len);
    let active_packs = if health.active_pack_ids.is_empty() {
        "none reported".to_owned()
    } else {
        health.active_pack_ids.join(", ")
    };
    let updater_status = extract_updater_status(health.updater_alive, &details);
    println!(
        "{brand_short} daemon status ({profile_label})\nDevice: {device_id} ({hostname}) | PID: {} | Epoch: {epoch} | Key custody: {key_custody_tier}\nVersion: {} | Mode: {} | Rule bundle: {} | Kill switch: {}\nEngine: {} | Uplink: {} ({uplink_state}) | Updater: {updater_status}\nPacks: {packs_count} ({}) | Active grants: {grants_count} | Receipts: {} | Discovered agents: {agent_count}",
        health.pid,
        health.daemon_version.as_deref().unwrap_or("unavailable"),
        enforcement_mode_label(health).unwrap_or("unavailable"),
        bundle_label(health.stale_bundle),
        if health.kill_switch_active {
            "active"
        } else {
            "off"
        },
        if health.engine_alive {
            "running"
        } else {
            "stopped"
        },
        if health.uplink_alive {
            "running"
        } else {
            "stopped"
        },
        active_packs,
        health.receipts_total,
    );
    for line in crate::status_inventory::lines(&details) {
        println!("{line}");
    }
    let gaps = crate::sensor_coverage::gaps_from_details(&details);
    for block in crate::sensor_coverage::render_gaps(&gaps) {
        println!("{block}");
    }
    crate::update_cli::print_daemon_update_summary(&details);
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_extracts_device_key_custody_tier_with_safe_default() {
        let tpm = serde_json::json!({ "key_custody_tier": "hardware-tpm" });
        assert_eq!(extract_key_custody_tier(&tpm), "hardware-tpm");

        let enclave = serde_json::json!({ "device_key": { "custody_tier": "secure-enclave" } });
        assert_eq!(extract_key_custody_tier(&enclave), "secure-enclave");

        let fallback = serde_json::json!({ "key_custody_tier": "software-fallback" });
        assert_eq!(extract_key_custody_tier(&fallback), "software-fallback");

        assert_eq!(extract_key_custody_tier(&serde_json::json!({})), "unknown");
    }

    #[test]
    fn a_mode_the_daemon_did_not_report_has_no_label() {
        let mut health = DaemonHealthSummary::default();
        assert_eq!(enforcement_mode_label(&health), None);
        health.enforcement_mode = WireEnforcementMode::Ask as i32;
        assert_eq!(enforcement_mode_label(&health), Some("Ask"));
        health.enforcement_mode = 99;
        assert_eq!(enforcement_mode_label(&health), None);
    }

    #[test]
    fn an_unknown_bundle_is_not_called_current() {
        assert_eq!(bundle_label(Some(true)), "stale");
        assert_eq!(bundle_label(Some(false)), "current");
        assert_eq!(bundle_label(None), "unknown");
    }

    #[test]
    fn status_formats_updater_start_error_when_stopped() {
        let stopped_err = serde_json::json!({ "updater_journal_key_error": "GRDR-UPDATER-0021" });
        assert_eq!(
            extract_updater_status(false, &stopped_err),
            "stopped (GRDR-UPDATER-0021)"
        );
        assert_eq!(extract_updater_status(true, &stopped_err), "running");
        assert_eq!(
            extract_updater_status(false, &serde_json::json!({})),
            "stopped"
        );
    }
}
