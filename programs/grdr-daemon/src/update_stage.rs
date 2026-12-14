// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded update staging copy and updater verification/activation IPC helpers.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_peer_os::fs_open::{OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file};
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
use grdr_update::{RootMetadata, SignedMetadata};
use grdr_wire::install_settings::InstallSettings;
use grdr_wire::messages::{UpdaterCommandFrame, UplinkCommandFrame};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::runtime_loops::ready_uplink_link;
use crate::state::{DaemonState, now_wall};
use crate::update_commands::enqueue_failure_report_if_needed;

const MAX_STAGED_COPY_BYTES: usize = 134_217_728;

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct StagedPollOutcome {
    #[serde(default)]
    pub(crate) staging_dir: PathBuf,
    #[serde(default)]
    pub(crate) staged_files: Vec<String>,
    #[serde(default)]
    pub(crate) staged_target_rel_path: Option<String>,
    #[serde(default)]
    pub(crate) staged_delta_rel_path: Option<String>,
    #[serde(default)]
    pub(crate) skipped_reason: Option<String>,
}

pub(crate) fn run_uplink_poll(
    state: &DaemonState,
    directive: &Value,
) -> Result<StagedPollOutcome, String> {
    let payload = serde_json::to_vec(directive).map_err(|e| e.to_string())?;
    let Some(link) = ready_uplink_link(state) else {
        return Err("uplink worker unavailable for update poll".to_owned());
    };
    let reply = link
        .send_uplink_command(UplinkCommandFrame {
            command_id: format!("poll-upd-{}", now_wall().as_second()),
            action: "poll_updates".to_owned(),
            lane: "update".to_owned(),
            seq_hint: 0,
            payload,
        })
        .map_err(|e| e.to_string())?;
    let Some(grdr_wire::frame::WirePayload::UplinkEvent(ev)) = reply.payload else {
        return Err("unexpected uplink reply on poll_updates".to_owned());
    };
    if !ev.degraded_reason.is_empty() && ev.checkin_blob.is_empty() {
        return Err(ev.degraded_reason);
    }
    serde_json::from_slice::<StagedPollOutcome>(&ev.checkin_blob)
        .map_err(|e| format!("decode poll_updates outcome: {e}"))
}

pub(crate) fn resolve_consistent_snapshots(
    settings: &InstallSettings,
    repo_dir: &Path,
    pinned_root_path: Option<&Path>,
) -> Result<bool, String> {
    let staged_root = read_staged_root_consistent_snapshot(repo_dir)?;
    let root_flag = match (staged_root, pinned_root_path) {
        (Some(val), _) => Some(val),
        (None, Some(path)) => read_optional_root_consistent_snapshot(path)?,
        (None, None) => None,
    };
    match (root_flag, settings.consistent_snapshots) {
        (Some(root_val), Some(cfg_val)) if root_val != cfg_val => Err(format!(
            "install.toml consistent_snapshots ({cfg_val}) conflicts with root metadata consistent_snapshot ({root_val})"
        )),
        (Some(root_val), _) => Ok(root_val),
        (None, Some(cfg_val)) => Ok(cfg_val),
        (None, None) => Ok(false),
    }
}

fn read_staged_root_consistent_snapshot(repo_dir: &Path) -> Result<Option<bool>, String> {
    if let Some(flag) = read_optional_root_consistent_snapshot(&repo_dir.join("root.json"))? {
        return Ok(Some(flag));
    }
    let entries = match std::fs::read_dir(repo_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read_dir {}: {e}", repo_dir.display())),
    };
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(stem) = name_str.strip_suffix(".root.json")
            && let Ok(ver) = stem.parse::<u64>()
            && best.as_ref().is_none_or(|(b, _)| ver > *b)
        {
            best = Some((ver, entry.path()));
        }
    }
    match best {
        Some((_, path)) => read_optional_root_consistent_snapshot(&path),
        None => Ok(None),
    }
}

fn read_optional_root_consistent_snapshot(path: &Path) -> Result<Option<bool>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let bytes = read_bounded_regular(path)?;
            let root: SignedMetadata<RootMetadata> = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            Ok(root.signed.consistent_snapshot)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

pub(crate) fn send_verify_tuf_repo(
    state: &DaemonState,
    repo_dir: &Path,
    device_id: &str,
    target_path: &str,
    settings: &InstallSettings,
    pinned_root_path: Option<&Path>,
) -> Result<Value, String> {
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return Err("updater worker unavailable".to_owned());
    };
    let consistent_snapshots = resolve_consistent_snapshots(settings, repo_dir, pinned_root_path)?;
    let payload = serde_json::to_vec(&json!({
        "repo_dir": repo_dir,
        "device_id": device_id,
        "target_path": target_path,
        "consistent_snapshots": consistent_snapshots,
    }))
    .map_err(|e| e.to_string())?;
    let reply = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: "verify-tuf".to_owned(),
            action: "verify_tuf_repo".to_owned(),
            security_floor: 0,
            payload,
        })
        .map_err(|e| e.to_string())?;
    match reply.payload {
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) if ev.ok => {
            Ok(serde_json::from_str::<Value>(&ev.detail).unwrap_or(Value::Null))
        }
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) => {
            Err(format!("{}: {}", ev.error_code, ev.detail))
        }
        _ => Err("unexpected verify_tuf_repo reply".to_owned()),
    }
}

pub(crate) fn send_verify_and_activate(
    state: &DaemonState,
    updater_stage: &Path,
    target_rel: &str,
    channel: &str,
    poll_target: &StagedPollOutcome,
) -> Result<(), String> {
    let ts: Value = read_staged_json(&updater_stage.join("timestamp.json"))?;
    let snap: Value = read_staged_json(&updater_stage.join("snapshot.json"))?;
    let targets: Value = read_staged_json(&updater_stage.join("targets.json"))?;
    let binaries_targets: Option<Value> =
        read_staged_json(&updater_stage.join("binaries.json")).ok();
    let compat: Option<Value> =
        read_staged_json(&updater_stage.join("compat-matrix.dsse.json")).ok();
    let dsse: Value = read_staged_json(&updater_stage.join(format!("{target_rel}.dsse.json")))?;
    let freshness: Option<Value> =
        read_staged_json(&updater_stage.join(format!("{target_rel}.freshness.json"))).ok();
    let component_name = target_rel
        .rsplit('/')
        .next()
        .unwrap_or("grdr")
        .split('.')
        .next()
        .unwrap_or("grdr")
        .to_owned();
    let staged_rel = PathBuf::from("staging").join(
        poll_target
            .staged_target_rel_path
            .as_deref()
            .unwrap_or(target_rel),
    );
    let delta_rel = poll_target
        .staged_delta_rel_path
        .as_deref()
        .map(|d| PathBuf::from("staging").join(d));
    let payload = serde_json::to_vec(&json!({
        "channel": channel,
        "target_path": target_rel,
        "component_name": component_name,
        "staged_pack_path": staged_rel,
        "delta_patch_path": delta_rel,
        "timestamp": ts,
        "snapshot": snap,
        "targets": targets,
        "binaries_targets": binaries_targets,
        "freshness": freshness,
        "dsse_envelope": dsse,
        "compat_matrix_dsse": compat,
    }))
    .map_err(|e| e.to_string())?;
    let Some(link) = crate::child_loop::live_link(&state.updater_child) else {
        return Err("updater worker unavailable".to_owned());
    };
    let reply = link
        .send_updater_command(UpdaterCommandFrame {
            command_id: "verify-activate".to_owned(),
            action: "verify_and_activate".to_owned(),
            security_floor: 0,
            payload,
        })
        .map_err(|e| e.to_string())?;
    match reply.payload {
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) if ev.ok => Ok(()),
        Some(grdr_wire::frame::WirePayload::UpdaterEvent(ev)) => {
            let _ = enqueue_failure_report_if_needed(state, channel, &ev.error_code, &ev.detail);
            Err(format!("{}: {}", ev.error_code, ev.detail))
        }
        _ => Err("unexpected verify_and_activate reply".to_owned()),
    }
}

fn signed_targets_map<'a>(
    val: &'a Value,
    source_name: &str,
) -> Result<&'a serde_json::Map<String, Value>, String> {
    val.pointer("/signed/targets")
        .and_then(|v| v.as_object())
        .ok_or_else(|| format!("staged {source_name} missing signed.targets object"))
}

pub(crate) fn select_candidate_target_path(updater_stage: &Path) -> Result<String, String> {
    let binaries_json = updater_stage.join("binaries.json");
    match std::fs::symlink_metadata(&binaries_json) {
        Ok(_) => {
            let bytes = read_bounded_regular(&binaries_json)?;
            if !bytes.is_empty() {
                let val: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("parse {}: {e}", binaries_json.display()))?;
                let targets = signed_targets_map(&val, "binaries.json")?;
                if !targets.is_empty() {
                    return pick_candidate_target(targets, "binaries.json");
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", binaries_json.display())),
    }
    let targets_json = updater_stage.join("targets.json");
    let val = read_staged_json(&targets_json)?;
    let targets = signed_targets_map(&val, "targets.json")?;
    pick_candidate_target(targets, "targets.json")
}

fn pick_candidate_target(
    targets: &serde_json::Map<String, Value>,
    source_name: &str,
) -> Result<String, String> {
    let os_tag = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let arch_tag = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let selected = targets
        .iter()
        .find(|(k, _)| {
            k.contains(os_tag) && (k.contains(arch_tag) || k.contains(std::env::consts::ARCH))
        })
        .map(|(k, _)| k.clone())
        .or_else(|| targets.keys().next().cloned())
        .ok_or_else(|| format!("staged {source_name} contains zero targets"))?;
    grdr_update::validate_staged_rel_path(&selected).map_err(|e| e.to_string())?;
    Ok(selected)
}

fn read_staged_json(path: &Path) -> Result<Value, String> {
    let bytes = read_bounded_regular(path)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn read_bounded_regular(path: &Path) -> Result<Vec<u8>, String> {
    check_no_ancestor_symlinks(path).map_err(|e| {
        format!(
            "refusing symlink/reparse ancestor for {}: {e}",
            path.display()
        )
    })?;
    let f = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open nofollow {}: {e}", path.display()))?;
    let cap = u64::try_from(MAX_STAGED_COPY_BYTES).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    f.take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if out.len() > MAX_STAGED_COPY_BYTES {
        return Err(format!("staged file exceeds {MAX_STAGED_COPY_BYTES} bytes"));
    }
    Ok(out)
}

pub(crate) fn copy_rel_files_bounded(
    src_dir: &Path,
    dst_dir: &Path,
    files: &[String],
) -> Result<(), String> {
    for rel in files {
        grdr_update::ensure_staged_rel_parent_dir(dst_dir, rel).map_err(|e| e.to_string())?;
        let src = src_dir.join(rel);
        let dst = dst_dir.join(rel);
        let bytes = read_bounded_regular(&src)?;
        atomic_write_private_in_verified_dir(&dst, &bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "update_stage_tests.rs"]
mod tests;
