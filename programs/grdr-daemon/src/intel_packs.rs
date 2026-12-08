// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Organisation intel packs: signed `org-intel` envelopes placed in `<data-dir>/intel-packs` or
//! delivered by fleet check-in (design/14 section 8.2). The daemon checks each envelope against
//! trusted keys, signer role bounds, expiry, and watermark monotonicity, hands only verified pack
//! text and declared mode to the engine, and records `GRDR-DAEM-0007` findings on refusal.
//!
//! Organisation intel is additive. A refused pack is logged with a finding and the rest still
//! load. A refused whole set sets `org-intel-refused`. Neither stops the daemon or the engine.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::sha256_hex;
use grdr_intel::{
    OrgIntelSignerRole, OrgIntelVerifyError, OrgIntelWatermark, SignedOrgIntelPack,
    check_org_intel_watermark, parse_signed_org_intel_pack_json, verify_org_intel_pack,
};
use grdr_model::{
    Finding, FindingClass, FindingLifecycle, FindingSeverity, Mode, TrustedKeyInfo,
    keys_without_kernel_object,
};
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::frame::{WireFrame, WirePayload, encode_proto_payload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::engine_findings::append_daemon_finding;
use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{DaemonState, now_wall};
use crate::supervisor::child_link::ChildLink;

pub(crate) const INTEL_PACKS_SUBDIR: &str = "intel-packs";
const INTEL_PACK_EXTENSION: &str = "json";
pub(crate) const ORG_INTEL_REFUSAL_CODE: &str = "GRDR-DAEM-0007";
pub(crate) const ORG_INTEL_DEGRADED_REASON: &str = "org-intel-refused";
const ENGINE_CMD_INTEL_PACKS_SYNC: &str = "intel_packs_sync";
const MAX_FINDING_DEDUP_KEYS: usize = 512;

#[derive(Debug, Serialize)]
struct OrgIntelPackWire {
    name: String,
    pack_json: String,
    mode: Mode,
}

#[derive(Debug, Serialize)]
struct IntelPacksSyncWire {
    packs: Vec<OrgIntelPackWire>,
}

#[derive(Debug, Deserialize)]
struct RefusedOrgIntelPackWire {
    name: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct IntelPacksSyncReport {
    loaded: usize,
    refused: Vec<RefusedOrgIntelPackWire>,
}

#[derive(Debug, Clone)]
struct VerifiedCandidate {
    name: String,
    id: String,
    version: u64,
    signer_role: OrgIntelSignerRole,
    mode: Mode,
    digest: String,
    pack_json: String,
}

#[derive(Debug, Clone)]
struct RefusedRecord {
    dedup_key: String,
    target: String,
    reason: String,
}

#[derive(Debug)]
struct SyncPlan {
    payload: Vec<u8>,
    candidates: Vec<VerifiedCandidate>,
    refusals: Vec<RefusedRecord>,
}

#[derive(Debug)]
struct ExecuteSyncOutcome {
    loaded: usize,
    next_watermarks: BTreeMap<String, OrgIntelWatermark>,
    refusals: Vec<RefusedRecord>,
}

/// Returns whether the live engine needs an org-intel sync after trust key or check-in updates.
pub(crate) fn maybe_sync_org_intel_after_trust_update(child: &ChildLink, state: &DaemonState) {
    let should_sync = {
        let Ok(guard) = state.inner.lock() else {
            return;
        };
        if guard.lifecycle.is_recovery() {
            return;
        }
        guard.org_intel_active_on_engine
            || !guard.org_intel_packs.is_empty()
            || has_drop_dir(&guard.data_dir)
    };
    if should_sync {
        sync_org_intel_packs(child, state);
    }
}

/// Sends verified organisation intel packs (drop folder plus check-in) to the engine. A refused
/// pack emits a `GRDR-DAEM-0007` finding; a refused whole set sets `org-intel-refused`. Neither
/// stops the daemon or the engine.
pub(crate) fn sync_org_intel_packs(child: &ChildLink, state: &DaemonState) {
    let snapshot = {
        let Ok(guard) = state.inner.lock() else {
            tracing::error!("daemon state lock poisoned; org-intel sync skipped");
            return;
        };
        if guard.lifecycle.is_recovery() {
            return;
        }
        (
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.dir_trust,
            guard.device_id.clone(),
            guard.hostname.clone(),
            keys_without_kernel_object(&guard.trusted_keys),
            guard.org_intel_packs.clone(),
            guard.org_intel_watermarks.clone(),
        )
    };
    let (
        data_dir,
        state_dir,
        dir_trust,
        device_id,
        hostname,
        trusted_keys,
        server_packs,
        watermarks,
    ) = snapshot;
    let now = now_wall();

    let (degraded_reason, next_active, updated_watermarks, refusals) = match execute_org_intel_sync(
        child,
        &data_dir,
        &trusted_keys,
        &server_packs,
        &watermarks,
        now,
    ) {
        Ok(outcome) => (
            String::new(),
            outcome.loaded > 0,
            Some(outcome.next_watermarks),
            outcome.refusals,
        ),
        Err(whole_reason) => {
            tracing::warn!("{whole_reason}");
            let rec = RefusedRecord {
                dedup_key: format!("set:{whole_reason}"),
                target: INTEL_PACKS_SUBDIR.to_owned(),
                reason: whole_reason,
            };
            (ORG_INTEL_DEGRADED_REASON.to_owned(), false, None, vec![rec])
        }
    };

    let findings_to_write = apply_sync_state(
        state,
        degraded_reason,
        next_active,
        updated_watermarks,
        refusals,
        &device_id,
        &hostname,
        now,
    );

    for finding in findings_to_write {
        if let Err(err) = append_daemon_finding(&state_dir, dir_trust, &finding) {
            tracing::warn!(error = %err, "org-intel refusal finding not written");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_sync_state(
    state: &DaemonState,
    degraded_reason: String,
    next_active: bool,
    updated_watermarks: Option<BTreeMap<String, OrgIntelWatermark>>,
    refusals: Vec<RefusedRecord>,
    device_id: &str,
    hostname: &str,
    now: Timestamp,
) -> Vec<Finding> {
    let Ok(mut guard) = state.inner.lock() else {
        tracing::error!("daemon state lock poisoned; org-intel state not recorded");
        return Vec::new();
    };
    guard.org_intel_degraded_reason = degraded_reason;
    guard.org_intel_active_on_engine = next_active;
    if let Some(next_wm) = updated_watermarks
        && next_wm != guard.org_intel_watermarks
    {
        guard.org_intel_watermarks = next_wm;
        if !guard.lifecycle.is_recovery()
            && let Err(err) = crate::receipt_audit::persist_snapshot(&mut guard)
        {
            tracing::warn!(error = %err, "org-intel watermarks not persisted");
        }
    }
    let mut findings = Vec::new();
    for item in refusals {
        if guard.org_intel_finding_keys.contains(&item.dedup_key) {
            continue;
        }
        if guard.org_intel_finding_keys.len() >= MAX_FINDING_DEDUP_KEYS {
            guard.org_intel_finding_keys.clear();
        }
        guard.org_intel_finding_keys.insert(item.dedup_key.clone());
        findings.push(build_refusal_finding(device_id, hostname, &item, now));
    }
    findings
}

fn build_refusal_finding(
    device_id: &str,
    hostname: &str,
    item: &RefusedRecord,
    detected_at: Timestamp,
) -> Finding {
    let digest = sha256_hex(item.dedup_key.as_bytes());
    let short = digest.get(..16).unwrap_or(&digest);
    Finding {
        id: format!("fnd-org-intel-{short}"),
        session_id: String::new(),
        device_id: device_id.to_owned(),
        device_name: hostname.to_owned(),
        agent_name: String::new(),
        class: FindingClass::Tamper,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(ORG_INTEL_REFUSAL_CODE.to_owned()),
        title: format!("{ORG_INTEL_REFUSAL_CODE}: organisation intel pack refused"),
        summary: scrub_p8_text(&item.reason),
        target: scrub_p8_text(&item.target),
        detected_at,
    }
}

fn execute_org_intel_sync(
    child: &ChildLink,
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    server_packs: &[SignedOrgIntelPack],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
    now: Timestamp,
) -> Result<ExecuteSyncOutcome, String> {
    let mut plan =
        build_org_intel_sync_plan(data_dir, trusted_keys, server_packs, watermarks, now)?;
    let (_, report_bytes) = child
        .send_control_request(ENGINE_CMD_INTEL_PACKS_SYNC, plan.payload)
        .map_err(|e| {
            format!("{ORG_INTEL_REFUSAL_CODE}: engine refused the organisation intel set: {e}")
        })?;
    let report: IntelPacksSyncReport = serde_json::from_slice(&report_bytes).map_err(|_| {
        format!("{ORG_INTEL_REFUSAL_CODE}: engine sent an unreadable intel sync report")
    })?;
    let mut engine_refused_names = std::collections::BTreeSet::new();
    for refused in &report.refused {
        let msg = format!(
            "{ORG_INTEL_REFUSAL_CODE}: organisation intel pack {:?} refused by the engine: {}",
            refused.name, refused.reason
        );
        tracing::warn!("{msg}");
        engine_refused_names.insert(refused.name.clone());
        plan.refusals.push(RefusedRecord {
            dedup_key: format!("engine:{}:{}", refused.name, refused.reason),
            target: refused.name.clone(),
            reason: msg,
        });
    }
    let mut next_wm = watermarks.clone();
    for candidate in &plan.candidates {
        if !engine_refused_names.contains(&candidate.name) {
            next_wm.insert(
                candidate.id.clone(),
                OrgIntelWatermark {
                    version: candidate.version,
                    signer_role: candidate.signer_role,
                },
            );
        }
    }
    tracing::info!(
        loaded = report.loaded,
        refused = report.refused.len(),
        "organisation intel packs synced"
    );
    Ok(ExecuteSyncOutcome {
        loaded: report.loaded,
        next_watermarks: next_wm,
        refusals: plan.refusals,
    })
}

fn build_org_intel_sync_plan(
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    server_packs: &[SignedOrgIntelPack],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
    now: Timestamp,
) -> Result<SyncPlan, String> {
    let dir = data_dir.join(INTEL_PACKS_SUBDIR);
    verify_private_dir_if_exists(&dir)
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: intel-packs directory refused: {e}"))?;
    let limits = embedded_limits()
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: limits unavailable: {e}"))?;
    let drop_paths = list_pack_files(&dir)?;
    let total_files = drop_paths.len().saturating_add(server_packs.len());
    if total_files > limits.org_intel_max_files {
        return Err(format!(
            "{ORG_INTEL_REFUSAL_CODE}: organisation intel pack count ({total_files}) exceeded the {} file cap",
            limits.org_intel_max_files
        ));
    }

    let max_bytes_u64 = u64::try_from(limits.org_intel_max_bytes).unwrap_or(u64::MAX);
    let mut used_bytes = 0_u64;
    let mut raw_entries: Vec<(String, Result<SignedOrgIntelPack, String>, String)> =
        Vec::with_capacity(total_files);

    for path in drop_paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let path_label = redact_path_label(&path);
        let file_len = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta.len(),
            Err(err) => {
                let reason = format!("{ORG_INTEL_REFUSAL_CODE}: stat {path_label}: {err}");
                tracing::warn!("{reason}");
                raw_entries.push((name, Err(reason), path_label));
                continue;
            }
        };
        let next_used = used_bytes.saturating_add(file_len);
        if next_used > max_bytes_u64 {
            return Err(format!(
                "{ORG_INTEL_REFUSAL_CODE}: organisation intel packs exceeded the {} byte cap",
                limits.org_intel_max_bytes
            ));
        }
        used_bytes = next_used;
        let parsed = read_verified_private_text(&path, max_bytes_u64)
            .and_then(|raw| parse_signed_org_intel_pack_json(&raw).map_err(|e| e.to_string()));
        raw_entries.push((name, parsed, path_label));
    }

    for env in server_packs {
        let env_len = u64::try_from(
            env.pack
                .len()
                .saturating_add(env.id.len())
                .saturating_add(env.key_id.len())
                .saturating_add(env.signature.len()),
        )
        .unwrap_or(u64::MAX);
        let next_used = used_bytes.saturating_add(env_len);
        if next_used > max_bytes_u64 {
            return Err(format!(
                "{ORG_INTEL_REFUSAL_CODE}: organisation intel packs exceeded the {} byte cap",
                limits.org_intel_max_bytes
            ));
        }
        used_bytes = next_used;
        let label = format!("fleet:{}.json", env.id);
        raw_entries.push((label.clone(), Ok(env.clone()), label));
    }

    let mut accepted_by_id: BTreeMap<String, VerifiedCandidate> = BTreeMap::new();
    let mut refusals: Vec<RefusedRecord> = Vec::new();
    for (name, env_res, target_label) in raw_entries {
        let env = match env_res {
            Ok(env) => env,
            Err(err) => {
                let reason =
                    format!("{ORG_INTEL_REFUSAL_CODE}: pack {target_label} refused: {err}");
                tracing::warn!("{reason}");
                refusals.push(RefusedRecord {
                    dedup_key: format!("pack:{name}:{reason}"),
                    target: target_label,
                    reason,
                });
                continue;
            }
        };
        match verify_candidate(&name, &env, trusted_keys, watermarks, now) {
            Ok(candidate) => {
                merge_candidate(candidate, &target_label, &mut accepted_by_id, &mut refusals)
            }
            Err(err) => {
                let reason =
                    format!("{ORG_INTEL_REFUSAL_CODE}: pack {target_label} refused: {err}");
                tracing::warn!("{reason}");
                refusals.push(RefusedRecord {
                    dedup_key: format!("verify:{name}:{}:{}:{reason}", env.id, env.version),
                    target: target_label,
                    reason,
                });
            }
        }
    }

    let mut candidates: Vec<VerifiedCandidate> = accepted_by_id.into_values().collect();
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    let wire_packs: Vec<OrgIntelPackWire> = candidates
        .iter()
        .map(|c| OrgIntelPackWire {
            name: c.name.clone(),
            pack_json: c.pack_json.clone(),
            mode: c.mode,
        })
        .collect();
    let payload = serde_json::to_vec(&IntelPacksSyncWire { packs: wire_packs })
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: encode intel_packs_sync: {e}"))?;
    ensure_fits_one_frame(&payload, limits.max_frame_bytes)?;
    Ok(SyncPlan {
        payload,
        candidates,
        refusals,
    })
}

fn verify_candidate(
    name: &str,
    env: &SignedOrgIntelPack,
    trusted_keys: &[TrustedKeyInfo],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
    now: Timestamp,
) -> Result<VerifiedCandidate, OrgIntelVerifyError> {
    verify_org_intel_pack(env, trusted_keys, now)?;
    check_org_intel_watermark(env, watermarks)?;
    Ok(VerifiedCandidate {
        name: name.to_owned(),
        id: env.id.clone(),
        version: env.version,
        signer_role: env.signer_role,
        mode: env.mode,
        digest: env.content_digest(),
        pack_json: env.pack.clone(),
    })
}

fn merge_candidate(
    candidate: VerifiedCandidate,
    target_label: &str,
    accepted: &mut BTreeMap<String, VerifiedCandidate>,
    refusals: &mut Vec<RefusedRecord>,
) {
    let Some(existing) = accepted.get(&candidate.id) else {
        accepted.insert(candidate.id.clone(), candidate);
        return;
    };
    if existing.version == candidate.version {
        if existing.digest != candidate.digest {
            let reason = format!(
                "{ORG_INTEL_REFUSAL_CODE}: equivocation for pack `{}` version {}",
                candidate.id, candidate.version
            );
            tracing::warn!("{reason}");
            accepted.remove(&candidate.id);
            refusals.push(RefusedRecord {
                dedup_key: format!("equiv:{}:{}", candidate.id, candidate.version),
                target: target_label.to_owned(),
                reason,
            });
        }
        return;
    }
    if candidate.version < existing.version {
        let reason = format!(
            "{ORG_INTEL_REFUSAL_CODE}: stale pack `{}` version {} below active {}",
            candidate.id, candidate.version, existing.version
        );
        tracing::warn!("{reason}");
        refusals.push(RefusedRecord {
            dedup_key: format!("stale:{}:{}", candidate.id, candidate.version),
            target: target_label.to_owned(),
            reason,
        });
        return;
    }
    if existing.signer_role == OrgIntelSignerRole::Organisation
        && candidate.signer_role == OrgIntelSignerRole::Deployment
    {
        let reason = format!(
            "{ORG_INTEL_REFUSAL_CODE}: deployment signer cannot replace organisation pack `{}`",
            candidate.id
        );
        tracing::warn!("{reason}");
        refusals.push(RefusedRecord {
            dedup_key: format!("role:{}:{}", candidate.id, candidate.version),
            target: target_label.to_owned(),
            reason,
        });
        return;
    }
    accepted.insert(candidate.id.clone(), candidate);
}

fn has_drop_dir(data_dir: &Path) -> bool {
    std::fs::symlink_metadata(data_dir.join(INTEL_PACKS_SUBDIR)).is_ok()
}

fn ensure_fits_one_frame(payload: &[u8], max_frame_bytes: usize) -> Result<(), String> {
    let probe = WireFrame::with_payload(
        1,
        0,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: format!("ctl-{}", uuid::Uuid::now_v7().simple()),
            kind: LocalCommandKind::Unspecified as i32,
            argument: ENGINE_CMD_INTEL_PACKS_SYNC.to_owned(),
            payload: payload.to_vec(),
            limit: 0,
        }),
    );
    encode_proto_payload(&probe, max_frame_bytes)
        .map(drop)
        .map_err(|e| {
            format!(
                "{ORG_INTEL_REFUSAL_CODE}: organisation intel packs do not fit the {max_frame_bytes} byte IPC frame cap: {e}"
            )
        })
}

fn list_pack_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "{ORG_INTEL_REFUSAL_CODE}: list {}: {err}",
                redact_path_label(dir)
            ));
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| {
                format!(
                    "{ORG_INTEL_REFUSAL_CODE}: list {}: {e}",
                    redact_path_label(dir)
                )
            })?
            .path();
        if path.extension().and_then(|e| e.to_str()) == Some(INTEL_PACK_EXTENSION) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
#[path = "intel_packs_tests.rs"]
mod tests;
