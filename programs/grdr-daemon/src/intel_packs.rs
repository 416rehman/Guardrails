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
use std::path::Path;

use grdr_crypto::sha256_hex;
use grdr_intel::{OrgIntelWatermark, SignedOrgIntelPack};
use grdr_model::{
    Finding, FindingClass, FindingLifecycle, FindingSeverity, TrustedKeyInfo,
    keys_without_kernel_object,
};
use jiff::Timestamp;
use serde::Deserialize;

use crate::dir_guard::DirTrust;
use crate::engine_findings::append_daemon_finding;
#[cfg(test)]
pub(crate) use crate::intel_packs_plan::build_org_intel_sync_plan;
use crate::intel_packs_plan::{
    ENGINE_CMD_INTEL_PACKS_SYNC, INTEL_PACKS_SUBDIR, ORG_INTEL_DEGRADED_REASON,
    ORG_INTEL_REFUSAL_CODE, RefusedRecord, empty_sync_payload, has_drop_dir,
};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{DaemonState, now_wall};
use crate::supervisor::child_link::ChildLink;

const MAX_FINDING_DEDUP_KEYS: usize = 512;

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
        should_sync_org_intel(&guard)
    };
    if should_sync {
        sync_org_intel_packs(child, state);
    }
}

pub(crate) fn should_sync_org_intel(guard: &crate::types::DaemonData) -> bool {
    if guard.lifecycle.is_recovery() {
        return false;
    }
    guard.org_intel_active_on_engine
        || !guard.org_intel_packs.is_empty()
        || !guard.org_intel_degraded_reason.is_empty()
        || has_drop_dir(&guard.data_dir)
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
            guard.org_intel_active_on_engine,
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
        was_active,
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
        dir_trust,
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
            let still_active = unload_active_engine_org_intel(child, was_active);
            let rec = RefusedRecord {
                dedup_key: format!("set:{whole_reason}"),
                target: INTEL_PACKS_SUBDIR.to_owned(),
                reason: whole_reason,
            };
            (
                ORG_INTEL_DEGRADED_REASON.to_owned(),
                still_active,
                None,
                vec![rec],
            )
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

fn unload_active_engine_org_intel(child: &ChildLink, was_active: bool) -> bool {
    if !was_active {
        return false;
    }
    let empty_payload = match empty_sync_payload() {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!("{err}");
            return true;
        }
    };
    match child.send_control_request(ENGINE_CMD_INTEL_PACKS_SYNC, empty_payload) {
        Ok((_, bytes)) => match serde_json::from_slice::<IntelPacksSyncReport>(&bytes) {
            Ok(report) => report.loaded > 0,
            Err(_) => {
                tracing::warn!(
                    "{ORG_INTEL_REFUSAL_CODE}: unreadable report while unloading active org-intel packs"
                );
                true
            }
        },
        Err(err) => {
            tracing::warn!(
                "{ORG_INTEL_REFUSAL_CODE}: failed unloading active org-intel packs after whole-set refusal: {err}"
            );
            true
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
        findings.push(build_refusal_finding(
            guard.enrolled_org_id.as_deref(),
            device_id,
            hostname,
            &item,
            now,
        ));
    }
    findings
}

fn build_refusal_finding(
    organisation: Option<&str>,
    device_id: &str,
    hostname: &str,
    item: &RefusedRecord,
    detected_at: Timestamp,
) -> Finding {
    let digest = sha256_hex(item.dedup_key.as_bytes());
    let short = digest.get(..16).unwrap_or(&digest);
    Finding {
        organisation: organisation.map(str::to_owned),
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
    dir_trust: DirTrust,
    trusted_keys: &[TrustedKeyInfo],
    server_packs: &[SignedOrgIntelPack],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
    now: Timestamp,
) -> Result<ExecuteSyncOutcome, String> {
    let mut plan = crate::intel_packs_plan::build_org_intel_sync_plan(
        data_dir,
        dir_trust,
        trusted_keys,
        server_packs,
        watermarks,
        now,
    )?;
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
            next_wm.insert(candidate.id.clone(), candidate.to_watermark());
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

#[cfg(test)]
#[path = "intel_packs_tests.rs"]
mod tests;
