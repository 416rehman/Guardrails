// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Organisation intel pack verification, merge, and wire-payload planning (`design/14` section 8.2).

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_intel::{
    OrgIntelSignerRole, OrgIntelVerifyError, OrgIntelWatermark, OrgIntelWatermarkState,
    SignedOrgIntelPack, check_org_intel_watermark, parse_signed_org_intel_pack_json,
    verify_org_intel_pack,
};
use grdr_model::{Mode, TrustedKeyInfo};
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::frame::{WireFrame, WirePayload, encode_proto_payload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};
use jiff::Timestamp;
use serde::Serialize;

use crate::dir_guard::{DirTrust, read_verified_private_text, verify_private_dir_if_exists};

pub(crate) const INTEL_PACKS_SUBDIR: &str = "intel-packs";
const INTEL_PACK_EXTENSION: &str = "json";
pub(crate) const ORG_INTEL_REFUSAL_CODE: &str = "GRDR-DAEM-0007";
pub(crate) const ORG_INTEL_DEGRADED_REASON: &str = "org-intel-refused";
pub(super) const ENGINE_CMD_INTEL_PACKS_SYNC: &str = "intel_packs_sync";

#[derive(Debug, Serialize)]
pub(super) struct OrgIntelPackWire {
    name: String,
    pack_json: String,
    mode: Mode,
}

#[derive(Debug, Serialize)]
pub(super) struct IntelPacksSyncWire {
    packs: Vec<OrgIntelPackWire>,
}

#[derive(Debug, Clone)]
pub(super) struct VerifiedCandidate {
    pub(super) name: String,
    pub(super) id: String,
    pub(super) version: u64,
    pub(super) signer_role: OrgIntelSignerRole,
    pub(super) mode: Mode,
    pub(super) digest: String,
    pub(super) pack_json: String,
}

#[derive(Debug, Clone)]
pub(super) struct RefusedRecord {
    pub(super) dedup_key: String,
    pub(super) target: String,
    pub(super) reason: String,
}

#[derive(Debug)]
pub(super) struct SyncPlan {
    pub(super) payload: Vec<u8>,
    pub(super) candidates: Vec<VerifiedCandidate>,
    pub(super) refusals: Vec<RefusedRecord>,
}

impl VerifiedCandidate {
    pub(super) fn to_watermark(&self) -> OrgIntelWatermark {
        OrgIntelWatermark {
            version: self.version,
            signer_role: self.signer_role,
            content_digest: self.digest.clone(),
            state: OrgIntelWatermarkState::Active,
        }
    }
}

pub(super) fn empty_sync_payload() -> Result<Vec<u8>, String> {
    serde_json::to_vec(&IntelPacksSyncWire { packs: Vec::new() })
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: encode empty intel_packs_sync: {e}"))
}

pub(super) fn has_drop_dir(data_dir: &Path) -> bool {
    std::fs::symlink_metadata(data_dir.join(INTEL_PACKS_SUBDIR)).is_ok()
}

pub(crate) fn build_org_intel_sync_plan(
    data_dir: &Path,
    dir_trust: DirTrust,
    trusted_keys: &[TrustedKeyInfo],
    server_packs: &[SignedOrgIntelPack],
    watermarks: &BTreeMap<String, OrgIntelWatermark>,
    now: Timestamp,
) -> Result<SyncPlan, String> {
    let dir = data_dir.join(INTEL_PACKS_SUBDIR);
    verify_private_dir_if_exists(&dir, dir_trust)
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
        let parsed = read_verified_private_text(&path, max_bytes_u64, dir_trust)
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
