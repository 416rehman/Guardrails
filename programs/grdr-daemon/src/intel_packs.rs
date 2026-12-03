// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Organisation intel packs: signed `org-intel` envelopes an operator places in
//! `<data-dir>/intel-packs` (design/14 section 8.2). The daemon checks each envelope against its
//! trusted keys and hands only the verified pack text to the engine, which validates and indexes
//! it next to the packs shipped in its build. The daemon never parses pack content.
//!
//! Organisation intel is additive. A refused pack is logged and the rest still load. A refused
//! whole set is logged and shown as a degraded reason. Neither stops the daemon or the engine.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::verify_bytes;
use grdr_model::{KeyPurpose, TrustedKeyInfo, keys_for};
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::frame::{WireFrame, WirePayload, encode_proto_payload};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};
use serde::{Deserialize, Serialize};

use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};
use crate::state::DaemonState;
use crate::supervisor::SupervisedChild;

const INTEL_PACKS_SUBDIR: &str = "intel-packs";
const INTEL_PACK_EXTENSION: &str = "json";
const ORG_INTEL_KIND: &str = "org-intel";
const ORG_INTEL_SIGNATURE_DOMAIN: &str = "grdr.org-intel-pack.v1";
const ORG_INTEL_REFUSAL_CODE: &str = "GRDR-DAEM-0007";
const ORG_INTEL_DEGRADED_REASON: &str = "org-intel-refused";
const ENGINE_CMD_INTEL_PACKS_SYNC: &str = "intel_packs_sync";

#[derive(Debug, Serialize)]
struct OrgIntelPackWire {
    name: String,
    pack_json: String,
}

#[derive(Debug, Serialize)]
struct IntelPacksSyncWire {
    packs: Vec<OrgIntelPackWire>,
}

#[derive(Debug, Deserialize)]
struct IntelPacksSyncReport {
    loaded: usize,
    refused: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedOrgIntelPack {
    kind: String,
    key_id: String,
    signature: String,
    pack: String,
}

/// Sends the organisation intel set to a freshly started engine. A refused set never stops the
/// engine start: the reason is logged and the degraded reason is set until the next start.
pub(crate) fn sync_org_intel_packs(
    child: &mut SupervisedChild,
    state: &DaemonState,
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
) {
    let degraded_reason = match send_org_intel_packs(child, data_dir, trusted_keys) {
        Ok(()) => String::new(),
        Err(reason) => {
            tracing::warn!("{reason}");
            ORG_INTEL_DEGRADED_REASON.to_owned()
        }
    };
    match state.inner.lock() {
        Ok(mut guard) => guard.org_intel_degraded_reason = degraded_reason,
        Err(_) => tracing::error!("daemon state lock poisoned; org-intel status not recorded"),
    }
}

fn send_org_intel_packs(
    child: &mut SupervisedChild,
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
) -> Result<(), String> {
    let payload = encode_org_intel_sync(data_dir, trusted_keys)?;
    let (_, report_bytes) = child
        .send_control_request(ENGINE_CMD_INTEL_PACKS_SYNC, payload)
        .map_err(|e| {
            format!("{ORG_INTEL_REFUSAL_CODE}: engine refused the organisation intel set: {e}")
        })?;
    let report: IntelPacksSyncReport = serde_json::from_slice(&report_bytes).map_err(|_| {
        format!("{ORG_INTEL_REFUSAL_CODE}: engine sent an unreadable intel sync report")
    })?;
    for name in &report.refused {
        tracing::warn!(
            "{ORG_INTEL_REFUSAL_CODE}: organisation intel pack {name:?} refused by the engine: invalid pack"
        );
    }
    tracing::info!(
        loaded = report.loaded,
        refused = report.refused.len(),
        "organisation intel packs synced"
    );
    Ok(())
}

/// Reads and verifies the drop directory and returns the encoded `intel_packs_sync` payload. A
/// pack that is unsigned, badly signed or unreadable is refused and logged; the others still
/// load. Reading stops once the files read reach the IPC frame cap. A directory fault or a payload
/// over the frame cap refuses the whole set.
fn encode_org_intel_sync(
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
) -> Result<Vec<u8>, String> {
    let dir = data_dir.join(INTEL_PACKS_SUBDIR);
    verify_private_dir_if_exists(&dir)
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: intel-packs directory refused: {e}"))?;
    let limits = embedded_limits()
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: limits unavailable: {e}"))?;
    let mut remaining = u64::try_from(limits.max_frame_bytes).unwrap_or(u64::MAX);
    let mut packs = Vec::new();
    for path in list_pack_files(&dir)? {
        if remaining == 0 {
            tracing::warn!(
                "{ORG_INTEL_REFUSAL_CODE}: organisation intel files reached the {} byte cap; the rest were not read",
                limits.max_frame_bytes
            );
            break;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let raw = match read_verified_private_text(&path, remaining) {
            Ok(raw) => raw,
            Err(reason) => {
                log_pack_refusal(&path, &reason);
                continue;
            }
        };
        remaining = remaining.saturating_sub(u64::try_from(raw.len()).unwrap_or(u64::MAX));
        match verified_pack_json(&raw, trusted_keys) {
            Ok(pack_json) => packs.push(OrgIntelPackWire { name, pack_json }),
            Err(reason) => log_pack_refusal(&path, &reason),
        }
    }
    let payload = serde_json::to_vec(&IntelPacksSyncWire { packs })
        .map_err(|e| format!("{ORG_INTEL_REFUSAL_CODE}: encode intel_packs_sync: {e}"))?;
    ensure_fits_one_frame(&payload, limits.max_frame_bytes)?;
    Ok(payload)
}

fn log_pack_refusal(path: &Path, reason: &str) {
    tracing::warn!(
        "{ORG_INTEL_REFUSAL_CODE}: organisation intel pack {} refused: {reason}",
        redact_path_label(path)
    );
}

fn verified_pack_json(raw: &str, trusted_keys: &[TrustedKeyInfo]) -> Result<String, String> {
    let envelope: SignedOrgIntelPack = serde_json::from_str(raw)
        .map_err(|_| "not a signed org-intel envelope (unsigned packs are refused)".to_owned())?;
    if envelope.kind != ORG_INTEL_KIND {
        return Err(format!("pack kind must be `{ORG_INTEL_KIND}`"));
    }
    let signer = keys_for(trusted_keys, KeyPurpose::OrgIntel)
        .into_iter()
        .find(|key| key.key_id == envelope.key_id)
        .ok_or_else(|| "signing key is not trusted for organisation intel packs".to_owned())?;
    verify_bytes(
        &signer.public_key_b64,
        ORG_INTEL_SIGNATURE_DOMAIN,
        envelope.pack.as_bytes(),
        &envelope.signature,
    )
    .map_err(|e| format!("signature invalid: {e}"))?;
    Ok(envelope.pack)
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
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;

    use super::*;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-intel-packs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn deployment_key() -> SigningKeypair {
        SigningKeypair::generate().expect("generate deployment key")
    }

    fn signed_envelope(key: &SigningKeypair, kind: &str, pack: &str) -> String {
        serde_json::json!({
            "kind": kind,
            "key_id": key.key_id(),
            "signature": key.sign_bytes(ORG_INTEL_SIGNATURE_DOMAIN, pack.as_bytes()),
            "pack": pack,
        })
        .to_string()
    }

    fn stage(root: &Path, files: &[(&str, &str)]) {
        let packs = root.join(INTEL_PACKS_SUBDIR);
        grdr_peer_os::fs_open::create_private_dir_all(&packs).expect("create packs dir");
        for (name, body) in files {
            std::fs::write(packs.join(name), body).expect("write pack file");
        }
    }

    fn loaded_packs(root: &Path, keys: &[TrustedKeyInfo]) -> Vec<String> {
        let payload = encode_org_intel_sync(root, keys).expect("encode sync payload");
        let wire: serde_json::Value = serde_json::from_slice(&payload).expect("decode payload");
        wire["packs"]
            .as_array()
            .expect("packs array")
            .iter()
            .map(|v| v["pack_json"].as_str().expect("pack text").to_owned())
            .collect()
    }

    #[test]
    fn missing_directory_yields_no_packs() {
        let root = scratch_dir("missing");
        assert!(loaded_packs(&root, &[]).is_empty());
    }

    #[test]
    fn signed_packs_load_sorted_with_their_file_names() {
        let root = scratch_dir("sorted");
        let key = deployment_key();
        stage(
            &root,
            &[
                (
                    "b.json",
                    &signed_envelope(&key, ORG_INTEL_KIND, "{\"b\":1}"),
                ),
                (
                    "a.json",
                    &signed_envelope(&key, ORG_INTEL_KIND, "{\"a\":1}"),
                ),
                ("notes.txt", "ignored"),
            ],
        );
        let payload = encode_org_intel_sync(&root, &[key.public_info()]).expect("encode");
        let wire: serde_json::Value = serde_json::from_slice(&payload).expect("decode");
        let names: Vec<&str> = wire["packs"]
            .as_array()
            .expect("packs array")
            .iter()
            .map(|v| v["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, ["a.json", "b.json"]);
        assert_eq!(
            loaded_packs(&root, &[key.public_info()]),
            ["{\"a\":1}", "{\"b\":1}"]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refused_packs_do_not_stop_the_signed_ones() {
        let root = scratch_dir("refused");
        let trusted = deployment_key();
        let stranger = deployment_key();
        let good = signed_envelope(&trusted, ORG_INTEL_KIND, "{\"ok\":1}");
        let tampered = good.replace("{\\\"ok\\\":1}", "{\\\"ok\\\":2}");
        assert_ne!(good, tampered, "tamper helper must change the envelope");
        stage(
            &root,
            &[
                ("1-unsigned.json", "{\"ok\":0}"),
                (
                    "2-untrusted.json",
                    &signed_envelope(&stranger, ORG_INTEL_KIND, "{\"ok\":3}"),
                ),
                (
                    "3-wrong-kind.json",
                    &signed_envelope(&trusted, "intel", "{\"ok\":4}"),
                ),
                ("4-tampered.json", &tampered),
                ("5-good.json", &good),
            ],
        );
        assert_eq!(
            loaded_packs(&root, &[trusted.public_info()]),
            ["{\"ok\":1}"]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pack_is_loaded_only_when_its_signer_is_trusted_for_org_intel() {
        let root = scratch_dir("purpose");
        let signer = deployment_key();
        stage(
            &root,
            &[(
                "pack.json",
                &signed_envelope(&signer, ORG_INTEL_KIND, "{\"ok\":1}"),
            )],
        );
        for refused in [
            KeyPurpose::KernelObject,
            KeyPurpose::Grant,
            KeyPurpose::PolicyBundle,
            KeyPurpose::CheckinReply,
        ] {
            assert!(
                loaded_packs(&root, &[signer.public_info_for(&[refused])]).is_empty(),
                "a key for `{}` signed an intel pack",
                refused.name()
            );
        }
        assert_eq!(
            loaded_packs(&root, &[signer.public_info_for(&[KeyPurpose::OrgIntel])]),
            ["{\"ok\":1}"]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reading_stops_once_the_files_read_reach_the_frame_cap() {
        let root = scratch_dir("budget");
        let key = deployment_key();
        let limit = embedded_limits().expect("limits").max_frame_bytes;
        let large = signed_envelope(
            &key,
            ORG_INTEL_KIND,
            &" ".repeat(limit.saturating_mul(3) / 5),
        );
        stage(&root, &[("a.json", &large), ("b.json", &large)]);
        let loaded = loaded_packs(&root, &[key.public_info()]);
        assert_eq!(loaded.len(), 1, "the second file no longer fits the budget");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn payload_over_the_frame_cap_is_refused_naming_the_code_and_cap() {
        let root = scratch_dir("oversized");
        let key = deployment_key();
        let limit = embedded_limits().expect("limits").max_frame_bytes;
        let empty_len = signed_envelope(&key, ORG_INTEL_KIND, "").len();
        let pack = " ".repeat(limit.saturating_sub(empty_len).saturating_sub(5));
        let envelope = signed_envelope(&key, ORG_INTEL_KIND, &pack);
        let long_name = format!("{}.json", "n".repeat(120));
        stage(&root, &[(long_name.as_str(), &envelope)]);
        let err = encode_org_intel_sync(&root, &[key.public_info()])
            .expect_err("oversized payload must be refused");
        assert!(err.contains(ORG_INTEL_REFUSAL_CODE), "{err}");
        assert!(err.contains(&limit.to_string()), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
