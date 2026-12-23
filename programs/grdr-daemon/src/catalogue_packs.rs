// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed runtime catalogue packs: agent entries an operator places in `<data-dir>/catalogue-packs`
//! (design 05 section 3). The daemon checks each envelope against its trusted keys and hands only
//! the verified entry text to the engine, which parses it and layers it over the catalogue built
//! into the release. A new agent therefore ships as content, with no new build. The daemon never
//! parses an entry; it reads back the route plan the engine derives and checks every path in it.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use grdr_crypto::{sha256_hex, verify_bytes};
use grdr_model::discovery_probe::{
    CataloguePackKind, CataloguePackSource, CataloguePacksReport, CataloguePacksSync,
    CatalogueRoutePlan,
};
use grdr_model::{KeyPurpose, TrustedKeyInfo, keys_for};
use grdr_ports::validate_safe_rel_path;
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::limits::embedded_limits;
use serde::Deserialize;

use crate::dir_guard::DirTrust;
use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};
use crate::state::DaemonState;
use crate::supervisor::child_link::ChildLink;

const CATALOGUE_PACKS_SUBDIR: &str = "catalogue-packs";
const CATALOGUE_PACK_EXTENSION: &str = "json";
const CATALOGUE_PACK_SIGNATURE_DOMAIN: &str = "grdr.catalogue-pack.v2";
const CATALOGUE_PACK_REFUSAL_CODE: &str = "GRDR-DAEM-0026";
const ENGINE_CMD_CATALOGUE_PACKS_SYNC: &str = "catalogue_packs_sync";
pub(crate) const FRAME_HEADROOM_BYTES: usize = 4_096;
const DEFAULT_DIR_ENTRY_CAP: usize = 1_024;
const DEFAULT_HOST_LEN_CAP: usize = 253;
const DEFAULT_REL_PATH_CAP: usize = 256;
const MAX_CMDLINE_MARKERS: usize = 512;
const MAX_CMDLINE_MARKER_LEN: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCataloguePack {
    kind: CataloguePackKind,
    key_id: String,
    signature: String,
    pack: String,
}

/// A digest of the pack files' names, sizes and modification times, so a change is noticed
/// without reading or verifying any pack.
pub(crate) fn packs_fingerprint(data_dir: &Path) -> String {
    let Ok(listing) = std::fs::read_dir(data_dir.join(CATALOGUE_PACKS_SUBDIR)) else {
        return String::new();
    };
    let entry_cap = embedded_limits().map_or(DEFAULT_DIR_ENTRY_CAP, |l| {
        l.discovery.max_dir_entries_per_walk
    });
    let mut rows: Vec<String> = listing
        .take(entry_cap)
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            let modified_ns = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |elapsed| elapsed.as_nanos());
            Some(format!(
                "{}:{}:{modified_ns}",
                entry.file_name().to_string_lossy(),
                meta.len()
            ))
        })
        .collect();
    rows.sort();
    sha256_hex(rows.join("\n").as_bytes())
}

/// Sends the catalogue packs to a freshly started engine and keeps the route plan it answers
/// with. A refused pack never stops the engine: it is logged and the rest still apply.
pub(crate) fn sync_catalogue_packs(
    child: &ChildLink,
    state: &DaemonState,
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    dir_trust: DirTrust,
) {
    let fingerprint = packs_fingerprint(data_dir);
    match send_catalogue_packs(child, data_dir, trusted_keys, dir_trust) {
        Ok(plan) => {
            if let Ok(mut guard) = state.inner.lock() {
                guard.inventory.set_route_plan(plan, fingerprint);
            }
        }
        Err(reason) => tracing::warn!("{reason}"),
    }
}

/// Sends the packs again when their files changed since the last sync. Returns whether the
/// route plan was replaced.
pub(crate) fn resync_if_changed(state: &DaemonState) -> bool {
    let (data_dir, trusted_keys, dir_trust, synced_fingerprint) = {
        let Ok(guard) = state.inner.lock() else {
            return false;
        };
        (
            guard.data_dir.clone(),
            guard.trusted_keys.clone(),
            guard.dir_trust,
            guard.inventory.catalogue.packs_fingerprint().to_owned(),
        )
    };
    let fingerprint = packs_fingerprint(&data_dir);
    if fingerprint == synced_fingerprint {
        return false;
    }
    let Some(link) = crate::child_loop::live_link(&state.engine) else {
        return false;
    };
    match send_catalogue_packs(&link, &data_dir, &trusted_keys, dir_trust) {
        Ok(plan) => state.inner.lock().is_ok_and(|mut guard| {
            guard.inventory.set_route_plan(plan, fingerprint);
            true
        }),
        Err(reason) => {
            tracing::warn!("{reason}");
            false
        }
    }
}

fn send_catalogue_packs(
    link: &ChildLink,
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    dir_trust: DirTrust,
) -> Result<CatalogueRoutePlan, String> {
    let sync = verified_packs(data_dir, trusted_keys, dir_trust)?;
    let payload = serde_json::to_vec(&sync)
        .map_err(|e| format!("{CATALOGUE_PACK_REFUSAL_CODE}: encode catalogue_packs_sync: {e}"))?;
    let (_, report_bytes) = link
        .send_control_request(ENGINE_CMD_CATALOGUE_PACKS_SYNC, payload)
        .map_err(|e| {
            format!("{CATALOGUE_PACK_REFUSAL_CODE}: engine refused the catalogue packs: {e}")
        })?;
    let report: CataloguePacksReport = serde_json::from_slice(&report_bytes).map_err(|_| {
        format!("{CATALOGUE_PACK_REFUSAL_CODE}: engine sent an unreadable catalogue sync report")
    })?;
    for detail in &report.refused {
        tracing::warn!(
            "{CATALOGUE_PACK_REFUSAL_CODE}: catalogue pack refused by the engine: {detail}"
        );
    }
    tracing::info!(
        loaded = report.loaded,
        refused = report.refused.len(),
        "runtime catalogue packs synced"
    );
    Ok(report.route_plan)
}

/// Reads and verifies the pack directory. A pack that is unsigned, badly signed or unreadable is
/// refused and logged; the others still load. Reading stops once the packs reach the IPC frame
/// cap, so one sync always fits one frame.
fn verified_packs(
    data_dir: &Path,
    trusted_keys: &[TrustedKeyInfo],
    dir_trust: DirTrust,
) -> Result<CataloguePacksSync, String> {
    let dir = data_dir.join(CATALOGUE_PACKS_SUBDIR);
    verify_private_dir_if_exists(&dir, dir_trust).map_err(|e| {
        format!("{CATALOGUE_PACK_REFUSAL_CODE}: catalogue-packs directory refused: {e}")
    })?;
    let limits = embedded_limits()
        .map_err(|e| format!("{CATALOGUE_PACK_REFUSAL_CODE}: limits unavailable: {e}"))?;
    let frame_budget = limits.max_frame_bytes.saturating_sub(FRAME_HEADROOM_BYTES);
    let mut sync = CataloguePacksSync { packs: Vec::new() };
    let mut running_bytes = "{\"packs\":[]}".len();
    for path in list_pack_files(&dir, limits.discovery.max_dir_entries_per_walk)? {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let raw =
            match read_verified_private_text(&path, limits.catalogue_file_max_bytes, dir_trust) {
                Ok(raw) => raw,
                Err(reason) => {
                    log_refusal(&path, &reason);
                    continue;
                }
            };
        let (kind, yaml) = match verified_pack(&raw, trusted_keys) {
            Ok(verified) => verified,
            Err(reason) => {
                log_refusal(&path, &reason);
                continue;
            }
        };
        let pack = CataloguePackSource { name, kind, yaml };
        let item_bytes = serde_json::to_vec(&pack).map_or(usize::MAX, |bytes| bytes.len());
        let sep_bytes = usize::from(!sync.packs.is_empty());
        let next_bytes = running_bytes
            .saturating_add(sep_bytes)
            .saturating_add(item_bytes);
        if next_bytes > frame_budget {
            tracing::warn!(
                "{CATALOGUE_PACK_REFUSAL_CODE}: catalogue packs reached the frame cap; the rest were not included"
            );
            break;
        }
        running_bytes = next_bytes;
        sync.packs.push(pack);
    }
    Ok(sync)
}

fn signed_pack_payload(kind: CataloguePackKind, pack: &str) -> Vec<u8> {
    format!("{}\0{pack}", kind.as_str()).into_bytes()
}

fn verified_pack(
    raw: &str,
    trusted_keys: &[TrustedKeyInfo],
) -> Result<(CataloguePackKind, String), String> {
    let envelope: SignedCataloguePack = serde_json::from_str(raw).map_err(|_| {
        "not a signed catalogue pack envelope (unsigned packs are refused)".to_owned()
    })?;
    let signer = keys_for(trusted_keys, KeyPurpose::CataloguePack)
        .into_iter()
        .find(|key| key.key_id == envelope.key_id)
        .ok_or_else(|| "signing key is not trusted for catalogue packs".to_owned())?;
    let payload = signed_pack_payload(envelope.kind, &envelope.pack);
    verify_bytes(
        &signer.public_key_b64,
        CATALOGUE_PACK_SIGNATURE_DOMAIN,
        &payload,
        &envelope.signature,
    )
    .map_err(|e| format!("signature invalid: {e}"))?;
    Ok((envelope.kind, envelope.pack))
}

/// Keeps only the plan paths that stay inside the probe roots. The engine derived the plan from
/// verified catalogue text, but the daemon is the one that opens files, so it checks each path.
pub(crate) fn safe_route_plan(plan: CatalogueRoutePlan) -> CatalogueRoutePlan {
    let (max_rel_path, max_host_len) =
        embedded_limits().map_or((DEFAULT_REL_PATH_CAP, DEFAULT_HOST_LEN_CAP), |limits| {
            (
                limits.discovery.max_rel_path_len,
                limits.discovery.max_host_len,
            )
        });
    CatalogueRoutePlan {
        probes: plan
            .probes
            .into_iter()
            .filter(|probe| {
                probe.rel_path.len() <= max_rel_path
                    && validate_safe_rel_path(&probe.rel_path, false, false, false).is_ok()
            })
            .collect(),
        managed_hooks: plan
            .managed_hooks
            .into_iter()
            .filter(|route| {
                route.path.len() <= max_rel_path
                    && !route.path.chars().any(char::is_control)
                    && !route.path.contains("..")
                    && !route.agent_id.is_empty()
                    && route.agent_id.len() <= max_rel_path
                    && route
                        .agent_id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .collect(),
        llm_hosts: plan
            .llm_hosts
            .into_iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| is_valid_llm_host(host, max_host_len))
            .collect(),
        cmdline_markers: plan
            .cmdline_markers
            .into_iter()
            .map(|marker| marker.trim().to_ascii_lowercase())
            .filter(|marker| {
                !marker.is_empty()
                    && marker.len() <= MAX_CMDLINE_MARKER_LEN
                    && !marker.chars().any(char::is_control)
            })
            .take(MAX_CMDLINE_MARKERS)
            .collect(),
    }
}

fn is_valid_llm_host(host: &str, max_host_len: usize) -> bool {
    !host.is_empty()
        && host.len() <= max_host_len
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn log_refusal(path: &Path, reason: &str) {
    tracing::warn!(
        "{CATALOGUE_PACK_REFUSAL_CODE}: catalogue pack {} refused: {reason}",
        redact_path_label(path)
    );
}

fn list_pack_files(dir: &Path, entry_cap: usize) -> Result<Vec<PathBuf>, String> {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "{CATALOGUE_PACK_REFUSAL_CODE}: list {}: {err}",
                redact_path_label(dir)
            ));
        }
    };
    let mut paths: Vec<PathBuf> = listing
        .take(entry_cap)
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some(CATALOGUE_PACK_EXTENSION))
        .collect();
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_model::discovery_probe::{ProbeKind, ProbeRoot, RouteProbe};

    use super::*;

    fn envelope(key: &SigningKeypair, kind: &str, pack: &str) -> String {
        let payload = format!("{kind}\0{pack}");
        serde_json::json!({
            "kind": kind,
            "key_id": key.key_id(),
            "signature": key.sign_bytes(CATALOGUE_PACK_SIGNATURE_DOMAIN, payload.as_bytes()),
            "pack": pack,
        })
        .to_string()
    }

    fn trusted(key: &SigningKeypair, purpose: KeyPurpose) -> Vec<TrustedKeyInfo> {
        vec![key.public_info_for(&[purpose])]
    }

    #[test]
    fn a_pack_needs_the_catalogue_pack_purpose_and_a_valid_signature() {
        let key = SigningKeypair::generate().expect("key");
        let raw = envelope(&key, "org-catalogue", "id: zephyr\n");
        let (kind, yaml) = verified_pack(&raw, &trusted(&key, KeyPurpose::CataloguePack))
            .expect("trusted pack verifies");
        assert_eq!(kind, CataloguePackKind::OrgCatalogue);
        assert_eq!(yaml, "id: zephyr\n");
        assert!(verified_pack(&raw, &trusted(&key, KeyPurpose::OrgIntel)).is_err());
        let tampered = raw.replace("zephyr", "zephyx");
        assert!(verified_pack(&tampered, &trusted(&key, KeyPurpose::CataloguePack)).is_err());
        assert!(verified_pack("{\"pack\":\"x\"}", &[]).is_err());
    }

    #[test]
    fn only_known_kinds_are_accepted() {
        let key = SigningKeypair::generate().expect("key");
        let raw = envelope(&key, "policy", "id: zephyr\n");
        assert!(verified_pack(&raw, &trusted(&key, KeyPurpose::CataloguePack)).is_err());
    }

    #[test]
    fn flipping_org_catalogue_to_catalogue_is_refused() {
        let key = SigningKeypair::generate().expect("key");
        let signed = envelope(&key, "org-catalogue", "id: zephyr\n");
        let flipped = signed.replace("\"org-catalogue\"", "\"catalogue\"");
        assert!(verified_pack(&flipped, &trusted(&key, KeyPurpose::CataloguePack)).is_err());
    }

    #[test]
    fn route_plan_paths_outside_the_roots_are_dropped() {
        let probe = |rel: &str| RouteProbe {
            root: ProbeRoot::Home,
            rel_path: rel.to_owned(),
            kind: ProbeKind::File,
        };
        let plan = safe_route_plan(CatalogueRoutePlan {
            probes: vec![
                probe(".zephyr/config.json"),
                probe("../etc/passwd"),
                probe("/etc"),
            ],
            managed_hooks: Vec::new(),
            llm_hosts: vec![
                "API.Zephyr.Test".to_owned(),
                "bad/host".to_owned(),
                "api.test:443".to_owned(),
                "user@api.test".to_owned(),
                "https://api.test".to_owned(),
                "bad\nhost".to_owned(),
            ],
            cmdline_markers: Vec::new(),
        });
        assert_eq!(plan.probes, vec![probe(".zephyr/config.json")]);
        assert_eq!(plan.llm_hosts, ["api.zephyr.test"]);
    }

    #[test]
    fn the_fingerprint_follows_the_files() {
        let dir =
            std::env::temp_dir().join(format!("grdr-catpacks-{}", uuid::Uuid::now_v7().simple()));
        let packs = dir.join(CATALOGUE_PACKS_SUBDIR);
        std::fs::create_dir_all(&packs).expect("mkdir");
        let empty = packs_fingerprint(&dir);
        std::fs::write(packs.join("a.json"), "{}").expect("write");
        let one = packs_fingerprint(&dir);
        assert_ne!(empty, one);
        assert_eq!(one, packs_fingerprint(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
