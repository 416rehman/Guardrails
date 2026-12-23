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

use grdr_crypto::sha256_hex;
use grdr_model::TrustedKeyInfo;
use grdr_model::catalogue_pack::{
    CATALOGUE_PACK_EXTENSION, CATALOGUE_PACKS_SUBDIR, CataloguePackEnvelope, VerifiedCataloguePack,
};
use grdr_model::discovery_probe::{
    CataloguePackSource, CataloguePacksReport, CataloguePacksSync, CatalogueRoutePlan,
};
use grdr_ports::validate_safe_rel_path;
use grdr_store_local::fs_hardening::redact_path_label;
use grdr_wire::limits::embedded_limits;

use crate::dir_guard::DirTrust;
use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};
use crate::state::DaemonState;
use crate::supervisor::child_link::ChildLink;

const CATALOGUE_PACK_REFUSAL_CODE: &str = "GRDR-DAEM-0026";
const ENGINE_CMD_CATALOGUE_PACKS_SYNC: &str = "catalogue_packs_sync";
pub(crate) const FRAME_HEADROOM_BYTES: usize = 4_096;
const DEFAULT_DIR_ENTRY_CAP: usize = 1_024;
const DEFAULT_HOST_LEN_CAP: usize = 253;
const DEFAULT_REL_PATH_CAP: usize = 256;
const MAX_CMDLINE_MARKERS: usize = 512;
const MAX_CMDLINE_MARKER_LEN: usize = 128;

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
    let mut sync = CataloguePacksSync::default();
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
                    sync.unverified.push(name);
                    continue;
                }
            };
        let VerifiedCataloguePack { kind, yaml } =
            match CataloguePackEnvelope::verify(&raw, trusted_keys) {
                Ok(verified) => verified,
                Err(reason) => {
                    log_refusal(&path, &reason.message);
                    sync.unverified.push(name);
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
            sync.unverified.push(pack.name);
            continue;
        }
        running_bytes = next_bytes;
        sync.packs.push(pack);
    }
    Ok(sync)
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
    use grdr_model::KeyPurpose;
    use grdr_model::discovery_probe::{CataloguePackKind, ProbeKind, ProbeRoot, RouteProbe};

    use crate::dir_guard::{ensure_dir_secure, private_ephemeral_base_dir};

    use super::*;

    fn sealed(signer: &SigningKeypair, yaml: &str) -> String {
        let envelope = CataloguePackEnvelope::seal(CataloguePackKind::OrgCatalogue, yaml, signer);
        serde_json::to_string(&envelope).expect("encode")
    }

    #[test]
    fn a_tampered_file_is_named_unverified_and_the_good_one_still_loads() {
        let signer = SigningKeypair::generate().expect("key");
        let trusted = [TrustedKeyInfo::new(
            signer.key_id(),
            signer.public_key_b64(),
            &[KeyPurpose::CataloguePack],
        )];
        let data_dir = private_ephemeral_base_dir()
            .join(format!("grdr-catpacks-{}", uuid::Uuid::now_v7().simple()));
        let packs = data_dir.join(CATALOGUE_PACKS_SUBDIR);
        ensure_dir_secure(&data_dir, false, DirTrust::UserOwned).expect("data dir");
        ensure_dir_secure(&packs, false, DirTrust::UserOwned).expect("packs dir");
        let good = sealed(&signer, "id: zephyr-agent\n");
        std::fs::write(packs.join("good.json"), &good).expect("write");
        std::fs::write(
            packs.join("tampered.json"),
            good.replace("zephyr-agent", "zephyr-agenx"),
        )
        .expect("write");
        std::fs::write(packs.join("garbage.json"), "not an envelope").expect("write");

        let sync = verified_packs(&data_dir, &trusted, DirTrust::UserOwned).expect("reads");
        let loaded: Vec<&str> = sync.packs.iter().map(|pack| pack.name.as_str()).collect();
        assert_eq!(loaded, ["good.json"]);
        assert_eq!(sync.unverified, ["garbage.json", "tampered.json"]);
        let _ = std::fs::remove_dir_all(&data_dir);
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
