// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Persistent Ed25519-authenticated TUF root & monotonic watermark state (`tuf-state.journal.json`)
//! and strict cryptographic `FreshnessStatement` verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_model::api::TrustedKeyInfo;
use grdr_update::{
    RootKeyRole, RootMetadata, SignedMetadata, TufRole, TufRootKind, roles_to_reset,
};
use serde::{Deserialize, Serialize};

use crate::dsse_guard::decode_ed25519_pubkey_b64_strict;
use crate::error::UpdaterError;
use crate::fs_safe::{atomic_write_bytes, path_exists_nofollow, read_bounded_bytes};
use crate::journal_signer::JournalSigner;
use crate::limits::limits;
use crate::signed_state::verify_seal;

pub(crate) const TUF_JOURNAL_FILE: &str = "tuf-state.journal.json";
const TUF_JOURNAL_DOMAIN: &str = "grdr-tuf-state-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TufJournalState {
    pub project_root: SignedMetadata<RootMetadata>,
    pub deployment_root: Option<SignedMetadata<RootMetadata>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    pub timestamps: BTreeMap<String, u64>,
    pub snapshots: BTreeMap<String, u64>,
    pub targets: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SignedTufJournal {
    state: TufJournalState,
    key_id: String,
    signature_b64: String,
}

type RestoredWatermarks = (
    BTreeMap<TufRootKind, u64>,
    BTreeMap<TufRootKind, u64>,
    BTreeMap<(TufRootKind, TufRole), u64>,
);

#[allow(dead_code)]
pub(crate) fn load_or_init_tuf_state(
    state_root: &Path,
    signer: &JournalSigner,
    cli_project_root: SignedMetadata<RootMetadata>,
    cli_deployment_root: Option<SignedMetadata<RootMetadata>>,
) -> Result<TufJournalState, UpdaterError> {
    load_or_init_tuf_state_with_id(
        state_root,
        signer,
        Some(cli_project_root),
        cli_deployment_root,
        None,
    )
}

pub(crate) fn load_or_init_tuf_state_with_id(
    state_root: &Path,
    signer: &JournalSigner,
    cli_project_root: Option<SignedMetadata<RootMetadata>>,
    cli_deployment_root: Option<SignedMetadata<RootMetadata>>,
    cli_deployment_id: Option<&str>,
) -> Result<TufJournalState, UpdaterError> {
    if let Some(dep_id) = cli_deployment_id
        && let Err(e) = grdr_update::validate_deployment_id(dep_id)
    {
        return Err(UpdaterError::TufVerification {
            detail: e.to_string(),
        });
    }
    let journal_path = state_root.join(TUF_JOURNAL_FILE);
    if path_exists_nofollow(&journal_path)? {
        let mut loaded = load_verified_tuf_journal(&journal_path, signer)?;
        if let Some(cli_proj) = cli_project_root {
            if cli_proj.signed.root_kind != TufRootKind::Project {
                return Err(UpdaterError::TufVerification {
                    detail: "bootstrap project root must carry TufRootKind::Project".to_string(),
                });
            }
            if cli_proj.signed.version > loaded.project_root.signed.version {
                return Err(UpdaterError::TufVerification {
                    detail: "CLI project root version cannot override persisted TUF root state"
                        .to_string(),
                });
            }
            if cli_proj.signed.version == loaded.project_root.signed.version
                && cli_proj.signed != loaded.project_root.signed
            {
                return Err(UpdaterError::TufVerification {
                    detail: "CLI project root differs from the persisted root at the same version"
                        .to_string(),
                });
            }
            // If cli_proj.signed.version < loaded.project_root.signed.version, treat it as the
            // original bootstrap seed and keep the persisted rotated project root.
        }
        match (
            cli_deployment_root.as_ref(),
            loaded.deployment_root.as_ref(),
        ) {
            (Some(cli_dep), Some(loaded_dep)) => {
                if cli_dep.signed.version > loaded_dep.signed.version {
                    return Err(UpdaterError::TufVerification {
                        detail:
                            "CLI deployment root version cannot override persisted TUF root state"
                                .to_string(),
                    });
                }
                if cli_dep.signed.version == loaded_dep.signed.version
                    && cli_dep.signed != loaded_dep.signed
                {
                    return Err(UpdaterError::TufVerification {
                        detail:
                            "CLI deployment root differs from the persisted root at the same version"
                                .to_string(),
                    });
                }
            }
            (Some(_), None) => {
                return Err(UpdaterError::TufVerification {
                    detail:
                        "CLI deployment root supplied but persisted TUF journal has no deployment root"
                            .to_string(),
                });
            }
            (None, Some(_)) => {
                return Err(UpdaterError::StaleOrRollback {
                    detail: "persisted TUF journal requires pinned deployment root".to_string(),
                });
            }
            (None, None) => {}
        }
        if let Some(dep_id) = cli_deployment_id {
            match loaded.deployment_id.as_deref() {
                Some(existing) if existing != dep_id => {
                    return Err(UpdaterError::TufVerification {
                        detail: format!(
                            "CLI deployment_id '{dep_id}' conflicts with persisted '{existing}'"
                        ),
                    });
                }
                Some(_) => {}
                None => {
                    loaded.deployment_id = Some(dep_id.to_owned());
                    persist_tuf_journal(state_root, signer, &loaded)?;
                }
            }
        }
        return Ok(loaded);
    }

    let bootstrap_root = cli_project_root.ok_or_else(|| UpdaterError::TufVerification {
        detail: "initial boot requires --project-root-json bootstrap seed".to_string(),
    })?;
    let state = TufJournalState {
        project_root: bootstrap_root,
        deployment_root: cli_deployment_root,
        deployment_id: cli_deployment_id.map(ToOwned::to_owned),
        timestamps: BTreeMap::new(),
        snapshots: BTreeMap::new(),
        targets: BTreeMap::new(),
    };
    persist_tuf_journal(state_root, signer, &state)?;
    Ok(state)
}

pub(crate) fn persist_rotated_tuf_journal(
    state_root: &Path,
    signer: &JournalSigner,
    state: &mut TufJournalState,
    kind: TufRootKind,
    next_root: SignedMetadata<RootMetadata>,
    reset: &BTreeSet<TufRole>,
) -> Result<(), UpdaterError> {
    let mut next_state = state.clone();
    match kind {
        TufRootKind::Project => next_state.project_root = next_root,
        TufRootKind::Deployment => next_state.deployment_root = Some(next_root),
    }
    reset_persisted_versions(&mut next_state, kind, reset);
    persist_tuf_journal(state_root, signer, &next_state)?;
    *state = next_state;
    if kind == TufRootKind::Project && reset.contains(&TufRole::Targets) {
        crate::compat_config::clear_persisted_compat_matrix(state_root)?;
    }
    Ok(())
}

pub(crate) fn persist_tuf_journal(
    state_root: &Path,
    signer: &JournalSigner,
    state: &TufJournalState,
) -> Result<(), UpdaterError> {
    let canonical = serde_json::to_vec(state).map_err(|e| UpdaterError::Io {
        detail: format!("failed to canonicalize TUF journal: {e}"),
    })?;
    let sig = signer.sign_bytes(TUF_JOURNAL_DOMAIN, &canonical)?;
    let envelope = SignedTufJournal {
        state: state.clone(),
        key_id: signer.key_id().to_string(),
        signature_b64: sig,
    };
    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|e| UpdaterError::Io {
        detail: format!("failed to encode TUF journal: {e}"),
    })?;
    atomic_write_bytes(&state_root.join(TUF_JOURNAL_FILE), &encoded)
}

fn load_verified_tuf_journal(
    path: &Path,
    signer: &JournalSigner,
) -> Result<TufJournalState, UpdaterError> {
    let raw = read_bounded_bytes(path, limits()?.max_tuf_journal_bytes)?;
    let envelope: SignedTufJournal =
        serde_json::from_slice(&raw).map_err(|e| UpdaterError::TufVerification {
            detail: format!("corrupt TUF journal: {e}"),
        })?;
    verify_seal(
        TUF_JOURNAL_FILE,
        TUF_JOURNAL_DOMAIN,
        &envelope.state,
        &envelope.key_id,
        &envelope.signature_b64,
        signer,
    )?;
    Ok(envelope.state)
}

pub(crate) fn verify_tuf_journal_file(
    path: &Path,
    signer: &JournalSigner,
) -> Result<(), UpdaterError> {
    load_verified_tuf_journal(path, signer).map(drop)
}

pub(crate) fn check_persisted_versions(
    state: &TufJournalState,
    kind: TufRootKind,
    ts_ver: u64,
    snap_ver: u64,
    tgt_ver: u64,
    bin_ver: Option<u64>,
) -> Result<(), UpdaterError> {
    let kind_key = root_kind_key(kind);
    if let Some(&prev) = state.timestamps.get(kind_key)
        && ts_ver < prev
    {
        return Err(UpdaterError::StaleOrRollback {
            detail: format!("{kind_key}::timestamp rollback {ts_ver} < {prev}"),
        });
    }
    if let Some(&prev) = state.snapshots.get(kind_key)
        && snap_ver < prev
    {
        return Err(UpdaterError::StaleOrRollback {
            detail: format!("{kind_key}::snapshot rollback {snap_ver} < {prev}"),
        });
    }
    let tgt_key = format!("{kind_key}::targets");
    if let Some(&prev) = state.targets.get(&tgt_key)
        && tgt_ver < prev
    {
        return Err(UpdaterError::StaleOrRollback {
            detail: format!("{tgt_key} rollback {tgt_ver} < {prev}"),
        });
    }
    if let Some(bv) = bin_ver {
        let bin_key = format!("{kind_key}::binaries");
        if let Some(&prev) = state.targets.get(&bin_key)
            && bv < prev
        {
            return Err(UpdaterError::StaleOrRollback {
                detail: format!("{bin_key} rollback {bv} < {prev}"),
            });
        }
    }
    Ok(())
}

pub(crate) fn persist_bundle_versions(
    state_root: &Path,
    signer: &JournalSigner,
    state: &mut TufJournalState,
    kind: TufRootKind,
    versions: (u64, u64, u64, Option<u64>),
) -> Result<(), UpdaterError> {
    let (ts_ver, snap_ver, tgt_ver, bin_ver) = versions;
    let mut next_state = state.clone();
    record_persisted_versions(&mut next_state, kind, ts_ver, snap_ver, tgt_ver, bin_ver);
    persist_tuf_journal(state_root, signer, &next_state)?;
    *state = next_state;
    Ok(())
}

pub(crate) fn record_persisted_versions(
    state: &mut TufJournalState,
    kind: TufRootKind,
    ts_ver: u64,
    snap_ver: u64,
    tgt_ver: u64,
    bin_ver: Option<u64>,
) {
    let kind_key = root_kind_key(kind).to_string();
    state.timestamps.insert(kind_key.clone(), ts_ver);
    state.snapshots.insert(kind_key.clone(), snap_ver);
    state
        .targets
        .insert(format!("{kind_key}::targets"), tgt_ver);
    if let Some(bv) = bin_ver {
        state.targets.insert(format!("{kind_key}::binaries"), bv);
    }
}

pub(crate) fn reset_persisted_versions(
    state: &mut TufJournalState,
    kind: TufRootKind,
    reset: &BTreeSet<TufRole>,
) {
    let kind_key = root_kind_key(kind);
    if reset.contains(&TufRole::Timestamp) {
        state.timestamps.remove(kind_key);
    }
    if reset.contains(&TufRole::Snapshot) {
        state.snapshots.remove(kind_key);
    }
    if reset.contains(&TufRole::Targets) {
        state.targets.remove(&format!("{kind_key}::targets"));
    }
    if reset.contains(&TufRole::Binaries) {
        state.targets.remove(&format!("{kind_key}::binaries"));
    }
}

fn parse_root_kind_key(key: &str) -> Option<TufRootKind> {
    match key {
        "project" => Some(TufRootKind::Project),
        "deployment" => Some(TufRootKind::Deployment),
        _ => None,
    }
}

fn parse_role_key(role: &str) -> Option<TufRole> {
    match role {
        "root" => Some(TufRole::Root),
        "timestamp" => Some(TufRole::Timestamp),
        "snapshot" => Some(TufRole::Snapshot),
        "targets" => Some(TufRole::Targets),
        "binaries" => Some(TufRole::Binaries),
        _ => serde_json::from_value::<TufRole>(serde_json::Value::String(role.to_owned())).ok(),
    }
}

pub(crate) fn journal_watermarks(state: &TufJournalState) -> RestoredWatermarks {
    let mut timestamps = BTreeMap::new();
    let mut snapshots = BTreeMap::new();
    let mut targets = BTreeMap::new();
    for (kind, ver) in &state.timestamps {
        if let Some(root_kind) = parse_root_kind_key(kind) {
            timestamps.insert(root_kind, *ver);
        }
    }
    for (kind, ver) in &state.snapshots {
        if let Some(root_kind) = parse_root_kind_key(kind) {
            snapshots.insert(root_kind, *ver);
        }
    }
    for (composite, ver) in &state.targets {
        if let Some((kind_str, role_str)) = composite.split_once("::")
            && let Some(root_kind) = parse_root_kind_key(kind_str)
            && let Some(role) = parse_role_key(role_str)
        {
            targets.insert((root_kind, role), *ver);
        }
    }
    (timestamps, snapshots, targets)
}

pub(crate) fn collect_chain_resets(
    initial_roles: &BTreeMap<TufRole, RootKeyRole>,
    chain: &[SignedMetadata<RootMetadata>],
) -> BTreeSet<TufRole> {
    let mut reset = BTreeSet::new();
    let mut prev = initial_roles;
    for next in chain {
        reset.extend(roles_to_reset(prev, &next.signed.roles));
        prev = &next.signed.roles;
    }
    reset
}

pub(crate) fn trusted_keys_for_root_role(
    root: &RootMetadata,
    role: TufRole,
) -> Result<(Vec<TrustedKeyInfo>, u32), UpdaterError> {
    let role_def = root
        .roles
        .get(&role)
        .ok_or_else(|| UpdaterError::TufVerification {
            detail: format!("missing role {:?} in TUF root", role),
        })?;
    let mut seen_kids = BTreeSet::new();
    let mut seen_pks = BTreeSet::new();
    let mut keys = Vec::new();
    for key_id in &role_def.key_ids {
        if !seen_kids.insert(key_id.as_str()) {
            return Err(UpdaterError::TufVerification {
                detail: format!("duplicate key_id '{key_id}' in role {role:?}"),
            });
        }
        if let Some(info) = root.keys.get(key_id) {
            if info.key_id != *key_id {
                return Err(UpdaterError::TufVerification {
                    detail: format!(
                        "role {role:?} key_id '{key_id}' mismatches entry '{}'",
                        info.key_id
                    ),
                });
            }
            let raw_pk = decode_ed25519_pubkey_b64_strict(&info.public_key_b64)?;
            if !seen_pks.insert(raw_pk) {
                return Err(UpdaterError::TufVerification {
                    detail: format!("duplicate Ed25519 public key in role {role:?}"),
                });
            }
            keys.push(info.clone());
        }
    }
    let key_count = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    if role_def.threshold == 0 || key_count < role_def.threshold {
        return Err(UpdaterError::TufVerification {
            detail: format!(
                "role {role:?} unique key count {key_count} below threshold {}",
                role_def.threshold
            ),
        });
    }
    Ok((keys, role_def.threshold))
}

pub(crate) fn root_kind_key(kind: TufRootKind) -> &'static str {
    match kind {
        TufRootKind::Project => "project",
        TufRootKind::Deployment => "deployment",
    }
}

#[cfg(test)]
pub(crate) use tests::project_root;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_update::{
        FreshnessStatement, RootKeyRole, RootMetadata, SnapshotMetadata, TufRole, TufRootKind,
        canonical_sha256, sign_metadata,
    };
    use jiff::Timestamp;

    use super::*;
    use crate::tuf_freshness::verify_freshness_statement_strict;

    pub(crate) fn project_root(
        key: &SigningKeypair,
        version: u64,
        lifetime_s: i64,
    ) -> SignedMetadata<RootMetadata> {
        let role = RootKeyRole {
            key_ids: vec![key.key_id().to_owned()],
            threshold: 1,
        };
        let expires =
            Timestamp::from_second(Timestamp::now().as_second().saturating_add(lifetime_s))
                .unwrap();
        sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Project,
                version,
                expires,
                keys: BTreeMap::from([(key.key_id().to_owned(), key.public_info())]),
                roles: BTreeMap::from([(TufRole::Root, role)]),
                consistent_snapshot: None,
            },
            &[key],
        )
        .unwrap()
    }

    #[test]
    fn same_version_root_with_different_content_is_refused() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-journal-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let signer =
            crate::journal_signer::JournalSigner::from(SigningKeypair::generate().unwrap());
        let key = SigningKeypair::generate().unwrap();
        let first = project_root(&key, 1, 86_400);
        load_or_init_tuf_state(&dir, &signer, first.clone(), None).unwrap();

        load_or_init_tuf_state(&dir, &signer, first, None).expect("same root reloads");
        let different = project_root(&key, 1, 172_800);
        let err = load_or_init_tuf_state(&dir, &signer, different, None).unwrap_err();
        assert!(
            err.to_string().contains("differs from the persisted root"),
            "{err}"
        );

        let dep_role = RootKeyRole {
            key_ids: vec![key.key_id().to_owned()],
            threshold: 1,
        };
        let dep_root = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Deployment,
                version: 1,
                expires: Timestamp::from_second(
                    Timestamp::now().as_second().saturating_add(86_400),
                )
                .unwrap(),
                keys: BTreeMap::from([(key.key_id().to_owned(), key.public_info())]),
                roles: BTreeMap::from([
                    (TufRole::Root, dep_role.clone()),
                    (TufRole::Fleet, dep_role),
                ]),
                consistent_snapshot: None,
            },
            &[&key],
        )
        .unwrap();
        let err_added_dep = {
            let no_dep_dir = crate::fs_safe::private_test_base_dir().join(format!(
                "grdr-journal-nodep-{}",
                uuid::Uuid::now_v7().simple()
            ));
            std::fs::create_dir_all(&no_dep_dir).unwrap();
            let same_proj = project_root(&key, 1, 86_400);
            load_or_init_tuf_state(&no_dep_dir, &signer, same_proj.clone(), None).unwrap();
            let err =
                load_or_init_tuf_state(&no_dep_dir, &signer, same_proj, Some(dep_root.clone()))
                    .unwrap_err();
            let _ = std::fs::remove_dir_all(&no_dep_dir);
            err
        };
        assert!(
            err_added_dep.to_string().contains("no deployment root"),
            "{err_added_dep}"
        );

        let dep_dir = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-journal-dep-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dep_dir).unwrap();
        let pinned_proj = project_root(&key, 1, 86_400);
        load_or_init_tuf_state(
            &dep_dir,
            &signer,
            pinned_proj.clone(),
            Some(dep_root.clone()),
        )
        .unwrap();
        let err_dropped_dep =
            load_or_init_tuf_state(&dep_dir, &signer, pinned_proj, None).unwrap_err();
        assert!(
            err_dropped_dep
                .to_string()
                .contains("requires pinned deployment root"),
            "{err_dropped_dep}"
        );
        let _ = std::fs::remove_dir_all(&dep_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn freshness_ignores_prepended_invalid_signature_and_malformed_extra_key() {
        let now = Timestamp::from_second(1_760_000_000).unwrap();
        let exp = Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap();
        let fleet_ok = SigningKeypair::generate().unwrap();
        let fleet_bad = SigningKeypair::generate().unwrap();
        let bad_key_info = grdr_model::api::TrustedKeyInfo {
            key_id: fleet_bad.key_id().to_owned(),
            public_key_b64: "not!valid!b64".to_owned(),
            purposes: Vec::new(),
        };
        let dep_root = RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires: exp,
            keys: BTreeMap::from([
                (fleet_ok.key_id().to_owned(), fleet_ok.public_info()),
                (fleet_bad.key_id().to_owned(), bad_key_info),
            ]),
            roles: BTreeMap::from([(
                TufRole::Fleet,
                RootKeyRole {
                    key_ids: vec![fleet_bad.key_id().to_owned(), fleet_ok.key_id().to_owned()],
                    threshold: 1,
                },
            )]),
            consistent_snapshot: None,
        };
        let snap = SnapshotMetadata {
            version: 1,
            expires: exp,
            meta: BTreeMap::new(),
            published_unix_s: None,
        };
        let snap_bytes = serde_json::to_vec(&snap).unwrap();
        let stmt = FreshnessStatement {
            deployment_id: "dep-1".to_owned(),
            issued_at: now,
            expires: exp,
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: canonical_sha256(&snap_bytes),
            imported_at: now,
        };
        let mut signed = sign_metadata(stmt, &[&fleet_ok]).unwrap();
        let valid_sig = signed.signatures[0].clone();
        let mut bogus_same_kid = valid_sig.clone();
        bogus_same_kid.sig = "AAAA".to_owned();
        let bogus_malformed_kid = grdr_update::TufSignature {
            keyid: fleet_bad.key_id().to_owned(),
            sig: "BBBB".to_owned(),
        };
        signed.signatures = vec![bogus_malformed_kid, bogus_same_kid, valid_sig];
        verify_freshness_statement_strict(&dep_root, Some("dep-1"), &signed, &snap, 1, now)
            .unwrap();
    }

    #[test]
    fn failed_persist_leaves_in_memory_tuf_journal_state_unchanged() {
        let base = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-journal-tx-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let file_instead_of_dir = base.join("not-a-dir");
        std::fs::write(&file_instead_of_dir, b"occupied").unwrap();

        let root_kp = SigningKeypair::generate().unwrap();
        let signer =
            crate::journal_signer::JournalSigner::from(SigningKeypair::generate().unwrap());
        let now = Timestamp::from_second(1_760_000_000).unwrap();
        let exp = Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap();
        let make_root = |version: u64| {
            sign_metadata(
                RootMetadata {
                    root_kind: TufRootKind::Project,
                    version,
                    expires: exp,
                    keys: BTreeMap::from([(root_kp.key_id().to_owned(), root_kp.public_info())]),
                    roles: BTreeMap::from([(
                        TufRole::Root,
                        RootKeyRole {
                            key_ids: vec![root_kp.key_id().to_owned()],
                            threshold: 1,
                        },
                    )]),
                    consistent_snapshot: None,
                },
                &[&root_kp],
            )
            .unwrap()
        };
        let root_v1 = make_root(1);
        let root_v2 = make_root(2);
        let mut state = TufJournalState {
            project_root: root_v1.clone(),
            deployment_root: None,
            deployment_id: None,
            timestamps: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            targets: BTreeMap::new(),
        };
        let reset = BTreeSet::from([TufRole::Targets]);
        assert!(
            persist_rotated_tuf_journal(
                &file_instead_of_dir,
                &signer,
                &mut state,
                TufRootKind::Project,
                root_v2,
                &reset,
            )
            .is_err()
        );
        assert_eq!(state.project_root.signed.version, 1);
        assert!(
            persist_bundle_versions(
                &file_instead_of_dir,
                &signer,
                &mut state,
                TufRootKind::Project,
                (5, 5, 5, Some(5)),
            )
            .is_err()
        );
        assert!(state.timestamps.is_empty());
        assert!(state.snapshots.is_empty());
        assert!(state.targets.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }
}
