// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moves the embedded server's signing key and lake KEK into the cluster's Keys back end, so
//! the cluster's replicas open the keys the embedded install used and no key file reaches a
//! cluster directory.

use std::path::Path;
use std::sync::Arc;

use grdr_crypto::{
    KeyFileScope, SigningKeypair, read_existing_keypair_with_scope, read_verified_key_bytes,
    sha256_hex, write_private_key_bytes_no_clobber,
};
use grdr_keys::{
    KeyBackendConfig, KvSecretRecords, SecretRecords, ServerSecret, import_secret,
    open_existing_key_port, open_key_port, open_secret_record,
};
use grdr_model::CodedError;
use grdr_ports::{KeyError, KeyPort, OrgId, SingleCtx};
use grdr_schema::limits::ServerKeysLimits;
use grdr_server_config::state_layout::{
    EMBEDDED_ORG_ID, LAKE_KEK_FILE, LayoutEntry, Migration, ROOT_KEY_FILE, ROOT_KEY_LOCK_FILE,
    SIGNING_KEY_FILE,
};

use super::state::{DigestAlgorithm, io_err, planned};
use super::target::Targets;
use super::{
    CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY, ParityRecord, Plan, stage,
    stage::StagedPair,
};

const SECRETS: [(&str, ServerSecret); 2] = [
    (SIGNING_KEY_FILE, ServerSecret::SigningKey),
    (LAKE_KEK_FILE, ServerSecret::LakeKek),
];

/// Parsed Keys back end configuration and, for non-staging back ends, its already-probed port.
pub(super) struct PreparedKeys {
    config: KeyBackendConfig,
    limits: ServerKeysLimits,
    port: Option<Arc<dyn KeyPort>>,
}

enum LocalRootOrigin {
    External,
    StateDir { has_staged_copy: bool },
    StagingOnly,
    CreateInStateDir,
}

/// Checks the source key opens and describes what an import would move.
pub(super) fn plan_entry(entry: &LayoutEntry, path: &Path) -> Result<ParityRecord, CodedError> {
    let keypair = read_source_key(entry.name, path)?;
    Ok(planned(entry.name, 1, key_digest(&keypair)))
}

/// Parses `keys.config_file` and probes configured non-staging back ends before any target
/// directory, database row, or bus stream is mutated.
pub(super) fn prepare(
    raw_config: Option<&str>,
    limits: ServerKeysLimits,
) -> Result<PreparedKeys, CodedError> {
    let config = match raw_config {
        Some(text) => KeyBackendConfig::from_json(text)?,
        None => KeyBackendConfig::default(),
    };
    let port = probe_configured_port(&config, &limits)?;
    Ok(PreparedKeys {
        config,
        limits,
        port,
    })
}

fn probe_configured_port(
    config: &KeyBackendConfig,
    limits: &ServerKeysLimits,
) -> Result<Option<Arc<dyn KeyPort>>, CodedError> {
    match config {
        KeyBackendConfig::Local {
            key_file: Some(_),
            systemd_credential: Some(_),
        } => Err(KeyError::invalid(
            "Set either key_file or systemd_credential for the local back end, not both.",
            "Remove one of the two settings.",
        )
        .into()),
        KeyBackendConfig::Local {
            key_file: None,
            systemd_credential: Some(_),
        } => Ok(Some(open_existing_key_port(config, Path::new(""), limits)?)),
        KeyBackendConfig::Local {
            key_file: Some(path),
            systemd_credential: None,
        } if path_present(path)? => {
            Ok(Some(open_existing_key_port(config, Path::new(""), limits)?))
        }
        KeyBackendConfig::Local { .. } => Ok(None),
        KeyBackendConfig::OpenbaoTransit { .. }
        | KeyBackendConfig::Pkcs11 { .. }
        | KeyBackendConfig::AwsKms { .. }
        | KeyBackendConfig::GcpKms { .. } => {
            Ok(Some(open_key_port(config, Path::new(""), limits)?))
        }
    }
}

/// Wraps each source key under the target's Keys back end and stores it in the shared
/// database. All source keys and existing database records are checked before any insert, and
/// any default `local` root key is persisted in `state_dir` before inserting so a partial write
/// or resumed run never orphans a wrapped record.
pub(super) fn import_into(
    plan: &Plan,
    targets: &Targets,
    staged: &StagedPair,
    initial_org: Option<OrgId>,
) -> Result<Vec<ParityRecord>, CodedError> {
    let keys: Vec<_> = plan
        .inventory
        .entries
        .iter()
        .filter(|(entry, _)| entry.migration == Migration::Keys)
        .collect();
    if keys.is_empty() {
        return Ok(Vec::new());
    }

    let mut sources = Vec::with_capacity(keys.len());
    for (entry, path) in keys {
        let secret = secret_of(entry.name)?;
        let source = read_source_key(entry.name, path)?;
        sources.push((entry.name, secret, source));
    }

    let org_id = match initial_org {
        Some(id) => id,
        None => OrgId::new(EMBEDDED_ORG_ID)?,
    };
    let records = KvSecretRecords::new(targets.relational.as_ref(), SingleCtx::new(org_id));
    let mut existing = Vec::with_capacity(sources.len());
    for (_, secret, _) in &sources {
        existing.push(records.read(*secret)?);
    }
    let any_existing = existing.iter().any(Option::is_some);

    let config = &plan.keys.config;
    let is_default_local = matches!(
        config,
        KeyBackendConfig::Local {
            key_file: None,
            systemd_credential: None,
        }
    );
    let state_root = plan.layout.state_dir.join(ROOT_KEY_FILE);
    let staged_root = staged.state.staging.join(ROOT_KEY_FILE);

    let (mut port, local_origin) = select_existing_port(
        plan,
        any_existing,
        is_default_local,
        &state_root,
        &staged_root,
    )?;

    let mut parity = Vec::with_capacity(sources.len());
    let mut to_insert = Vec::new();
    for ((name, secret, source), raw_record) in sources.into_iter().zip(existing) {
        if let Some(record) = raw_record {
            let Some(open_port) = port.as_ref() else {
                return Err(grdr_keys::foreign_key_error().into());
            };
            let stored =
                open_secret_record(open_port.as_ref(), records.organisation(), secret, &record)?;
            check_same_key(name, &source, &stored)?;
            parity.push(key_parity(name, &source, &stored));
        } else {
            to_insert.push((name, secret, source));
        }
    }

    if to_insert.is_empty() {
        if matches!(
            local_origin,
            LocalRootOrigin::StateDir {
                has_staged_copy: false
            }
        ) {
            copy_root_key(&state_root, &staged_root, plan.key_bounds.root_key_bytes)?;
        }
        drop(port.take());
        remove_runtime_lock(&staged.state.staging)?;
        if matches!(local_origin, LocalRootOrigin::StateDir { .. }) {
            let _ = remove_runtime_lock(&plan.layout.state_dir);
        }
        return Ok(parity);
    }

    let open_port =
        open_persisted_port(plan, port.take(), local_origin, &state_root, &staged_root)?;

    // Once inserts start, a failed call may have committed on the server, so state_dir keeps root.key.
    for (name, secret, source) in to_insert {
        let stored = import_secret(open_port.as_ref(), &records, secret, source.clone())?;
        check_same_key(name, &source, &stored)?;
        parity.push(key_parity(name, &source, &stored));
    }
    drop(open_port);
    remove_runtime_lock(&staged.state.staging)?;
    if is_default_local {
        let _ = remove_runtime_lock(&plan.layout.state_dir);
    }
    Ok(parity)
}

fn select_existing_port(
    plan: &Plan,
    any_existing: bool,
    is_default_local: bool,
    state_root: &Path,
    staged_root: &Path,
) -> Result<(Option<Arc<dyn KeyPort>>, LocalRootOrigin), CodedError> {
    let config = &plan.keys.config;
    let limits = &plan.keys.limits;
    if let Some(port) = plan.keys.port.clone() {
        return Ok((Some(port), LocalRootOrigin::External));
    }
    if !is_default_local {
        if any_existing {
            return Err(missing_root_key_err(config, state_root, limits));
        }
        return Ok((None, LocalRootOrigin::External));
    }
    let has_state_root = path_present(state_root)?;
    let has_staged_root = path_present(staged_root)?;
    if has_state_root {
        if has_staged_root {
            verify_same_key_file(state_root, staged_root, plan.key_bounds.root_key_bytes)?;
        }
        let port = open_existing_key_port(config, state_root, limits)?;
        return Ok((
            Some(port),
            LocalRootOrigin::StateDir {
                has_staged_copy: has_staged_root,
            },
        ));
    }
    if has_staged_root {
        let port = open_existing_key_port(config, staged_root, limits)?;
        return Ok((Some(port), LocalRootOrigin::StagingOnly));
    }
    if any_existing {
        return Err(missing_root_key_err(config, state_root, limits));
    }
    Ok((None, LocalRootOrigin::CreateInStateDir))
}

fn missing_root_key_err(
    config: &KeyBackendConfig,
    state_root: &Path,
    limits: &ServerKeysLimits,
) -> CodedError {
    match open_existing_key_port(config, state_root, limits) {
        Ok(_) => grdr_keys::foreign_key_error().into(),
        Err(err) => err.into(),
    }
}

fn open_persisted_port(
    plan: &Plan,
    port: Option<Arc<dyn KeyPort>>,
    origin: LocalRootOrigin,
    state_root: &Path,
    staged_root: &Path,
) -> Result<Arc<dyn KeyPort>, CodedError> {
    let config = &plan.keys.config;
    let limits = &plan.keys.limits;
    let max_bytes = plan.key_bounds.root_key_bytes;
    match (port, origin) {
        (Some(open_port), LocalRootOrigin::StagingOnly) => {
            let created_dir =
                stage::prepare_stamped_target(&plan.layout.state_dir, &plan.inventory.fingerprint)?;
            if let Err(err) = copy_root_key(staged_root, state_root, max_bytes) {
                if created_dir {
                    let _ = crate::fs_safe::secure_remove_dir_tree_nofollow(&plan.layout.state_dir);
                }
                return Err(err);
            }
            Ok(open_port)
        }
        (
            Some(open_port),
            LocalRootOrigin::StateDir {
                has_staged_copy: false,
            },
        ) => {
            copy_root_key(state_root, staged_root, max_bytes)?;
            Ok(open_port)
        }
        (Some(open_port), _) => Ok(open_port),
        (None, LocalRootOrigin::CreateInStateDir) => {
            let created_dir =
                stage::prepare_stamped_target(&plan.layout.state_dir, &plan.inventory.fingerprint)?;
            let open_port = match open_key_port(config, state_root, limits) {
                Ok(port) => port,
                Err(err) => {
                    if created_dir {
                        let _ =
                            crate::fs_safe::secure_remove_dir_tree_nofollow(&plan.layout.state_dir);
                    }
                    return Err(err.into());
                }
            };
            if let Err(err) = copy_root_key(state_root, staged_root, max_bytes) {
                drop(open_port);
                if created_dir {
                    let _ = crate::fs_safe::secure_remove_dir_tree_nofollow(&plan.layout.state_dir);
                } else {
                    let _ = std::fs::remove_file(state_root);
                    let _ = remove_runtime_lock(&plan.layout.state_dir);
                }
                return Err(err);
            }
            Ok(open_port)
        }
        (None, _) => Ok(open_key_port(config, state_root, limits)?),
    }
}

fn check_same_key(
    name: &str,
    source: &SigningKeypair,
    stored: &SigningKeypair,
) -> Result<(), CodedError> {
    if stored.key_id() != source.key_id() {
        return Err(CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            format!("The target database already holds another {name} than the embedded server's."),
            "Migrate into a database no cluster server has started on.",
        ));
    }
    Ok(())
}

fn key_parity(name: &str, source: &SigningKeypair, stored: &SigningKeypair) -> ParityRecord {
    ParityRecord {
        item: name.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count: 1,
        target_count: 1,
        source_digest: key_digest(source),
        target_digest: key_digest(stored),
    }
}

fn path_present(path: &Path) -> Result<bool, CodedError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err(format!(
            "Failed inspecting `{}`: {err}",
            path.display()
        ))),
    }
}

fn verify_same_key_file(
    state_root: &Path,
    staged_root: &Path,
    max_bytes: usize,
) -> Result<(), CodedError> {
    let read = |path: &Path| {
        read_verified_key_bytes(path, max_bytes, KeyFileScope::User)
            .map_err(|e| io_err(format!("Failed reading `{}`: {e}", path.display())))?
            .ok_or_else(|| {
                io_err(format!(
                    "`{}` disappeared during the migration.",
                    path.display()
                ))
            })
    };
    let state_bytes = read(state_root)?;
    let staged_bytes = read(staged_root)?;
    if state_bytes.as_slice() != staged_bytes.as_slice() {
        return Err(CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            "The target state directory already holds another root.key than the embedded source.",
            "Restore the matching root.key or migrate into an empty state directory.",
        ));
    }
    Ok(())
}

fn copy_root_key(src: &Path, dst: &Path, max_bytes: usize) -> Result<(), CodedError> {
    let bytes = read_verified_key_bytes(src, max_bytes, KeyFileScope::User)
        .map_err(|e| io_err(format!("Failed reading `{}`: {e}", src.display())))?
        .ok_or_else(|| {
            io_err(format!(
                "`{}` disappeared during the migration.",
                src.display()
            ))
        })?;
    if !write_private_key_bytes_no_clobber(dst, &bytes, KeyFileScope::User)
        .map_err(|e| io_err(format!("Failed writing `{}`: {e}", dst.display())))?
    {
        return Err(io_err(format!("`{}` already exists.", dst.display())));
    }
    Ok(())
}

/// The `local` back end leaves a lock file beside its root key; it is runtime state, which
/// the layout never moves, so the staged directory must not carry it.
fn remove_runtime_lock(dir: &Path) -> Result<(), CodedError> {
    let lock = dir.join(ROOT_KEY_LOCK_FILE);
    match std::fs::remove_file(&lock) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!(
            "Failed removing `{}`: {err}",
            lock.display()
        ))),
    }
}

fn secret_of(name: &str) -> Result<ServerSecret, CodedError> {
    SECRETS
        .iter()
        .find(|(file, _)| *file == name)
        .map(|(_, secret)| *secret)
        .ok_or_else(|| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("`{name}` is not a server secret."),
                "Report this to the maintainers.",
            )
        })
}

fn read_source_key(name: &str, path: &Path) -> Result<SigningKeypair, CodedError> {
    let unreadable = |detail: String| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("The source's {name} cannot be read: {detail}"),
            "Restore the key file as the embedded server wrote it, readable by its owner only.",
        )
    };
    read_existing_keypair_with_scope(path, KeyFileScope::User)
        .map_err(|e| unreadable(e.to_string()))?
        .ok_or_else(|| unreadable("it disappeared during the migration".into()))
}

fn key_digest(keypair: &SigningKeypair) -> String {
    sha256_hex(&keypair.public_key_bytes())
}
