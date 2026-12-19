// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moves the embedded server's signing key and lake KEK into the cluster's Keys back end, so
//! the cluster's replicas open the keys the embedded install used and no key file reaches a
//! cluster directory.

use std::path::Path;

use grdr_crypto::{KeyFileScope, SigningKeypair, read_existing_keypair_with_scope, sha256_hex};
use grdr_keys::{KeyBackendConfig, KvSecretRecords, ServerSecret, import_secret, open_key_port};
use grdr_model::CodedError;
use grdr_ports::{OrgId, SingleCtx};
use grdr_server_config::state_layout::{
    EMBEDDED_ORG_ID, LAKE_KEK_FILE, LayoutEntry, Migration, ROOT_KEY_FILE, ROOT_KEY_LOCK_FILE,
    SIGNING_KEY_FILE,
};

use super::state::{DigestAlgorithm, io_err, planned};
use super::target::Targets;
use super::{
    CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY, MigrateOptions, ParityRecord, Plan,
    stage::StagedPair,
};

const SECRETS: [(&str, ServerSecret); 2] = [
    (SIGNING_KEY_FILE, ServerSecret::SigningKey),
    (LAKE_KEK_FILE, ServerSecret::LakeKek),
];

/// Checks the source key opens and describes what an import would move.
pub(super) fn plan_entry(entry: &LayoutEntry, path: &Path) -> Result<ParityRecord, CodedError> {
    let keypair = read_source_key(entry.name, path)?;
    Ok(planned(entry.name, 1, key_digest(&keypair)))
}

/// Wraps each source key under the target's Keys back end and stores it in the shared
/// database. A key the database already holds is kept when it is the same key and refused
/// when it is another, so a repeat or resumed run never replaces a key a cluster uses.
pub(super) fn import_into(
    plan: &Plan,
    opts: &MigrateOptions<'_>,
    targets: &Targets,
    staged: &StagedPair,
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
    let config = match opts.keys_config {
        Some(text) => KeyBackendConfig::from_json(text)?,
        None => KeyBackendConfig::default(),
    };
    let limits = grdr_schema::limits::load_embedded_limits()
        .map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Embedded operational limits failed to load: {e}"),
                "Rebuild grdr from a tree with a valid contracts/limits.toml.",
            )
        })?
        .server
        .keys;
    let port = open_key_port(&config, &staged.state.staging.join(ROOT_KEY_FILE), &limits)?;
    let records = KvSecretRecords::new(
        targets.relational.as_ref(),
        SingleCtx::new(OrgId::new(EMBEDDED_ORG_ID)?),
    );
    let mut parity = Vec::with_capacity(keys.len());
    for (entry, path) in keys {
        let secret = secret_of(entry.name)?;
        let source = read_source_key(entry.name, path)?;
        let stored = import_secret(port.as_ref(), &records, secret, source.clone())?;
        if stored.key_id() != source.key_id() {
            return Err(CodedError::new(
                CODE_MIGRATE_TARGET_NOT_EMPTY,
                format!(
                    "The target database already holds another {} than the embedded server's.",
                    entry.name
                ),
                "Migrate into a database no cluster server has started on.",
            ));
        }
        parity.push(ParityRecord {
            item: entry.name.to_string(),
            digest_algorithm: DigestAlgorithm::Sha256,
            source_count: 1,
            target_count: 1,
            source_digest: key_digest(&source),
            target_digest: key_digest(&stored),
        });
    }
    drop(port);
    remove_runtime_lock(&staged.state.staging)?;
    Ok(parity)
}

/// The `local` back end leaves a lock file beside its root key; it is runtime state, which
/// the layout never moves, so the staged directory must not carry it.
fn remove_runtime_lock(staging: &Path) -> Result<(), CodedError> {
    let lock = staging.join(ROOT_KEY_LOCK_FILE);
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
