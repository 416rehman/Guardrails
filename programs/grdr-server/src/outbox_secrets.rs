// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::{encode_lower_hex, fill_random, sha256_hex};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore;
use grdr_integrations::mailer::SmtpAuthMode;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::OrgId;

use super::dispatch::{OutboxDestinationSpec, OutboxSinkKind};
use crate::store::StorageBackend;

pub(crate) const KEYSTORE_REF_STORE: &str = "keystore";
pub(crate) const ENV_REF_STORE: &str = "env";
const KEYSTORE_NAMESPACE: &str = "grdr-outbox";
const KEYSTORE_ENTROPY: &[u8] = b"grdr-outbox-secrets";
const KEYSTORE_SUBDIR: &str = "outbox-secrets";
const ORG_DIGEST_HEX_CHARS: usize = 32;
const MAX_SECRET_KEY_CHARS: usize = 64;
const PROBE_KEY_PREFIX: &str = "outbox-probe-";
const PROBE_SUFFIX_BYTES: usize = 8;
const PROBE_VALUE: &[u8] = b"probe";

pub(crate) fn open_keystore(backend: &StorageBackend) -> Option<Arc<OsKeystore>> {
    let root = match backend {
        StorageBackend::Memory => return None,
        StorageBackend::Disk(dir) => dir.join(KEYSTORE_SUBDIR),
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            state_dir.join(KEYSTORE_SUBDIR)
        }
    };
    match OsKeystore::open_platform(Some(root), KEYSTORE_ENTROPY.to_vec(), KEYSTORE_NAMESPACE) {
        Ok(store) => {
            if matches!(store, OsKeystore::LinuxKernelKeyring(_)) {
                tracing::warn!(
                    "outbox secrets use the Linux kernel keyring, which does not survive a reboot; re-provision them after a restart"
                );
            }
            Some(Arc::new(store))
        }
        Err(err) => {
            tracing::error!(error = %err, "outbox keystore unavailable; keystore SecretRefs will not resolve");
            None
        }
    }
}

/// Rejects a `SecretRef` naming a store this server cannot read, instead of deferring forever.
pub(crate) fn validate_secret_refs(spec: &OutboxDestinationSpec) -> Result<(), CodedError> {
    for secret_ref in secret_refs(spec) {
        if !matches!(
            secret_ref.store.as_str(),
            ENV_REF_STORE | KEYSTORE_REF_STORE
        ) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!(
                    "Destination `{}` names unknown secret store `{}`.",
                    spec.destination_id, secret_ref.store
                ),
                "Use the `keystore` or `env` secret store.",
            ));
        }
    }
    Ok(())
}

/// A kernel keyring can be blocked by the container's seccomp profile; find out at startup.
pub(crate) async fn probe_keystore(store: &OsKeystore) -> Result<(), String> {
    let mut suffix = [0_u8; PROBE_SUFFIX_BYTES];
    fill_random(&mut suffix).map_err(|e| e.to_string())?;
    let key = format!("{PROBE_KEY_PREFIX}{}", encode_lower_hex(&suffix));
    grdr_identity::keystore::verify_secret_store_port_contract(store, &key, PROBE_VALUE)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) fn secret_refs(spec: &OutboxDestinationSpec) -> Vec<&SecretRef> {
    match &spec.sink_kind {
        OutboxSinkKind::SplunkHec { secret_ref, .. }
        | OutboxSinkKind::ChronicleUdm { secret_ref } => vec![secret_ref],
        OutboxSinkKind::SmtpSmartHost { config } => match &config.auth {
            SmtpAuthMode::Plain { secret_ref, .. } | SmtpAuthMode::Login { secret_ref, .. } => {
                vec![secret_ref]
            }
            SmtpAuthMode::None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn keystore_key(org: &OrgId, key: &str) -> String {
    let digest = sha256_hex(org.as_str().as_bytes());
    let org_part = digest.get(..ORG_DIGEST_HEX_CHARS).unwrap_or(&digest);
    format!("{org_part}.{key}")
}

/// Resolves the destination's `SecretRef`s. Values already held in memory win; `env` refs are
/// bootstrap only; `keystore` refs come from the OS keystore the admin provisioned.
pub(crate) async fn resolve_destination_secrets(
    keystore: Option<&OsKeystore>,
    org: &OrgId,
    spec: &OutboxDestinationSpec,
    preset: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut resolved = preset.clone();
    for secret_ref in secret_refs(spec) {
        if resolved.contains_key(&secret_ref.key) {
            continue;
        }
        let value = match secret_ref.store.as_str() {
            ENV_REF_STORE => std::env::var(&secret_ref.key).ok(),
            KEYSTORE_REF_STORE => match keystore {
                Some(store) => load_utf8(store, &keystore_key(org, &secret_ref.key)).await,
                None => None,
            },
            _ => None,
        };
        if let Some(value) = value {
            resolved.insert(secret_ref.key.clone(), value);
        }
    }
    resolved
}

async fn load_utf8(store: &OsKeystore, key: &str) -> Option<String> {
    match store.load_secret(key).await {
        Ok(Some(bytes)) => String::from_utf8(bytes.to_vec()).ok(),
        Ok(None) => None,
        Err(err) => {
            tracing::error!(error = %err, "outbox keystore read failed");
            None
        }
    }
}

pub(crate) async fn provision_secret(
    keystore: Option<&OsKeystore>,
    org: &OrgId,
    key: &str,
    value: &str,
) -> Result<(), CodedError> {
    if key.trim().is_empty() || value.is_empty() || key.chars().count() > MAX_SECRET_KEY_CHARS {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "Outbox secret key and value must be present, and the key at most 64 characters.",
            "Provide a SecretRef key and its value.",
        ));
    }
    let Some(store) = keystore else {
        return Err(CodedError::new(
            CODE_STORE_IO,
            "No OS keystore is available for outbox secrets on this storage backend.",
            "Run the server with a state directory.",
        ));
    };
    store
        .store_secret(&keystore_key(org, key), value.as_bytes())
        .await
        .map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Storing outbox secret failed: {e}"),
                "Check the OS keystore.",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystore_keys_cannot_collide_across_organisations() {
        let a = OrgId::new("acme.prod").expect("org");
        let b = OrgId::new("acme").expect("org");
        assert_ne!(keystore_key(&a, "token"), keystore_key(&b, "prod.token"));
        assert!(keystore_key(&a, "token").len() <= 128);
    }
}
