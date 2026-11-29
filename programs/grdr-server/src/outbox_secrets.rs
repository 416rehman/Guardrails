// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::{encode_lower_hex, fill_random, sha256_hex};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::openbao_store::OpenBaoSecretStore;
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
pub(crate) const OPENBAO_REF_STORE: &str = "openbao";
const OPENBAO_URL_ENV: &str = "GRDR_OPENBAO_URL";
const OPENBAO_TOKEN_ENV: &str = "GRDR_OPENBAO_TOKEN";
const OPENBAO_KV_MOUNT_ENV: &str = "GRDR_OPENBAO_KV_MOUNT";
const DEFAULT_OPENBAO_KV_MOUNT: &str = "secret";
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

/// Connects to the OpenBao named by `GRDR_OPENBAO_URL`, if any. OpenBao keeps outbox secrets
/// across reboots and in containers, where the Linux kernel keyring cannot. The token comes from
/// `GRDR_OPENBAO_TOKEN` and the KV mount from `GRDR_OPENBAO_KV_MOUNT`.
pub(crate) fn open_openbao() -> Result<Option<Arc<OpenBaoSecretStore>>, CodedError> {
    let Ok(url) = std::env::var(OPENBAO_URL_ENV) else {
        return Ok(None);
    };
    let token = std::env::var(OPENBAO_TOKEN_ENV).map_err(|_| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("{OPENBAO_URL_ENV} is set but {OPENBAO_TOKEN_ENV} is not."),
            "Provide a token that can read the outbox secrets.",
        )
    })?;
    let mount =
        std::env::var(OPENBAO_KV_MOUNT_ENV).unwrap_or_else(|_| DEFAULT_OPENBAO_KV_MOUNT.to_owned());
    OpenBaoSecretStore::new(&url, mount, None, None, token, false)
        .map(|store| Some(Arc::new(store)))
        .map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("OpenBao settings are not usable: {e}"),
                "Check GRDR_OPENBAO_URL, GRDR_OPENBAO_TOKEN and GRDR_OPENBAO_KV_MOUNT.",
            )
        })
}

/// Rejects a `SecretRef` naming a store this server cannot read, instead of deferring forever.
pub(crate) fn validate_secret_refs(spec: &OutboxDestinationSpec) -> Result<(), CodedError> {
    for secret_ref in secret_refs(spec) {
        if !matches!(
            secret_ref.store.as_str(),
            ENV_REF_STORE | KEYSTORE_REF_STORE | OPENBAO_REF_STORE
        ) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!(
                    "Destination `{}` names unknown secret store `{}`.",
                    spec.destination_id, secret_ref.store
                ),
                "Use the `keystore`, `openbao` or `env` secret store.",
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
        OutboxSinkKind::Notification {
            routing_key_secret, ..
        } => routing_key_secret.iter().collect(),
        OutboxSinkKind::ObjectStorage {
            access_key_id,
            secret_access_key,
            ..
        } => vec![access_key_id, secret_access_key],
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
    stores: SecretStores<'_>,
    org: &OrgId,
    spec: &OutboxDestinationSpec,
    preset: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    resolve_refs(stores, org, &secret_refs(spec), preset).await
}

/// The stores a `SecretRef` can name, as far as this server has them configured.
#[derive(Clone, Copy)]
pub(crate) struct SecretStores<'a> {
    pub(crate) keystore: Option<&'a OsKeystore>,
    pub(crate) openbao: Option<&'a OpenBaoSecretStore>,
}

pub(crate) async fn resolve_refs(
    stores: SecretStores<'_>,
    org: &OrgId,
    refs: &[&SecretRef],
    preset: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut resolved = preset.clone();
    for secret_ref in refs.iter().copied() {
        if resolved.contains_key(&secret_ref.key) {
            continue;
        }
        let value = match secret_ref.store.as_str() {
            ENV_REF_STORE => std::env::var(&secret_ref.key).ok(),
            KEYSTORE_REF_STORE => match stores.keystore {
                Some(store) => load_utf8(store, &keystore_key(org, &secret_ref.key)).await,
                None => None,
            },
            OPENBAO_REF_STORE => match stores.openbao {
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

async fn load_utf8(store: &dyn SecretStore, key: &str) -> Option<String> {
    match store.load_secret(key).await {
        Ok(Some(bytes)) => String::from_utf8(bytes.to_vec()).ok(),
        Ok(None) => None,
        Err(err) => {
            tracing::error!(error = %err, "outbox secret read failed");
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
    use std::sync::Mutex;

    use axum::Router;
    use axum::extract::Path;
    use axum::http::HeaderMap;
    use axum::routing::get;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    use super::*;

    #[tokio::test]
    async fn openbao_refs_resolve_from_the_org_scoped_key_with_the_server_token() {
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let app = Router::new().route(
            "/v1/secret/data/{key}",
            get(move |Path(key): Path<String>, headers: HeaderMap| {
                let log = Arc::clone(&log);
                async move {
                    let token = headers
                        .get("x-vault-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    log.lock().expect("lock").push((key, token));
                    format!(
                        r#"{{"data":{{"data":{{"value_b64":"{}"}}}}}}"#,
                        B64.encode(b"hec-secret")
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let store = OpenBaoSecretStore::new(
            &format!("http://{addr}"),
            "secret",
            None,
            None,
            "bao-token",
            true,
        )
        .expect("store");
        let org = OrgId::new("org_a").expect("org");
        let by_ref = SecretRef {
            key: "hec".to_owned(),
            store: OPENBAO_REF_STORE.to_owned(),
        };
        let stores = SecretStores {
            keystore: None,
            openbao: Some(&store),
        };
        let resolved = resolve_refs(stores, &org, &[&by_ref], &BTreeMap::new()).await;
        assert_eq!(resolved.get("hec").map(String::as_str), Some("hec-secret"));
        let calls = seen.lock().expect("lock").clone();
        assert_eq!(
            calls,
            vec![(keystore_key(&org, "hec"), "bao-token".to_owned())]
        );

        let without = SecretStores {
            keystore: None,
            openbao: None,
        };
        assert!(
            resolve_refs(without, &org, &[&by_ref], &BTreeMap::new())
                .await
                .is_empty()
        );
    }

    #[test]
    fn keystore_keys_cannot_collide_across_organisations() {
        let a = OrgId::new("acme.prod").expect("org");
        let b = OrgId::new("acme").expect("org");
        assert_ne!(keystore_key(&a, "token"), keystore_key(&b, "prod.token"));
        assert!(keystore_key(&a, "token").len() <= 128);
    }
}
