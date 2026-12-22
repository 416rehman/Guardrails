// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::{encode_lower_hex, fill_random};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::openbao_store::OpenBaoSecretStore;
use grdr_identity::secret_store::SecretStore;
use grdr_integrations::CODE_WEBHOOK_SIGNING;
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::NotificationChannelKind;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::OrgId;

use super::dispatch::OutboxDestinationSpec;
use super::env_grants::{EnvSecretGrants, EnvSecretSource};
use crate::store::StorageBackend;

pub(crate) use grdr_server_config::outbox_keystore::{
    DEFAULT_OPENBAO_KV_MOUNT, ENV_REF_STORE, KEYSTORE_ENTROPY, KEYSTORE_NAMESPACE,
    KEYSTORE_REF_STORE, OPENBAO_KV_MOUNT_ENV, OPENBAO_REF_STORE, OPENBAO_TOKEN_ENV,
    OPENBAO_URL_ENV, keystore_key,
};
const KEYSTORE_SUBDIR: &str = grdr_server_config::state_layout::OUTBOX_SECRETS_DIR;
pub(super) const MAX_SECRET_KEY_CHARS: usize = 64;
pub(crate) const CODE_OUTBOX_ENV_SECRET_DENIED: &str = "GRDR-OUTBOX-0001";
const PROBE_KEY_PREFIX: &str = "outbox-probe-";
const PROBE_SUFFIX_BYTES: usize = 8;
const PROBE_VALUE: &[u8] = b"probe";

/// The stores a `SecretRef` can name, as far as this server has them configured.
#[derive(Clone, Copy)]
pub(crate) struct SecretStores<'a> {
    pub(crate) keystore: Option<&'a OsKeystore>,
    pub(crate) openbao: Option<&'a OpenBaoSecretStore>,
    pub(crate) env_grants: &'a EnvSecretGrants,
}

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

/// Rejects destination secret references that cannot be resolved by the worker.
pub(crate) fn validate_secret_refs(spec: &OutboxDestinationSpec) -> Result<(), CodedError> {
    let settings = &spec.sink_kind.settings;
    let detail = match (settings.channel, &settings.signing) {
        (Some(NotificationChannelKind::SignedWebhook), None) => {
            Some("a primary signing key reference is required")
        }
        (Some(NotificationChannelKind::SignedWebhook) | None, Some(keys))
            if keys.previous.as_ref().is_some_and(|prior| {
                let previous = &prior.key.secret_ref;
                let primary = &keys.primary.secret_ref;
                previous.key == primary.key
                    || (cfg!(windows)
                        && previous.store == ENV_REF_STORE
                        && primary.store == ENV_REF_STORE
                        && previous.key.eq_ignore_ascii_case(&primary.key))
            }) =>
        {
            Some("the primary and previous keys must have distinct reference names")
        }
        (Some(_), Some(_)) if settings.channel != Some(NotificationChannelKind::SignedWebhook) => {
            Some("signing keys are only accepted for Signed webhook channels")
        }
        _ => None,
    };
    if let Some(detail) = detail {
        return Err(CodedError::new(
            CODE_WEBHOOK_SIGNING,
            detail,
            "Configure the destination's signing key references.",
        ));
    }
    for secret_ref in secret_refs(spec) {
        let key = &secret_ref.key;
        if key.trim().is_empty()
            || key.chars().count() > MAX_SECRET_KEY_CHARS
            || (secret_ref.store == ENV_REF_STORE
                && !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Outbox secret reference has an invalid key.",
                "Provide a key of at most 64 characters. For environment references use ASCII letters, digits and underscores.",
            ));
        }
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

/// Refuses a destination whose `env` references name a shared variable the operator has not
/// granted to `org`.
pub(crate) fn check_env_refs(
    org: &OrgId,
    spec: &OutboxDestinationSpec,
    grants: &EnvSecretGrants,
) -> Result<(), CodedError> {
    let denied = secret_refs(spec).into_iter().any(|secret_ref| {
        secret_ref.store == ENV_REF_STORE
            && grants.source(org, &secret_ref.key) == EnvSecretSource::NotGranted
    });
    if !denied {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_OUTBOX_ENV_SECRET_DENIED,
        format!(
            "Destination `{}` names an environment secret this organisation may not use.",
            spec.destination_id
        ),
        "Use a keystore or openbao secret, or ask the operator to grant the variable to this organisation.",
    ))
}

pub(crate) fn secret_refs(spec: &OutboxDestinationSpec) -> Vec<&SecretRef> {
    spec.sink_kind.secret_refs()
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
            ENV_REF_STORE => match stores.env_grants.source(org, &secret_ref.key) {
                EnvSecretSource::Variable(name) => std::env::var(name).ok(),
                EnvSecretSource::NotGranted => {
                    tracing::error!(
                        code = CODE_OUTBOX_ENV_SECRET_DENIED,
                        organisation = org.as_str(),
                        "environment secret reference is not granted to this organisation"
                    );
                    None
                }
            },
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

/// Deletes the organisation's keystore and OpenBao secrets that `refs` name. `env` refs belong to
/// the server's environment, which the operator owns, so they are left alone.
pub(crate) async fn delete_refs(
    stores: SecretStores<'_>,
    org: &OrgId,
    refs: &[&SecretRef],
) -> Result<(), CodedError> {
    for secret_ref in refs.iter().copied() {
        let store: Option<&dyn SecretStore> = match secret_ref.store.as_str() {
            KEYSTORE_REF_STORE => stores.keystore.map(|s| s as &dyn SecretStore),
            OPENBAO_REF_STORE => stores.openbao.map(|s| s as &dyn SecretStore),
            _ => None,
        };
        let Some(store) = store else {
            continue;
        };
        store
            .delete_secret(&keystore_key(org, &secret_ref.key))
            .await
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Deleting an outbox secret failed: {e}"),
                    "Check the secret store, then let the deletion sweep run again.",
                )
            })?;
    }
    Ok(())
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

    use grdr_server_config::outbox_keystore::env_secret_name;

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
        let grants = EnvSecretGrants::default();
        let stores = SecretStores {
            keystore: None,
            openbao: Some(&store),
            env_grants: &grants,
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
            env_grants: &grants,
        };
        assert!(
            resolve_refs(without, &org, &[&by_ref], &BTreeMap::new())
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn deleting_refs_removes_the_org_scoped_openbao_secret_only() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let app = Router::new().route(
            "/v1/secret/metadata/{key}",
            axum::routing::delete(move |Path(key): Path<String>| {
                let log = Arc::clone(&log);
                async move {
                    log.lock().expect("lock").push(key);
                    axum::http::StatusCode::NO_CONTENT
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
        let bao = SecretRef {
            key: "hec".to_owned(),
            store: OPENBAO_REF_STORE.to_owned(),
        };
        let env = SecretRef {
            key: "token".to_owned(),
            store: ENV_REF_STORE.to_owned(),
        };
        let grants = EnvSecretGrants::default();
        let stores = SecretStores {
            keystore: None,
            openbao: Some(&store),
            env_grants: &grants,
        };
        delete_refs(stores, &org, &[&bao, &env])
            .await
            .expect("delete");
        assert_eq!(
            seen.lock().expect("lock").clone(),
            vec![keystore_key(&org, "hec")]
        );
    }

    #[test]
    fn untyped_settings_name_the_same_secret_references_as_the_typed_sink() {
        for sink in [
            r#"{"kind":"splunk_hec","auth":{"scheme":"bearer","secret_ref":{"key":"hec","store":"keystore"}},"index":"main"}"#,
            r#"{"kind":"object_storage","auth":{"scheme":"aws_sigv4","access_key_id":{"key":"ak","store":"keystore"},"secret_access_key":{"key":"sk","store":"env"},"region":"eu"}}"#,
            r#"{"kind":"elastic_bulk","index":"x","auth":{"scheme":"api_key","secret_ref":{"key":"es","store":"openbao"}}}"#,
            r#"{"kind":"sentinel_logs","auth":{"scheme":"oauth2_client_credentials","token_url":"https://login.example/token","client_id":"app","secret_ref":{"key":"cs","store":"env"}}}"#,
            r#"{"kind":"webhook_hmac","signing":{"primary":{"scheme":"v1_hmac_sha256","secret_ref":{"key":"wh","store":"keystore"}}}}"#,
            r#"{"kind":"webhook_ed25519"}"#,
            r#"{"kind":"notification","channel":"signed_webhook","routing_key_secret":{"key":"rk","store":"env"},"signing":{"primary":{"scheme":"v1a_ed25519","secret_ref":{"key":"p","store":"keystore"}},"previous":{"key":{"scheme":"v1_hmac_sha256","secret_ref":{"key":"o","store":"openbao"}},"expires_at":"2030-01-01T00:00:00Z"}}}"#,
            r#"{"kind":"notification","channel":"slack","routing_key_secret":null,"signing":null}"#,
            r#"{"kind":"smtp_smart_host","config":{"host":"mail.example","port":587,"ehlo_domain":"grdr.example","tls":"start_tls","auth":{"scheme":"plain","username":"u","secret_ref":{"key":"pw","store":"keystore"}},"dkim_signing_enabled":false}}"#,
            r#"{"kind":"smtp_smart_host","config":{"host":"mail.example","port":587,"ehlo_domain":"grdr.example","tls":"start_tls","auth":{"scheme":"login","username":"u","secret_ref":{"key":"pw","store":"env"}},"dkim_signing_enabled":false}}"#,
            r#"{"kind":"smtp_smart_host","config":{"host":"mail.example","port":587,"ehlo_domain":"grdr.example","tls":"start_tls","auth":{"scheme":"none"},"dkim_signing_enabled":false}}"#,
        ] {
            let spec: OutboxDestinationSpec = serde_json::from_str(&format!(
                r#"{{"destination_id":"d","endpoint_url":"https://sink.example","host_constraints":[],"paused":false,"sink_kind":{sink}}}"#
            ))
            .expect("spec");
            let mut typed: Vec<SecretRef> = secret_refs(&spec).into_iter().cloned().collect();
            let mut untyped = SecretRef::all_in(&serde_json::to_value(&spec).expect("value"));
            typed.sort_by(|a, b| a.key.cmp(&b.key));
            untyped.sort_by(|a, b| a.key.cmp(&b.key));
            assert_eq!(typed, untyped, "{sink}");
        }
    }

    #[test]
    fn environment_keys_are_scoped_to_the_organisation() {
        let a = OrgId::new("acme.prod").expect("org");
        let b = OrgId::new("acme").expect("org");
        let a_env = env_secret_name(&a, "TOKEN");
        let b_env = env_secret_name(&b, "TOKEN");
        assert_ne!(a_env.to_ascii_uppercase(), b_env.to_ascii_uppercase());
        assert_ne!(env_secret_name(&b, &a_env), a_env);
        assert_ne!(env_secret_name(&a, "PATH"), "PATH");
    }
}
