// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use grdr_ports::ProfileKind;
use serde::Deserialize;

use crate::allowed_origin::AllowedOrigin;

pub(crate) struct BootKey {
    pub(crate) key: &'static str,
    pub(crate) env: &'static str,
    pub(crate) apply: fn(&mut BootFile, &str) -> Result<(), String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootFile {
    #[serde(default)]
    pub(crate) server: ServerKeys,
    #[serde(default)]
    pub(crate) storage: StorageKeys,
    #[serde(default)]
    pub(crate) keys: KeysKeys,
    #[serde(default)]
    pub(crate) tls: TlsKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerKeys {
    pub(crate) profile: Option<ProfileKind>,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) public_url: Option<String>,
    pub(crate) principals_file: Option<PathBuf>,
    pub(crate) release_manifest: Option<PathBuf>,
    pub(crate) enroll_token_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) api: ApiKeys,
    #[serde(default)]
    pub(crate) operator: OperatorKeys,
    #[serde(default)]
    pub(crate) management: ManagementKeys,
    #[serde(default)]
    pub(crate) metrics: MetricsKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiKeys {
    pub(crate) listen: Option<String>,
    pub(crate) web_dir: Option<PathBuf>,
    pub(crate) token_file: Option<PathBuf>,
    #[serde(default)]
    pub(crate) allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperatorKeys {
    pub(crate) host: Option<String>,
    pub(crate) listen: Option<String>,
    pub(crate) web_dir: Option<PathBuf>,
    pub(crate) token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagementKeys {
    pub(crate) listen: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetricsKeys {
    pub(crate) listen: Option<String>,
    pub(crate) otlp_endpoint: Option<String>,
    #[serde(default)]
    pub(crate) otlp_allowed_internal_ranges: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageKeys {
    #[serde(default)]
    pub(crate) database: DatabaseKeys,
    #[serde(default)]
    pub(crate) bus: BusKeys,
    #[serde(default)]
    pub(crate) outbox: OutboxKeys,
    #[serde(default)]
    pub(crate) object_store: ObjectStoreKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DatabaseKeys {
    pub(crate) dsn_file: Option<PathBuf>,
    pub(crate) operator_dsn_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BusKeys {
    pub(crate) url: Option<String>,
    pub(crate) credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutboxKeys {
    pub(crate) key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObjectStoreKeys {
    pub(crate) dir: Option<PathBuf>,
    pub(crate) endpoint: Option<String>,
    pub(crate) bucket: Option<String>,
    pub(crate) backup_bucket: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) path_style: Option<bool>,
    pub(crate) prefix: Option<String>,
    pub(crate) credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeysKeys {
    pub(crate) config_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsKeys {
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
    pub(crate) next_cert_file: Option<PathBuf>,
    pub(crate) next_key_file: Option<PathBuf>,
    pub(crate) operator_cert_file: Option<PathBuf>,
    pub(crate) operator_key_file: Option<PathBuf>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) operator_client_ca_file: Option<PathBuf>,
}

/// The checked boot configuration a server process starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfig {
    pub profile: ProfileKind,
    pub data_dir: Option<PathBuf>,
    pub(crate) public_url: Option<String>,
    pub principals_file: Option<PathBuf>,
    pub release_manifest: Option<PathBuf>,
    pub enroll_token_file: Option<PathBuf>,
    pub api: ListenerConfig,
    pub operator: OperatorConfig,
    pub management_listen: Option<String>,
    pub metrics: MetricsConfig,
    pub database_dsn_file: Option<PathBuf>,
    pub operator_database_dsn_file: Option<PathBuf>,
    pub bus_url: Option<String>,
    pub bus_credentials_file: Option<PathBuf>,
    pub outbox_key_file: Option<PathBuf>,
    pub object_store: ObjectStoreConfig,
    /// The Keys back end settings file; unset means the `local` root key in the state directory.
    pub keys_config_file: Option<PathBuf>,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub listen: String,
    pub web_dir: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    /// Browser pages that may call the API with a bearer token; empty means none.
    pub allowed_origins: Vec<AllowedOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorConfig {
    pub host: Option<String>,
    pub listen: String,
    pub web_dir: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
}

/// Where the server's own metrics are pulled and pushed (`docs/design/20` section 13).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsConfig {
    /// The listener serving `/metrics`; unset means the server serves none.
    pub listen: Option<String>,
    /// The OTLP/HTTP endpoint the metrics are also pushed to; unset means no push.
    pub otlp_endpoint: Option<String>,
    /// Internal ranges (CIDR) the OTLP endpoint may live in; every other internal address stays refused.
    pub otlp_allowed_internal_ranges: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStoreConfig {
    pub dir: Option<PathBuf>,
    pub endpoint: Option<String>,
    pub bucket: Option<String>,
    pub backup_bucket: Option<String>,
    pub region: Option<String>,
    pub path_style: bool,
    /// Key prefix inside `bucket` under which the lake lives.
    pub prefix: Option<String>,
    pub credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerTlsConfig {
    Disabled,
    KeyPair {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub server: ServerTlsConfig,
    /// The Console certificate staged to replace `server` once pinned devices accept its key.
    pub next_server: ServerTlsConfig,
    pub operator: ServerTlsConfig,
    pub ca_file: Option<PathBuf>,
    pub operator_client_ca_file: Option<PathBuf>,
}

pub(crate) const BOOT_KEYS: &[BootKey] = &[
    BootKey {
        key: "server.profile",
        env: "GRDR_SERVER_PROFILE",
        apply: |f, v| {
            f.server.profile =
                Some(ProfileKind::parse(v).map_err(|_| "expected embedded, ha, or distributed")?);
            Ok(())
        },
    },
    BootKey {
        key: "server.data_dir",
        env: "GRDR_DATA_DIR",
        apply: |f, v| set_path(&mut f.server.data_dir, v),
    },
    BootKey {
        key: "server.public_url",
        env: "GRDR_PUBLIC_URL",
        apply: |f, v| set_text(&mut f.server.public_url, v),
    },
    BootKey {
        key: "server.principals_file",
        env: "GRDR_PRINCIPALS_FILE",
        apply: |f, v| set_path(&mut f.server.principals_file, v),
    },
    BootKey {
        key: "server.release_manifest",
        env: "GRDR_RELEASE_MANIFEST",
        apply: |f, v| set_path(&mut f.server.release_manifest, v),
    },
    BootKey {
        key: "server.enroll_token_file",
        env: "GRDR_ENROLL_TOKEN_FILE",
        apply: |f, v| set_path(&mut f.server.enroll_token_file, v),
    },
    BootKey {
        key: "server.api.listen",
        env: "GRDR_SERVER_BIND",
        apply: |f, v| set_text(&mut f.server.api.listen, v),
    },
    BootKey {
        key: "server.api.web_dir",
        env: "GRDR_WEB_DIR",
        apply: |f, v| set_path(&mut f.server.api.web_dir, v),
    },
    BootKey {
        key: "server.api.token_file",
        env: "GRDR_API_TOKEN_FILE",
        apply: |f, v| set_path(&mut f.server.api.token_file, v),
    },
    BootKey {
        key: "server.api.allowed_origins",
        env: "GRDR_API_ALLOWED_ORIGINS",
        apply: |f, v| {
            f.server.api.allowed_origins =
                v.split(',').map(|entry| entry.trim().to_owned()).collect();
            Ok(())
        },
    },
    BootKey {
        key: "server.operator.host",
        env: "GRDR_OPERATOR_HOST",
        apply: |f, v| set_text(&mut f.server.operator.host, v),
    },
    BootKey {
        key: "server.operator.listen",
        env: "GRDR_OPERATOR_BIND",
        apply: |f, v| set_text(&mut f.server.operator.listen, v),
    },
    BootKey {
        key: "server.operator.web_dir",
        env: "GRDR_OPERATOR_WEB_DIR",
        apply: |f, v| set_path(&mut f.server.operator.web_dir, v),
    },
    BootKey {
        key: "server.operator.token_file",
        env: "GRDR_OPERATOR_TOKEN_FILE",
        apply: |f, v| set_path(&mut f.server.operator.token_file, v),
    },
    BootKey {
        key: "server.management.listen",
        env: "GRDR_MANAGEMENT_BIND",
        apply: |f, v| set_text(&mut f.server.management.listen, v),
    },
    BootKey {
        key: "server.metrics.listen",
        env: "GRDR_METRICS_BIND",
        apply: |f, v| set_text(&mut f.server.metrics.listen, v),
    },
    BootKey {
        key: "server.metrics.otlp_endpoint",
        env: "GRDR_METRICS_OTLP_ENDPOINT",
        apply: |f, v| set_text(&mut f.server.metrics.otlp_endpoint, v),
    },
    BootKey {
        key: "server.metrics.otlp_allowed_internal_ranges",
        env: "GRDR_METRICS_OTLP_ALLOWED_RANGES",
        apply: |f, v| {
            f.server.metrics.otlp_allowed_internal_ranges =
                v.split(',').map(|entry| entry.trim().to_owned()).collect();
            Ok(())
        },
    },
    BootKey {
        key: "storage.database.dsn_file",
        env: "GRDR_POSTGRES_DSN_FILE",
        apply: |f, v| set_path(&mut f.storage.database.dsn_file, v),
    },
    BootKey {
        key: "storage.database.operator_dsn_file",
        env: "GRDR_OPERATOR_POSTGRES_DSN_FILE",
        apply: |f, v| set_path(&mut f.storage.database.operator_dsn_file, v),
    },
    BootKey {
        key: "storage.bus.url",
        env: "GRDR_NATS_URL",
        apply: |f, v| set_text(&mut f.storage.bus.url, v),
    },
    BootKey {
        key: "storage.bus.credentials_file",
        env: "GRDR_NATS_CREDENTIALS_FILE",
        apply: |f, v| set_path(&mut f.storage.bus.credentials_file, v),
    },
    BootKey {
        key: "storage.outbox.key_file",
        env: "GRDR_OUTBOX_KEY_FILE",
        apply: |f, v| set_path(&mut f.storage.outbox.key_file, v),
    },
    BootKey {
        key: "storage.object_store.dir",
        env: "GRDR_OBJECT_STORE_DIR",
        apply: |f, v| set_path(&mut f.storage.object_store.dir, v),
    },
    BootKey {
        key: "storage.object_store.endpoint",
        env: "GRDR_OBJECT_STORE_ENDPOINT",
        apply: |f, v| set_text(&mut f.storage.object_store.endpoint, v),
    },
    BootKey {
        key: "storage.object_store.bucket",
        env: "GRDR_OBJECT_STORE_BUCKET",
        apply: |f, v| set_text(&mut f.storage.object_store.bucket, v),
    },
    BootKey {
        key: "storage.object_store.backup_bucket",
        env: "GRDR_BACKUP_BUCKET",
        apply: |f, v| set_text(&mut f.storage.object_store.backup_bucket, v),
    },
    BootKey {
        key: "storage.object_store.region",
        env: "GRDR_OBJECT_STORE_REGION",
        apply: |f, v| set_text(&mut f.storage.object_store.region, v),
    },
    BootKey {
        key: "storage.object_store.path_style",
        env: "GRDR_OBJECT_STORE_PATH_STYLE",
        apply: |f, v| {
            let parsed = match v.to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => return Err("expected true or false".into()),
            };
            f.storage.object_store.path_style = Some(parsed);
            Ok(())
        },
    },
    BootKey {
        key: "storage.object_store.prefix",
        env: "GRDR_OBJECT_STORE_PREFIX",
        apply: |f, v| set_text(&mut f.storage.object_store.prefix, v),
    },
    BootKey {
        key: "storage.object_store.credentials_file",
        env: "GRDR_OBJECT_STORE_CREDENTIALS_FILE",
        apply: |f, v| set_path(&mut f.storage.object_store.credentials_file, v),
    },
    BootKey {
        key: "keys.config_file",
        env: "GRDR_KEYS_CONFIG_FILE",
        apply: |f, v| set_path(&mut f.keys.config_file, v),
    },
    BootKey {
        key: "tls.cert_file",
        env: "GRDR_TLS_CERT_FILE",
        apply: |f, v| set_path(&mut f.tls.cert_file, v),
    },
    BootKey {
        key: "tls.key_file",
        env: "GRDR_TLS_KEY_FILE",
        apply: |f, v| set_path(&mut f.tls.key_file, v),
    },
    BootKey {
        key: "tls.next_cert_file",
        env: "GRDR_TLS_NEXT_CERT_FILE",
        apply: |f, v| set_path(&mut f.tls.next_cert_file, v),
    },
    BootKey {
        key: "tls.next_key_file",
        env: "GRDR_TLS_NEXT_KEY_FILE",
        apply: |f, v| set_path(&mut f.tls.next_key_file, v),
    },
    BootKey {
        key: "tls.operator_cert_file",
        env: "GRDR_OPERATOR_TLS_CERT_FILE",
        apply: |f, v| set_path(&mut f.tls.operator_cert_file, v),
    },
    BootKey {
        key: "tls.operator_key_file",
        env: "GRDR_OPERATOR_TLS_KEY_FILE",
        apply: |f, v| set_path(&mut f.tls.operator_key_file, v),
    },
    BootKey {
        key: "tls.ca_file",
        env: "GRDR_TLS_CA_FILE",
        apply: |f, v| set_path(&mut f.tls.ca_file, v),
    },
    BootKey {
        key: "tls.operator_client_ca_file",
        env: "GRDR_OPERATOR_CLIENT_CA_FILE",
        apply: |f, v| set_path(&mut f.tls.operator_client_ca_file, v),
    },
];

impl ServerTlsConfig {
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::KeyPair { .. })
    }
}

fn set_text(slot: &mut Option<String>, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("value is empty".into());
    }
    *slot = Some(value.to_owned());
    Ok(())
}

fn set_path(slot: &mut Option<PathBuf>, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("path is empty".into());
    }
    *slot = Some(PathBuf::from(value));
    Ok(())
}
