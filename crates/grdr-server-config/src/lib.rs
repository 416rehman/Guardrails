// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Settings the server needs before its relational store is reachable.

#![deny(clippy::arithmetic_side_effects)]

mod io;
mod public_url;
mod validate;

use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use serde::Deserialize;

use grdr_ports::ProfileKind;
use io::{merge_tables, parse_table, read_bounded_into};

pub use io::{
    BootFileKind, BootFileTrust, BootReferences, BootTokens, read_trusted_file, valid_bearer_token,
};

pub const CODE_BOOT_CONFIG_UNREADABLE: &str = "GRDR-CFG-0030";
pub const CODE_BOOT_CONFIG_INVALID: &str = "GRDR-CFG-0031";
/// Environment variable naming the install file when `--config` is not passed.
pub const BOOT_CONFIG_PATH_ENV: &str = "GRDR_CONFIG";
const BOOT_DEFAULTS_TOML: &str = include_str!("../../../contracts/server-boot.toml");
const BOOT_DEFAULTS_NAME: &str = "contracts/server-boot.toml";
#[cfg(target_os = "linux")]
const PACKAGE_BOOT_PATH: &str = "/etc/grdr-server/server.toml";

const BOOT_KEYS: &[BootKey] = &[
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
        key: "storage.database.dsn_file",
        env: "GRDR_POSTGRES_DSN_FILE",
        apply: |f, v| set_path(&mut f.storage.database.dsn_file, v),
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
        key: "keys.backend",
        env: "GRDR_KEYS_BACKEND",
        apply: |f, v| {
            f.keys.backend = Some(KeysBackendKind::parse(v)?);
            Ok(())
        },
    },
    BootKey {
        key: "keys.endpoint",
        env: "GRDR_KEYS_ENDPOINT",
        apply: |f, v| set_text(&mut f.keys.endpoint, v),
    },
    BootKey {
        key: "keys.key_id",
        env: "GRDR_KEYS_KEY_ID",
        apply: |f, v| set_text(&mut f.keys.key_id, v),
    },
    BootKey {
        key: "keys.pkcs11_socket",
        env: "GRDR_KEYS_PKCS11_SOCKET",
        apply: |f, v| set_path(&mut f.keys.pkcs11_socket, v),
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

struct BootKey {
    key: &'static str,
    env: &'static str,
    apply: fn(&mut BootFile, &str) -> Result<(), String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeysBackendKind {
    Local,
    Kms,
    Pkcs11,
}

/// Boot settings with defaults, file values and environment overrides applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSettings {
    file: BootFile,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootFile {
    #[serde(default)]
    server: ServerKeys,
    #[serde(default)]
    storage: StorageKeys,
    #[serde(default)]
    keys: KeysKeys,
    #[serde(default)]
    tls: TlsKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerKeys {
    profile: Option<ProfileKind>,
    data_dir: Option<PathBuf>,
    public_url: Option<String>,
    principals_file: Option<PathBuf>,
    enroll_token_file: Option<PathBuf>,
    #[serde(default)]
    api: ListenerKeys,
    #[serde(default)]
    operator: ListenerKeys,
    #[serde(default)]
    management: ManagementKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerKeys {
    listen: Option<String>,
    web_dir: Option<PathBuf>,
    token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagementKeys {
    listen: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageKeys {
    #[serde(default)]
    database: DatabaseKeys,
    #[serde(default)]
    bus: BusKeys,
    #[serde(default)]
    outbox: OutboxKeys,
    #[serde(default)]
    object_store: ObjectStoreKeys,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseKeys {
    dsn_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusKeys {
    url: Option<String>,
    credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboxKeys {
    key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectStoreKeys {
    dir: Option<PathBuf>,
    endpoint: Option<String>,
    bucket: Option<String>,
    backup_bucket: Option<String>,
    region: Option<String>,
    path_style: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysKeys {
    backend: Option<KeysBackendKind>,
    endpoint: Option<String>,
    key_id: Option<String>,
    pkcs11_socket: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsKeys {
    cert_file: Option<PathBuf>,
    key_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    operator_client_ca_file: Option<PathBuf>,
}

/// The checked boot configuration a server process starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfig {
    pub profile: ProfileKind,
    pub data_dir: Option<PathBuf>,
    public_url: Option<String>,
    pub principals_file: Option<PathBuf>,
    pub enroll_token_file: Option<PathBuf>,
    pub api: ListenerConfig,
    pub operator: ListenerConfig,
    pub management_listen: Option<String>,
    pub database_dsn_file: Option<PathBuf>,
    pub bus_url: Option<String>,
    pub bus_credentials_file: Option<PathBuf>,
    pub outbox_key_file: Option<PathBuf>,
    pub object_store: ObjectStoreConfig,
    pub keys: KeysConfig,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub listen: String,
    pub web_dir: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStoreConfig {
    pub dir: Option<PathBuf>,
    pub endpoint: Option<String>,
    pub bucket: Option<String>,
    pub backup_bucket: Option<String>,
    pub region: Option<String>,
    pub path_style: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysConfig {
    Local,
    Kms {
        endpoint: String,
        key_id: Option<String>,
    },
    Pkcs11 {
        socket: PathBuf,
        key_id: Option<String>,
    },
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
    pub ca_file: Option<PathBuf>,
    pub operator_client_ca_file: Option<PathBuf>,
}

impl KeysBackendKind {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "kms" => Ok(Self::Kms),
            "pkcs11" => Ok(Self::Pkcs11),
            _ => Err("expected local, kms, or pkcs11".into()),
        }
    }
}

impl BootSettings {
    /// Reads the requested file or the installed Linux package file if present.
    pub fn load_installed(
        path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
        trust: BootFileTrust<'_>,
    ) -> Result<Self, CodedError> {
        #[cfg(target_os = "linux")]
        let path = path.or_else(|| {
            let installed = Path::new(PACKAGE_BOOT_PATH);
            match installed.symlink_metadata() {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                _ => Some(installed),
            }
        });
        Self::load(path, env, trust)
    }

    /// Applies the file and environment overrides to the schema defaults.
    pub fn load(
        path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
        trust: BootFileTrust<'_>,
    ) -> Result<Self, CodedError> {
        let mut merged = parse_table(BOOT_DEFAULTS_TOML, BOOT_DEFAULTS_NAME)?;
        if let Some(path) = path {
            let mut text = String::new();
            read_bounded_into(path, BootFileKind::BootConfig, &mut text, trust)?;
            let shown = path.display().to_string();
            merge_tables(&mut merged, parse_table(&text, &shown)?);
        }
        let file = toml::Value::Table(merged)
            .try_into()
            .map_err(io::schema_error)?;
        let mut settings = Self { file };
        settings.apply_env(env)?;
        Ok(settings)
    }

    #[cfg(test)]
    pub(crate) fn load_unchecked(
        path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, CodedError> {
        Self::load(path, env, &|_, _, _| Ok(()))
    }

    /// Applies a command-line override by dotted key.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), CodedError> {
        let entry = BOOT_KEYS
            .iter()
            .find(|k| k.key == key)
            .ok_or_else(|| invalid(format!("unknown boot configuration key `{key}`")))?;
        (entry.apply)(&mut self.file, value.trim())
            .map_err(|e| invalid(format!("boot configuration key `{key}`: {e}")))
    }

    pub fn resolve(self) -> Result<BootConfig, CodedError> {
        validate::resolve_file(self.file)
    }

    fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) -> Result<(), CodedError> {
        for entry in BOOT_KEYS {
            let Some(value) = env(entry.env).filter(|v| !v.trim().is_empty()) else {
                continue;
            };
            (entry.apply)(&mut self.file, value.trim()).map_err(|e| {
                invalid(format!(
                    "{} (boot configuration key `{}`): {e}",
                    entry.env, entry.key
                ))
            })?;
        }
        Ok(())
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

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_BOOT_CONFIG_INVALID,
        message,
        "Fix the named key in the boot configuration file or its environment override; boot keys are listed in contracts/server-boot.toml.",
    )
}

#[cfg(test)]
mod tests;
