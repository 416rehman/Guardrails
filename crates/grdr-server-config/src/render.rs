// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use serde::Serialize;

use crate::io::{parse_table, read_bounded_into, schema_error};
use crate::schema::BootFile;
use crate::{BootFileKind, BootFileTrust, BootSettings, invalid};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RenderBootConfig {
    pub server: RenderServerBoot,
    #[serde(skip_serializing_if = "RenderTlsBoot::is_empty")]
    pub tls: RenderTlsBoot,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RenderServerBoot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enroll_token_file: Option<PathBuf>,
    pub api: RenderApiBoot,
    pub operator: RenderOperatorBoot,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RenderApiBoot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RenderOperatorBoot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RenderTlsBoot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cert_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_key_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_cert_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_key_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_client_ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstalledDefaults {
    pub data_dir: Option<PathBuf>,
    pub api_web_dir: Option<PathBuf>,
    pub operator_web_dir: Option<PathBuf>,
}

impl RenderTlsBoot {
    fn is_empty(&self) -> bool {
        self.cert_file.is_none()
            && self.key_file.is_none()
            && self.next_cert_file.is_none()
            && self.next_key_file.is_none()
            && self.operator_cert_file.is_none()
            && self.operator_key_file.is_none()
            && self.ca_file.is_none()
            && self.operator_client_ca_file.is_none()
    }
}

impl RenderBootConfig {
    /// Serializes a boot configuration document matching `contracts/server-boot.toml`.
    pub fn to_toml(&self) -> Result<String, CodedError> {
        toml::to_string_pretty(self)
            .map_err(|err| invalid(format!("cannot encode server boot configuration: {err}")))
    }
}

/// Reads data/web directory defaults from the first present installed boot file.
pub fn read_installed_defaults(
    candidates: &[&Path],
    trust: BootFileTrust<'_>,
) -> Result<InstalledDefaults, CodedError> {
    for candidate in candidates {
        match std::fs::symlink_metadata(candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {}
        }
        let cfg = BootSettings::load(Some(candidate), &|_| None, trust)?.resolve()?;
        return Ok(InstalledDefaults {
            data_dir: cfg.data_dir,
            api_web_dir: cfg.api.web_dir,
            operator_web_dir: cfg.operator.web_dir,
        });
    }
    Ok(InstalledDefaults::default())
}

/// Returns `true` only when `path` contains nothing beyond unconfigured package/image defaults.
pub fn is_unconfigured_defaults(path: &Path, trust: BootFileTrust<'_>) -> Result<bool, CodedError> {
    let mut text = String::new();
    read_bounded_into(path, BootFileKind::BootConfig, &mut text, trust)?;
    let shown = path.display().to_string();
    let table = parse_table(&text, &shown)?;
    let mut overlay_paths = std::collections::BTreeSet::new();
    crate::collect_all_keys(&table, "", &mut overlay_paths);
    let parsed: BootFile = toml::Value::Table(table)
        .try_into()
        .map_err(|err| schema_error(err, &overlay_paths))?;

    let profile_default = matches!(parsed.server.profile, None | Some(ProfileKind::Embedded));
    let api_listen_default = matches!(
        parsed.server.api.listen.as_deref().map(str::trim),
        None | Some("127.0.0.1:8787" | "0.0.0.0:8787" | "0.0.0.0:8443")
    );
    let op_listen_default = matches!(
        parsed.server.operator.listen.as_deref().map(str::trim),
        None | Some("127.0.0.1:44444" | "0.0.0.0:44444")
    );
    let storage_empty = parsed.storage.database.dsn_file.is_none()
        && parsed.storage.database.operator_dsn_file.is_none()
        && parsed.storage.bus.url.is_none()
        && parsed.storage.bus.credentials_file.is_none()
        && parsed.storage.outbox.key_file.is_none()
        && parsed.storage.object_store.dir.is_none()
        && parsed.storage.object_store.endpoint.is_none()
        && parsed.storage.object_store.bucket.is_none()
        && parsed.storage.object_store.backup_bucket.is_none()
        && parsed.storage.object_store.region.is_none()
        && parsed.storage.object_store.prefix.is_none()
        && parsed.storage.object_store.credentials_file.is_none()
        && parsed.storage.object_store.path_style.is_none();
    let tls_empty = parsed.tls.cert_file.is_none()
        && parsed.tls.key_file.is_none()
        && parsed.tls.next_cert_file.is_none()
        && parsed.tls.next_key_file.is_none()
        && parsed.tls.operator_cert_file.is_none()
        && parsed.tls.operator_key_file.is_none()
        && parsed.tls.ca_file.is_none()
        && parsed.tls.operator_client_ca_file.is_none();

    Ok(profile_default
        && parsed.server.public_url.is_none()
        && parsed.server.principals_file.is_none()
        && parsed.server.enroll_token_file.is_none()
        && api_listen_default
        && parsed.server.api.token_file.is_none()
        && op_listen_default
        && parsed.server.operator.host.is_none()
        && parsed.server.operator.token_file.is_none()
        && parsed.server.management.listen.is_none()
        && parsed.server.metrics.otlp_endpoint.is_none()
        && parsed
            .server
            .metrics
            .otlp_allowed_internal_ranges
            .is_empty()
        && matches!(
            parsed.server.metrics.listen.as_deref().map(str::trim),
            None | Some("0.0.0.0:9090")
        )
        && storage_empty
        && parsed.keys.config_file.is_none()
        && tls_empty)
}
