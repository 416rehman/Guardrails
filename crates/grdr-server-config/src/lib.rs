// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Settings the server needs before its relational store is reachable.

#![deny(clippy::arithmetic_side_effects)]

mod allowed_origin;
pub mod dir_lock;
pub mod identity;
mod io;
pub mod judge;
pub mod object_store;
pub mod outbox_key;
pub mod outbox_keystore;
pub mod outbox_queries;
pub mod outbox_sink;
mod public_url;
pub mod render;
mod schema;
pub mod state_layout;
mod validate;
mod validate_fields;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_model::CodedError;
use io::{max_bytes_for_kind, merge_tables, parse_table, read_bounded_into};

pub use allowed_origin::{AllowedOrigin, CODE_BOOT_ALLOWED_ORIGIN, parse_allowed_origins};
pub use io::{
    BootFileKind, BootFileTrust, BootReferences, BootTokens, TokenRealms, read_trusted_file,
    valid_bearer_token,
};
pub use judge::{JudgePayer, JudgeSecretRef, parse_org_judge_setting_toml, save_org_judge_setting};
pub use object_store::{ClusterLake, ObjectStoreCredentials, S3Lake};
pub use schema::{
    BootConfig, ListenerConfig, MetricsConfig, ObjectStoreConfig, OperatorConfig, ServerTlsConfig,
    TlsConfig,
};
pub use validate::{DatabaseReferences, check_distinct_tls_hosts, tls_server_name};
pub use validate_fields::{check_all_listeners_distinct, check_listeners_distinct};

use schema::{BOOT_KEYS, BootFile};

pub const CODE_BOOT_CONFIG_UNREADABLE: &str = "GRDR-CFG-0030";
pub const CODE_BOOT_CONFIG_INVALID: &str = "GRDR-CFG-0031";
/// Environment variable naming the install file when `--config` is not passed.
pub const BOOT_CONFIG_PATH_ENV: &str = "GRDR_CONFIG";
const BOOT_DEFAULTS_TOML: &str = include_str!("../../../contracts/server-boot.toml");
const BOOT_DEFAULTS_NAME: &str = "contracts/server-boot.toml";
/// Every top-level table of the starting defaults except `options` is a runtime setting.
const RUNTIME_SETTINGS_TOML: &str = include_str!("../../../contracts/defaults.toml");
const RUNTIME_SETTINGS_CATALOGUE_TABLE: &str = "options";
#[cfg(target_os = "linux")]
const PACKAGE_BOOT_PATH: &str = "/etc/grdr-server/server.toml";

/// Boot settings with defaults, file values and environment overrides applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSettings {
    file: BootFile,
    config_dir: Option<PathBuf>,
    file_paths: BTreeSet<String>,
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
        let Some(path) = path else {
            return Self::from_overlay(None, env);
        };
        let abs = std::path::absolute(path).map_err(|err| {
            invalid(format!(
                "cannot resolve boot file {}: {err}",
                path.display()
            ))
        })?;
        let mut text = String::new();
        read_bounded_into(path, BootFileKind::BootConfig, &mut text, trust)?;
        let shown = path.display().to_string();
        let config_dir = abs.parent().map(Path::to_path_buf);
        Self::from_overlay(Some((&text, &shown, config_dir)), env)
    }

    /// Parses and validates in-memory boot TOML anchored at `target_config_path` before writing it.
    pub fn load_from_str(
        text: &str,
        target_config_path: &Path,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, CodedError> {
        let max_bytes = max_bytes_for_kind(BootFileKind::BootConfig)?;
        if !u64::try_from(text.len()).is_ok_and(|len| len <= max_bytes) {
            return Err(invalid(format!(
                "boot configuration {} exceeds {max_bytes} bytes",
                target_config_path.display()
            )));
        }
        let abs = std::path::absolute(target_config_path).map_err(|err| {
            invalid(format!(
                "cannot resolve boot file {}: {err}",
                target_config_path.display()
            ))
        })?;
        let shown = target_config_path.display().to_string();
        let config_dir = abs.parent().map(Path::to_path_buf);
        Self::from_overlay(Some((text, &shown, config_dir)), env)
    }

    fn from_overlay(
        overlay: Option<(&str, &str, Option<PathBuf>)>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, CodedError> {
        let mut merged = parse_table(BOOT_DEFAULTS_TOML, BOOT_DEFAULTS_NAME)?;
        let mut config_dir = None;
        let mut file_paths = BTreeSet::new();
        let mut overlay_paths = BTreeSet::new();
        if let Some((text, shown, dir)) = overlay {
            config_dir = dir;
            let table = parse_table(text, shown)?;
            collect_leaf_keys(&table, "", &mut file_paths);
            collect_all_keys(&table, "", &mut overlay_paths);
            merge_tables(&mut merged, table);
        }
        let file = toml::Value::Table(merged)
            .try_into()
            .map_err(|err| io::schema_error(err, &overlay_paths))?;
        let mut settings = Self {
            file,
            config_dir,
            file_paths,
        };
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
            .map_err(|e| invalid(format!("boot configuration key `{key}`: {e}")))?;
        self.file_paths.remove(key);
        Ok(())
    }

    pub fn resolve(self) -> Result<BootConfig, CodedError> {
        validate::resolve_file(self.file, self.config_dir.as_deref(), &self.file_paths)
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
            self.file_paths.remove(entry.key);
        }
        Ok(())
    }
}

struct RuntimeSettingSchema {
    tables: BTreeSet<String>,
    leaves: BTreeSet<String>,
}

/// Whether `key` names a runtime setting (top-level table, dotted leaf key, or key under a
/// runtime table), which the operator plane changes and a boot file never holds (`20` section 16.1).
pub(crate) fn is_runtime_setting(key: &str) -> bool {
    static SCHEMA: OnceLock<RuntimeSettingSchema> = OnceLock::new();
    let schema = SCHEMA.get_or_init(|| {
        let mut tables = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        if let Ok(table) = RUNTIME_SETTINGS_TOML.parse::<toml::Table>() {
            for (name, value) in table {
                if value.is_table()
                    && name != RUNTIME_SETTINGS_CATALOGUE_TABLE
                    && let toml::Value::Table(inner) = value
                {
                    collect_leaf_keys(&inner, &name, &mut leaves);
                    tables.insert(name);
                }
            }
        }
        RuntimeSettingSchema { tables, leaves }
    });
    if schema.tables.contains(key) || schema.leaves.contains(key) {
        return true;
    }
    key.split_once('.')
        .is_some_and(|(top, _)| schema.tables.contains(top))
}

fn collect_all_keys(table: &toml::Table, prefix: &str, out: &mut BTreeSet<String>) {
    for (key, value) in table {
        let dotted = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        out.insert(dotted.clone());
        if let toml::Value::Table(inner) = value {
            collect_all_keys(inner, &dotted, out);
        }
    }
}

pub(crate) fn runtime_setting_in_boot(key: &str) -> CodedError {
    CodedError::new(
        CODE_BOOT_CONFIG_INVALID,
        format!("boot configuration key `{key}` is a runtime setting, not a boot key"),
        "Remove it from the boot configuration and change it in the Operator app; boot keys are listed in contracts/server-boot.toml.",
    )
}

fn collect_leaf_keys(table: &toml::Table, prefix: &str, out: &mut BTreeSet<String>) {
    for (key, value) in table {
        let dotted = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::Table(inner) => collect_leaf_keys(inner, &dotted, out),
            _ => {
                out.insert(dotted);
            }
        }
    }
}

pub(crate) fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_BOOT_CONFIG_INVALID,
        message,
        "Fix the named key in the boot configuration file or its environment override; boot keys are listed in contracts/server-boot.toml.",
    )
}

#[cfg(test)]
mod object_store_tests;
#[cfg(test)]
mod tests;
