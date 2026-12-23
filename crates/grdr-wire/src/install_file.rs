// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The install settings file (`install.toml`, schema `grdr.install.v1alpha1`) that a silent
//! install carries: MDM, GPO, RMM, a file placed before a package installs, or
//! `grdr install apply --install-file`. `contracts/install.schema.json` describes the same
//! keys; the packages, `grdr install apply` and the console's MDM renderer all read and write
//! this one type (`docs/design/24` sections 3 and 4).

use std::path::{Path, PathBuf};

use grdr_model::{InstallProfile, UpdateAuthority};
use serde::{Deserialize, Serialize};

use crate::install_settings::InstallNetworkMode;

pub use grdr_schema::defaults::INSTALL_SCHEMA_V1ALPHA1 as INSTALL_FILE_SCHEMA;
pub const CODE_INSTALL_FILE_INVALID: &str = "GRDR-INST-0001";

const HTTPS_PREFIX: &str = "https://";

/// What the first start does once the machine is installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirstRun {
    Prompt,
    Protect,
    User,
}

/// `[install]`: how the package behaves on this machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<InstallProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_run: Option<FirstRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_authority: Option<UpdateAuthority>,
    /// `false` installs the service without starting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<bool>,
}

/// `[enrolment]`: the server to join and where the one-time credential is. The credential comes
/// from the signed enrolment file the console renders (`enrol.toml`) or from a key file; it is
/// never written into this file and the sources are deleted once the join is accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentSection {
    pub server_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrol_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// `sha256:<hex>` of the server certificate's public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_fingerprint: Option<String>,
}

/// `[endpoints]`: non-update service origins populated from the distribution manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointsSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrol_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_origin: Option<String>,
}

/// `[updates]`: endpoint update policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatesSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent_snapshots: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp_keyring: Option<PathBuf>,
}

/// `[network]`: the endpoint's egress policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<InstallNetworkMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallFile {
    pub schema: String,
    #[serde(default, skip_serializing_if = "is_unset")]
    pub install: InstallSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment: Option<EnrolmentSection>,
    #[serde(default, skip_serializing_if = "is_unset")]
    pub endpoints: EndpointsSection,
    #[serde(default, skip_serializing_if = "is_unset")]
    pub updates: UpdatesSection,
    #[serde(default, skip_serializing_if = "is_unset")]
    pub network: NetworkSection,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{CODE_INSTALL_FILE_INVALID}: {0}")]
pub struct InstallFileError(String);

impl InstallFileError {
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl Default for InstallFile {
    fn default() -> Self {
        Self {
            schema: INSTALL_FILE_SCHEMA.to_owned(),
            install: InstallSection::default(),
            enrolment: None,
            endpoints: EndpointsSection::default(),
            updates: UpdatesSection::default(),
            network: NetworkSection::default(),
        }
    }
}

impl InstallFile {
    /// Checks what the types cannot: the schema version and the enrolment section's coherence.
    pub fn validate(&self) -> Result<(), InstallFileError> {
        if self.schema != INSTALL_FILE_SCHEMA {
            return Err(InstallFileError(format!(
                "`schema` must be `{INSTALL_FILE_SCHEMA}`, found `{}`",
                self.schema
            )));
        }
        match &self.enrolment {
            Some(enrolment) => enrolment.validate(),
            None => Ok(()),
        }
    }

    /// Resolves relative credential paths against `base`, the folder of the install file.
    #[must_use]
    pub fn with_paths_relative_to(mut self, base: &Path) -> Self {
        if let Some(enrolment) = self.enrolment.as_mut() {
            for path in [&mut enrolment.enrol_file, &mut enrolment.key_file]
                .into_iter()
                .flatten()
            {
                if path.is_relative() {
                    *path = base.join(&*path);
                }
            }
        }
        self
    }

    /// The same settings without the one-time enrolment credential, for the copy a machine
    /// keeps after the join.
    #[must_use]
    pub fn without_enrolment(&self) -> Self {
        Self {
            enrolment: None,
            ..self.clone()
        }
    }
}

impl EnrolmentSection {
    fn validate(&self) -> Result<(), InstallFileError> {
        let invalid = |reason: &str| Err(InstallFileError(reason.to_owned()));
        let origin = self.server_origin.trim();
        if !origin.starts_with(HTTPS_PREFIX) || origin.len() == HTTPS_PREFIX.len() {
            return invalid("`enrolment.server_origin` must be an https:// address");
        }
        if self.enrol_file.is_none() && self.key_file.is_none() {
            return invalid(
                "`[enrolment]` needs `enrol_file` or `key_file`: a silent install carries no key in the settings file",
            );
        }
        if self.enrol_file.is_none() && self.server_fingerprint.is_none() {
            return invalid(
                "`key_file` alone does not pin the server: add `enrol_file` or `server_fingerprint`",
            );
        }
        Ok(())
    }
}

fn is_unset<T: Default + PartialEq>(section: &T) -> bool {
    *section == T::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Result<InstallFile, String> {
        let file: InstallFile = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        file.validate().map_err(|e| e.to_string())?;
        Ok(file)
    }

    #[test]
    fn enrolment_needs_an_https_origin_and_a_pinned_credential_source() {
        let ok = r#"{"schema":"grdr.install.v1alpha1","enrolment":{"server_origin":"https://fleet.example.test","enrol_file":"enrol.toml"}}"#;
        assert!(parse(ok).is_ok());
        let http = ok.replace("https://", "http://");
        assert!(parse(&http).unwrap_err().contains("https://"));
        let none = r#"{"schema":"grdr.install.v1alpha1","enrolment":{"server_origin":"https://fleet.example.test"}}"#;
        assert!(parse(none).unwrap_err().contains("enrol_file"));
        let key_only = r#"{"schema":"grdr.install.v1alpha1","enrolment":{"server_origin":"https://fleet.example.test","key_file":"k"}}"#;
        assert!(parse(key_only).unwrap_err().contains("pin"));
    }

    #[test]
    fn unknown_keys_and_other_schema_versions_are_refused() {
        let unknown = r#"{"schema":"grdr.install.v1alpha1","install":{"profil":"protected"}}"#;
        assert!(parse(unknown).is_err());
        let other = r#"{"schema":"grdr.install.v2"}"#;
        assert!(parse(other).unwrap_err().contains("grdr.install.v1alpha1"));
    }

    #[test]
    fn relative_credential_paths_resolve_beside_the_install_file() {
        let file = parse(
            r#"{"schema":"grdr.install.v1alpha1","enrolment":{"server_origin":"https://fleet.example.test","enrol_file":"enrol.toml","key_file":"/abs/key"}}"#,
        )
        .expect("valid")
        .with_paths_relative_to(Path::new("/stage"));
        let enrolment = file.enrolment.expect("enrolment");
        assert_eq!(
            enrolment.enrol_file,
            Some(Path::new("/stage").join("enrol.toml"))
        );
        assert_eq!(enrolment.key_file, Some(PathBuf::from("/abs/key")));
    }

    fn full_file() -> InstallFile {
        InstallFile {
            schema: INSTALL_FILE_SCHEMA.to_owned(),
            install: InstallSection {
                profile: Some(InstallProfile::Protected),
                first_run: Some(FirstRun::Protect),
                update_authority: Some(UpdateAuthority::Managed),
                start: Some(true),
            },
            enrolment: Some(EnrolmentSection {
                server_origin: "https://fleet.example.test".to_owned(),
                enrol_file: Some(PathBuf::from("enrol.toml")),
                key_file: Some(PathBuf::from("key")),
                server_fingerprint: Some("sha256:00".to_owned()),
            }),
            endpoints: EndpointsSection {
                docs_origin: Some("https://docs.example.test".to_owned()),
                status_origin: Some(String::new()),
                enrol_origin: Some(String::new()),
                telemetry_origin: Some(String::new()),
            },
            updates: UpdatesSection {
                enabled: Some(true),
                channel: Some("stable".to_owned()),
                pin: Some("1.0.0".to_owned()),
                paused: Some(false),
                consistent_snapshots: Some(true),
                sources: vec!["https://updates.example.test".to_owned()],
                project_root: Some(PathBuf::from("project-root.json")),
                pgp_keyring: Some(PathBuf::from("release-signing.asc")),
            },
            network: NetworkSection {
                mode: Some(InstallNetworkMode::Isolated),
                allow: vec![".example.test".to_owned()],
            },
        }
    }

    fn key_set(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
        value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default()
    }

    #[test]
    fn the_json_schema_names_exactly_the_keys_the_type_writes() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/install.schema.json");
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("schema file"))
                .expect("schema json");
        let written = serde_json::to_value(full_file()).expect("serialise");
        assert_eq!(key_set(&schema["properties"]), key_set(&written));
        for section in ["install", "enrolment", "endpoints", "updates", "network"] {
            assert_eq!(
                key_set(&schema["properties"][section]["properties"]),
                key_set(&written[section]),
                "[{section}]"
            );
        }
        assert_eq!(schema["properties"]["schema"]["const"], INSTALL_FILE_SCHEMA);
    }

    #[test]
    fn the_defaults_layer_and_the_update_reader_accept_the_same_file() {
        let text = "schema = \"grdr.install.v1alpha1\"\n\n[install]\nprofile = \"protected\"\nfirst_run = \"protect\"\nupdate_authority = \"managed\"\nstart = false\n\n[enrolment]\nserver_origin = \"https://fleet.example.test\"\nenrol_file = \"enrol.toml\"\n\n[network]\nmode = \"isolated\"\nallow = [\".fleet.test\"]\n";
        let dir = std::env::temp_dir().join(format!(
            "grdr-install-file-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("install.toml");
        std::fs::write(&path, text).expect("write");
        let defaults = crate::defaults::load_effective_defaults_from(
            &|_| None,
            &crate::defaults::DefaultsLoadPaths {
                install_file: Some(&path),
                ..Default::default()
            },
        )
        .expect("the defaults layer accepts the install file");
        assert_eq!(defaults.config.install.profile, "protected");
        assert_eq!(defaults.config.install.first_run, "protect");
        assert_eq!(defaults.config.network.mode, "isolated");
        let settings = crate::install_settings::parse_install_toml(text);
        assert_eq!(settings.update_authority, Some(UpdateAuthority::Managed));
        assert_eq!(settings.network_allow, [".fleet.test"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shipped_default_install_toml_validates_as_install_file_and_defaults_layer() {
        let raw = include_str!("../../../deploy/packaging/install.toml");
        let file: InstallFile = toml::from_str(raw).expect("shipped install.toml parses strictly");
        file.validate().expect("shipped install.toml validates");
        assert!(file.enrolment.is_none());
        assert_eq!(file.updates.channel.as_deref(), Some("stable"));
        assert_eq!(file.updates.sources.len(), 3);
        assert_eq!(
            file.updates.project_root.as_deref(),
            Some(Path::new("project-root.json"))
        );

        let dir = std::env::temp_dir().join(format!(
            "grdr-shipped-install-file-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("install.toml");
        std::fs::write(&path, raw).expect("write");
        let defaults = crate::defaults::load_effective_defaults_from(
            &|_| None,
            &crate::defaults::DefaultsLoadPaths {
                install_file: Some(&path),
                ..Default::default()
            },
        )
        .expect("defaults layer accepts shipped install.toml");
        assert_eq!(defaults.config.schema, "grdr.defaults.v1alpha1");
        let settings = crate::install_settings::parse_install_toml(raw);
        assert!(settings.parse_error.is_none());
        assert_eq!(settings.channel.as_deref(), Some("stable"));
        assert_eq!(settings.update_sources.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
