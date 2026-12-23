// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The endpoint installers the Connect page lists: one row for each package the release manifest
//! publishes whose kind has an install step in `connect_installers.toml`. Versions, download
//! addresses and checksums come from the manifest alone, and each command ends with the one
//! `grdr join` line against the server's configured address.

use std::path::Path;

use grdr_model::{CodedError, InstallerSpec};
use grdr_server_config::{BootFileKind, BootFileTrust, read_trusted_file};
use serde::Deserialize;

use super::connect_mdm::CODE_CONNECT_INVALID;
use super::connect_mdm_scripts::{ENROL_FILE_NAME, InstalledCli};

const TEMPLATES_TOML: &str = include_str!("connect_installers.toml");
const URL_SCHEME: &str = "https://";
const SHA256_HEX_LEN: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateFile {
    installer: Vec<Template>,
}

/// The install step for one package kind.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    kind: String,
    platform: String,
    label: String,
    shell: Shell,
    cli: CliLocation,
    install: String,
    doctor: String,
    notes: String,
    /// Package names containing any of these belong to the server, not the endpoint.
    #[serde(default)]
    exclude_names: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Shell {
    Posix,
    Powershell,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CliLocation {
    Linux,
    Macos,
    Windows,
}

/// The parts of `release-manifest.json` the page reads.
#[derive(Deserialize)]
struct ReleaseManifest {
    bundle_version: String,
    #[serde(default)]
    avoid: bool,
    artefacts: Vec<Artefact>,
}

#[derive(Deserialize)]
struct Artefact {
    name: String,
    kind: String,
    arch: String,
    uri: String,
    sha256: String,
}

#[derive(Clone, Debug)]
struct Package {
    template: Template,
    arch: String,
    file: String,
    url: String,
    sha256: String,
}

/// The installers a release publishes; empty until a manifest is configured.
#[derive(Clone, Debug, Default)]
pub(crate) struct InstallerCatalog {
    version: String,
    packages: Vec<Package>,
}

impl InstallerCatalog {
    /// Reads the release manifest at `path`. A manifest that is unreadable or names a package
    /// the page cannot safely put in a command fails here, at start, never on the page.
    pub(crate) fn load(path: &Path, trust: BootFileTrust<'_>) -> Result<Self, CodedError> {
        let text = read_trusted_file(path, BootFileKind::BootConfig, trust)?;
        Self::from_json(&text).map_err(|err| {
            invalid(
                format!(
                    "The release manifest {} is not valid: {}",
                    path.display(),
                    err.message
                ),
                &err.next_step,
            )
        })
    }

    fn from_json(text: &str) -> Result<Self, CodedError> {
        let manifest: ReleaseManifest = serde_json::from_str(text).map_err(|err| {
            invalid(
                format!("{err}."),
                "Set server.release_manifest to the release-manifest.json published with the release.",
            )
        })?;
        if !is_safe_token(&manifest.bundle_version) {
            return Err(invalid(
                format!(
                    "The release manifest declares version `{}` that cannot be used safely.",
                    manifest.bundle_version.escape_debug()
                ),
                "Publish the release manifest unchanged with an ASCII version token.",
            ));
        }
        if manifest.avoid {
            tracing::warn!(
                version = %manifest.bundle_version,
                "The release manifest marks this release as one to avoid; listing no installers"
            );
            return Ok(Self::default());
        }
        let templates = templates()?;
        let mut packages = Vec::new();
        for artefact in manifest.artefacts {
            let Some(template) = templates.iter().find(|template| {
                template.kind == artefact.kind
                    && !template
                        .exclude_names
                        .iter()
                        .any(|part| artefact.name.contains(part.as_str()))
            }) else {
                continue;
            };
            check_artefact(&artefact)?;
            packages.push(Package {
                template: template.clone(),
                arch: artefact.arch,
                file: artefact.name,
                url: artefact.uri,
                sha256: artefact.sha256,
            });
        }
        Ok(Self {
            version: manifest.bundle_version,
            packages,
        })
    }

    /// One row per package, each command joining `origin`.
    pub(crate) fn installers(&self, origin: &str) -> Result<Vec<InstallerSpec>, CodedError> {
        if self.packages.is_empty() {
            return Ok(Vec::new());
        }
        let cli = InstalledCli::from_brand()?;
        self.packages
            .iter()
            .map(|package| package.render(&self.version, origin, &cli))
            .collect()
    }
}

impl Package {
    fn render(
        &self,
        version: &str,
        origin: &str,
        cli: &InstalledCli,
    ) -> Result<InstallerSpec, CodedError> {
        let template = &self.template;
        let program = match template.cli {
            CliLocation::Linux => &cli.linux,
            CliLocation::Macos => &cli.macos,
            CliLocation::Windows => &cli.windows,
        };
        let shell = template.shell;
        let quote_value = |value: &str| match shell {
            Shell::Posix => format!("'{}'", value.replace('\'', r"'\''")),
            Shell::Powershell => format!("'{}'", value.replace('\'', "''")),
        };
        let (join_line, program_word, separator) = match shell {
            Shell::Posix => {
                let program_word = quote_value(program);
                let line = format!(
                    "{program_word} 'join' {} '--enrol-file' {}",
                    quote_value(origin),
                    quote_value(ENROL_FILE_NAME),
                );
                (line, program_word, " && ")
            }
            Shell::Powershell => {
                let program_word = powershell_expandable(program);
                let line = format!(
                    "& {program_word} 'join' {} '--enrol-file' {}",
                    quote_value(origin),
                    powershell_expandable(ENROL_FILE_NAME),
                );
                (line, program_word, "; ")
            }
        };
        let values = [
            ("url", quote_value(&self.url)),
            ("file", quote_value(&self.file)),
            ("sha256", self.sha256.clone()),
            ("cli", program_word),
            ("arch", self.arch.clone()),
        ];
        let install = fill(&template.install, &values)?;
        Ok(InstallerSpec {
            platform: template.platform.clone(),
            label: fill(&template.label, &values)?,
            version: version.to_owned(),
            command: format!("{install}{separator}{join_line}"),
            sha256: self.sha256.clone(),
            doctor_command: fill(&template.doctor, &values)?,
            notes: template.notes.clone(),
        })
    }
}

fn templates() -> Result<Vec<Template>, CodedError> {
    toml::from_str::<TemplateFile>(TEMPLATES_TOML)
        .map(|file| file.installer)
        .map_err(|err| {
            invalid(
                format!("The installer templates are not valid: {err}."),
                "Rebuild the server from a release with valid installer templates.",
            )
        })
}

fn powershell_expandable(word: &str) -> String {
    format!(
        "\"{}\"",
        word.replace('`', "``")
            .replace('"', "`\"")
            .replace('$', "`$")
    )
}

fn is_safe_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn is_plain_https_url(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix(URL_SCHEME) else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let safe_chars = uri
        .chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '\'' | '"' | '$' | ';' | '`' | '\\'));
    if !safe_chars {
        return false;
    }
    url::Url::parse(uri).ok().is_some_and(|parsed| {
        parsed.scheme() == "https"
            && parsed.host_str().is_some_and(|host| !host.is_empty())
            && parsed.username().is_empty()
            && parsed.password().is_none()
    })
}

/// Rejects a package the page could not put in a command line safely.
fn check_artefact(artefact: &Artefact) -> Result<(), CodedError> {
    let plain_name = is_safe_token(&artefact.name)
        && !matches!(artefact.name.as_str(), "." | "..")
        && !artefact.name.starts_with('-');
    let plain_arch = is_safe_token(&artefact.arch);
    let plain_url = is_plain_https_url(&artefact.uri);
    let sha256_ok = artefact.sha256.len() == SHA256_HEX_LEN
        && artefact
            .sha256
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if plain_name && plain_arch && plain_url && sha256_ok {
        return Ok(());
    }
    Err(invalid(
        format!(
            "The release manifest lists `{}` with a file name, architecture, https address or SHA-256 that cannot be used in an install command.",
            artefact.name.escape_debug()
        ),
        "Publish the release manifest unchanged: a plain file name, an ASCII architecture, an https address and a lower-case SHA-256.",
    ))
}

/// Replaces each `{{name}}` with its value; a name with no value is a template error.
fn fill(template: &str, values: &[(&str, String)]) -> Result<String, CodedError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some((head, tail)) = rest.split_once("{{") {
        out.push_str(head);
        let Some((name, after)) = tail.split_once("}}") else {
            return Err(unknown_placeholder(template));
        };
        let Some((_, value)) = values.iter().find(|(key, _)| *key == name) else {
            return Err(unknown_placeholder(template));
        };
        out.push_str(value);
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

fn unknown_placeholder(template: &str) -> CodedError {
    invalid(
        format!("The installer template `{template}` names a value the page does not have."),
        "Rebuild the server from a release with valid installer templates.",
    )
}

fn invalid(message: String, next_step: &str) -> CodedError {
    CodedError::new(CODE_CONNECT_INVALID, message, next_step)
}

#[cfg(test)]
#[path = "connect_installers_tests.rs"]
mod tests;
