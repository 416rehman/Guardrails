// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

use grdr_crypto::constant_time_eq;
use grdr_model::CodedError;
use grdr_schema::limits::load_embedded_limits;
use zeroize::Zeroizing;

use super::{BootConfig, CODE_BOOT_CONFIG_UNREADABLE, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFileKind {
    BootConfig,
    Secret,
    TrustBundle,
}

/// Which credential realms `resolve_references_for` should load from disk or overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenRealms {
    pub api: bool,
    pub operator: bool,
    pub enrolment: bool,
}

impl TokenRealms {
    pub const fn all() -> Self {
        Self {
            api: true,
            operator: true,
            enrolment: true,
        }
    }
}

pub struct BootTokens {
    pub api: Option<Zeroizing<String>>,
    pub operator: Option<Zeroizing<String>>,
    pub enrolment: Option<Zeroizing<String>>,
}

pub struct BootReferences {
    pub database_dsn: Option<Zeroizing<String>>,
    pub operator_database_dsn: Option<Zeroizing<String>>,
    pub bus_credentials: Option<Zeroizing<String>>,
    pub tokens: BootTokens,
    pub ca_pem: Option<String>,
}

pub type BootFileTrust<'a> = &'a dyn Fn(&File, &Path, BootFileKind) -> Result<(), CodedError>;

impl BootConfig {
    /// Resolves only the PostgreSQL DSN and CA bundle for schema migrations.
    pub fn resolve_database_and_ca(
        &self,
        database_dsn: Option<Zeroizing<String>>,
        trust: BootFileTrust<'_>,
    ) -> Result<(Option<Zeroizing<String>>, Option<String>), CodedError> {
        let database_dsn = resolve_secret(
            "PostgreSQL DSN",
            database_dsn,
            self.database_dsn_file.as_deref(),
            trust,
        )?;
        let ca_pem = self.read_ca_bundle(trust)?;
        Ok((database_dsn, ca_pem))
    }

    /// Resolves the operator realm's PostgreSQL DSN, which logs in as its own database role.
    pub fn resolve_operator_database(
        &self,
        operator_database_dsn: Option<Zeroizing<String>>,
        trust: BootFileTrust<'_>,
    ) -> Result<Option<Zeroizing<String>>, CodedError> {
        resolve_secret(
            "operator PostgreSQL DSN",
            operator_database_dsn,
            self.operator_database_dsn_file.as_deref(),
            trust,
        )
    }

    /// Reads the credentials and trust anchors needed before starting the server.
    pub fn resolve_references(
        &self,
        database_dsn: Option<Zeroizing<String>>,
        operator_database_dsn: Option<Zeroizing<String>>,
        api: Option<Zeroizing<String>>,
        operator: Option<Zeroizing<String>>,
        enrolment: Option<Zeroizing<String>>,
        trust: BootFileTrust<'_>,
    ) -> Result<BootReferences, CodedError> {
        self.resolve_references_for(
            database_dsn,
            operator_database_dsn,
            api,
            operator,
            enrolment,
            TokenRealms::all(),
            trust,
        )
    }

    /// Reads the credentials and trust anchors needed for the selected target realms, leaving
    /// token files of unused realms unopened.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_references_for(
        &self,
        database_dsn: Option<Zeroizing<String>>,
        operator_database_dsn: Option<Zeroizing<String>>,
        api: Option<Zeroizing<String>>,
        operator: Option<Zeroizing<String>>,
        enrolment: Option<Zeroizing<String>>,
        realms: TokenRealms,
        trust: BootFileTrust<'_>,
    ) -> Result<BootReferences, CodedError> {
        let (database_dsn, ca_pem) = self.resolve_database_and_ca(database_dsn, trust)?;
        Ok(BootReferences {
            database_dsn,
            operator_database_dsn: self.resolve_operator_database(operator_database_dsn, trust)?,
            bus_credentials: self
                .bus_credentials_file
                .as_deref()
                .map(|path| read_secret_file(path, trust))
                .transpose()?,
            tokens: self.resolve_tokens_for(api, operator, enrolment, realms, trust)?,
            ca_pem,
        })
    }

    /// Resolves each credential independently and rejects a token reused across purposes.
    pub fn resolve_tokens(
        &self,
        api: Option<Zeroizing<String>>,
        operator: Option<Zeroizing<String>>,
        enrolment: Option<Zeroizing<String>>,
        trust: BootFileTrust<'_>,
    ) -> Result<BootTokens, CodedError> {
        self.resolve_tokens_for(api, operator, enrolment, TokenRealms::all(), trust)
    }

    /// Resolves only the credential realms selected in `realms`, never opening files for others.
    pub fn resolve_tokens_for(
        &self,
        api: Option<Zeroizing<String>>,
        operator: Option<Zeroizing<String>>,
        enrolment: Option<Zeroizing<String>>,
        realms: TokenRealms,
        trust: BootFileTrust<'_>,
    ) -> Result<BootTokens, CodedError> {
        let api = if realms.api {
            resolve_secret("Console token", api, self.api.token_file.as_deref(), trust)?
        } else {
            None
        };
        let operator = if realms.operator {
            resolve_secret(
                "Operator token",
                operator,
                self.operator.token_file.as_deref(),
                trust,
            )?
        } else {
            None
        };
        let enrolment = if realms.enrolment {
            resolve_secret(
                "enrolment token",
                enrolment,
                self.enroll_token_file.as_deref(),
                trust,
            )?
        } else {
            None
        };
        if ![&api, &operator, &enrolment]
            .into_iter()
            .flatten()
            .all(|token| valid_bearer_token(token))
        {
            return Err(invalid(
                "Use valid bearer token characters in Console, Operator and enrolment credentials"
                    .into(),
            ));
        }
        for (first, second) in [
            (&api, &operator),
            (&api, &enrolment),
            (&operator, &enrolment),
        ] {
            if let (Some(first), Some(second)) = (first, second)
                && constant_time_eq(first.as_bytes(), second.as_bytes())
            {
                return Err(invalid(
                    "Console, Operator and enrolment bearer tokens must be distinct".into(),
                ));
            }
        }
        Ok(BootTokens {
            api,
            operator,
            enrolment,
        })
    }

    /// Reads the configured principals file after verifying type, trust, and size limits.
    pub fn read_principals_file(
        &self,
        trust: BootFileTrust<'_>,
    ) -> Result<Option<String>, CodedError> {
        self.principals_file
            .as_deref()
            .map(|path| {
                let mut raw = String::new();
                read_bounded_into(path, BootFileKind::BootConfig, &mut raw, trust)?;
                Ok(raw)
            })
            .transpose()
    }

    /// Reads the Keys back end settings file after verifying type, trust, and size limits.
    /// `None` means the server keeps its `local` root key in the state directory.
    pub fn read_keys_config(&self, trust: BootFileTrust<'_>) -> Result<Option<String>, CodedError> {
        self.keys_config_file
            .as_deref()
            .map(|path| read_trusted_file(path, BootFileKind::BootConfig, trust))
            .transpose()
    }

    pub(super) fn read_ca_bundle(
        &self,
        trust: BootFileTrust<'_>,
    ) -> Result<Option<String>, CodedError> {
        self.tls
            .ca_file
            .as_deref()
            .map(|path| {
                let mut pem = String::new();
                read_bounded_into(path, BootFileKind::TrustBundle, &mut pem, trust)?;
                if pem.trim().is_empty() {
                    return Err(invalid("tls.ca_file is empty".into()));
                }
                Ok(pem)
            })
            .transpose()
    }
}

pub(super) fn max_bytes_for_kind(kind: BootFileKind) -> Result<u64, CodedError> {
    let limits = load_embedded_limits()
        .map_err(|e| unreadable(kind, format!("limits contract: {e}")))?
        .server;
    match kind {
        BootFileKind::BootConfig | BootFileKind::Secret => Ok(limits.operator.boot_file_max_bytes),
        BootFileKind::TrustBundle => u64::try_from(limits.preflight.max_cert_pem_bytes)
            .map_err(|e| unreadable(kind, format!("invalid certificate size limit: {e}"))),
    }
}

/// Checks whether a credential can be sent in an HTTP Bearer authorization header.
pub fn valid_bearer_token(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    !unpadded.is_empty()
        && unpadded.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

/// Reads a regular, non-FIFO boot, secret, or trust-bundle file within its contract size cap.
pub fn read_trusted_file(
    path: &Path,
    kind: BootFileKind,
    trust: BootFileTrust<'_>,
) -> Result<String, CodedError> {
    let mut text = String::new();
    read_bounded_into(path, kind, &mut text, trust)?;
    Ok(text)
}

pub(super) fn read_secret_file(
    path: &Path,
    trust: BootFileTrust<'_>,
) -> Result<Zeroizing<String>, CodedError> {
    let mut text = Zeroizing::new(String::new());
    read_bounded_into(path, BootFileKind::Secret, &mut text, trust)?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.trim().is_empty() {
        return Err(invalid(format!(
            "boot secret file {} is empty",
            path.display()
        )));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn resolve_secret(
    name: &str,
    value: Option<Zeroizing<String>>,
    file: Option<&Path>,
    trust: BootFileTrust<'_>,
) -> Result<Option<Zeroizing<String>>, CodedError> {
    if let Some(value) = value {
        if value.trim().is_empty() {
            return Err(invalid(format!("{name} override is empty")));
        }
        return Ok(Some(value));
    }
    file.map(|path| read_secret_file(path, trust)).transpose()
}

pub(super) fn read_bounded_into(
    path: &Path,
    kind: BootFileKind,
    out: &mut String,
    trust: BootFileTrust<'_>,
) -> Result<(), CodedError> {
    let (file, max_bytes) = open_checked_file(path, kind, trust)?;
    let shown = path.display();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(out)
        .map_err(|e| unreadable(kind, format!("cannot read {shown}: {e}")))?;
    if !u64::try_from(out.len()).is_ok_and(|len| len <= max_bytes) {
        return Err(unreadable(
            kind,
            format!("{shown} is larger than {max_bytes} bytes"),
        ));
    }
    Ok(())
}

fn open_checked_file(
    path: &Path,
    kind: BootFileKind,
    trust: BootFileTrust<'_>,
) -> Result<(File, u64), CodedError> {
    let max_bytes = max_bytes_for_kind(kind)?;
    let shown = path.display();
    // Projected configuration and secret volumes can use symlinks.
    let meta = std::fs::metadata(path)
        .map_err(|e| unreadable(kind, format!("cannot inspect {shown}: {e}")))?;
    if !meta.is_file() {
        return Err(unreadable(kind, format!("{shown} is not a regular file")));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A replacement FIFO must not block before the descriptor is checked.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| unreadable(kind, format!("cannot open {shown}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| unreadable(kind, format!("cannot inspect {shown}: {e}")))?;
    if !meta.is_file() {
        return Err(unreadable(kind, format!("{shown} is not a regular file")));
    }
    check_unix_mode(&meta, path, kind)?;
    trust(&file, path, kind)?;
    Ok((file, max_bytes))
}

pub(super) fn parse_table(text: &str, shown: &str) -> Result<toml::Table, CodedError> {
    text.parse::<toml::Table>().map_err(|err| {
        // TOML diagnostics can include the file's contents.
        let line = err
            .span()
            .and_then(|span| text.get(..span.start))
            .map_or(1, |prefix| {
                prefix
                    .bytes()
                    .filter(|byte| *byte == b'\n')
                    .count()
                    .saturating_add(1)
            });
        invalid(format!(
            "invalid TOML in boot configuration {shown} near line {line}"
        ))
    })
}

pub(super) fn schema_error(
    err: toml::de::Error,
    overlay_paths: &std::collections::BTreeSet<String>,
) -> CodedError {
    let unknown = err
        .message()
        .strip_prefix("unknown field `")
        .and_then(|message| message.split_once('`'))
        .map(|(key, _)| key)
        .filter(|key| {
            key.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        });
    match unknown {
        Some(bare) => {
            let resolved = resolve_unknown_key(bare, overlay_paths);
            if crate::is_runtime_setting(&resolved) {
                crate::runtime_setting_in_boot(&resolved)
            } else {
                invalid(format!("unknown boot configuration key `{resolved}`"))
            }
        }
        None => invalid("boot configuration contains a value or key of the wrong type".into()),
    }
}

fn resolve_unknown_key(bare: &str, overlay_paths: &std::collections::BTreeSet<String>) -> String {
    if overlay_paths.contains(bare) && crate::is_runtime_setting(bare) {
        return bare.to_owned();
    }
    overlay_paths
        .iter()
        .find(|path| {
            path.rsplit('.').next() == Some(bare)
                && !crate::BOOT_KEYS.iter().any(|entry| {
                    entry.key == path.as_str() || entry.key.starts_with(&format!("{path}."))
                })
        })
        .cloned()
        .unwrap_or_else(|| bare.to_owned())
}

pub(super) fn merge_tables(base: &mut toml::Table, overlay: toml::Table) {
    for (key, value) in overlay {
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(base_table)), toml::Value::Table(overlay_table)) => {
                merge_tables(base_table, overlay_table);
            }
            (_, value) => {
                base.insert(key, value);
            }
        }
    }
}

#[cfg(unix)]
fn check_unix_mode(
    meta: &std::fs::Metadata,
    path: &Path,
    kind: BootFileKind,
) -> Result<(), CodedError> {
    use std::os::unix::fs::PermissionsExt as _;
    let (forbidden_mode, requirement) = match kind {
        BootFileKind::Secret => (
            0o027,
            "must keep access limited to the owner and group readers",
        ),
        BootFileKind::BootConfig | BootFileKind::TrustBundle => {
            (0o022, "must not be writable by the group or other users")
        }
    };
    if meta.permissions().mode() & forbidden_mode != 0 {
        return Err(unreadable(
            kind,
            format!("{} {requirement}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_unix_mode(
    _meta: &std::fs::Metadata,
    _path: &Path,
    _kind: BootFileKind,
) -> Result<(), CodedError> {
    Ok(())
}

fn unreadable(kind: BootFileKind, message: String) -> CodedError {
    let next_step = match kind {
        BootFileKind::BootConfig => {
            "Point --config or GRDR_CONFIG at a readable boot configuration file."
        }
        BootFileKind::Secret => {
            "Use a regular secret file readable only by its owner or service group."
        }
        BootFileKind::TrustBundle => "Point tls.ca_file at a readable PEM CA bundle.",
    };
    CodedError::new(CODE_BOOT_CONFIG_UNREADABLE, message, next_step)
}
