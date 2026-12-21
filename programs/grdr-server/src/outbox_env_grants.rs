// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_ports::OrgId;
use grdr_server_config::outbox_keystore::env_secret_name;
use serde::Deserialize;

use super::bootstrap::{read_trusted_destinations_file, resolve_org_id};
use super::secrets::MAX_SECRET_KEY_CHARS;

const ENV_GRANTS_FILE_ENV: &str = "GRDR_OUTBOX_ENV_GRANTS_FILE";
const SERVER_VARIABLE_PREFIX: &str = "GRDR_";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantsFile {
    #[serde(default)]
    grants: Vec<DeclaredGrant>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredGrant {
    variable: String,
    organisations: Vec<String>,
}

#[derive(Debug)]
struct SharedVariable {
    name: String,
    organisations: BTreeSet<OrgId>,
}

/// Which environment variable an organisation's `env` secret reference reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvSecretSource {
    Variable(String),
    NotGranted,
}

/// The operator's list of shared environment variables and the organisations that may read each.
/// A variable not on the list is only ever read through the organisation's own prefixed name.
/// Any non-`GRDR_` process environment variable is operator-grantable.
#[derive(Debug, Default)]
pub(crate) struct EnvSecretGrants {
    shared: BTreeMap<String, SharedVariable>,
}

impl EnvSecretGrants {
    /// The grants named by `GRDR_OUTBOX_ENV_GRANTS_FILE`, or none when it is unset.
    pub(crate) fn from_environment() -> Result<Self, CodedError> {
        let Some(path) = std::env::var_os(ENV_GRANTS_FILE_ENV) else {
            return Ok(Self::default());
        };
        Self::parse(&read_trusted_destinations_file(Path::new(&path))?)
    }

    pub(crate) fn parse(text: &str) -> Result<Self, CodedError> {
        let file: GrantsFile = serde_json::from_str(text).map_err(|e| {
            invalid(format!(
                "The environment secret grants file is not valid: {e}"
            ))
        })?;
        let mut shared = BTreeMap::new();
        for grant in file.grants {
            check_variable(&grant.variable)?;
            if grant.organisations.is_empty() {
                return Err(invalid(format!(
                    "Environment secret grant `{}` names no organisation.",
                    grant.variable
                )));
            }
            let organisations = grant
                .organisations
                .iter()
                .map(|org| resolve_org_id(org))
                .collect::<Result<BTreeSet<_>, _>>()?;
            let slot = grant.variable.to_ascii_uppercase();
            if shared
                .insert(
                    slot,
                    SharedVariable {
                        name: grant.variable.clone(),
                        organisations,
                    },
                )
                .is_some()
            {
                return Err(invalid(format!(
                    "Environment variable `{}` is granted more than once.",
                    grant.variable
                )));
            }
        }
        Ok(Self { shared })
    }

    /// The variable `org`'s `env` reference `key` reads. A key naming a shared variable reads it
    /// only for the organisations it is granted to; any other key is the organisation's own.
    pub(crate) fn source(&self, org: &OrgId, key: &str) -> EnvSecretSource {
        match self.shared.get(&key.to_ascii_uppercase()) {
            Some(shared) if shared.organisations.contains(org) => {
                EnvSecretSource::Variable(shared.name.clone())
            }
            Some(_) => EnvSecretSource::NotGranted,
            None => EnvSecretSource::Variable(env_secret_name(org, key)),
        }
    }
}

fn check_variable(variable: &str) -> Result<(), CodedError> {
    let bytes = variable.as_bytes();
    let well_formed = bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && variable.chars().count() <= MAX_SECRET_KEY_CHARS
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
    let upper = variable.to_ascii_uppercase();
    if well_formed && !upper.starts_with(SERVER_VARIABLE_PREFIX) {
        return Ok(());
    }
    Err(invalid(format!(
        "Environment secret grant `{variable}` is not a usable variable name."
    )))
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Name a variable starting with an ASCII letter or underscore, followed by ASCII letters, digits and underscores, that does not start with GRDR_, and at least one organisation.",
    )
}

#[cfg(test)]
#[path = "outbox_env_grants_tests.rs"]
mod tests;
