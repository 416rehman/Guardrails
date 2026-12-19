// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use grdr_model::CodedError;
use serde::Deserialize;
use url::Url;

use super::CODE_ROUTER_DIRECTORY;

/// The directory an operator declares: the cells, and for each organisation the shards it
/// spans and the providers it belongs to. Importing it replaces the directory content.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryDeclaration {
    #[serde(default)]
    pub(crate) cell: Vec<CellDecl>,
    #[serde(default)]
    pub(crate) organisation: Vec<OrganisationDecl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CellDecl {
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) region: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OrganisationDecl {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) providers: Vec<String>,
    pub(crate) shard: Vec<ShardDecl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShardDecl {
    pub(crate) cell: String,
    pub(crate) buckets: [u32; 2],
    #[serde(default)]
    pub(crate) state: ShardState,
}

/// Where a shard stands: a draining shard still answers until its organisation has moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShardState {
    #[default]
    Active,
    Draining,
}

impl ShardState {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
        }
    }
}

impl DirectoryDeclaration {
    /// Reads a declaration file no larger than `max_bytes`.
    pub(crate) fn read(path: &Path, max_bytes: u64) -> Result<Self, CodedError> {
        let mut text = String::new();
        File::open(path)
            .and_then(|file| {
                file.take(max_bytes.saturating_add(1))
                    .read_to_string(&mut text)
            })
            .map_err(|err| invalid(format!("{} cannot be read: {err}", path.display())))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(invalid(format!(
                "{} is larger than {max_bytes} bytes",
                path.display()
            )));
        }
        Self::parse(&text, usize::MAX)
    }

    pub(crate) fn parse(text: &str, max_organisations: usize) -> Result<Self, CodedError> {
        let declaration: Self = toml::from_str(text).map_err(|err| invalid(err.to_string()))?;
        declaration.validate(max_organisations)?;
        Ok(declaration)
    }

    fn validate(&self, max_organisations: usize) -> Result<(), CodedError> {
        if self.organisation.len() > max_organisations {
            return Err(invalid(format!(
                "{} organisations exceed the limit of {max_organisations}",
                self.organisation.len()
            )));
        }
        let mut cells = BTreeSet::new();
        for cell in &self.cell {
            let origin = Url::parse(&cell.origin).map_err(|err| {
                invalid(format!("origin of cell `{}` is not a URL: {err}", cell.id))
            })?;
            if cell.id.is_empty()
                || cell.region.is_empty()
                || !cells.insert(cell.id.as_str())
                || !matches!(origin.scheme(), "https" | "http")
                || origin.host_str().is_none()
            {
                return Err(invalid(format!(
                    "cell `{}` needs a unique id, a region and an http(s) origin",
                    cell.id
                )));
            }
        }
        let mut organisations = BTreeSet::new();
        for organisation in &self.organisation {
            if organisation.id.is_empty()
                || !organisations.insert(organisation.id.as_str())
                || organisation.shard.is_empty()
            {
                return Err(invalid(format!(
                    "organisation `{}` needs a unique id and at least one shard",
                    organisation.id
                )));
            }
            let mut lows = BTreeSet::new();
            for shard in &organisation.shard {
                let [lo, hi] = shard.buckets;
                if lo > hi || !lows.insert(lo) || !cells.contains(shard.cell.as_str()) {
                    return Err(invalid(format!(
                        "a shard of organisation `{}` has an inverted or repeated bucket range or an undeclared cell",
                        organisation.id
                    )));
                }
            }
        }
        Ok(())
    }
}

fn invalid(detail: String) -> CodedError {
    CodedError::new(
        CODE_ROUTER_DIRECTORY,
        format!("The router directory declaration is invalid: {detail}."),
        "Fix the declaration file and import it again.",
    )
}
