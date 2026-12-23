// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Signed catalogue packs inside an air-gap bundle: read them from a directory, check each against
//! the keys the operator pins for the `catalogue-pack` purpose, and carry them under
//! `catalogue-packs/` so `grdr airgap verify --extract` writes the same files an endpoint reads
//! from `<data-dir>/catalogue-packs`.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_model::catalogue_pack::{
    CATALOGUE_PACK_EXTENSION, CATALOGUE_PACKS_SUBDIR, CataloguePackEnvelope,
};
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_update::AirgapArtifact;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_policy::validate_real_dir;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;

const CODE_CATALOGUE_PACKS: &str = "GRDR-AIRGAP-0018";

/// The `grdr airgap build` flags that add catalogue packs to a bundle.
#[derive(Debug, Clone, Args)]
pub struct CataloguePacksArgs {
    /// A directory of signed catalogue packs to carry, one `<name>.json` file per agent entry.
    #[arg(
        long = "catalogue-packs-dir",
        id = "catalogue_packs_dir",
        requires = "catalogue_trust_keys"
    )]
    pub dir: Option<PathBuf>,
    /// A key that signed those packs, as `catalogue-pack:<key id>=<base64 key>`.
    #[arg(long = "catalogue-trust-key", id = "catalogue_trust_keys")]
    pub trust_keys: Vec<String>,
}

/// Where the packs come from and who may have signed them.
#[derive(Debug, Clone, Copy)]
pub struct CataloguePacksInput<'a> {
    pub dir: &'a Path,
    pub trusted: &'a [TrustedKeyInfo],
}

pub fn parse_catalogue_trust_keys(specs: &[String]) -> Result<Vec<TrustedKeyInfo>, AirgapCliError> {
    specs
        .iter()
        .map(|spec| {
            let key = TrustedKeyInfo::parse_pinned(spec).map_err(|e| {
                AirgapCliError::InvalidInput(format!(
                    "{CODE_CATALOGUE_PACKS}: --catalogue-trust-key `{spec}`: {e}"
                ))
            })?;
            if key.allows(KeyPurpose::CataloguePack) {
                Ok(key)
            } else {
                Err(AirgapCliError::InvalidInput(format!(
                    "{CODE_CATALOGUE_PACKS}: --catalogue-trust-key `{}` is not pinned for the catalogue-pack purpose",
                    key.key_id
                )))
            }
        })
        .collect()
}

/// Every envelope in the directory as a bundle file. A file that does not verify stops the build:
/// a bundle never carries a pack no endpoint would load.
pub fn load_verified_catalogue_packs(
    input: &CataloguePacksInput<'_>,
) -> Result<Vec<AirgapArtifact>, AirgapCliError> {
    validate_real_dir(input.dir, "--catalogue-packs-dir")?;
    let limits = airgap_limits()?;
    let mut artifacts = Vec::new();
    let mut paths = fs::read_dir(input.dir)
        .map_err(|e| io_err(input.dir, &e.to_string()))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_err(input.dir, &e.to_string()))?;
    paths.sort();
    for path in paths {
        let meta = fs::symlink_metadata(&path).map_err(|e| io_err(&path, &e.to_string()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(refused(&path, "must be a regular file"));
        }
        if path
            .extension()
            .is_none_or(|ext| ext != CATALOGUE_PACK_EXTENSION)
        {
            return Err(refused(
                &path,
                &format!("catalogue packs end in .{CATALOGUE_PACK_EXTENSION}"),
            ));
        }
        if artifacts.len() >= limits.max_pack_files {
            return Err(AirgapCliError::InvalidInput(format!(
                "{CODE_CATALOGUE_PACKS}: more than {} catalogue packs",
                limits.max_pack_files
            )));
        }
        let bytes = read_bounded_regular(&path, limits.max_asset_file_bytes)
            .map_err(|e| io_err(&path, &e.to_string()))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| refused(&path, "is not text"))?;
        CataloguePackEnvelope::verify(text, input.trusted)
            .map_err(|e| refused(&path, &e.message))?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| refused(&path, "has a name that is not UTF-8"))?;
        artifacts.push(AirgapArtifact {
            path: format!("{CATALOGUE_PACKS_SUBDIR}/{name}"),
            bytes,
        });
    }
    if artifacts.is_empty() {
        return Err(AirgapCliError::InvalidInput(format!(
            "{CODE_CATALOGUE_PACKS}: {} holds no catalogue packs",
            input.dir.display()
        )));
    }
    Ok(artifacts)
}

fn refused(path: &Path, reason: &str) -> AirgapCliError {
    AirgapCliError::InvalidInput(format!(
        "{CODE_CATALOGUE_PACKS}: catalogue pack {} refused: {reason}",
        path.display()
    ))
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
