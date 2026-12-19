// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr release tuf` reads: the release manifest, the rebuilder's attestation and the root.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_update::{RootMetadata, SignedMetadata};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::ReleaseTufError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;

/// The fields of `release-manifest.json` that decide which assets become `binaries` targets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct ReleaseManifest {
    pub(super) bundle_version: String,
    pub(super) artefacts: Vec<ManifestArtefact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct ManifestArtefact {
    pub(super) name: String,
    pub(super) os: String,
    pub(super) arch: String,
    pub(super) uri: String,
    pub(super) sha256: String,
    pub(super) size_bytes: u64,
    pub(super) binaries_target: bool,
    #[serde(default)]
    pub(super) component: Option<String>,
}

/// The assets the independent rebuilder rebuilt from source, with the digest it got for each.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct RebuilderAttestation {
    pub(super) bundle_version: String,
    pub(super) rebuilder_verified: bool,
    pub(super) assets: BTreeMap<String, String>,
}

impl ManifestArtefact {
    /// Where the release's TUF `binaries` role lists this asset:
    /// `binaries/<os>/<arch>/<component>/<version>/<file>` (docs/design/22 section 6.4).
    pub(super) fn target_path(&self, bundle_version: &str) -> Result<String, ReleaseTufError> {
        let component = self.component.as_deref().ok_or_else(|| {
            ReleaseTufError::Refused(format!(
                "`{}` is a binaries target but names no component",
                self.name
            ))
        })?;
        let segments = [&self.os, &self.arch, component, bundle_version, &self.name];
        if let Some(bad) = segments.iter().find(|s| !is_plain_segment(s)) {
            return Err(ReleaseTufError::Refused(format!(
                "`{bad}` cannot be part of the target path of `{}`",
                self.name
            )));
        }
        Ok(format!(
            "binaries/{}/{}/{component}/{bundle_version}/{}",
            self.os, self.arch, self.name
        ))
    }
}

impl RebuilderAttestation {
    pub(super) fn reproduced(&self, name: &str, sha256: &str) -> bool {
        self.assets.get(name).is_some_and(|digest| digest == sha256)
    }
}

fn is_plain_segment(value: &str) -> bool {
    !value.is_empty()
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

pub(super) fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, ReleaseTufError> {
    let raw = read_bounded_regular(path, airgap_limits()?.max_meta_json_bytes)
        .map_err(|e| ReleaseTufError::io(path, &e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| ReleaseTufError::input(path, &e.to_string()))
}

pub(super) fn read_root(path: &Path) -> Result<SignedMetadata<RootMetadata>, ReleaseTufError> {
    read_json(path)
}

pub(super) fn read_attestation(path: &Path) -> Result<RebuilderAttestation, ReleaseTufError> {
    let attestation: RebuilderAttestation = read_json(path)?;
    if !attestation.rebuilder_verified {
        return Err(ReleaseTufError::input(
            path,
            "the rebuilder attestation does not say its rebuild verified",
        ));
    }
    Ok(attestation)
}

pub(super) fn read_manifest(path: &Path) -> Result<ReleaseManifest, ReleaseTufError> {
    read_json(path)
}
