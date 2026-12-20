// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr release tuf` reads: the release manifest, the rebuilder's attestation and the root.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_ports::dist::is_valid_sha256_lower_hex;
use grdr_ports::dist_target::is_plain_segment;
use grdr_update::{RootMetadata, SignedMetadata, TufRootKind, verify_root_self};
use jiff::Timestamp;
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

/// Checks that `path` has the six-segment `binaries/<os>/<arch>/<component>/<version>/<file>`
/// layout with safe segments and a version matching `descriptor_version`, returning `<file>`.
pub(super) fn check_target_path<'a>(
    path: &'a str,
    descriptor_version: &str,
) -> Result<&'a str, ReleaseTufError> {
    let name = target_leaf_name(path)?;
    let version = path.split('/').nth(4).ok_or_else(|| {
        ReleaseTufError::Refused(format!(
            "`{path}` does not follow `binaries/<os>/<arch>/<component>/<version>/<file>`"
        ))
    })?;
    if version != descriptor_version {
        return Err(ReleaseTufError::Refused(format!(
            "`{path}` carries version `{version}`, expected `{descriptor_version}`"
        )));
    }
    Ok(name)
}

/// Returns the validated leaf asset name of a `binaries` target path.
pub(super) fn target_leaf_name(path: &str) -> Result<&str, ReleaseTufError> {
    let mut parts = path.split('/');
    let (Some(root), Some(os), Some(arch), Some(component), Some(version), Some(name), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(ReleaseTufError::Refused(format!(
            "`{path}` does not follow `binaries/<os>/<arch>/<component>/<version>/<file>`"
        )));
    };
    if root != "binaries"
        || ![os, arch, component, version, name]
            .into_iter()
            .all(is_plain_segment)
    {
        return Err(ReleaseTufError::Refused(format!(
            "`{path}` contains an invalid target path segment"
        )));
    }
    Ok(name)
}

pub(super) fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, ReleaseTufError> {
    let raw = read_bounded_regular(path, airgap_limits()?.max_meta_json_bytes)
        .map_err(|e| ReleaseTufError::io(path, &e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| ReleaseTufError::input(path, &e.to_string()))
}

pub(super) fn read_root(path: &Path) -> Result<SignedMetadata<RootMetadata>, ReleaseTufError> {
    read_json(path)
}

pub(super) fn read_project_root(
    path: &Path,
    now: Timestamp,
) -> Result<SignedMetadata<RootMetadata>, ReleaseTufError> {
    let root = read_root(path)?;
    if root.signed.root_kind != TufRootKind::Project {
        return Err(ReleaseTufError::Refused(format!(
            "`{}` is a {:?} root, expected a Project root",
            path.display(),
            root.signed.root_kind
        )));
    }
    verify_root_self(&root, now)?;
    Ok(root)
}

pub(super) fn read_attestation(path: &Path) -> Result<RebuilderAttestation, ReleaseTufError> {
    let attestation: RebuilderAttestation = read_json(path)?;
    if !attestation.rebuilder_verified {
        return Err(ReleaseTufError::input(
            path,
            "the rebuilder attestation does not say its rebuild verified",
        ));
    }
    if !is_plain_segment(&attestation.bundle_version) {
        return Err(ReleaseTufError::input(
            path,
            "bundle_version is not a plain segment",
        ));
    }
    for (name, digest) in &attestation.assets {
        if !is_plain_segment(name) || !is_valid_sha256_lower_hex(digest) {
            return Err(ReleaseTufError::input(
                path,
                &format!("asset entry `{name}` has an invalid name or SHA-256 digest"),
            ));
        }
    }
    Ok(attestation)
}

pub(super) fn read_manifest(path: &Path) -> Result<ReleaseManifest, ReleaseTufError> {
    let manifest: ReleaseManifest = read_json(path)?;
    if !is_plain_segment(&manifest.bundle_version) {
        return Err(ReleaseTufError::input(
            path,
            "bundle_version is not a plain segment",
        ));
    }
    for artefact in &manifest.artefacts {
        if !is_plain_segment(&artefact.name) || !is_valid_sha256_lower_hex(&artefact.sha256) {
            return Err(ReleaseTufError::input(
                path,
                &format!(
                    "artefact `{}` has an invalid name or SHA-256 digest",
                    artefact.name
                ),
            ));
        }
        if artefact.binaries_target {
            if artefact.size_bytes == 0 {
                return Err(ReleaseTufError::input(
                    path,
                    &format!("binaries target `{}` has size_bytes 0", artefact.name),
                ));
            }
            let _ = artefact.target_path(&manifest.bundle_version)?;
        }
    }
    Ok(manifest)
}
