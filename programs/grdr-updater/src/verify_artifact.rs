// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The verified artefact and the pack authority check.

use super::*;

/// Cryptographically verified update artifact witness produced strictly by [`DualRootVerifier::verify_bundle`].
///
/// Private fields guarantee downstream slot activation cannot substitute unverified bytes or metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUpdateArtifact {
    pub(super) root_kind: TufRootKind,
    pub(super) pack_kind: PackKind,
    pub(super) channel: String,
    pub(super) target_path: String,
    pub(super) version: String,
    pub(super) generation: u64,
    pub(super) sha256: String,
    pub(super) verified_bytes: Vec<u8>,
    pub(super) cdn_status: CdnFreshnessStatus,
}

impl VerifiedUpdateArtifact {
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn pack_kind(&self) -> PackKind {
        self.pack_kind
    }

    #[must_use]
    pub const fn root_kind(&self) -> TufRootKind {
        self.root_kind
    }

    #[must_use]
    pub fn channel(&self) -> &str {
        &self.channel
    }

    #[must_use]
    pub fn target_path(&self) -> &str {
        &self.target_path
    }

    #[must_use]
    pub fn verified_bytes(&self) -> &[u8] {
        &self.verified_bytes
    }

    #[must_use]
    pub const fn cdn_status(&self) -> CdnFreshnessStatus {
        self.cdn_status
    }
}

/// Enforce `D-37` / `ARCH-004` separation between `Project` binaries and `Deployment` packs.
pub fn enforce_pack_authority(
    root_kind: TufRootKind,
    pack_kind: PackKind,
) -> Result<(), UpdaterError> {
    if pack_kind == PackKind::Binary && root_kind != TufRootKind::Project {
        return Err(UpdaterError::TufVerification {
            detail: "Deployment root cannot authorize binary executables".to_string(),
        });
    }
    Ok(())
}
