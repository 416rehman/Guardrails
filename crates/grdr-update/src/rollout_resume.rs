// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed operator resume statements and single-use halt binding verification.

use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::tuf_types::{
    RootMetadata, SignedMetadata, TufRole, TufRootKind, canonical_json, canonical_sha256,
    verify_role_signatures,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorResumeStatement {
    pub deployment_id: String,
    pub release_id: String,
    pub ring_index: u32,
    pub halted_at: Timestamp,
    pub halt_nonce: String,
    pub operator_id: String,
    pub note: String,
    pub issued_at: Timestamp,
    pub expires: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authorization", rename_all = "snake_case")]
pub enum ResumeAuthorization {
    OperatorApproval {
        approval: SignedMetadata<OperatorResumeStatement>,
    },
    SupersedingRelease {
        new_release_id: String,
    },
}

pub(crate) struct HaltBinding<'a> {
    pub deployment_id: &'a str,
    pub release_id: &'a str,
    pub ring_index: u32,
    pub halted_at: Timestamp,
    pub halt_nonce: &'a str,
}

pub(crate) fn verify_signed_resume_approval(
    halt: &HaltBinding<'_>,
    consumed_approvals: &BTreeSet<String>,
    approval: &SignedMetadata<OperatorResumeStatement>,
    authority_root: Option<&RootMetadata>,
    now: Timestamp,
) -> Result<String, UpdateError> {
    let Some(root) = authority_root else {
        return Err(UpdateError::UnauthorizedRoot(
            "signed operator approval requires verified deployment root".into(),
        ));
    };
    if root.root_kind != TufRootKind::Deployment {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "deployment halt resume requires TufRootKind::Deployment root, got {:?}",
            root.root_kind
        )));
    }
    if root.expires <= now {
        return Err(UpdateError::MetadataExpired {
            role: "operator_resume::root".into(),
            expired_at: root.expires.to_string(),
        });
    }
    verify_role_signatures(root, TufRole::Fleet, approval)?;
    let stmt = &approval.signed;
    if stmt.expires <= now {
        return Err(UpdateError::MetadataExpired {
            role: "operator_resume::approval".into(),
            expired_at: stmt.expires.to_string(),
        });
    }
    if stmt.issued_at < halt.halted_at {
        return Err(UpdateError::UnauthorizedRoot(
            "signed operator resume statement predates the active halt".into(),
        ));
    }
    if stmt.operator_id.trim().is_empty()
        || stmt.note.trim().is_empty()
        || stmt.deployment_id != halt.deployment_id
        || stmt.release_id != halt.release_id
        || stmt.ring_index != halt.ring_index
        || stmt.halted_at != halt.halted_at
        || stmt.halt_nonce != halt.halt_nonce
    {
        return Err(UpdateError::UnauthorizedRoot(
            "signed operator resume statement does not match halted deployment, release, ring, or halt nonce"
                .into(),
        ));
    }
    let digest = canonical_sha256(&canonical_json(stmt)?);
    if consumed_approvals.contains(&digest) {
        return Err(UpdateError::UnauthorizedRoot(
            "signed operator resume approval has already been consumed".into(),
        ));
    }
    Ok(digest)
}
