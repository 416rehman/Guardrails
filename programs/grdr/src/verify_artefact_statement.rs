// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What a verified DSSE bundle attests. A bundle whose signature, certificate and log proof hold
//! still only proves a release when its in-toto statement is one `grdr verify-artefact` knows: a
//! cosign signature of the file, or SLSA v1 provenance naming the pinned builder, build type,
//! repository, workflow and ref. A plain message-signature bundle carries no statement.

use serde_json::Value;
use sigstore_verify::types::{Bundle, SignatureContent, Statement};

use crate::airgap::AirgapCliError;
use crate::airgap::verify_artefact_refusal::SigstoreRefusal;
use crate::airgap::verify_artefact_sigstore::{
    ReleaseIdentity, ref_matches, repository_matches, validated_workflow_path,
};

/// `cosign sign-blob` with a DSSE bundle: the predicate says nothing beyond the signature.
pub const COSIGN_SIGN_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// The predicate fields of SLSA v1 provenance the release identity pins.
struct ProvenanceClaims<'a> {
    builder_id: &'a str,
    build_type: &'a str,
    repository: &'a str,
    source_ref: &'a str,
    workflow_path: &'a str,
}

impl<'a> ProvenanceClaims<'a> {
    /// Every claim must be a non-empty string; a provenance that omits one proves nothing about it.
    fn read(predicate: &'a Value) -> Result<Self, AirgapCliError> {
        let text = |pointer: &str| {
            predicate
                .pointer(pointer)
                .and_then(Value::as_str)
                .filter(|claim| !claim.is_empty())
                .ok_or_else(|| refuse(format_args!("SLSA provenance names no `{pointer}` claim")))
        };
        let workflow = "/buildDefinition/externalParameters/workflow";
        Ok(Self {
            builder_id: text("/runDetails/builder/id")?,
            build_type: text("/buildDefinition/buildType")?,
            repository: text(&format!("{workflow}/repository"))?,
            source_ref: text(&format!("{workflow}/ref"))?,
            workflow_path: text(&format!("{workflow}/path"))?,
        })
    }
}

fn refuse(detail: impl std::fmt::Display) -> AirgapCliError {
    SigstoreRefusal::Statement.refuse(detail)
}

/// Checks the statement of a bundle whose signature has already been verified.
pub fn check_signed_statement(
    bundle: &Bundle,
    identity: &ReleaseIdentity,
) -> Result<(), AirgapCliError> {
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Ok(());
    };
    let statement: Statement = serde_json::from_slice(envelope.payload.as_bytes())
        .map_err(|e| refuse(format_args!("in-toto statement: {e}")))?;
    check_statement(&statement, identity)
}

pub fn check_statement(
    statement: &Statement,
    identity: &ReleaseIdentity,
) -> Result<(), AirgapCliError> {
    match statement.predicate_type.as_str() {
        COSIGN_SIGN_PREDICATE => Ok(()),
        SLSA_PROVENANCE_V1 => check_provenance(&statement.predicate, identity),
        other => Err(refuse(format_args!(
            "predicate type `{other}` is not {COSIGN_SIGN_PREDICATE} or {SLSA_PROVENANCE_V1}"
        ))),
    }
}

fn check_provenance(predicate: &Value, identity: &ReleaseIdentity) -> Result<(), AirgapCliError> {
    let claims = ProvenanceClaims::read(predicate)?;
    if claims.builder_id != identity.builder_id {
        return Err(refuse(format_args!(
            "SLSA builder `{}` is not the pinned `{}`",
            claims.builder_id, identity.builder_id
        )));
    }
    if claims.build_type != identity.build_type {
        return Err(refuse(format_args!(
            "SLSA build type `{}` is not the pinned `{}`",
            claims.build_type, identity.build_type
        )));
    }
    let workflow_path = validated_workflow_path(&identity.workflow_path)?;
    let source_ok = repository_matches(claims.repository, &identity.repository, &identity.issuer)
        && ref_matches(claims.source_ref, &identity.source_ref)
        && claims.workflow_path.trim_start_matches('/') == workflow_path;
    if !source_ok {
        return Err(refuse(format_args!(
            "SLSA provenance names `{}` workflow `{}` at `{}`, not the pinned release workflow",
            claims.repository, claims.workflow_path, claims.source_ref
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "verify_artefact_statement_tests.rs"]
mod tests;
