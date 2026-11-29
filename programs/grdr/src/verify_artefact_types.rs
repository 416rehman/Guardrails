// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Report and attestation types of `grdr verify-artefact`.

use grdr_update::DsseEnvelope;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

pub const PLATFORM_SIG_PAYLOAD_TYPE: &str = "application/vnd.grdr.platform-signature+json";
pub const RELEASE_MANIFEST_PAYLOAD_TYPE: &str = "application/vnd.grdr.release-manifest+json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformSignatureStatus {
    Verified,
    AuthenticodeChainUntrusted,
    NotPlatformSigned,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformSignaturePayload {
    pub platform: String,
    pub artefact_sha256: String,
    pub signer_subject: String,
    pub issuer: String,
    pub verified_at: Timestamp,
    pub status: PlatformSignatureStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPlatformSignatureAttestation {
    pub dsse_envelope: DsseEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactVerificationReport {
    pub verified: bool,
    pub artefact_path: String,
    pub artefact_sha256: String,
    pub verified_at_signed_timestamp: Timestamp,
    pub oidc_issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    pub platform_signature_status: PlatformSignatureStatus,
    pub offline_mode: bool,
}
