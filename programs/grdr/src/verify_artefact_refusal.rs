// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Why `grdr verify-artefact` refused a Sigstore bundle. Each reason carries its own code and a
//! stable reason name, so an operator or a script can tell an altered artefact from a wrong signer,
//! a certificate outside its validity, or a bundle without transparency-log proof.

use std::fmt;

use sigstore_verify::bundle::Error as BundleError;
use sigstore_verify::{CertificateError, Error, TransparencyLogError};

use crate::airgap::AirgapCliError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigstoreRefusal {
    ArtefactMismatch,
    SignerIdentity,
    CertificateChain,
    CertificateValidity,
    TransparencyLog,
    Timestamp,
    Bundle,
    TrustedRoot,
    Statement,
}

impl SigstoreRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ArtefactMismatch => "GRDR-AIRGAP-0008",
            Self::SignerIdentity => "GRDR-AIRGAP-0009",
            Self::CertificateChain => "GRDR-AIRGAP-0010",
            Self::CertificateValidity => "GRDR-AIRGAP-0011",
            Self::TransparencyLog => "GRDR-AIRGAP-0012",
            Self::Timestamp => "GRDR-AIRGAP-0013",
            Self::Bundle => "GRDR-AIRGAP-0014",
            Self::TrustedRoot => "GRDR-AIRGAP-0015",
            Self::Statement => "GRDR-AIRGAP-0016",
        }
    }

    /// Stable name of the reason for `--json` output.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ArtefactMismatch => "artefact-mismatch",
            Self::SignerIdentity => "signer-identity",
            Self::CertificateChain => "certificate-chain",
            Self::CertificateValidity => "certificate-validity",
            Self::TransparencyLog => "transparency-log",
            Self::Timestamp => "timestamp",
            Self::Bundle => "bundle",
            Self::TrustedRoot => "trusted-root",
            Self::Statement => "statement",
        }
    }

    const fn summary(self) -> &'static str {
        match self {
            Self::ArtefactMismatch => "the artefact is not the one its Sigstore bundle signs",
            Self::SignerIdentity => "the artefact was not signed by the pinned release workflow",
            Self::CertificateChain => {
                "the signing certificate does not chain to a trusted Sigstore certificate authority"
            }
            Self::CertificateValidity => {
                "the signing certificate was not valid when the artefact was signed"
            }
            Self::TransparencyLog => {
                "the bundle carries no valid proof that the signature is in the transparency log"
            }
            Self::Timestamp => "the bundle carries no trusted signing time",
            Self::Bundle => "the Sigstore bundle is malformed or of an unsupported kind",
            Self::TrustedRoot => "the Sigstore trusted root cannot be used",
            Self::Statement => {
                "the signed statement is neither a release signature nor SLSA v1 provenance of the pinned build"
            }
        }
    }

    pub fn of(error: &Error) -> Self {
        match error {
            Error::ArtifactMismatch { .. } | Error::SignatureInvalid { .. } => {
                Self::ArtefactMismatch
            }
            Error::IdentityMismatch { .. } | Error::IssuerMismatch { .. } => Self::SignerIdentity,
            Error::Certificate(
                CertificateError::Expired { .. }
                | CertificateError::NotYetValid { .. }
                | CertificateError::NoValidAuthority { .. },
            )
            | Error::TransparencyLog(
                TransparencyLogError::IntegratedTimeInFuture { .. }
                | TransparencyLogError::IntegratedTimeOutsideCertificate { .. },
            ) => Self::CertificateValidity,
            Error::Certificate(_) => Self::CertificateChain,
            Error::TransparencyLog(_)
            | Error::Bundle(
                BundleError::MissingInclusionPromise(_)
                | BundleError::MissingInclusionProof(_)
                | BundleError::MissingCheckpoint
                | BundleError::LogIndexOutOfRange { .. }
                | BundleError::CheckpointRootMismatch,
            ) => Self::TransparencyLog,
            Error::Timestamp(_)
            | Error::Bundle(
                BundleError::MissingSigningTimeEvidence | BundleError::MissingTimestamp,
            ) => Self::Timestamp,
            Error::InvalidTrustRoot(_) | Error::TrustRoot(_) | Error::TrustedCertificate(_) => {
                Self::TrustedRoot
            }
            _ => Self::Bundle,
        }
    }

    pub fn refuse(self, detail: impl fmt::Display) -> AirgapCliError {
        AirgapCliError::Sigstore {
            refusal: self,
            detail: terminal_safe(&detail.to_string()),
        }
    }
}

/// The refusal for a failed `sigstore-verify` call. A failure to read the artefact is an I/O
/// error, not a verdict on the bundle.
pub fn refusal_for(error: &Error) -> AirgapCliError {
    match error {
        Error::ArtifactRead(io) => AirgapCliError::Io {
            path: "artefact".into(),
            detail: terminal_safe(&io.to_string()),
        },
        other => SigstoreRefusal::of(other).refuse(other),
    }
}

/// Detail text quotes the bundle and certificate, which an attacker writes. Control and
/// bidirectional-override characters are escaped so it cannot rewrite the operator's terminal.
pub fn terminal_safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

impl fmt::Display for SigstoreRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.summary())
    }
}

#[cfg(test)]
#[path = "verify_artefact_refusal_tests.rs"]
mod tests;
