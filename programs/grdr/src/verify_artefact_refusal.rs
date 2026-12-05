// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Why `grdr verify-artefact` refused a Sigstore bundle. Each reason carries its own code, so an
//! operator or a script can tell an altered artefact from a wrong signer, a certificate outside its
//! validity, or a bundle without transparency-log proof.

use std::fmt;

use sigstore_verify::bundle::Error as BundleError;
use sigstore_verify::{CertificateError, Error};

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
        }
    }

    pub fn of(error: &Error) -> Self {
        match error {
            Error::ArtifactMismatch(_)
            | Error::SignatureInvalid(_)
            | Error::UnsupportedArtifact(_)
            | Error::ArtifactRead(_) => Self::ArtefactMismatch,
            Error::IdentityMismatch { .. } | Error::IssuerMismatch { .. } => Self::SignerIdentity,
            Error::Certificate(
                CertificateError::Expired { .. }
                | CertificateError::NotYetValid { .. }
                | CertificateError::NoValidAuthority { .. },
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

    pub fn refuse(self, detail: impl fmt::Display) -> crate::airgap::AirgapCliError {
        crate::airgap::AirgapCliError::Sigstore {
            refusal: self,
            detail: detail.to_string(),
        }
    }
}

impl fmt::Display for SigstoreRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.summary())
    }
}
