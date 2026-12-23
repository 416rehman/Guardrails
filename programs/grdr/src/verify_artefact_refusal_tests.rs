// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Every public `sigstore-verify` failure maps to the refusal the README documents.

use std::collections::BTreeSet;

use sigstore_verify::crypto::SigningScheme;
use sigstore_verify::types::{LogKeyId, MediaType, Sha256Hash};
use sigstore_verify::{ArtifactBinding, IdentityMatcher, SignedContent, TimestampError};

use super::*;

const README: &str = include_str!("../../../deploy/airgap/README.md");

const ALL: [SigstoreRefusal; 9] = [
    SigstoreRefusal::ArtefactMismatch,
    SigstoreRefusal::SignerIdentity,
    SigstoreRefusal::CertificateChain,
    SigstoreRefusal::CertificateValidity,
    SigstoreRefusal::TransparencyLog,
    SigstoreRefusal::Timestamp,
    SigstoreRefusal::Bundle,
    SigstoreRefusal::TrustedRoot,
    SigstoreRefusal::Statement,
];

fn s(text: &str) -> String {
    text.to_owned()
}

fn table() -> Vec<(Error, SigstoreRefusal)> {
    use SigstoreRefusal as R;
    let t = Default::default();
    let media = MediaType::Bundle0_3;
    vec![
        (
            Error::ArtifactMismatch {
                binding: ArtifactBinding::MessageDigest,
            },
            R::ArtefactMismatch,
        ),
        (
            Error::SignatureInvalid {
                content: SignedContent::Artifact,
                source: sigstore_verify::crypto::Error::SignatureInvalid {
                    scheme: SigningScheme::EcdsaP256Sha256,
                },
            },
            R::ArtefactMismatch,
        ),
        (Error::UnsupportedArtifact(s("x")), R::Bundle),
        (
            Error::IdentityMismatch {
                expected: IdentityMatcher::Uri(s("https://a")),
                actual: None,
            },
            R::SignerIdentity,
        ),
        (
            Error::IssuerMismatch {
                expected: s("https://a"),
                actual: None,
            },
            R::SignerIdentity,
        ),
        (
            Error::Certificate(CertificateError::Malformed(s("x"))),
            R::CertificateChain,
        ),
        (
            Error::Certificate(CertificateError::ChainInvalid(s("x"))),
            R::CertificateChain,
        ),
        (
            Error::Certificate(CertificateError::Sct(s("x"))),
            R::CertificateChain,
        ),
        (
            Error::Certificate(CertificateError::NoValidAuthority { time: t }),
            R::CertificateValidity,
        ),
        (
            Error::Certificate(CertificateError::NotYetValid {
                time: t,
                not_before: t,
            }),
            R::CertificateValidity,
        ),
        (
            Error::Certificate(CertificateError::Expired {
                time: t,
                not_after: t,
            }),
            R::CertificateValidity,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::IntegratedTimeInFuture {
                time: t,
                now: t,
            }),
            R::CertificateValidity,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::IntegratedTimeOutsideCertificate {
                time: t,
                not_before: t,
                not_after: t,
            }),
            R::CertificateValidity,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::UnknownLog {
                log_id: LogKeyId::new(vec![0; 32]),
            }),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::MissingInclusionPromise),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::MissingCheckpoint),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::CheckpointRootMismatch {
                checkpoint_root: Sha256Hash::from_hex(&"00".repeat(32)).unwrap(),
                proof_root: Sha256Hash::from_hex(&"00".repeat(32)).unwrap(),
            }),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::LogKeyNotValidAt {
                log_id: LogKeyId::new(vec![0; 32]),
                time: t,
            }),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::InclusionProof(s("x"))),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::Checkpoint(s("x"))),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::InclusionPromise(s("x"))),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::EntryMismatch(s("x"))),
            R::TransparencyLog,
        ),
        (
            Error::TransparencyLog(TransparencyLogError::MalformedEntry(s("x"))),
            R::TransparencyLog,
        ),
        (
            Error::Timestamp(TimestampError::Invalid(s("x"))),
            R::Timestamp,
        ),
        (
            Error::Timestamp(TimestampError::OutsideAuthorityValidity { time: t }),
            R::Timestamp,
        ),
        (
            Error::Timestamp(TimestampError::NoVerifiedTimestamp(s("x"))),
            R::Timestamp,
        ),
        (Error::InvalidBundle(s("x")), R::Bundle),
        (Error::UnsupportedBundle(s("x")), R::Bundle),
        (Error::InvalidTrustRoot(s("x")), R::TrustedRoot),
        (
            Error::Types(sigstore_verify::types::Error::InvalidMediaType(s("x"))),
            R::Bundle,
        ),
        (
            Error::Crypto(sigstore_verify::crypto::Error::Signing(s("x"))),
            R::Bundle,
        ),
        (
            Error::TrustRoot(sigstore_verify::trust_root::Error::UnsupportedMediaType(s(
                "x",
            ))),
            R::TrustedRoot,
        ),
        (Error::TrustedCertificate(s("x").into()), R::TrustedRoot),
        (
            Error::Bundle(BundleError::UnsupportedMediaType(media)),
            R::Bundle,
        ),
        (
            Error::Bundle(BundleError::UnsupportedVerificationMaterial),
            R::Bundle,
        ),
        (
            Error::Bundle(BundleError::CertificateChainNotAllowed(media)),
            R::Bundle,
        ),
        (
            Error::Bundle(BundleError::MissingInclusionPromise(media)),
            R::TransparencyLog,
        ),
        (
            Error::Bundle(BundleError::MissingInclusionProof(media)),
            R::TransparencyLog,
        ),
        (
            Error::Bundle(BundleError::MissingCheckpoint),
            R::TransparencyLog,
        ),
        (
            Error::Bundle(BundleError::LogIndexOutOfRange {
                log_index: 2,
                tree_size: 1,
            }),
            R::TransparencyLog,
        ),
        (
            Error::Bundle(BundleError::CheckpointRootMismatch),
            R::TransparencyLog,
        ),
        (
            Error::Bundle(BundleError::MissingSigningTimeEvidence),
            R::Timestamp,
        ),
        (Error::Bundle(BundleError::MissingTimestamp), R::Timestamp),
    ]
}

#[test]
fn every_sigstore_failure_maps_to_its_documented_refusal() {
    for (error, expected) in table() {
        assert_eq!(SigstoreRefusal::of(&error), expected, "{error}");
        match refusal_for(&error) {
            AirgapCliError::Sigstore { refusal, .. } => assert_eq!(refusal, expected, "{error}"),
            other => panic!("{error} became {other}"),
        }
    }
}

#[test]
fn an_artefact_read_failure_is_an_io_error() {
    let error = Error::ArtifactRead(std::io::Error::other("disk gone"));
    let err = refusal_for(&error);
    assert!(matches!(err, AirgapCliError::Io { .. }), "{err}");
    assert!(err.to_string().starts_with("GRDR-AIRGAP-0001:"), "{err}");
}

#[test]
fn codes_and_reasons_are_distinct() {
    let codes: BTreeSet<_> = ALL.iter().map(|r| r.code()).collect();
    let reasons: BTreeSet<_> = ALL.iter().map(|r| r.reason()).collect();
    assert_eq!(codes.len(), ALL.len());
    assert_eq!(reasons.len(), ALL.len());
    for refusal in ALL {
        assert!(refusal.to_string().starts_with(refusal.code()));
        assert!(
            README.contains(&format!("| `{}` |", refusal.code())),
            "{refusal:?}"
        );
    }
}

#[test]
fn detail_escapes_terminal_control_characters() {
    let err = SigstoreRefusal::SignerIdentity.refuse("evil\u{1b}[2J\nline\u{202e}txt");
    let text = err.to_string();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(!text.contains('\u{202e}'), "{text:?}");
    assert!(text.contains("\\u{1b}[2J\\nline\\u{202e}txt"), "{text}");
}
