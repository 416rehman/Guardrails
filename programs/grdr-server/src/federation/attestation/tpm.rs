// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! TPM 2.0 quote verification (TCG TPM 2.0 Part 2 structures): an attestation key certificate
//! chain ending at a pinned root, and a quote the attestation key signed over the server's
//! challenge and the device key being enrolled.

use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::alg_id;
use serde::Deserialize;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer as _;

use grdr_wire::x509_ca::parse_x509_sig_parts;

use super::chain::verify_chain;
use super::{AttestationError, VerifiedHardware, VerifyInput, decode_b64};

const TPM_GENERATED: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_RSAPSS: u16 = 0x0016;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_MODEL_OID: &str = "2.23.133.2.2";
const CLOCK_INFO_BYTES: usize = 17;
const FIRMWARE_VERSION_BYTES: usize = 8;
const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TpmEvidence {
    ak_chain_b64: Vec<String>,
    quote_b64: String,
    signature_b64: String,
}

struct Reader<'a> {
    rest: &'a [u8],
}

enum QuoteSignature<'a> {
    Rsassa(&'a [u8]),
    Rsapss(&'a [u8]),
    Ecdsa { r: &'a [u8], s: &'a [u8] },
}

pub(super) fn verify(input: &VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError> {
    let evidence: TpmEvidence = serde_json::from_str(input.evidence).map_err(|_| {
        AttestationError::Malformed("the attestation is not TPM 2.0 quote evidence")
    })?;
    let chain = evidence
        .ak_chain_b64
        .iter()
        .map(|cert| decode_b64(cert, "a chain certificate is not base64"))
        .collect::<Result<Vec<_>, _>>()?;
    let quote = decode_b64(&evidence.quote_b64, "the quote is not base64")?;
    let signature = decode_b64(&evidence.signature_b64, "the signature is not base64")?;

    let Some(spec) = super::vendor("tpm2") else {
        return Err(AttestationError::Malformed(
            "unsupported attestation vendor",
        ));
    };
    let verified = verify_chain(&chain, input.roots, input.now_secs, input.max_chain, spec)?;
    check_quote_binding(&quote, &input.binding)?;
    let quote_signature = parse_signature(&signature)?;
    if !ak_signed(&verified.leaf_der, &quote, &quote_signature)? {
        return Err(AttestationError::Untrusted(
            "the quote is not signed by the attestation key",
        ));
    }
    Ok(VerifiedHardware {
        root_id: verified.root_id,
        model: tpm_model(&verified.leaf_der)?,
    })
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(len)?;
        self.rest = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

/// Reads a `TPMS_ATTEST` quote and requires its `extraData` to be the enrolment binding.
fn check_quote_binding(quote: &[u8], binding: &[u8; 32]) -> Result<(), AttestationError> {
    const SHAPE: AttestationError = AttestationError::Malformed("the quote is not a TPM 2.0 quote");
    let mut reader = Reader { rest: quote };
    if reader.u32() != Some(TPM_GENERATED) || reader.u16() != Some(TPM_ST_ATTEST_QUOTE) {
        return Err(SHAPE);
    }
    reader.sized().ok_or(SHAPE)?;
    let extra_data = reader.sized().ok_or(SHAPE)?;
    reader
        .take(CLOCK_INFO_BYTES.saturating_add(FIRMWARE_VERSION_BYTES))
        .ok_or(SHAPE)?;
    let selections = reader.u32().ok_or(SHAPE)?;
    for _ in 0..selections {
        reader.u16().ok_or(SHAPE)?;
        let select_len = reader
            .take(1)
            .and_then(<[u8]>::first)
            .copied()
            .ok_or(SHAPE)?;
        reader.take(usize::from(select_len)).ok_or(SHAPE)?;
    }
    reader.sized().ok_or(SHAPE)?;
    if !reader.rest.is_empty() {
        return Err(SHAPE);
    }
    if !grdr_crypto::constant_time_eq(extra_data, binding) {
        return Err(AttestationError::Untrusted(
            "the quote does not cover this enrolment's challenge and device key",
        ));
    }
    Ok(())
}

fn parse_signature(raw: &[u8]) -> Result<QuoteSignature<'_>, AttestationError> {
    const SHAPE: AttestationError =
        AttestationError::Malformed("the signature is not a TPM 2.0 signature");
    let mut reader = Reader { rest: raw };
    let algorithm = reader.u16().ok_or(SHAPE)?;
    if reader.u16() != Some(TPM_ALG_SHA256) {
        return Err(AttestationError::Malformed(
            "the quote signature does not use SHA-256",
        ));
    }
    let parsed = match algorithm {
        TPM_ALG_RSASSA => QuoteSignature::Rsassa(reader.sized().ok_or(SHAPE)?),
        TPM_ALG_RSAPSS => QuoteSignature::Rsapss(reader.sized().ok_or(SHAPE)?),
        TPM_ALG_ECDSA => QuoteSignature::Ecdsa {
            r: reader.sized().ok_or(SHAPE)?,
            s: reader.sized().ok_or(SHAPE)?,
        },
        _ => return Err(SHAPE),
    };
    if !reader.rest.is_empty() {
        return Err(SHAPE);
    }
    Ok(parsed)
}

fn ak_signed(
    leaf_der: &[u8],
    quote: &[u8],
    signature: &QuoteSignature<'_>,
) -> Result<bool, AttestationError> {
    let parts = parse_x509_sig_parts(leaf_der)
        .map_err(|_| AttestationError::Malformed("the attestation key certificate is invalid"))?;
    let (algorithm, bytes) = match signature {
        QuoteSignature::Rsassa(bytes) => (alg_id::RSA_PKCS1_SHA256, bytes.to_vec()),
        QuoteSignature::Rsapss(bytes) => (alg_id::RSA_PSS_SHA256, bytes.to_vec()),
        QuoteSignature::Ecdsa { r, s } => (
            alg_id::ECDSA_SHA256,
            ecdsa_der(r, s).ok_or(AttestationError::Malformed(
                "the ECDSA signature is malformed",
            ))?,
        ),
    };
    let provider = default_provider();
    Ok(provider
        .signature_verification_algorithms
        .all
        .iter()
        .filter(|alg| {
            alg.public_key_alg_id().as_ref() == parts.spki_alg_val
                && alg.signature_alg_id().as_ref() == algorithm.as_ref()
        })
        .any(|alg| {
            alg.verify_signature(parts.spki_key_bytes, quote, &bytes)
                .is_ok()
        }))
}

/// An ECDSA signature as the DER `SEQUENCE { INTEGER r, INTEGER s }` the verifier takes.
fn ecdsa_der(r: &[u8], s: &[u8]) -> Option<Vec<u8>> {
    let (r, s) = (der_integer(r)?, der_integer(s)?);
    let body_len = r.len().checked_add(s.len())?;
    let mut out = vec![
        DER_SEQUENCE,
        u8::try_from(body_len).ok().filter(|len| *len < 0x80)?,
    ];
    out.extend(r);
    out.extend(s);
    Some(out)
}

fn der_integer(value: &[u8]) -> Option<Vec<u8>> {
    let first_set = value.iter().position(|byte| *byte != 0)?;
    let trimmed = value.get(first_set..)?;
    let pad = trimmed.first().is_some_and(|byte| byte & 0x80 != 0);
    let len = trimmed.len().checked_add(usize::from(pad))?;
    let mut out = vec![
        DER_INTEGER,
        u8::try_from(len).ok().filter(|len| *len < 0x80)?,
    ];
    if pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    Some(out)
}

/// The TPM model the certificate names in its subject alternative name (TCG EK credential
/// profile), when it does. Duplicate SAN or model attributes and control characters are refused.
fn tpm_model(leaf_der: &[u8]) -> Result<Option<String>, AttestationError> {
    let (remaining, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|_| AttestationError::Malformed("the attestation key certificate is invalid"))?;
    if !remaining.is_empty() {
        return Err(AttestationError::Malformed(
            "the attestation key certificate has trailing bytes",
        ));
    }
    let san_extensions: Vec<_> = cert
        .extensions()
        .iter()
        .filter(|ext| ext.oid.to_id_string() == "2.5.29.17")
        .collect();
    if san_extensions.len() > 1 {
        return Err(AttestationError::Malformed(
            "the attestation key certificate has duplicate SAN extensions",
        ));
    }
    let Some(san) = cert
        .subject_alternative_name()
        .map_err(|_| AttestationError::Malformed("the attestation key SAN is invalid"))?
    else {
        return Ok(None);
    };
    let mut models = Vec::new();
    for name in &san.value.general_names {
        if let GeneralName::DirectoryName(directory) = name {
            for attribute in directory.iter_attributes() {
                if attribute.attr_type().to_id_string() == TPM_MODEL_OID {
                    let value = attribute
                        .as_str()
                        .map_err(|_| AttestationError::Malformed("the TPM model is not text"))?;
                    if value.trim().is_empty() || value.chars().any(char::is_control) {
                        return Err(AttestationError::Malformed(
                            "the TPM model contains invalid characters",
                        ));
                    }
                    models.push(value.to_owned());
                }
            }
        }
    }
    if models.len() > 1 {
        return Err(AttestationError::Malformed(
            "the attestation key certificate has duplicate TPM model attributes",
        ));
    }
    Ok(models.into_iter().next())
}
