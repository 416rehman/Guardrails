// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use rustls::crypto::aws_lc_rs::default_provider;
use rustls_pki_types::alg_id;
use serde::Deserialize;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer as _;

use grdr_wire::x509_ca::{X509SigParts, parse_x509_sig_parts};

use super::chain::verify_chain;
use super::tpm_certify::{CertifiedKeyInput, verify_certified_key};
use super::{AttestationError, VerifiedHardware, VerifyInput, decode_b64};

pub(super) const TPM_GENERATED: u32 = 0xff54_4347;
pub(super) const TPM_ALG_ECDSA: u16 = 0x0018;
pub(super) const TPM_ALG_SHA256: u16 = 0x000b;
pub(super) const CLOCK_INFO_BYTES: usize = 17;
pub(super) const FIRMWARE_VERSION_BYTES: usize = 8;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_RSAPSS: u16 = 0x0016;
const TPM_MODEL_OID: &str = "2.23.133.2.2";
const DER_SEQUENCE: u8 = 0x30;
const DER_INTEGER: u8 = 0x02;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TpmEvidence {
    ak_chain_b64: Vec<String>,
    quote_b64: String,
    signature_b64: String,
    certify_info_b64: String,
    certify_signature_b64: String,
    certified_public_b64: String,
    certified_pop_signature_b64: String,
}

pub(super) struct Reader<'a> {
    pub(super) rest: &'a [u8],
}

enum QuoteSignature<'a> {
    Rsassa(&'a [u8]),
    Rsapss(&'a [u8]),
    Ecdsa { r: &'a [u8], s: &'a [u8] },
}

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(len)?;
        self.rest = rest;
        Some(head)
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    pub(super) fn sized(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

pub(super) fn verify(input: &VerifyInput<'_>) -> Result<VerifiedHardware, AttestationError> {
    let evidence: TpmEvidence = serde_json::from_str(input.evidence).map_err(|_| {
        AttestationError::Malformed("the attestation is not TPM 2.0 quote and certify evidence")
    })?;
    let chain = evidence
        .ak_chain_b64
        .iter()
        .map(|cert| decode_b64(cert, "a chain certificate is not base64"))
        .collect::<Result<Vec<_>, _>>()?;
    let quote = decode_b64(&evidence.quote_b64, "the quote is not base64")?;
    let signature = decode_b64(&evidence.signature_b64, "the signature is not base64")?;
    let certify_info = decode_b64(&evidence.certify_info_b64, "the certify info is not base64")?;
    let certify_signature = decode_b64(
        &evidence.certify_signature_b64,
        "the certify signature is not base64",
    )?;
    let certified_public = decode_b64(
        &evidence.certified_public_b64,
        "the certified public area is not base64",
    )?;
    let certified_pop_sig = decode_b64(
        &evidence.certified_pop_signature_b64,
        "the certified TPM key PoP is not base64",
    )?;

    let Some(spec) = super::vendor("tpm2") else {
        return Err(AttestationError::Malformed(
            "unsupported attestation vendor",
        ));
    };
    let verified = verify_chain(&chain, input.roots, input.now_secs, input.max_chain, spec)?;
    let ak_parts = parse_x509_sig_parts(&verified.leaf_der)
        .map_err(|_| AttestationError::Malformed("the attestation key certificate is invalid"))?;
    let quote_signer = check_quote_binding(&quote, &input.binding)?;
    let quote_signature = parse_signature(&signature)?;
    if !ak_signed(&ak_parts, &quote, &quote_signature)? {
        return Err(AttestationError::Untrusted(
            "the quote is not signed by the attestation key",
        ));
    }
    let parsed_certify_sig = parse_signature(&certify_signature)?;
    if !ak_signed(&ak_parts, &certify_info, &parsed_certify_sig)? {
        return Err(AttestationError::Untrusted(
            "the certify attestation is not signed by the attestation key",
        ));
    }
    let residency = verify_certified_key(CertifiedKeyInput {
        certify_info: &certify_info,
        certified_public: &certified_public,
        certified_pop_sig_der: &certified_pop_sig,
        binding: &input.binding,
        quote_signer,
        ak_spki_alg: ak_parts.spki_alg_val,
        ak_spki_key: ak_parts.spki_key_bytes,
    })?;
    Ok(VerifiedHardware {
        root_id: verified.root_id,
        model: tpm_model(&verified.leaf_der)?,
        residency,
        apple_properties: None,
    })
}

fn check_quote_binding<'a>(
    quote: &'a [u8],
    binding: &[u8; 32],
) -> Result<&'a [u8], AttestationError> {
    const SHAPE: AttestationError = AttestationError::Malformed("the quote is not a TPM 2.0 quote");
    let mut reader = Reader { rest: quote };
    if reader.u32() != Some(TPM_GENERATED) || reader.u16() != Some(TPM_ST_ATTEST_QUOTE) {
        return Err(SHAPE);
    }
    let qualified_signer = reader.sized().ok_or(SHAPE)?;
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
    Ok(qualified_signer)
}

fn parse_signature(raw: &[u8]) -> Result<QuoteSignature<'_>, AttestationError> {
    const SHAPE: AttestationError =
        AttestationError::Malformed("the signature is not a TPM 2.0 signature");
    let mut reader = Reader { rest: raw };
    let algorithm = reader.u16().ok_or(SHAPE)?;
    if reader.u16() != Some(TPM_ALG_SHA256) {
        return Err(AttestationError::Malformed(
            "the attestation signature does not use SHA-256",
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
    parts: &X509SigParts<'_>,
    payload: &[u8],
    signature: &QuoteSignature<'_>,
) -> Result<bool, AttestationError> {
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
            alg.verify_signature(parts.spki_key_bytes, payload, &bytes)
                .is_ok()
        }))
}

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
