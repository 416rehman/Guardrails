// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pure-Rust X.509 v3 ECDSA P-256 (prime256v1 / SHA-256) DER certificate builder
//! for the in-memory MITM CA (`docs/design/17` §5).

use grdr_crypto::fill_random;
use grdr_strings::BRAND_NAME;
use rustls::SignatureScheme;
use rustls::sign::SigningKey;
use rustls_pki_types::CertificateDer;

use crate::ProxyError;

const OID_ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_ORG_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0A];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x0E];
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x0F];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x13];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x1E];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub(crate) struct LeafCertSpec<'a> {
    pub(crate) ca_cn: &'a str,
    pub(crate) ca_ski: &'a [u8; 20],
    pub(crate) ca_signing_key: &'a dyn SigningKey,
    pub(crate) dns_host: &'a str,
    pub(crate) leaf_spki_der: &'a [u8],
    pub(crate) not_before_s: i64,
    pub(crate) not_after_s: i64,
}

struct TbsCertParams<'a> {
    issuer_dn: &'a [u8],
    subject_dn: &'a [u8],
    spki_der: &'a [u8],
    not_before_s: i64,
    not_after_s: i64,
    exts_seq_body: &'a [u8],
    signing_key: &'a dyn SigningKey,
}

pub(crate) fn build_ca_cert_der(
    ca_cn: &str,
    ca_ski: &[u8; 20],
    ca_signing_key: &dyn SigningKey,
    ca_spki_der: &[u8],
    permitted_dns_subtrees: &[String],
    not_before_s: i64,
    not_after_s: i64,
) -> Result<CertificateDer<'static>, ProxyError> {
    let mut subtrees_inner = Vec::new();
    for dns in permitted_dns_subtrees {
        let base_dns = der_tlv(0x82, dns.as_bytes());
        subtrees_inner.extend_from_slice(&der_seq(&base_dns));
    }
    let name_constraints_val = der_seq(&der_explicit(0, &subtrees_inner));

    let basic_constraints_val = der_seq(&[der_boolean(true), der_integer_small(0)].concat());
    let key_usage_val = [0x03, 0x02, 0x01, 0x06];
    let ski_val = der_tlv(0x04, ca_ski);

    let mut exts = Vec::new();
    exts.extend_from_slice(&der_ext(
        OID_BASIC_CONSTRAINTS,
        true,
        &basic_constraints_val,
    ));
    exts.extend_from_slice(&der_ext(OID_KEY_USAGE, true, &key_usage_val));
    exts.extend_from_slice(&der_ext(OID_SUBJECT_KEY_ID, false, &ski_val));
    exts.extend_from_slice(&der_ext(OID_NAME_CONSTRAINTS, true, &name_constraints_val));

    let dn = build_dn(BRAND_NAME, ca_cn);
    sign_tbs_certificate(TbsCertParams {
        issuer_dn: &dn,
        subject_dn: &dn,
        spki_der: ca_spki_der,
        not_before_s,
        not_after_s,
        exts_seq_body: &exts,
        signing_key: ca_signing_key,
    })
}

pub(crate) fn build_leaf_cert_der(
    spec: LeafCertSpec<'_>,
) -> Result<CertificateDer<'static>, ProxyError> {
    let basic_constraints_val = der_seq(&[]);
    let key_usage_val = [0x03, 0x02, 0x07, 0x80];
    let eku_val = der_seq(OID_SERVER_AUTH);
    let san_val = der_seq(&der_tlv(0x82, spec.dns_host.as_bytes()));
    let aki_val = der_seq(&der_tlv(0x80, spec.ca_ski));

    let mut exts = Vec::new();
    exts.extend_from_slice(&der_ext(
        OID_BASIC_CONSTRAINTS,
        true,
        &basic_constraints_val,
    ));
    exts.extend_from_slice(&der_ext(OID_KEY_USAGE, true, &key_usage_val));
    exts.extend_from_slice(&der_ext(OID_EXT_KEY_USAGE, false, &eku_val));
    exts.extend_from_slice(&der_ext(OID_SUBJECT_ALT_NAME, false, &san_val));
    exts.extend_from_slice(&der_ext(OID_AUTHORITY_KEY_ID, false, &aki_val));

    let issuer_dn = build_dn(BRAND_NAME, spec.ca_cn);
    let leaf_org = format!("{BRAND_NAME} Intercept Leaf");
    let subject_dn = build_dn(&leaf_org, spec.dns_host);
    sign_tbs_certificate(TbsCertParams {
        issuer_dn: &issuer_dn,
        subject_dn: &subject_dn,
        spki_der: spec.leaf_spki_der,
        not_before_s: spec.not_before_s,
        not_after_s: spec.not_after_s,
        exts_seq_body: &exts,
        signing_key: spec.ca_signing_key,
    })
}

fn sign_tbs_certificate(params: TbsCertParams<'_>) -> Result<CertificateDer<'static>, ProxyError> {
    let TbsCertParams {
        issuer_dn,
        subject_dn,
        spki_der,
        not_before_s,
        not_after_s,
        exts_seq_body,
        signing_key,
    } = params;
    let mut serial = [0u8; 16];
    fill_random(&mut serial)
        .map_err(|e| ProxyError::Transport(format!("serial entropy failed: {e}")))?;
    if let Some(first) = serial.first_mut() {
        *first = (*first & 0x7F) | 0x01;
    }

    let version_v3 = der_explicit(0, &[0x02, 0x01, 0x02]);
    let alg_id = der_seq(OID_ECDSA_WITH_SHA256);
    let validity = der_seq(&[der_time(not_before_s)?, der_time(not_after_s)?].concat());
    let exts_ext = der_explicit(3, &der_seq(exts_seq_body));

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version_v3);
    tbs_body.extend_from_slice(&der_tlv(0x02, &serial));
    tbs_body.extend_from_slice(&alg_id);
    tbs_body.extend_from_slice(issuer_dn);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(subject_dn);
    tbs_body.extend_from_slice(spki_der);
    tbs_body.extend_from_slice(&exts_ext);

    let tbs_der = der_seq(&tbs_body);
    let signer = signing_key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| ProxyError::Transport("CA key lacks ECDSA P-256 signing scheme".into()))?;
    let sig_bytes = signer.sign(&tbs_der).map_err(|e| {
        ProxyError::Transport(format!("ECDSA P-256 certificate signing failed: {e}"))
    })?;
    let mut sig_bits = Vec::with_capacity(sig_bytes.len().saturating_add(1));
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&sig_bytes);

    let mut cert_body = Vec::with_capacity(tbs_der.len().saturating_add(96));
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    Ok(CertificateDer::from(der_seq(&cert_body)))
}

fn build_dn(org: &str, cn: &str) -> Vec<u8> {
    let org_attr = der_seq(&[OID_ORG_NAME, &der_tlv(0x0C, org.as_bytes())].concat());
    let cn_attr = der_seq(&[OID_COMMON_NAME, &der_tlv(0x0C, cn.as_bytes())].concat());
    let rdn_org = der_tlv(0x31, &org_attr);
    let rdn_cn = der_tlv(0x31, &cn_attr);
    der_seq(&[rdn_org, rdn_cn].concat())
}

fn der_ext(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(oid);
    if critical {
        body.extend_from_slice(&der_boolean(true));
    }
    body.extend_from_slice(&der_tlv(0x04, value_der));
    der_seq(&body)
}

fn der_time(unix_s: i64) -> Result<Vec<u8>, ProxyError> {
    let (yr, month, day, hour, minute, second) = unix_secs_to_utc_ymdhms(unix_s)?;
    if (1950..=2049).contains(&yr) {
        let short_yr = yr.rem_euclid(100);
        let formatted = format!("{short_yr:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x17, formatted.as_bytes()))
    } else {
        let formatted = format!("{yr:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, formatted.as_bytes()))
    }
}

fn unix_secs_to_utc_ymdhms(unix_s: i64) -> Result<(i64, u32, u32, u32, u32, u32), ProxyError> {
    if unix_s < 0 {
        return Err(ProxyError::Transport(
            "negative unix timestamp unsupported for X.509 time".into(),
        ));
    }
    let days = unix_s.checked_div(86_400).unwrap_or(0);
    let secs_of_day = unix_s.checked_rem(86_400).unwrap_or(0);
    let hour = u32::try_from(secs_of_day / 3_600).unwrap_or(0);
    let minute = u32::try_from((secs_of_day % 3_600) / 60).unwrap_or(0);
    let second = u32::try_from(secs_of_day % 60).unwrap_or(0);

    // Howard Hinnant civil-from-days algorithm in UTC.
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = y.saturating_add(i64::from(m <= 2));
    let month = u32::try_from(m).unwrap_or(1);
    let day = u32::try_from(d).unwrap_or(1);
    Ok((year, month, day, hour, minute, second))
}

fn der_boolean(v: bool) -> Vec<u8> {
    vec![0x01, 0x01, if v { 0xFF } else { 0x00 }]
}

fn der_integer_small(v: u8) -> Vec<u8> {
    vec![0x02, 0x01, v]
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_explicit(tag_num: u8, body: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | (tag_num & 0x1F), body)
}

pub(crate) fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let len = val.len();
    let mut out = Vec::with_capacity(len.saturating_add(5));
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFFFF {
        out.push(0x82);
        let [hi, lo] = u16::try_from(len).unwrap_or(0).to_be_bytes();
        out.push(hi);
        out.push(lo);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let bytes = u32::try_from(len).unwrap_or(0xFF_FFFF).to_be_bytes();
        out.extend_from_slice(bytes.get(1..4).unwrap_or(&[0xFF, 0xFF, 0xFF]));
    } else {
        let bytes = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        out.push(0x84);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(val);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_3_byte_0x83_der_lengths_cleanly() {
        let big = vec![0xAA; 70_000];
        let encoded = der_tlv(0x04, &big);
        assert_eq!(
            encoded.get(0..5),
            Some([0x04, 0x83, 0x01, 0x11, 0x70].as_slice())
        );
        assert_eq!(encoded.len(), 70_005);
    }
}
