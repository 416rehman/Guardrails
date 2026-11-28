// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

// KeyUsage OID 2.5.29.15 encoded as DER TLV: 06 03 55 1D 0F.
const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x0F];
// BasicConstraints OID 2.5.29.19 encoded as DER TLV: 06 03 55 1D 13.
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x13];

#[derive(Debug)]
pub(super) struct ParsedCertSummary<'a> {
    pub tbs_full: &'a [u8],
    pub issuer_full: &'a [u8],
    pub subject_full: &'a [u8],
    pub sig_bytes: &'a [u8],
    pub not_before_s: i64,
    pub not_after_s: i64,
    pub is_ca: bool,
    pub path_len_constraint: Option<usize>,
    pub key_cert_sign_allowed: bool,
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

pub(super) fn parse_x509_der_strict(der: &[u8]) -> Result<ParsedCertSummary<'_>, &'static str> {
    let (cert_tag, cert_val, _, cert_trail) = read_der_tlv(der)?;
    if cert_tag != 0x30 || !cert_trail.is_empty() {
        return Err("Outer certificate is not a single complete SEQUENCE.");
    }
    let (tbs_tag, mut tbs_cursor, tbs_full, after_tbs) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err("TBSCertificate is not a SEQUENCE.");
    }
    let (sig_alg_tag, _, sig_alg_full, after_sig_alg) = read_der_tlv(after_tbs)?;
    if sig_alg_tag != 0x30 {
        return Err("Certificate signatureAlgorithm is not a SEQUENCE.");
    }
    let (sig_tag, sig_val, _, sig_trail) = read_der_tlv(after_sig_alg)?;
    if sig_tag != 0x03 || sig_val.first().copied() != Some(0x00) || !sig_trail.is_empty() {
        return Err("Certificate signatureValue is not a valid BIT STRING.");
    }
    let sig_bytes = sig_val.get(1..).unwrap_or(&[]);

    let mut is_v3 = false;
    let (first_tag, first_val, _, after_first) = read_der_tlv(tbs_cursor)?;
    if first_tag == 0xA0 {
        let (ver_tag, ver_val, _, ver_trail) = read_der_tlv(first_val)?;
        if ver_tag != 0x02 || !ver_trail.is_empty() {
            return Err("Invalid TBSCertificate version field.");
        }
        is_v3 = ver_val == [0x02];
        tbs_cursor = after_first;
    }
    let (serial_tag, _, _, after_serial) = read_der_tlv(tbs_cursor)?;
    if serial_tag != 0x02 {
        return Err("Invalid TBSCertificate serialNumber tag.");
    }
    let (tbs_sig_tag, _, tbs_sig_full, after_tbs_sig) = read_der_tlv(after_serial)?;
    if tbs_sig_tag != 0x30 {
        return Err("Invalid TBSCertificate signature tag.");
    }
    if sig_alg_full != tbs_sig_full {
        return Err("Certificate signatureAlgorithm mismatches TBSCertificate signature.");
    }
    let (issuer_tag, _, issuer_full, after_issuer) = read_der_tlv(after_tbs_sig)?;
    if issuer_tag != 0x30 {
        return Err("Invalid TBSCertificate issuer tag.");
    }
    let (val_tag, validity_bytes, _, after_validity) = read_der_tlv(after_issuer)?;
    if val_tag != 0x30 {
        return Err("Invalid TBSCertificate validity tag.");
    }
    let (subj_tag, _, subject_full, after_subj) = read_der_tlv(after_validity)?;
    if subj_tag != 0x30 {
        return Err("Invalid TBSCertificate subject tag.");
    }
    let (spki_tag, _, _, after_spki) = read_der_tlv(after_subj)?;
    if spki_tag != 0x30 {
        return Err("Invalid TBSCertificate SPKI tag.");
    }

    let (nb_tag, nb_bytes, _, after_nb) = read_der_tlv(validity_bytes)?;
    let (na_tag, na_bytes, _, val_trail) = read_der_tlv(after_nb)?;
    if !val_trail.is_empty() {
        return Err("Validity SEQUENCE contains trailing data.");
    }
    let not_before_s = parse_asn1_time_strict(nb_tag, nb_bytes)?;
    let not_after_s = parse_asn1_time_strict(na_tag, na_bytes)?;
    if not_before_s > not_after_s {
        return Err("Certificate notBefore exceeds notAfter.");
    }
    let (is_ca, path_len_constraint, key_cert_sign_allowed) =
        parse_ca_extensions(after_spki, is_v3)?;
    Ok(ParsedCertSummary {
        tbs_full,
        issuer_full,
        subject_full,
        sig_bytes,
        not_before_s,
        not_after_s,
        is_ca,
        path_len_constraint,
        key_cert_sign_allowed,
    })
}

fn parse_ca_extensions(
    mut rest: &[u8],
    is_v3: bool,
) -> Result<(bool, Option<usize>, bool), &'static str> {
    let mut is_ca = false;
    let mut path_len_constraint = None;
    let mut key_cert_sign_allowed = true;
    let mut saw_extensions = false;
    let mut saw_basic_constraints = false;
    let mut saw_key_usage = false;
    while !rest.is_empty() {
        let (tag, val, _, next) = read_der_tlv(rest)?;
        if tag == 0xA3 {
            if !is_v3 {
                return Err("Certificate extensions require X.509 v3 TBSCertificate.");
            }
            if saw_extensions {
                return Err("Certificate contains duplicate [3] extensions wrapper.");
            }
            saw_extensions = true;
            let (exts_tag, mut exts_cursor, _, exts_trail) = read_der_tlv(val)?;
            if exts_tag != 0x30 || !exts_trail.is_empty() {
                return Err("Certificate extensions wrapper is not a valid SEQUENCE.");
            }
            while !exts_cursor.is_empty() {
                let (ext_tag, ext_val, _, ext_next) = read_der_tlv(exts_cursor)?;
                if ext_tag != 0x30 {
                    return Err("Certificate extension entry is not a SEQUENCE.");
                }
                let (_, _, oid_full, after_oid) = read_der_tlv(ext_val)?;
                if oid_full == OID_BASIC_CONSTRAINTS {
                    if saw_basic_constraints {
                        return Err("Certificate contains duplicate BasicConstraints extension.");
                    }
                    saw_basic_constraints = true;
                    let oct_val = extract_extension_octets(after_oid)?;
                    let (ca, plen) = parse_basic_constraints(oct_val)?;
                    is_ca = ca;
                    path_len_constraint = plen;
                } else if oid_full == OID_KEY_USAGE {
                    if saw_key_usage {
                        return Err("Certificate contains duplicate KeyUsage extension.");
                    }
                    saw_key_usage = true;
                    let oct_val = extract_extension_octets(after_oid)?;
                    key_cert_sign_allowed = parse_key_usage_cert_sign(oct_val)?;
                }
                exts_cursor = ext_next;
            }
        }
        rest = next;
    }
    Ok((is_ca, path_len_constraint, key_cert_sign_allowed))
}

fn extract_extension_octets(after_oid: &[u8]) -> Result<&[u8], &'static str> {
    let (next_tag, next_val, _, after_crit) = read_der_tlv(after_oid)?;
    let (oct_val, trail) = if next_tag == 0x01 {
        if next_val != [0xFF] && next_val != [0x00] {
            return Err("Certificate extension critical flag is not a valid DER BOOLEAN.");
        }
        let (oct_tag, v, _, t) = read_der_tlv(after_crit)?;
        if oct_tag != 0x04 {
            return Err("Certificate extension value missing OCTET STRING.");
        }
        (v, t)
    } else if next_tag == 0x04 {
        (next_val, after_crit)
    } else {
        return Err("Invalid certificate extension encoding.");
    };
    if !trail.is_empty() {
        return Err("Certificate extension contains trailing bytes.");
    }
    Ok(oct_val)
}

fn parse_basic_constraints(oct_val: &[u8]) -> Result<(bool, Option<usize>), &'static str> {
    let (bc_tag, bc_val, _, bc_outer_trail) = read_der_tlv(oct_val)?;
    if bc_tag != 0x30 || !bc_outer_trail.is_empty() {
        return Err("Invalid BasicConstraints SEQUENCE.");
    }
    if bc_val.is_empty() {
        return Ok((false, None));
    }
    let (bool_tag, bool_val, _, after_bool) = read_der_tlv(bc_val)?;
    if bool_tag != 0x01 || (bool_val != [0xFF] && bool_val != [0x00]) {
        return Err("Invalid BasicConstraints cA boolean.");
    }
    let is_ca = bool_val == [0xFF];
    if after_bool.is_empty() {
        return Ok((is_ca, None));
    }
    let (pl_tag, pl_val, _, pl_trail) = read_der_tlv(after_bool)?;
    if pl_tag != 0x02 || !pl_trail.is_empty() || !is_ca {
        return Err("Invalid BasicConstraints pathLenConstraint field.");
    }
    let max_len = parse_der_nonneg_usize(pl_val)?;
    Ok((true, Some(max_len)))
}

fn parse_der_nonneg_usize(bytes: &[u8]) -> Result<usize, &'static str> {
    if bytes.is_empty() {
        return Err("Empty DER pathLenConstraint INTEGER.");
    }
    let first = *bytes
        .first()
        .ok_or("Empty DER pathLenConstraint INTEGER.")?;
    if (first & 0x80) != 0 {
        return Err("Negative BasicConstraints pathLenConstraint.");
    }
    if bytes.len() > 1 && first == 0 && bytes.get(1).is_some_and(|&b| b < 0x80) {
        return Err("Non-minimal DER pathLenConstraint INTEGER.");
    }
    let mut acc = 0usize;
    for &b in bytes {
        acc = acc
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or("BasicConstraints pathLenConstraint overflow.")?;
    }
    Ok(acc)
}

fn parse_key_usage_cert_sign(oct_val: &[u8]) -> Result<bool, &'static str> {
    let (ku_tag, ku_val, _, ku_trail) = read_der_tlv(oct_val)?;
    if ku_tag != 0x03 || !ku_trail.is_empty() || ku_val.is_empty() {
        return Err("Invalid KeyUsage BIT STRING.");
    }
    let unused = *ku_val.first().ok_or("Empty KeyUsage BIT STRING.")?;
    if unused > 7 || (ku_val.len() == 1 && unused != 0) {
        return Err("Invalid KeyUsage unused-bits count.");
    }
    let Some(&byte0) = ku_val.get(1) else {
        return Ok(false);
    };
    let bit_present = (byte0 & 0x04) != 0;
    let bit_significant = ku_val.len() > 2 || unused <= 2;
    Ok(bit_present && bit_significant)
}

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, &'static str> {
    let tag = *input.first().ok_or("Truncated DER tag.")?;
    let len_byte = *input.get(1).ok_or("Truncated DER length byte.")?;
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return Err("Indefinite or oversized DER length.");
        }
        let header_end = 2usize
            .checked_add(num_octets)
            .ok_or("DER length overflow.")?;
        let len_slice = input
            .get(2..header_end)
            .ok_or("Truncated DER length octets.")?;
        if len_slice.first().copied() == Some(0) {
            return Err("Non-minimal DER length encoding (leading zero).");
        }
        let mut acc = 0usize;
        for &b in len_slice {
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or("DER length overflow.")?;
        }
        if acc < 128 {
            return Err("Non-minimal long-form DER length (<128).");
        }
        (acc, header_end)
    };
    let end = header_len
        .checked_add(len)
        .ok_or("DER length out of bounds.")?;
    let val = input.get(header_len..end).ok_or("Truncated DER value.")?;
    let full = input.get(..end).ok_or("Truncated DER slice.")?;
    let rest = input.get(end..).unwrap_or(&[]);
    Ok((tag, val, full, rest))
}

fn parse_asn1_time_strict(tag: u8, bytes: &[u8]) -> Result<i64, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "Non-UTF8 ASN.1 time.")?;
    let trimmed = text
        .strip_suffix('Z')
        .ok_or("ASN.1 time missing trailing Z.")?;
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("ASN.1 time must contain ASCII digits only.");
    }
    let (year, rest) = match tag {
        0x17 if trimmed.len() == 12 => {
            let yy = trimmed
                .get(..2)
                .and_then(|s| s.parse::<i16>().ok())
                .ok_or("Invalid UTCTime year.")?;
            let full_year = if yy >= 50 {
                1900i16.saturating_add(yy)
            } else {
                2000i16.saturating_add(yy)
            };
            (full_year, trimmed.get(2..).unwrap_or(""))
        }
        0x18 if trimmed.len() == 14 => {
            let yyyy = trimmed
                .get(..4)
                .and_then(|s| s.parse::<i16>().ok())
                .ok_or("Invalid GeneralizedTime year.")?;
            if yyyy < 2050 {
                return Err("RFC 5280 requires UTCTime for years before 2050.");
            }
            (yyyy, trimmed.get(4..).unwrap_or(""))
        }
        _ => return Err("Unsupported ASN.1 time tag or length."),
    };
    let parse_two = |start: usize| -> Result<i8, &'static str> {
        let end = start.saturating_add(2);
        rest.get(start..end)
            .and_then(|s| s.parse::<i8>().ok())
            .ok_or("Invalid ASN.1 time component.")
    };
    let dt = jiff::civil::DateTime::new(
        year,
        parse_two(0)?,
        parse_two(2)?,
        parse_two(4)?,
        parse_two(6)?,
        parse_two(8)?,
        0,
    )
    .map_err(|_| "Invalid calendar date/time in ASN.1 time.")?;
    let ts = jiff::tz::TimeZone::UTC
        .to_timestamp(dt)
        .map_err(|_| "Timestamp conversion failed.")?;
    Ok(ts.as_second())
}
