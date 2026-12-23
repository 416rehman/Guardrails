// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pure-Rust TPM 2.0 wire framing, command builders, and response parsing helpers.

use grdr_crypto::{EcdsaCurve, validate_ecdsa_public_key};

use crate::device_key_linux::Tpm2Session;
use crate::device_key_tpm_rc::classify_tpm2_precondition;
use crate::device_keystore::{DeviceKeyBackendKind, DeviceKeyError};

pub(crate) const TPM_HEADER_LEN: usize = 10;
pub(crate) const MAX_TPM_RESPONSE_BYTES: usize = 4096;
const SEALED_BLOB_MAGIC: &[u8] = b"grdr.tpm2.blob.v1\0";

pub(crate) const TPM2_ST_NO_SESSIONS: u16 = 0x8001;
pub(crate) const TPM2_ST_SESSIONS: u16 = 0x8002;
const TPM2_ST_HASHCHECK: u16 = 0x8024;
const TPM2_RC_SUCCESS: u32 = 0;

pub(crate) const TPM2_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub(crate) const TPM2_CC_CREATE: u32 = 0x0000_0153;
pub(crate) const TPM2_CC_LOAD: u32 = 0x0000_0157;
pub(crate) const TPM2_CC_SIGN: u32 = 0x0000_015D;
pub(crate) const TPM2_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub(crate) const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017A;

const TPM2_RH_OWNER: u32 = 0x4000_0001;
const TPM2_RH_NULL: u32 = 0x4000_0007;
const TPM2_RS_PW: u32 = 0x4000_0009;

pub(crate) const TPM2_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
pub(crate) const TPM2_PT_MANUFACTURER: u32 = 0x0000_0105;

const TPM2_ALG_AES: u16 = 0x0006;
pub(crate) const TPM2_ALG_SHA256: u16 = 0x000B;
pub(crate) const TPM2_ALG_NULL: u16 = 0x0010;
pub(crate) const TPM2_ALG_ECDSA: u16 = 0x0018;
pub(crate) const TPM2_ALG_ECC: u16 = 0x0023;
const TPM2_ALG_CFB: u16 = 0x0043;
pub(crate) const TPM2_ECC_NIST_P256: u16 = 0x0003;

const SRK_ATTRS: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 16) | (1 << 17);
pub(crate) const SIGN_KEY_ATTRS: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 18);

pub(crate) struct TpmCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

pub(crate) struct SealedTpmKey {
    pub(crate) private_blob: Vec<u8>,
    pub(crate) public_blob: Vec<u8>,
    pub(crate) sec1_public_key: [u8; 65],
}

impl<'a> TpmCursor<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DeviceKeyError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "TPM2 response cursor overflow".into(),
            })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "truncated TPM2 response buffer".into(),
            })?;
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, DeviceKeyError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "truncated TPM2 u8".into(),
            })
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, DeviceKeyError> {
        let bytes = self.take(2)?;
        let arr: [u8; 2] = bytes.try_into().map_err(|_| DeviceKeyError::StoreFailed {
            detail: "truncated TPM2 u16".into(),
        })?;
        Ok(u16::from_be_bytes(arr))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, DeviceKeyError> {
        let bytes = self.take(4)?;
        let arr: [u8; 4] = bytes.try_into().map_err(|_| DeviceKeyError::StoreFailed {
            detail: "truncated TPM2 u32".into(),
        })?;
        Ok(u32::from_be_bytes(arr))
    }

    pub(crate) fn read_tpm2b(&mut self) -> Result<&'a [u8], DeviceKeyError> {
        let len = usize::from(self.read_u16()?);
        self.take(len)
    }

    pub(crate) fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DeviceKeyError> {
        self.take(len)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

fn push_pw_auth(out: &mut Vec<u8>) {
    out.extend_from_slice(&9u32.to_be_bytes());
    out.extend_from_slice(&TPM2_RS_PW.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn push_ecc_public_body(out: &mut Vec<u8>, attrs: u32, symmetric: u16, scheme: u16) {
    out.extend_from_slice(&TPM2_ALG_ECC.to_be_bytes());
    out.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    out.extend_from_slice(&attrs.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    if symmetric == TPM2_ALG_AES {
        out.extend_from_slice(&TPM2_ALG_AES.to_be_bytes());
        out.extend_from_slice(&128u16.to_be_bytes());
        out.extend_from_slice(&TPM2_ALG_CFB.to_be_bytes());
    } else {
        out.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
    }
    if scheme == TPM2_ALG_ECDSA {
        out.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
        out.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    } else {
        out.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
    }
    out.extend_from_slice(&TPM2_ECC_NIST_P256.to_be_bytes());
    out.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
}

pub(crate) fn push_tpm2b(out: &mut Vec<u8>, data: &[u8]) -> Result<(), DeviceKeyError> {
    let len = u16::try_from(data.len()).map_err(|_| DeviceKeyError::StoreFailed {
        detail: "TPM2B field exceeds u16::MAX".into(),
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn finalize_cmd(tag: u16, code: u32, body: Vec<u8>) -> Vec<u8> {
    let total = u32::try_from(TPM_HEADER_LEN.saturating_add(body.len())).unwrap_or(u32::MAX);
    let mut cmd = Vec::with_capacity(total as usize);
    cmd.extend_from_slice(&tag.to_be_bytes());
    cmd.extend_from_slice(&total.to_be_bytes());
    cmd.extend_from_slice(&code.to_be_bytes());
    cmd.extend_from_slice(&body);
    cmd
}

pub(crate) fn build_get_capability_cmd() -> Vec<u8> {
    let mut body = Vec::with_capacity(12);
    body.extend_from_slice(&TPM2_CAP_TPM_PROPERTIES.to_be_bytes());
    body.extend_from_slice(&TPM2_PT_MANUFACTURER.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes());
    finalize_cmd(TPM2_ST_NO_SESSIONS, TPM2_CC_GET_CAPABILITY, body)
}

pub(crate) fn build_flush_context_cmd(handle: u32) -> Vec<u8> {
    finalize_cmd(
        TPM2_ST_NO_SESSIONS,
        TPM2_CC_FLUSH_CONTEXT,
        handle.to_be_bytes().to_vec(),
    )
}

fn build_create_primary_srk_cmd() -> Result<Vec<u8>, DeviceKeyError> {
    let mut body = Vec::new();
    body.extend_from_slice(&TPM2_RH_OWNER.to_be_bytes());
    push_pw_auth(&mut body);
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
    let mut pub_area = Vec::new();
    push_ecc_public_body(&mut pub_area, SRK_ATTRS, TPM2_ALG_AES, TPM2_ALG_NULL);
    push_tpm2b(&mut body, &pub_area)?;
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    Ok(finalize_cmd(TPM2_ST_SESSIONS, TPM2_CC_CREATE_PRIMARY, body))
}

fn build_create_signing_cmd(parent_handle: u32) -> Result<Vec<u8>, DeviceKeyError> {
    let mut body = Vec::new();
    body.extend_from_slice(&parent_handle.to_be_bytes());
    push_pw_auth(&mut body);
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
    let mut pub_area = Vec::new();
    push_ecc_public_body(&mut pub_area, SIGN_KEY_ATTRS, TPM2_ALG_NULL, TPM2_ALG_ECDSA);
    push_tpm2b(&mut body, &pub_area)?;
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    Ok(finalize_cmd(TPM2_ST_SESSIONS, TPM2_CC_CREATE, body))
}

pub(crate) fn validate_response_header<'a>(
    resp: &'a [u8],
    expected_tag: u16,
    op: &str,
) -> Result<TpmCursor<'a>, DeviceKeyError> {
    let mut cur = TpmCursor::new(resp);
    let tag = cur.read_u16()?;
    let size = cur.read_u32()? as usize;
    let rc = cur.read_u32()?;
    if size != resp.len() {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!(
                "{op} response length {size} disagrees with frame {}",
                resp.len()
            ),
        });
    }
    if rc != TPM2_RC_SUCCESS {
        return Err(classify_tpm2_rc(rc, op));
    }
    if tag != expected_tag {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("{op} unexpected response tag 0x{tag:04x}"),
        });
    }
    Ok(cur)
}

fn classify_tpm2_rc(rc: u32, op: &str) -> DeviceKeyError {
    let detail = format!("{op} returned TPM RC 0x{rc:08x}");
    match classify_tpm2_precondition(rc) {
        Some(precondition) => DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::LinuxTpm2,
            precondition: precondition.into(),
            detail,
        },
        None => DeviceKeyError::Unavailable {
            backend: DeviceKeyBackendKind::LinuxTpm2,
            detail,
        },
    }
}

pub(crate) fn create_primary_srk(session: &mut dyn Tpm2Session) -> Result<u32, DeviceKeyError> {
    let cmd = build_create_primary_srk_cmd()?;
    let resp = session.transmit(&cmd)?;
    let mut cur = validate_response_header(&resp, TPM2_ST_SESSIONS, "TPM2_CreatePrimary")?;
    let handle = cur.read_u32()?;
    if handle == 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2_CreatePrimary returned zero object handle".into(),
        });
    }
    Ok(handle)
}

pub(crate) fn create_child_signing_key(
    session: &mut dyn Tpm2Session,
    parent_handle: u32,
) -> Result<SealedTpmKey, DeviceKeyError> {
    let cmd = build_create_signing_cmd(parent_handle)?;
    let resp = session.transmit(&cmd)?;
    parse_create_response(&resp)
}

pub(crate) fn parse_create_response(resp: &[u8]) -> Result<SealedTpmKey, DeviceKeyError> {
    let mut cur = validate_response_header(resp, TPM2_ST_SESSIONS, "TPM2_Create")?;
    let param_size = cur.read_u32()? as usize;
    let param_bytes = cur.read_slice(param_size)?;
    let mut pcur = TpmCursor::new(param_bytes);
    let private_blob = pcur.read_tpm2b()?.to_vec();
    let public_blob = pcur.read_tpm2b()?.to_vec();
    if private_blob.is_empty() || public_blob.is_empty() {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2_Create returned empty private or public blob".into(),
        });
    }
    if pcur.remaining() > 0 {
        let _creation_data = pcur.read_tpm2b()?;
        let _creation_hash = pcur.read_tpm2b()?;
        let _ticket_tag = pcur.read_u16()?;
        let _ticket_hierarchy = pcur.read_u32()?;
        let _ticket_digest = pcur.read_tpm2b()?;
    }
    if pcur.remaining() != 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2_Create parameters contain trailing bytes".into(),
        });
    }
    let sec1_public_key = extract_p256_sec1_from_public(&public_blob)?;
    Ok(SealedTpmKey {
        private_blob,
        public_blob,
        sec1_public_key,
    })
}

pub(crate) fn load_child_key(
    session: &mut dyn Tpm2Session,
    parent_handle: u32,
    private_blob: &[u8],
    public_blob: &[u8],
) -> Result<u32, DeviceKeyError> {
    let mut body = Vec::new();
    body.extend_from_slice(&parent_handle.to_be_bytes());
    push_pw_auth(&mut body);
    push_tpm2b(&mut body, private_blob)?;
    push_tpm2b(&mut body, public_blob)?;
    let resp = session.transmit(&finalize_cmd(TPM2_ST_SESSIONS, TPM2_CC_LOAD, body))?;
    let mut cur = validate_response_header(&resp, TPM2_ST_SESSIONS, "TPM2_Load")?;
    let handle = cur.read_u32()?;
    if handle == 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2_Load returned zero object handle".into(),
        });
    }
    Ok(handle)
}

pub(crate) fn sign_with_loaded_key(
    session: &mut dyn Tpm2Session,
    key_handle: u32,
    digest: &[u8; 32],
) -> Result<Vec<u8>, DeviceKeyError> {
    let mut body = Vec::new();
    body.extend_from_slice(&key_handle.to_be_bytes());
    push_pw_auth(&mut body);
    push_tpm2b(&mut body, digest)?;
    body.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
    body.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    body.extend_from_slice(&TPM2_ST_HASHCHECK.to_be_bytes());
    body.extend_from_slice(&TPM2_RH_NULL.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());

    let resp = session.transmit(&finalize_cmd(TPM2_ST_SESSIONS, TPM2_CC_SIGN, body))?;
    parse_sign_response(&resp)
}

pub(crate) fn parse_sign_response(resp: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
    let mut cur = validate_response_header(resp, TPM2_ST_SESSIONS, "TPM2_Sign")?;
    let param_size = cur.read_u32()? as usize;
    let param_bytes = cur.read_slice(param_size)?;
    let mut pcur = TpmCursor::new(param_bytes);
    let sig_alg = pcur.read_u16()?;
    let hash_alg = pcur.read_u16()?;
    if sig_alg != TPM2_ALG_ECDSA || hash_alg != TPM2_ALG_SHA256 {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("unexpected TPM2 signature algorithm {sig_alg:#x}/{hash_alg:#x}"),
        });
    }
    let r = pcur.read_tpm2b()?;
    let s = pcur.read_tpm2b()?;
    if pcur.remaining() != 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2_Sign parameters contain trailing bytes".into(),
        });
    }
    normalize_coord_pair(r, s)
}

fn normalize_coord_pair(r: &[u8], s: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
    if r.is_empty() || r.len() > 32 || s.is_empty() || s.len() > 32 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "invalid TPM2 ECDSA coordinate length".into(),
        });
    }
    let mut out = vec![0u8; 64];
    let r_off = 32usize.saturating_sub(r.len());
    let s_off = 32usize.saturating_add(32usize.saturating_sub(s.len()));
    if let Some(dst) = out.get_mut(r_off..32) {
        dst.copy_from_slice(r);
    }
    if let Some(dst) = out.get_mut(s_off..64) {
        dst.copy_from_slice(s);
    }
    Ok(out)
}

pub(crate) fn extract_p256_sec1_from_public(
    public_blob: &[u8],
) -> Result<[u8; 65], DeviceKeyError> {
    let mut cur = TpmCursor::new(public_blob);
    let key_type = cur.read_u16()?;
    let name_alg = cur.read_u16()?;
    let attrs = cur.read_u32()?;
    let auth_policy = cur.read_tpm2b()?;
    if key_type != TPM2_ALG_ECC || name_alg != TPM2_ALG_SHA256 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2 public area is not SHA-256 ECC".into(),
        });
    }
    if attrs != SIGN_KEY_ATTRS || !auth_policy.is_empty() {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!(
                "TPM2 public key attributes (0x{attrs:08x}) or authPolicy length ({}) failed custody check",
                auth_policy.len()
            ),
        });
    }
    let symmetric = cur.read_u16()?;
    if symmetric != TPM2_ALG_NULL {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2 signing key must use null symmetric cipher".into(),
        });
    }
    let scheme = cur.read_u16()?;
    let hash_alg = cur.read_u16()?;
    let curve = cur.read_u16()?;
    let kdf = cur.read_u16()?;
    if scheme != TPM2_ALG_ECDSA
        || hash_alg != TPM2_ALG_SHA256
        || curve != TPM2_ECC_NIST_P256
        || kdf != TPM2_ALG_NULL
    {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2 key parameters do not match NIST P-256 ECDSA".into(),
        });
    }
    let x = cur.read_tpm2b()?;
    let y = cur.read_tpm2b()?;
    if cur.remaining() != 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "TPM2 public area contains trailing bytes".into(),
        });
    }
    let coords = normalize_coord_pair(x, y)?;
    let mut sec1 = [0u8; 65];
    if let Some(first) = sec1.first_mut() {
        *first = 0x04;
    }
    if let Some(dst) = sec1.get_mut(1..) {
        dst.copy_from_slice(&coords);
    }
    validate_ecdsa_public_key(EcdsaCurve::P256, &sec1).map_err(|err| {
        DeviceKeyError::StoreFailed {
            detail: format!("TPM2 public key failed P-256 curve validation: {err}"),
        }
    })?;
    Ok(sec1)
}

pub(crate) fn encode_sealed_blob(
    private_blob: &[u8],
    public_blob: &[u8],
) -> Result<Vec<u8>, DeviceKeyError> {
    let mut out = Vec::with_capacity(
        SEALED_BLOB_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(private_blob.len())
            .saturating_add(public_blob.len()),
    );
    out.extend_from_slice(SEALED_BLOB_MAGIC);
    push_tpm2b(&mut out, private_blob)?;
    push_tpm2b(&mut out, public_blob)?;
    Ok(out)
}

pub(crate) fn decode_sealed_blob(raw: &[u8]) -> Result<SealedTpmKey, DeviceKeyError> {
    let rest = raw
        .strip_prefix(SEALED_BLOB_MAGIC)
        .ok_or_else(|| DeviceKeyError::StoreFailed {
            detail: "corrupt sealed TPM2 key header".into(),
        })?;
    let mut cur = TpmCursor::new(rest);
    let private_blob = cur.read_tpm2b()?.to_vec();
    let public_blob = cur.read_tpm2b()?.to_vec();
    if cur.remaining() != 0 || private_blob.is_empty() || public_blob.is_empty() {
        return Err(DeviceKeyError::StoreFailed {
            detail: "sealed TPM2 key contains empty or trailing fields".into(),
        });
    }
    let sec1_public_key = extract_p256_sec1_from_public(&public_blob)?;
    Ok(SealedTpmKey {
        private_blob,
        public_blob,
        sec1_public_key,
    })
}

#[cfg(test)]
mod tests {
    use grdr_crypto::approver_test_keys::TestApproverKey;

    use super::*;

    fn build_tpm2b_public_from_coords(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut pub_area = Vec::new();
        pub_area.extend_from_slice(&TPM2_ALG_ECC.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
        pub_area.extend_from_slice(&SIGN_KEY_ATTRS.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ECC_NIST_P256.to_be_bytes());
        pub_area.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes());
        push_tpm2b(&mut pub_area, x).unwrap();
        push_tpm2b(&mut pub_area, y).unwrap();
        pub_area
    }

    #[test]
    fn tpm2_parsers_reject_truncated_trailing_and_off_curve_blobs() {
        // Truncated header and length mismatch fail cleanly.
        assert!(matches!(
            validate_response_header(&[0x80, 0x01, 0x00], TPM2_ST_NO_SESSIONS, "probe"),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
        bad_len.extend_from_slice(&99u32.to_be_bytes());
        bad_len.extend_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            validate_response_header(&bad_len, TPM2_ST_NO_SESSIONS, "probe"),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Off-curve P-256 point (x=0, y=0) fails SEC1 curve validation.
        let zero_pub = build_tpm2b_public_from_coords(&[0u8; 32], &[0u8; 32]);
        assert!(matches!(
            extract_p256_sec1_from_public(&zero_pub),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Valid curve point with trailing garbage fails strict length checks.
        let kp = TestApproverKey::generate_ecdsa().unwrap();
        let pk = kp.public_key();
        let mut valid_pub = build_tpm2b_public_from_coords(&pk[1..33], &pk[33..65]);
        assert!(extract_p256_sec1_from_public(&valid_pub).is_ok());

        let mut trailing_pub = valid_pub.clone();
        trailing_pub.push(0xAA);
        assert!(matches!(
            extract_p256_sec1_from_public(&trailing_pub),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        let mut sealed = encode_sealed_blob(b"priv", &valid_pub).unwrap();
        assert!(decode_sealed_blob(&sealed).is_ok());
        sealed.push(0xFF);
        assert!(matches!(
            decode_sealed_blob(&sealed),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let empty_priv = encode_sealed_blob(b"", &valid_pub).unwrap();
        assert!(matches!(
            decode_sealed_blob(&empty_priv),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let empty_pub = encode_sealed_blob(b"priv", b"").unwrap();
        assert!(matches!(
            decode_sealed_blob(&empty_pub),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Tampered attributes (clearing fixedTPM bit) and non-empty authPolicy must fail closed.
        let mut bad_attrs = valid_pub.clone();
        bad_attrs[4..8].copy_from_slice(&(SIGN_KEY_ATTRS & !(1 << 1)).to_be_bytes());
        assert!(matches!(
            extract_p256_sec1_from_public(&bad_attrs),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let mut with_policy = Vec::new();
        with_policy.extend_from_slice(&valid_pub[..8]);
        push_tpm2b(&mut with_policy, &[0xAA; 32]).unwrap();
        with_policy.extend_from_slice(&valid_pub[10..]);
        assert!(matches!(
            extract_p256_sec1_from_public(&with_policy),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Sign response parameterSize truncation / trailing bytes must fail closed.
        let mut sign_params = Vec::new();
        sign_params.extend_from_slice(&TPM2_ALG_ECDSA.to_be_bytes());
        sign_params.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
        push_tpm2b(&mut sign_params, &[1u8; 32]).unwrap();
        push_tpm2b(&mut sign_params, &[2u8; 32]).unwrap();
        let build_frame = |tag: u16, payload: &[u8]| -> Vec<u8> {
            let total = u32::try_from(10 + payload.len()).unwrap();
            let mut out = Vec::with_capacity(total as usize);
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(payload);
            out
        };
        let mut bad_sign_payload = Vec::new();
        bad_sign_payload.extend_from_slice(&((sign_params.len() + 1) as u32).to_be_bytes());
        bad_sign_payload.extend_from_slice(&sign_params);
        bad_sign_payload.push(0x99);
        assert!(matches!(
            parse_sign_response(&build_frame(TPM2_ST_SESSIONS, &bad_sign_payload)),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let mut short_param_payload = Vec::new();
        short_param_payload.extend_from_slice(&(4u32).to_be_bytes());
        short_param_payload.extend_from_slice(&sign_params);
        assert!(matches!(
            parse_sign_response(&build_frame(TPM2_ST_SESSIONS, &short_param_payload)),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Create response trailing parameter garbage must fail closed.
        let mut create_params = Vec::new();
        push_tpm2b(&mut create_params, b"priv").unwrap();
        push_tpm2b(&mut create_params, &valid_pub).unwrap();
        create_params.push(0x7F);
        let mut bad_create = Vec::new();
        bad_create.extend_from_slice(&(create_params.len() as u32).to_be_bytes());
        bad_create.extend_from_slice(&create_params);
        assert!(matches!(
            parse_create_response(&build_frame(TPM2_ST_SESSIONS, &bad_create)),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        let build_rc_frame = |rc: u32| -> Vec<u8> {
            let mut out = Vec::with_capacity(10);
            out.extend_from_slice(&TPM2_ST_NO_SESSIONS.to_be_bytes());
            out.extend_from_slice(&10u32.to_be_bytes());
            out.extend_from_slice(&rc.to_be_bytes());
            out
        };
        for permanent_rc in [
            0x0085, 0x0185, // TPM2_RC_HIERARCHY (handle 0 / 1)
            0x008E, 0x098E, // TPM2_RC_AUTH_FAIL (base / session 1)
            0x00A2, 0x09A2, 0x01A2, // TPM2_RC_BAD_AUTH (base / session 1 / handle 1)
            0x0101, // TPM2_RC_FAILURE
            0x0120, // TPM2_RC_DISABLED
            0x0125, // TPM2_RC_AUTH_MISSING
        ] {
            let frame = build_rc_frame(permanent_rc);
            assert!(
                matches!(
                    validate_response_header(&frame, TPM2_ST_SESSIONS, "TPM2_CreatePrimary"),
                    Err(DeviceKeyError::PreconditionUnmet { .. })
                ),
                "expected PreconditionUnmet for TPM RC 0x{permanent_rc:04x}"
            );
        }
        for retryable_rc in [
            0x0902, // TPM2_RC_OBJECT_MEMORY
            0x0903, // TPM2_RC_SESSION_MEMORY
            0x0904, // TPM2_RC_MEMORY
            0x0905, // TPM2_RC_SESSION_HANDLES
            0x0906, // TPM2_RC_OBJECT_HANDLES
            0x0909, // TPM2_RC_CANCELED
            0x0921, // TPM2_RC_LOCKOUT
            0x0922, // TPM2_RC_RETRY
        ] {
            let frame = build_rc_frame(retryable_rc);
            assert!(
                matches!(
                    validate_response_header(&frame, TPM2_ST_SESSIONS, "TPM2_CreatePrimary"),
                    Err(DeviceKeyError::Unavailable { .. })
                ),
                "expected Unavailable for transient TPM RC 0x{retryable_rc:04x}"
            );
        }

        valid_pub.clear();
    }
}
