// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Windows CNG Platform Crypto Provider (TPM 2.0) device signing key backend.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt as _;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{EcdsaCurve, KeyFileScope, sha256_digest, validate_ecdsa_public_key};
use windows_sys::Win32::Foundation::NTE_NOT_FOUND;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_SILENT_FLAG, NCryptExportKey,
    NCryptGetProperty, NCryptSignHash,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};

use crate::device_key_tpm_rc::classify_tpm2_precondition;
use crate::device_key_windows_cng::{
    NCryptGuard, delete_pcp_key, find_existing_pcp_key, open_existing_pcp_key,
    open_or_create_pcp_key, open_platform_provider,
};
use crate::device_keystore::{
    DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError, DeviceKeyStore,
    KeyCustodyTier, KeyExportPolicy, compute_device_key_id, domain_separated_device_message,
    scope_tag, short_label_digest, validate_key_label, verify_device_signature,
};

const ECDSA_P256_COORD_BYTES: usize = 32;
const ECDSA_P256_SEC1_LEN: usize = 65;
const ECDSA_P256_SIG_LEN: usize = 64;
const HRESULT_ERROR_MASK: u32 = 0xFFFF_0000;
const TPM_FACILITY_MASK: u32 = 0x8028_0000;
const TBS_FACILITY_MASK: u32 = 0x8029_0000;
pub(crate) const HR_ACCESS_DENIED: i32 = 0x8007_0005_u32 as i32;
pub(crate) const HR_NTE_EXISTS: i32 = 0x8009_000F_u32 as i32;
const HR_NTE_PERM: i32 = 0x8009_0010_u32 as i32;
const HR_TBS_ACCESS_DENIED: i32 = 0x8028_4012_u32 as i32;
const HR_TPMAPI_ACCESS_DENIED: i32 = 0x8029_0108_u32 as i32;
pub(crate) const HR_NTE_NOT_SUPPORTED: i32 = 0x8009_0029_u32 as i32;
pub(crate) const HR_NTE_DEVICE_NOT_READY: i32 = 0x8009_0030_u32 as i32;
pub(crate) const HR_NOT_SUPPORTED: i32 = 0x8007_0032_u32 as i32;
/// `TBS_E_TPM_NOT_FOUND`, `TBS_E_SERVICE_DISABLED` and `NTE_DEVICE_NOT_FOUND`: the host has no
/// TPM the platform provider can use, which no retry changes.
const HR_TPM_ABSENT: [i32; 3] = [
    0x8028_400F_u32 as i32,
    0x8028_4010_u32 as i32,
    0x8009_0035_u32 as i32,
];

/// Permanent TPM / TBS / PCP host preconditions where creating a key will keep failing until host
/// firmware or ownership state changes.
const HR_TPM_PRECONDITIONS: &[(i32, &str)] = &[
    (0x8028_0001_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_0012_u32 as i32, "tpm_2_0_srk"),
    (0x8028_0014_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_001D_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_4013_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_4015_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_4016_u32 as i32, "tpm_2_0_provisioning"),
    (0x8029_0109_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8029_0118_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8029_0124_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8029_0408_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8029_0600_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8029_0601_u32 as i32, "tpm_2_0_owner_auth"),
    (0x8028_0006_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_0007_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_0008_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_000B_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_001C_u32 as i32, "tpm_2_0_healthy"),
    (0x8028_0400_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_0403_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_0404_u32 as i32, "tpm_2_0_enabled"),
    (0x8028_4018_u32 as i32, "tpm_2_0_healthy"),
    (0x8029_021A_u32 as i32, "tpm_2_0_enabled"),
    (0x8029_0304_u32 as i32, "tpm_2_0_enabled"),
    (0x8029_0405_u32 as i32, "tpm_2_0_enabled"),
    (0x8029_041F_u32 as i32, "tpm_2_0_enabled"),
    (HR_NTE_NOT_SUPPORTED, "tpm_2_0_enabled"),
    (HR_NOT_SUPPORTED, "tpm_2_0_enabled"),
];

// Serialize intra-process CNG Platform Crypto Provider calls to avoid TPM handle contention.
static PCP_LOCK: Mutex<()> = Mutex::new(());

pub struct WindowsCngTpmStore;

impl WindowsCngTpmStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl DeviceKeyStore for WindowsCngTpmStore {
    fn backend_kind(&self) -> DeviceKeyBackendKind {
        DeviceKeyBackendKind::WindowsCngTpm
    }

    fn custody_tier(&self) -> KeyCustodyTier {
        KeyCustodyTier::HardwareTpm
    }

    fn export_policy(&self) -> KeyExportPolicy {
        KeyExportPolicy::NonExportableHardware
    }

    fn probe_availability(&self) -> Result<(), DeviceKeyError> {
        let _pcp_guard = PCP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let _prov = open_platform_provider(KeyFileScope::User)?;
        Ok(())
    }

    fn load_or_create_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
        let _pcp_guard = PCP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let prov = open_platform_provider(scope)?;
        let key = open_or_create_pcp_key(&prov, label, scope)?;
        describe_pcp_key(&key, scope)
    }

    fn load_existing_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
        let _pcp_guard = PCP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let prov = open_platform_provider(scope)?;
        find_existing_pcp_key(&prov, label, scope)?
            .map(|key| describe_pcp_key(&key, scope))
            .transpose()
    }

    fn sign(
        &self,
        label: &str,
        scope: KeyFileScope,
        domain: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, DeviceKeyError> {
        let _pcp_guard = PCP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let prov = open_platform_provider(scope)?;
        let key = open_existing_pcp_key(&prov, label, scope)?;
        let payload = domain_separated_device_message(domain, message);
        let digest = sha256_digest(&payload);
        let mut sig = [0u8; ECDSA_P256_SIG_LEN];
        let mut out_len: u32 = 0;
        #[allow(
            unsafe_code,
            reason = "Sign SHA-256 digest inside Windows CNG Platform Crypto Provider."
        )]
        // SAFETY: key.0 is an open P-256 key handle, digest is 32 bytes, sig holds 64 bytes.
        let hr = unsafe {
            NCryptSignHash(
                key.0,
                null(),
                digest.as_ptr(),
                u32::try_from(digest.len()).unwrap_or(32),
                sig.as_mut_ptr(),
                u32::try_from(sig.len()).unwrap_or(64),
                &mut out_len,
                NCRYPT_SILENT_FLAG,
            )
        };
        if hr != 0 {
            return Err(map_hresult(hr, scope, "NCryptSignHash"));
        }
        if out_len as usize != ECDSA_P256_SIG_LEN {
            return Err(DeviceKeyError::StoreFailed {
                detail: format!("unexpected CNG P-256 signature length {out_len}"),
            });
        }
        Ok(sig.to_vec())
    }

    fn verify(
        &self,
        public_key: &[u8],
        algorithm: DeviceKeyAlgorithm,
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DeviceKeyError> {
        verify_device_signature(public_key, algorithm, domain, message, signature)
    }

    fn delete_key(&self, label: &str, scope: KeyFileScope) -> Result<(), DeviceKeyError> {
        let _pcp_guard = PCP_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        delete_pcp_key(label, scope)
    }
}

fn describe_pcp_key(
    key: &NCryptGuard,
    scope: KeyFileScope,
) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
    let sec1 = export_sec1_public_key(key, scope)?;
    Ok(DeviceKeyDescriptor {
        key_id: compute_device_key_id(&sec1),
        custody_tier: KeyCustodyTier::HardwareTpm,
        backend: DeviceKeyBackendKind::WindowsCngTpm,
        algorithm: DeviceKeyAlgorithm::EcdsaP256,
        key_protection: KeyCustodyTier::HardwareTpm
            .status_protection_label()
            .to_string(),
        public_key_b64: B64.encode(sec1),
    })
}

pub(crate) const fn protected_security_descr_flags() -> u32 {
    // PROTECTED_DACL_SECURITY_INFORMATION (0x8000_0000) shares NCRYPT_PERSIST_FLAG; SDDL D:P encodes protection.
    DACL_SECURITY_INFORMATION | NCRYPT_SILENT_FLAG
}

pub(crate) const fn protected_security_descr_query_flags() -> u32 {
    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | NCRYPT_SILENT_FLAG
}

pub(crate) fn classify_security_descr_set_result(
    hr: i32,
    descr_supported: bool,
    scope: KeyFileScope,
) -> Result<(), DeviceKeyError> {
    if hr == 0 {
        return Ok(());
    }
    if !descr_supported && (hr == HR_NTE_NOT_SUPPORTED || hr == HR_NOT_SUPPORTED) {
        return Ok(());
    }
    Err(map_hresult(hr, scope, "NCryptSetProperty(SecurityDescr)"))
}

pub(crate) fn verify_non_exportable(
    key: &NCryptGuard,
    is_tpm_pcp: bool,
) -> Result<(), DeviceKeyError> {
    let mut policy_bytes = [0u8; 4];
    let mut out_len: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Verify hardware key export policy does not permit private export."
    )]
    // SAFETY: key.0 is an open NCrypt key handle and policy_bytes holds 4 writable bytes.
    let hr = unsafe {
        NCryptGetProperty(
            key.0,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            policy_bytes.as_mut_ptr(),
            4,
            &mut out_len,
            NCRYPT_SILENT_FLAG,
        )
    };
    classify_export_policy_result(hr, out_len, policy_bytes, is_tpm_pcp)
}

fn classify_export_policy_result(
    hr: i32,
    out_len: u32,
    policy_bytes: [u8; 4],
    is_tpm_pcp: bool,
) -> Result<(), DeviceKeyError> {
    if hr == 0 {
        if out_len != 4 {
            return Err(DeviceKeyError::StoreFailed {
                detail: format!("unexpected CNG export policy length {out_len}"),
            });
        }
        let policy = u32::from_ne_bytes(policy_bytes);
        if policy != 0 {
            return Err(DeviceKeyError::StoreFailed {
                detail: format!(
                    "TPM CNG key permits non-zero export/archiving policy (0x{policy:08x}); refusing hardware classification"
                ),
            });
        }
        return Ok(());
    }
    // MS Platform Crypto Provider omits NCRYPT_EXPORT_POLICY_PROPERTY on immutable hardware keys.
    if is_tpm_pcp && hr == NTE_NOT_FOUND {
        return Ok(());
    }
    Err(DeviceKeyError::StoreFailed {
        detail: format!(
            "failed verifying CNG TPM export policy (HRESULT 0x{:08x})",
            hr as u32
        ),
    })
}

fn export_sec1_public_key(
    key: &NCryptGuard,
    scope: KeyFileScope,
) -> Result<[u8; ECDSA_P256_SEC1_LEN], DeviceKeyError> {
    let mut needed: u32 = 0;
    #[allow(unsafe_code, reason = "Query ECC public key blob byte size from CNG.")]
    // SAFETY: key.0 is an open finalized key handle; needed receives required byte size.
    let size_hr = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            null_mut(),
            0,
            &mut needed,
            NCRYPT_SILENT_FLAG,
        )
    };
    if size_hr != 0 {
        return Err(map_hresult(size_hr, scope, "NCryptExportKey(size)"));
    }
    if needed == 0 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "NCryptExportKey returned zero size".into(),
        });
    }
    let expected = std::mem::size_of::<BCRYPT_ECCKEY_BLOB>().saturating_add(64);
    if needed as usize != expected {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("unexpected BCRYPT_ECCPUBLIC_BLOB length {needed}"),
        });
    }
    let mut buf = vec![0u8; needed as usize];
    let mut actual: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Export P-256 public coordinates from CNG key handle."
    )]
    // SAFETY: buf length equals needed size returned by NCryptExportKey.
    let export_hr = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            buf.as_mut_ptr(),
            needed,
            &mut actual,
            NCRYPT_SILENT_FLAG,
        )
    };
    if export_hr != 0 {
        return Err(map_hresult(export_hr, scope, "NCryptExportKey"));
    }
    if actual as usize != expected {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("NCryptExportKey returned unexpected byte count {actual}"),
        });
    }
    #[allow(
        unsafe_code,
        reason = "Read BCRYPT_ECCKEY_BLOB header from validated buffer."
    )]
    // SAFETY: buf length is checked equal to size_of::<BCRYPT_ECCKEY_BLOB>() + 64.
    let header = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<BCRYPT_ECCKEY_BLOB>()) };
    if header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || header.cbKey != 32 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "CNG key is not an ECDSA NIST P-256 public key".into(),
        });
    }
    let header_len = std::mem::size_of::<BCRYPT_ECCKEY_BLOB>();
    let coords = buf
        .get(header_len..)
        .ok_or_else(|| DeviceKeyError::StoreFailed {
            detail: "truncated BCRYPT_ECCPUBLIC_BLOB coordinates".into(),
        })?;
    if coords.len() != ECDSA_P256_COORD_BYTES.saturating_mul(2) {
        return Err(DeviceKeyError::StoreFailed {
            detail: "invalid P-256 coordinate length".into(),
        });
    }
    let mut sec1 = [0u8; ECDSA_P256_SEC1_LEN];
    if let Some(first) = sec1.first_mut() {
        *first = 0x04;
    }
    let rest = sec1
        .get_mut(1..)
        .ok_or_else(|| DeviceKeyError::StoreFailed {
            detail: "SEC1 buffer index out of bounds".into(),
        })?;
    rest.copy_from_slice(coords);
    validate_ecdsa_public_key(EcdsaCurve::P256, &sec1).map_err(|err| {
        DeviceKeyError::StoreFailed {
            detail: format!("CNG public key failed P-256 curve validation: {err}"),
        }
    })?;
    Ok(sec1)
}

pub(crate) fn persisted_key_name(
    label: &str,
    scope: KeyFileScope,
) -> Result<String, DeviceKeyError> {
    let valid = validate_key_label(label)?;
    Ok(format!(
        "grdr-device-v1-{}-{}",
        scope_tag(scope),
        short_label_digest(valid)
    ))
}

pub(crate) const fn key_flags(scope: KeyFileScope) -> u32 {
    match scope {
        KeyFileScope::User => NCRYPT_SILENT_FLAG,
        KeyFileScope::Protected => NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG,
    }
}

pub(crate) fn encode_wide_nul(s: &str) -> Result<Vec<u16>, DeviceKeyError> {
    let mut out: Vec<u16> = OsStr::new(s).encode_wide().collect();
    if out.contains(&0) {
        return Err(DeviceKeyError::StoreFailed {
            detail: "key name contains NUL byte".into(),
        });
    }
    out.push(0);
    Ok(out)
}

pub(crate) fn map_hresult(hr: i32, scope: KeyFileScope, op: &str) -> DeviceKeyError {
    let raw = hr as u32;
    if scope == KeyFileScope::Protected
        && matches!(
            hr,
            HR_ACCESS_DENIED | HR_NTE_PERM | HR_TBS_ACCESS_DENIED | HR_TPMAPI_ACCESS_DENIED
        )
    {
        return DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            precondition: "administrator_or_system_privilege_for_machine_tpm_key".into(),
            detail: format!("{op} returned access denied (0x{raw:08x})"),
        };
    }
    if let Some(absent) = tpm_absent(hr, op) {
        return absent;
    }
    if let Some(precond) = tpm_precondition(hr, op) {
        return precond;
    }
    let facility = raw & HRESULT_ERROR_MASK;
    if facility == TPM_FACILITY_MASK
        || facility == TBS_FACILITY_MASK
        || hr == HR_NTE_DEVICE_NOT_READY
    {
        return DeviceKeyError::Unavailable {
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            detail: format!("{op} unavailable (HRESULT 0x{raw:08x})"),
        };
    }
    DeviceKeyError::StoreFailed {
        detail: format!("{op} failed with HRESULT 0x{raw:08x}"),
    }
}

/// The precondition error for a host without a usable TPM, or `None` for any other result.
pub(crate) fn tpm_absent(hr: i32, op: &str) -> Option<DeviceKeyError> {
    HR_TPM_ABSENT
        .contains(&hr)
        .then(|| DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            precondition: "tpm_2_0_device".into(),
            detail: format!("{op} found no TPM (HRESULT 0x{:08x})", hr as u32),
        })
}

/// The precondition error for permanent TPM ownership, lockout, disabled, or capacity errors.
pub(crate) fn tpm_precondition(hr: i32, op: &str) -> Option<DeviceKeyError> {
    let raw = hr as u32;
    let precondition = if (raw & 0xFFFF_F000) == TPM_FACILITY_MASK {
        classify_tpm2_precondition(raw & 0x0FFF)
    } else {
        None
    }
    .or_else(|| {
        HR_TPM_PRECONDITIONS
            .iter()
            .find_map(|&(code, precond)| (code == hr).then_some(precond))
    })?;
    Some(DeviceKeyError::PreconditionUnmet {
        backend: DeviceKeyBackendKind::WindowsCngTpm,
        precondition: precondition.into(),
        detail: format!("{op} hit permanent TPM precondition (HRESULT 0x{raw:08x})"),
    })
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Cryptography::{
        NCRYPT_ALLOW_ARCHIVING_FLAG, NCRYPT_ALLOW_EXPORT_FLAG,
        NCRYPT_ALLOW_PLAINTEXT_ARCHIVING_FLAG, NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG,
        NCRYPT_PERSIST_FLAG,
    };

    use crate::device_key_windows_cng::supports_cng_security_descr;

    use super::*;

    #[test]
    fn a_missing_or_disabled_tpm_may_still_hold_an_earlier_key() {
        for hr in HR_TPM_ABSENT {
            let error = tpm_absent(hr, "NCryptOpenStorageProvider").unwrap();
            assert!(error.store_may_hold_key(), "HRESULT 0x{:08x}", hr as u32);
            let mapped = map_hresult(hr, KeyFileScope::User, "NCryptOpenKey");
            assert!(mapped.store_may_hold_key(), "HRESULT 0x{:08x}", hr as u32);
        }
    }

    #[test]
    fn windows_cng_pcp_probe_and_hresult_classification_work() {
        let unavail = map_hresult(HR_NTE_DEVICE_NOT_READY, KeyFileScope::User, "NCryptOpenKey");
        assert!(matches!(unavail, DeviceKeyError::Unavailable { .. }));

        let tpm_ref = map_hresult(
            0x8028_0909_u32 as i32,
            KeyFileScope::User,
            "NCryptExportKey",
        );
        assert!(matches!(tpm_ref, DeviceKeyError::Unavailable { .. }));

        for denied in [
            HR_ACCESS_DENIED,
            HR_NTE_PERM,
            HR_TBS_ACCESS_DENIED,
            HR_TPMAPI_ACCESS_DENIED,
        ] {
            let precond = map_hresult(denied, KeyFileScope::Protected, "NCryptOpenKey");
            assert!(matches!(precond, DeviceKeyError::PreconditionUnmet { .. }));
        }

        for absent in HR_TPM_ABSENT {
            assert!(matches!(
                map_hresult(absent, KeyFileScope::User, "NCryptOpenKey"),
                DeviceKeyError::PreconditionUnmet { .. }
            ));
        }

        for permanent in [
            0x8028_0001_u32 as i32, // TPM_E_AUTHFAIL
            0x8028_0007_u32 as i32, // TPM_E_DISABLED
            0x8028_0012_u32 as i32, // TPM_E_NOSRK
            0x8028_0014_u32 as i32, // TPM_E_OWNER_SET
            0x8028_0085_u32 as i32, // TPM_20_E_HIERARCHY
            0x8028_008E_u32 as i32, // TPM_20_E_AUTH_FAIL
            0x8028_00A2_u32 as i32, // TPM_20_E_BAD_AUTH
            0x8028_0101_u32 as i32, // TPM_20_E_FAILURE
            0x8028_0120_u32 as i32, // TPM_20_E_DISABLED
            0x8028_0125_u32 as i32, // TPM_20_E_AUTH_MISSING
            0x8028_4015_u32 as i32, // TBS_E_OWNERAUTH_NOT_FOUND
            0x8028_4016_u32 as i32, // TBS_E_PROVISIONING_INCOMPLETE
            0x8029_0408_u32 as i32, // TPM_E_PCP_AUTHENTICATION_FAILED
            HR_NTE_NOT_SUPPORTED,
            HR_NOT_SUPPORTED,
        ] {
            assert!(
                matches!(
                    map_hresult(
                        permanent,
                        KeyFileScope::Protected,
                        "NCryptCreatePersistedKey"
                    ),
                    DeviceKeyError::PreconditionUnmet { .. }
                ),
                "expected PreconditionUnmet for HRESULT 0x{:08x}",
                permanent as u32
            );
        }
        assert!(matches!(
            tpm_precondition(0x8028_0012_u32 as i32, "NCryptCreatePersistedKey"),
            Some(DeviceKeyError::PreconditionUnmet { precondition, .. }) if precondition == "tpm_2_0_srk"
        ));
        assert!(matches!(
            tpm_precondition(0x8028_4016_u32 as i32, "NCryptCreatePersistedKey"),
            Some(DeviceKeyError::PreconditionUnmet { precondition, .. }) if precondition == "tpm_2_0_provisioning"
        ));

        for transient in [
            0x8028_0011_u32 as i32, // TPM_E_KEYNOTFOUND / slot memory
            0x8028_0015_u32 as i32, // TPM_E_RESOURCES
            0x8028_005B_u32 as i32,
            0x8028_0063_u32 as i32,
            0x8029_0105_u32 as i32,
            0x8029_020F_u32 as i32,
            0x8029_0210_u32 as i32,
            0x8029_0218_u32 as i32,
            0x8028_0800_u32 as i32, // TPM_E_RETRY
            0x8028_0803_u32 as i32, // TPM_E_DEFEND_LOCK_RUNNING
            0x8028_0902_u32 as i32, // TPM_20_E_OBJECT_MEMORY
            0x8028_0903_u32 as i32, // TPM_20_E_SESSION_MEMORY
            0x8028_0904_u32 as i32, // TPM_20_E_MEMORY
            0x8028_0905_u32 as i32, // TPM_20_E_SESSION_HANDLES
            0x8028_0906_u32 as i32, // TPM_20_E_OBJECT_HANDLES
            0x8028_0921_u32 as i32, // TPM_20_E_LOCKOUT
            0x8029_041B_u32 as i32, // TPM_E_LOCKED_OUT
            0x8028_0909_u32 as i32, // TPM_20_E_CANCELED
            0x8028_0922_u32 as i32, // TPM_20_E_RETRY
            0x8028_4017_u32 as i32, // TBS_E_TPM_IN_EXCLUSIVE_MODE
            0x8029_0401_u32 as i32, // TPM_E_PCP_DEVICE_NOT_READY
            HR_NTE_DEVICE_NOT_READY,
        ] {
            assert!(
                matches!(
                    map_hresult(transient, KeyFileScope::User, "NCryptFinalizeKey"),
                    DeviceKeyError::Unavailable { .. }
                ),
                "expected Unavailable for transient HRESULT 0x{:08x}",
                transient as u32
            );
        }

        // Verify NCryptSetProperty / NCryptGetProperty Security Descr flags do not set NCRYPT_PERSIST_FLAG (0x8000_0000).
        let sd_flags = protected_security_descr_flags();
        assert_eq!(sd_flags & NCRYPT_PERSIST_FLAG, 0);
        let q_flags = protected_security_descr_query_flags();
        assert_eq!(q_flags & NCRYPT_PERSIST_FLAG, 0);
        assert_ne!(q_flags & OWNER_SECURITY_INFORMATION, 0);
        assert_ne!(q_flags & DACL_SECURITY_INFORMATION, 0);
        if let Ok(prov) = open_platform_provider(KeyFileScope::User) {
            supports_cng_security_descr(&prov).unwrap();
        }
        assert!(classify_security_descr_set_result(0, true, KeyFileScope::Protected).is_ok());
        assert!(
            classify_security_descr_set_result(
                HR_NTE_NOT_SUPPORTED,
                false,
                KeyFileScope::Protected
            )
            .is_ok()
        );
        assert!(
            classify_security_descr_set_result(HR_NTE_NOT_SUPPORTED, true, KeyFileScope::Protected)
                .is_err()
        );

        assert!(classify_export_policy_result(0, 4, 0u32.to_ne_bytes(), true).is_ok());
        assert!(classify_export_policy_result(NTE_NOT_FOUND, 0, [0u8; 4], true).is_ok());
        assert!(matches!(
            classify_export_policy_result(NTE_NOT_FOUND, 0, [0u8; 4], false),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        for bad_policy in [
            NCRYPT_ALLOW_EXPORT_FLAG,
            NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG,
            NCRYPT_ALLOW_ARCHIVING_FLAG,
            NCRYPT_ALLOW_PLAINTEXT_ARCHIVING_FLAG,
            0x0000_0010,
        ] {
            assert!(
                matches!(
                    classify_export_policy_result(0, 4, bad_policy.to_ne_bytes(), true),
                    Err(DeviceKeyError::StoreFailed { .. })
                ),
                "expected refusal for policy 0x{bad_policy:08x}"
            );
        }
        assert!(matches!(
            classify_export_policy_result(HR_ACCESS_DENIED, 0, [0u8; 4], true),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        assert!(matches!(
            classify_export_policy_result(0, 2, [0u8; 4], true),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        assert!(validate_ecdsa_public_key(EcdsaCurve::P256, &[0u8; 65]).is_err());

        let name = persisted_key_name("daemon-device", KeyFileScope::User).unwrap();
        assert!(name.starts_with("grdr-device-v1-user-"));

        let store = WindowsCngTpmStore::new();
        let test_label = format!(
            "grdr-test-{}",
            grdr_crypto::encode_lower_hex(&grdr_crypto::random_bytes_16().unwrap_or([1u8; 16]))
        );
        // Signing a nonexistent key fails closed instead of silently creating a new keypair.
        let missing_sign = store.sign(&test_label, KeyFileScope::User, "test.tpm.v1", b"probe");
        assert!(matches!(
            missing_sign,
            Err(DeviceKeyError::StoreFailed { .. }
                | DeviceKeyError::Unavailable { .. }
                | DeviceKeyError::PreconditionUnmet { .. })
        ));

        match store.load_or_create_key(&test_label, KeyFileScope::User) {
            Ok(desc) => {
                assert_eq!(desc.custody_tier, KeyCustodyTier::HardwareTpm);
                assert_eq!(desc.algorithm, DeviceKeyAlgorithm::EcdsaP256);
                let sig = store
                    .sign(&test_label, KeyFileScope::User, "test.tpm.v1", b"probe")
                    .unwrap();
                let pk = B64.decode(&desc.public_key_b64).unwrap();
                assert!(
                    store
                        .verify(
                            &pk,
                            DeviceKeyAlgorithm::EcdsaP256,
                            "test.tpm.v1",
                            b"probe",
                            &sig
                        )
                        .unwrap()
                );
                store.delete_key(&test_label, KeyFileScope::User).unwrap();
            }
            Err(DeviceKeyError::Unavailable { .. } | DeviceKeyError::PreconditionUnmet { .. }) => {}
            Err(other) => panic!("unexpected Windows CNG PCP failure: {other}"),
        }

        let prot_res =
            store.load_or_create_key(&format!("{test_label}-prot"), KeyFileScope::Protected);
        match prot_res {
            Ok(_) => {
                let _ = store.delete_key(&format!("{test_label}-prot"), KeyFileScope::Protected);
            }
            Err(DeviceKeyError::Unavailable { .. } | DeviceKeyError::PreconditionUnmet { .. }) => {}
            Err(other) => panic!("unexpected Windows CNG Protected error: {other}"),
        }
    }
}
