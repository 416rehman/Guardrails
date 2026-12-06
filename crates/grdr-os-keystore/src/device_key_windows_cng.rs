// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Win32 CNG Platform Crypto Provider handle, ACL, export-policy, and public-key helpers.

use std::path::Path;
use std::ptr::null_mut;

use grdr_crypto::KeyFileScope;
use windows_sys::Win32::Foundation::{HLOCAL, LocalFree, NTE_BAD_KEYSET, NTE_NOT_FOUND};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECDSA_P256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_EXPORT_POLICY_PROPERTY,
    NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCRYPT_SECURITY_DESCR_PROPERTY,
    NCRYPT_SECURITY_DESCR_SUPPORT_PROPERTY, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey,
    NCryptDeleteKey, NCryptFinalizeKey, NCryptFreeObject, NCryptGetProperty, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty,
};
use windows_sys::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR};

use crate::device_key_windows::{
    HR_NOT_SUPPORTED, HR_NTE_EXISTS, HR_NTE_NOT_SUPPORTED, classify_security_descr_set_result,
    encode_wide_nul, key_flags, map_hresult, persisted_key_name, protected_security_descr_flags,
    protected_security_descr_query_flags, tpm_absent, tpm_precondition, verify_non_exportable,
};
use crate::device_keystore::{DeviceKeyBackendKind, DeviceKeyError};

const MAX_CNG_SD_BYTES: usize = 65_536;

pub(crate) struct NCryptGuard(pub(crate) usize);

struct LocalFreeGuard(HLOCAL);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(unsafe_code, reason = "Free security descriptor allocated by Win32.")]
            // SAFETY: self.0 was returned by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

impl Drop for NCryptGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            #[allow(
                unsafe_code,
                reason = "Release NCrypt provider or key handle via NCryptFreeObject."
            )]
            // SAFETY: self.0 is a live handle returned by NCryptOpen*/NCryptCreatePersistedKey.
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
            self.0 = 0;
        }
    }
}

pub(crate) fn open_platform_provider() -> Result<NCryptGuard, DeviceKeyError> {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // Never fall back to MS_KEY_STORAGE_PROVIDER; only TPM Platform Crypto Provider satisfies hardware-tpm.
    #[allow(
        unsafe_code,
        reason = "Open Windows Microsoft Platform Crypto Provider for TPM custody."
    )]
    // SAFETY: prov receives provider handle; MS_PLATFORM_CRYPTO_PROVIDER is a static constant.
    let hr = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if let Some(absent) = tpm_absent(hr, "NCryptOpenStorageProvider") {
        return Err(absent);
    }
    if let Some(precond) = tpm_precondition(hr, "NCryptOpenStorageProvider") {
        return Err(precond);
    }
    if hr != 0 || prov == 0 {
        return Err(DeviceKeyError::Unavailable {
            backend: DeviceKeyBackendKind::WindowsCngTpm,
            detail: format!("MS_PLATFORM_CRYPTO_PROVIDER unavailable (HRESULT 0x{hr:08x})"),
        });
    }
    Ok(NCryptGuard(prov))
}

fn open_pcp_key_handle(prov: &NCryptGuard, key_w: &[u16], flags: u32) -> Result<NCryptGuard, i32> {
    let mut raw_key: NCRYPT_KEY_HANDLE = 0;
    let hr;
    #[allow(unsafe_code, reason = "Open existing persisted CNG PCP key handle.")]
    // SAFETY: prov.0 is an open provider handle and key_w is NUL-terminated UTF-16.
    unsafe {
        hr = NCryptOpenKey(prov.0, &mut raw_key, key_w.as_ptr(), 0, flags);
    }
    if hr == 0 && raw_key != 0 {
        Ok(NCryptGuard(raw_key))
    } else {
        Err(hr)
    }
}

pub(crate) fn open_existing_pcp_key(
    prov: &NCryptGuard,
    label: &str,
    scope: KeyFileScope,
) -> Result<NCryptGuard, DeviceKeyError> {
    find_existing_pcp_key(prov, label, scope)?.ok_or_else(|| DeviceKeyError::StoreFailed {
        detail: "CNG TPM key does not exist for signing; initialize custody first".into(),
    })
}

/// Open the persisted key if it exists, checking its export policy and DACL; never creates it.
pub(crate) fn find_existing_pcp_key(
    prov: &NCryptGuard,
    label: &str,
    scope: KeyFileScope,
) -> Result<Option<NCryptGuard>, DeviceKeyError> {
    let key_name = persisted_key_name(label, scope)?;
    let key_w = encode_wide_nul(&key_name)?;
    let flags = key_flags(scope);
    let key = match open_pcp_key_handle(prov, &key_w, flags) {
        Ok(k) => k,
        Err(NTE_BAD_KEYSET | NTE_NOT_FOUND) => return Ok(None),
        Err(hr) => return Err(map_hresult(hr, scope, "NCryptOpenKey")),
    };
    verify_non_exportable(&key, true)?;
    verify_protected_cng_dacl(prov, &key, scope)?;
    Ok(Some(key))
}

pub(crate) fn delete_pcp_key(label: &str, scope: KeyFileScope) -> Result<(), DeviceKeyError> {
    let prov = open_platform_provider()?;
    let key_name = persisted_key_name(label, scope)?;
    let key_w = encode_wide_nul(&key_name)?;
    let flags = key_flags(scope);
    let mut guard = match open_pcp_key_handle(&prov, &key_w, flags) {
        Ok(k) => k,
        Err(NTE_BAD_KEYSET | NTE_NOT_FOUND) => return Ok(()),
        Err(hr) => return Err(map_hresult(hr, scope, "NCryptOpenKey")),
    };
    #[allow(
        unsafe_code,
        reason = "Delete persisted key from CNG Platform Crypto Provider."
    )]
    // SAFETY: guard.0 is a live key handle; NCryptDeleteKey frees it on success.
    let del_hr = unsafe { NCryptDeleteKey(guard.0, 0) };
    if del_hr == 0 {
        guard.0 = 0;
        return Ok(());
    }
    Err(map_hresult(del_hr, scope, "NCryptDeleteKey"))
}

pub(crate) fn supports_cng_security_descr(prov: &NCryptGuard) -> Result<bool, DeviceKeyError> {
    let mut support_bytes = [0u8; 4];
    let mut out_len: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query whether CNG provider supports key security descriptors."
    )]
    // SAFETY: prov.0 is an open NCrypt provider handle and support_bytes is 4 writable bytes.
    let hr = unsafe {
        NCryptGetProperty(
            prov.0,
            NCRYPT_SECURITY_DESCR_SUPPORT_PROPERTY,
            support_bytes.as_mut_ptr(),
            4,
            &mut out_len,
            NCRYPT_SILENT_FLAG,
        )
    };
    if hr == 0 {
        if out_len != 4 {
            return Err(DeviceKeyError::StoreFailed {
                detail: format!("unexpected Security Descr Support length {out_len}"),
            });
        }
        return Ok(u32::from_ne_bytes(support_bytes) != 0);
    }
    if hr == NTE_NOT_FOUND || hr == HR_NTE_NOT_SUPPORTED || hr == HR_NOT_SUPPORTED {
        return Ok(false);
    }
    Err(DeviceKeyError::StoreFailed {
        detail: format!(
            "failed querying CNG Security Descr Support (HRESULT 0x{:08x})",
            hr as u32
        ),
    })
}

fn verify_protected_cng_dacl(
    prov: &NCryptGuard,
    key: &NCryptGuard,
    scope: KeyFileScope,
) -> Result<(), DeviceKeyError> {
    if scope != KeyFileScope::Protected || !supports_cng_security_descr(prov)? {
        return Ok(());
    }
    let flags = protected_security_descr_query_flags();
    let mut needed: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query persisted CNG key security descriptor byte size."
    )]
    // SAFETY: key.0 is a live key handle; needed receives required descriptor byte count.
    let size_hr = unsafe {
        NCryptGetProperty(
            key.0,
            NCRYPT_SECURITY_DESCR_PROPERTY,
            null_mut(),
            0,
            &mut needed,
            flags,
        )
    };
    if size_hr != 0 {
        return Err(map_hresult(
            size_hr,
            scope,
            "NCryptGetProperty(SecurityDescrSize)",
        ));
    }
    let len = usize::try_from(needed).unwrap_or(0);
    if !(20..=MAX_CNG_SD_BYTES).contains(&len) {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("unexpected CNG security descriptor length {needed}"),
        });
    }
    let mut buf = vec![0u8; len];
    let mut out_len: u32 = 0;
    #[allow(unsafe_code, reason = "Read persisted CNG key security descriptor.")]
    // SAFETY: buf matches needed byte count from NCryptGetProperty.
    let get_hr = unsafe {
        NCryptGetProperty(
            key.0,
            NCRYPT_SECURITY_DESCR_PROPERTY,
            buf.as_mut_ptr(),
            needed,
            &mut out_len,
            flags,
        )
    };
    if get_hr != 0 {
        return Err(map_hresult(
            get_hr,
            scope,
            "NCryptGetProperty(SecurityDescr)",
        ));
    }
    if !(20..=needed).contains(&out_len) {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("unexpected CNG security descriptor out_len {out_len}"),
        });
    }
    let sd_len = usize::try_from(out_len).unwrap_or(0);
    let sd_bytes = buf
        .get(..sd_len)
        .ok_or_else(|| DeviceKeyError::StoreFailed {
            detail: "CNG security descriptor buffer length mismatch".into(),
        })?;
    grdr_crypto::verify_win32_security_descriptor(
        sd_bytes,
        Path::new("cng-tpm-protected-key"),
        scope,
    )
    .map_err(|err| DeviceKeyError::StoreFailed {
        detail: format!("CNG Protected TPM key failed DACL verification: {err}"),
    })
}

fn apply_protected_key_dacl(
    prov: &NCryptGuard,
    key: &NCryptGuard,
    scope: KeyFileScope,
) -> Result<(), DeviceKeyError> {
    if scope != KeyFileScope::Protected {
        return Ok(());
    }
    let sddl_w = encode_wide_nul("D:P(A;;FA;;;SY)(A;;FA;;;BA)")?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Parse Protected SDDL descriptor for machine-scoped CNG TPM key."
    )]
    // SAFETY: sddl_w is NUL-terminated UTF-16 and sd receives LocalAlloc descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(DeviceKeyError::StoreFailed {
            detail: "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into(),
        });
    }
    let _sd_guard = LocalFreeGuard(sd as HLOCAL);
    #[allow(
        unsafe_code,
        reason = "Read Win32 security descriptor byte length before NCryptSetProperty."
    )]
    // SAFETY: sd is a valid non-null self-relative security descriptor.
    let sd_len = unsafe { GetSecurityDescriptorLength(sd) };
    if sd_len < 20 {
        return Err(DeviceKeyError::StoreFailed {
            detail: "invalid CNG security descriptor length".into(),
        });
    }
    let sec_flags = protected_security_descr_flags();
    #[allow(
        unsafe_code,
        reason = "Apply Protected owner-only DACL onto persisted CNG TPM key."
    )]
    // SAFETY: key.0 is an unfinalized key handle and sd is valid for sd_len bytes.
    let hr = unsafe {
        NCryptSetProperty(
            key.0,
            NCRYPT_SECURITY_DESCR_PROPERTY,
            sd.cast::<u8>(),
            sd_len,
            sec_flags,
        )
    };
    if hr != 0 {
        let supported = supports_cng_security_descr(prov)?;
        classify_security_descr_set_result(hr, supported, scope)?;
    }
    Ok(())
}

pub(crate) fn open_or_create_pcp_key(
    prov: &NCryptGuard,
    label: &str,
    scope: KeyFileScope,
) -> Result<NCryptGuard, DeviceKeyError> {
    let key_name = persisted_key_name(label, scope)?;
    let key_w = encode_wide_nul(&key_name)?;
    let flags = key_flags(scope);
    let key = match open_pcp_key_handle(prov, &key_w, flags) {
        Ok(k) => k,
        Err(NTE_BAD_KEYSET | NTE_NOT_FOUND) => {
            let mut raw_key: NCRYPT_KEY_HANDLE = 0;
            #[allow(
                unsafe_code,
                reason = "Create persistent non-exportable P-256 key inside TPM PCP."
            )]
            // SAFETY: prov.0 is open; algorithm and key_w are valid NUL-terminated UTF-16 strings.
            let create_hr = unsafe {
                NCryptCreatePersistedKey(
                    prov.0,
                    &mut raw_key,
                    BCRYPT_ECDSA_P256_ALGORITHM,
                    key_w.as_ptr(),
                    0,
                    flags,
                )
            };
            if create_hr == HR_NTE_EXISTS {
                open_pcp_key_handle(prov, &key_w, flags)
                    .map_err(|hr| map_hresult(hr, scope, "NCryptOpenKey"))?
            } else if create_hr != 0 || raw_key == 0 {
                return Err(map_hresult(create_hr, scope, "NCryptCreatePersistedKey"));
            } else {
                let guard = NCryptGuard(raw_key);
                let zero_policy = 0u32.to_ne_bytes();
                #[allow(
                    unsafe_code,
                    reason = "Ensure CNG PCP key export policy disables private key export."
                )]
                // SAFETY: guard.0 is an unfinalized persisted key handle and zero_policy is 4 bytes.
                let set_hr = unsafe {
                    NCryptSetProperty(
                        guard.0,
                        NCRYPT_EXPORT_POLICY_PROPERTY,
                        zero_policy.as_ptr(),
                        4,
                        NCRYPT_SILENT_FLAG,
                    )
                };
                if set_hr != 0 && set_hr != HR_NTE_NOT_SUPPORTED && set_hr != HR_NOT_SUPPORTED {
                    return Err(map_hresult(
                        set_hr,
                        scope,
                        "NCryptSetProperty(ExportPolicy)",
                    ));
                }
                apply_protected_key_dacl(prov, &guard, scope)?;
                #[allow(
                    unsafe_code,
                    reason = "Finalize persisted TPM P-256 key inside CNG PCP."
                )]
                // SAFETY: guard.0 is a valid key handle created in this provider.
                let fin_hr = unsafe { NCryptFinalizeKey(guard.0, NCRYPT_SILENT_FLAG) };
                if fin_hr == HR_NTE_EXISTS {
                    drop(guard);
                    open_pcp_key_handle(prov, &key_w, flags)
                        .map_err(|hr| map_hresult(hr, scope, "NCryptOpenKey"))?
                } else if fin_hr != 0 {
                    return Err(map_hresult(fin_hr, scope, "NCryptFinalizeKey"));
                } else {
                    guard
                }
            }
        }
        Err(hr) => return Err(map_hresult(hr, scope, "NCryptOpenKey")),
    };

    verify_non_exportable(&key, true)?;
    verify_protected_cng_dacl(prov, &key, scope)?;
    Ok(key)
}
