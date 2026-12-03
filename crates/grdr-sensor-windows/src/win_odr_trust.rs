// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA,
    CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CTL_USAGE,
    CertGetEnhancedKeyUsage, CertGetNameStringW, CertVerifyCertificateChainPolicy,
};
use windows_sys::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_CERT, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE, WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle,
};

const CODE_SIGNING_EKU_OID: &[u8] = b"1.3.6.1.5.5.7.3.3";

struct WinTrustStateGuard {
    action_guid: windows_sys::core::GUID,
    wtd: WINTRUST_DATA,
    open: bool,
}

impl Drop for WinTrustStateGuard {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        #[allow(
            unsafe_code,
            reason = "Release WinVerifyTrust state handle via WTD_STATEACTION_CLOSE."
        )]
        // SAFETY: Matches prior WTD_STATEACTION_VERIFY invocation on self.wtd.
        unsafe {
            let _ = WinVerifyTrust(
                std::ptr::null_mut(),
                &mut self.action_guid,
                (&mut self.wtd as *mut WINTRUST_DATA).cast(),
            );
        }
        self.open = false;
    }
}

pub(crate) fn verify_microsoft_authenticode(path: &Path) -> Result<bool, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot stat binary: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular binary for Authenticode".to_string());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| format!("cannot open binary non-reparse handle: {e}"))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    #[allow(
        unsafe_code,
        reason = "Verify opened file handle is not a reparse point or dir."
    )]
    // SAFETY: file holds an open Win32 file handle and info points to stack memory.
    let info_ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if info_ok == 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err("refusing reparse point or directory handle in WinVerifyTrust".to_string());
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: wide.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut guard = WinTrustStateGuard {
        action_guid: WINTRUST_ACTION_GENERIC_VERIFY_V2,
        wtd: WINTRUST_DATA {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..WINTRUST_DATA::default()
        },
        open: true,
    };

    #[allow(
        unsafe_code,
        reason = "Verify non-reparse binary Authenticode trust via WinVerifyTrust."
    )]
    // SAFETY: wide and file stay live across guard lifetime and pFile references stack file_info.
    let status = unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut guard.action_guid,
            (&mut guard.wtd as *mut WINTRUST_DATA).cast(),
        )
    };
    if status != 0 {
        return Ok(false);
    }

    Ok(verify_microsoft_signer_chain(guard.wtd.hWVTStateData))
}

fn verify_microsoft_signer_chain(state_data: HANDLE) -> bool {
    if state_data.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Extract verified Authenticode provider signer chain from WinVerifyTrust state."
    )]
    // SAFETY: state_data is active WVT state handle prior to WTD_STATEACTION_CLOSE.
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Query primary Authenticode signer from WVT provider data."
    )]
    // SAFETY: prov_data was verified non-null immediately above.
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if signer.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Read signer certificate chain count and context from CRYPT_PROVIDER_SGNR."
    )]
    // SAFETY: signer is non-null CRYPT_PROVIDER_SGNR owned by active WVT state.
    let (chain_len, chain_ctx) = unsafe { ((*signer).csCertChain, (*signer).pChainContext) };
    if chain_len == 0 || chain_ctx.is_null() {
        return false;
    }
    if !verify_microsoft_root_policy(chain_ctx) {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Inspect leaf certificate in verified Authenticode chain."
    )]
    // SAFETY: signer is active WVT signer with csCertChain > 0.
    let leaf = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    #[allow(
        unsafe_code,
        reason = "Inspect root certificate in verified Authenticode chain."
    )]
    // SAFETY: chain_len >= 1 so chain_len - 1 is in bounds.
    let root = unsafe { WTHelperGetProvCertFromChain(signer, chain_len.saturating_sub(1)) };
    leaf_has_code_signing_eku(leaf) && cert_matches_microsoft(leaf) && cert_matches_microsoft(root)
}

fn verify_microsoft_root_policy(chain_ctx: *const CERT_CHAIN_CONTEXT) -> bool {
    let para = CERT_CHAIN_POLICY_PARA {
        cbSize: u32::try_from(std::mem::size_of::<CERT_CHAIN_POLICY_PARA>()).unwrap_or(0),
        ..Default::default()
    };
    let mut status = CERT_CHAIN_POLICY_STATUS {
        cbSize: u32::try_from(std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>()).unwrap_or(0),
        ..Default::default()
    };
    #[allow(
        unsafe_code,
        reason = "Verify Authenticode certificate chain anchors to a trusted Microsoft root."
    )]
    // SAFETY: chain_ctx belongs to active WVT signer and para/status reside on stack.
    let ok = unsafe {
        CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            chain_ctx,
            &para,
            &mut status,
        )
    };
    ok != 0 && status.dwError == 0
}

fn prov_cert_context(prov_cert: *mut CRYPT_PROVIDER_CERT) -> Option<*const CERT_CONTEXT> {
    if prov_cert.is_null() {
        return None;
    }
    #[allow(
        unsafe_code,
        reason = "Read CERT_CONTEXT pointer from WVT CRYPT_PROVIDER_CERT."
    )]
    // SAFETY: prov_cert is non-null CRYPT_PROVIDER_CERT owned by WVT state.
    let ctx: *const CERT_CONTEXT = unsafe { (*prov_cert).pCert };
    (!ctx.is_null()).then_some(ctx)
}

fn leaf_has_code_signing_eku(prov_cert: *mut CRYPT_PROVIDER_CERT) -> bool {
    let Some(ctx) = prov_cert_context(prov_cert) else {
        return false;
    };
    let mut needed: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query required buffer size for leaf certificate Enhanced Key Usage."
    )]
    // SAFETY: ctx is non-null CERT_CONTEXT owned by WVT state and needed points to stack u32.
    let size_ok = unsafe { CertGetEnhancedKeyUsage(ctx, 0, std::ptr::null_mut(), &mut needed) };
    if size_ok == 0 || needed == 0 {
        return false;
    }
    let Ok(byte_len) = usize::try_from(needed) else {
        return false;
    };
    let words_len = byte_len.div_ceil(std::mem::size_of::<u64>()).max(1);
    let mut buf = vec![0u64; words_len];
    #[allow(unsafe_code, reason = "Read leaf certificate Enhanced Key Usage OIDs.")]
    // SAFETY: buf is 8-byte aligned and sized at least needed bytes.
    let ok = unsafe {
        CertGetEnhancedKeyUsage(ctx, 0, buf.as_mut_ptr().cast::<CTL_USAGE>(), &mut needed)
    };
    if ok == 0 {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Inspect CTL_USAGE OID array populated by CertGetEnhancedKeyUsage."
    )]
    // SAFETY: CertGetEnhancedKeyUsage succeeded and initialized CTL_USAGE inside buf.
    unsafe {
        let usage = &*buf.as_ptr().cast::<CTL_USAGE>();
        if usage.rgpszUsageIdentifier.is_null() {
            return false;
        }
        let count = usize::try_from(usage.cUsageIdentifier).unwrap_or(0);
        let oids = std::slice::from_raw_parts(usage.rgpszUsageIdentifier, count);
        oids.iter().any(|&oid_ptr| {
            !oid_ptr.is_null() && CStr::from_ptr(oid_ptr.cast()).to_bytes() == CODE_SIGNING_EKU_OID
        })
    }
}

fn cert_matches_microsoft(prov_cert: *mut CRYPT_PROVIDER_CERT) -> bool {
    let Some(ctx) = prov_cert_context(prov_cert) else {
        return false;
    };
    let mut buf = [0u16; 256];
    #[allow(
        unsafe_code,
        reason = "Read certificate display name via CertGetNameStringW."
    )]
    // SAFETY: ctx is non-null CERT_CONTEXT and buf has 256 writable UTF-16 elements.
    let written = unsafe {
        CertGetNameStringW(
            ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(256),
        )
    };
    if written <= 1 {
        return false;
    }
    let len = usize::try_from(written.saturating_sub(1)).unwrap_or(0);
    let name = buf
        .get(..len)
        .map(String::from_utf16_lossy)
        .unwrap_or_default();
    name.contains("Microsoft")
}
