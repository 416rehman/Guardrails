// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS-specific native binary code signature verification backends (`D-22`).

use std::path::Path;

use crate::PeerError;
use crate::binary_sig::{BinarySignatureOutcome, BinarySignaturePin};

#[cfg(windows)]
pub(crate) fn verify_windows_authenticode_cache_only(
    binary_path: &Path,
    pinned_file: Option<&std::fs::File>,
    pin: &BinarySignaturePin<'_>,
) -> Result<BinarySignatureOutcome, PeerError> {
    use crate::binary_sig::{
        validate_windows_authenticode_claims, validate_windows_authenticode_pin,
    };
    use std::ffi::c_void;
    use std::fs::{self, OpenOptions};
    use std::mem::size_of;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_REVOCATION_CHECK_NONE: u32 = 0x0010;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;
    const TRUST_E_NOSIGNATURE: i32 = -2_146_762_496;
    const CERT_E_UNTRUSTEDROOT: i32 = -2_146_762_487;
    const CERT_E_CHAINING: i32 = -2_146_762_486;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: HANDLE,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        union_ptr: *mut c_void,
        dw_state_action: u32,
        h_wvt_state_data: HANDLE,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    struct WvtGuard {
        action: Guid,
        data: WinTrustData,
        active: bool,
    }

    impl Drop for WvtGuard {
        #[allow(
            unsafe_code,
            reason = "Closes WinVerifyTrust verification handle on drop"
        )]
        fn drop(&mut self) {
            if self.active && !self.data.h_wvt_state_data.is_null() {
                self.data.dw_state_action = WTD_STATEACTION_CLOSE;
                // SAFETY: `self.data` matches the open verification state created by `WTD_STATEACTION_VERIFY`.
                unsafe {
                    let _ = WinVerifyTrust(
                        null_mut(),
                        &self.action,
                        (&mut self.data as *mut WinTrustData).cast(),
                    );
                }
                self.active = false;
            }
        }
    }

    #[allow(
        unsafe_code,
        reason = "Win32 WinVerifyTrust offline Authenticode ABI bindings"
    )]
    #[link(name = "wintrust")]
    unsafe extern "system" {
        fn WinVerifyTrust(hwnd: HANDLE, pg_action_id: *const Guid, p_wvt_data: *mut c_void) -> i32;
    }

    if let Err(reason) = validate_windows_authenticode_pin(pin) {
        return Ok(BinarySignatureOutcome::UntrustedChain(reason));
    }

    let owned_file;
    let file = match pinned_file {
        Some(existing) => existing,
        None => {
            let meta = fs::symlink_metadata(binary_path).map_err(|e| {
                PeerError::Unverifiable(format!("stat `{}`: {e}", binary_path.display()))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PeerError::PathUnsafe(format!(
                    "cannot verify non-regular binary `{}`",
                    binary_path.display()
                )));
            }
            owned_file = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(binary_path)
                .map_err(|e| {
                    PeerError::Unverifiable(format!("open `{}`: {e}", binary_path.display()))
                })?;
            &owned_file
        }
    };
    let handle = file.as_raw_handle() as HANDLE;
    let open_dos = crate::win_tcb_trust::final_path_by_handle(handle, 0).ok_or_else(|| {
        PeerError::PathUnsafe(format!(
            "cannot resolve final path of `{}`",
            binary_path.display()
        ))
    })?;
    let mut path_w: Vec<u16> = open_dos.encode_utf16().collect();
    path_w.push(0);

    let mut file_info = WinTrustFileInfo {
        cb_struct: u32::try_from(size_of::<WinTrustFileInfo>()).unwrap_or(0),
        pcwsz_file_path: path_w.as_ptr(),
        h_file: handle,
        pg_known_subject: null(),
    };
    let action = Guid {
        data1: 0x00aa_c56b,
        data2: 0xcd44,
        data3: 0x11d0,
        data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };
    let mut wvt = WvtGuard {
        action,
        data: WinTrustData {
            cb_struct: u32::try_from(size_of::<WinTrustData>()).unwrap_or(0),
            p_policy_callback_data: null_mut(),
            p_sip_client_data: null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_FILE,
            union_ptr: (&mut file_info as *mut WinTrustFileInfo).cast(),
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: null_mut(),
            pwsz_url_reference: null_mut(),
            dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dw_ui_context: 0,
            p_signature_settings: null_mut(),
        },
        active: true,
    };

    #[allow(
        unsafe_code,
        reason = "Executes cache-only WinVerifyTrust Authenticode check on opened HANDLE"
    )]
    // SAFETY: `wvt.action` and `wvt.data` refer to live stack structures and open `handle`.
    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &wvt.action,
            (&mut wvt.data as *mut WinTrustData).cast(),
        )
    };
    match status {
        0 => {
            let limits = grdr_schema::limits::load_embedded_limits()
                .map_err(|e| PeerError::Unverifiable(format!("load embedded limits: {e}")))?;
            let max_cert_bytes = usize::try_from(limits.server.tls.max_pem_bytes)
                .map_err(|_| PeerError::Unverifiable("max_pem_bytes overflows usize".into()))?;
            let Some(leaf) = crate::win_tcb_signer::read_wvt_leaf_signer(
                wvt.data.h_wvt_state_data,
                max_cert_bytes,
            ) else {
                return Ok(BinarySignatureOutcome::UntrustedChain(
                    "WinVerifyTrust state data lacked valid non-test leaf signer certificate"
                        .into(),
                ));
            };
            match validate_windows_authenticode_claims(
                &leaf.sha256_hex,
                &leaf.subject,
                leaf.is_test_cert,
                pin,
            ) {
                Ok(signer) => Ok(BinarySignatureOutcome::Verified {
                    platform: "windows-authenticode".into(),
                    signer,
                }),
                Err(rejected) => Ok(rejected),
            }
        }
        s if s == TRUST_E_NOSIGNATURE => Ok(BinarySignatureOutcome::MissingSignature(format!(
            "binary `{}` has no Windows Authenticode signature",
            binary_path.display()
        ))),
        s if s == CERT_E_UNTRUSTEDROOT || s == CERT_E_CHAINING => {
            Ok(BinarySignatureOutcome::UntrustedChain(format!(
                "WinVerifyTrust cache-only chain untrusted (0x{s:08x})"
            )))
        }
        other => Ok(BinarySignatureOutcome::InvalidSignature(format!(
            "WinVerifyTrust rejected binary `{}` (0x{other:08x})",
            binary_path.display()
        ))),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn verify_macos_sec_static_code(
    binary_path: &Path,
    pin: &BinarySignaturePin<'_>,
) -> Result<BinarySignatureOutcome, PeerError> {
    use crate::binary_sig::{
        build_macos_requirement_dsl, matches_macos_signing_id_prefix, validate_macos_pin,
    };
    use std::ffi::{c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::ptr::null;

    const ERR_SEC_CS_UNSIGNED: i32 = -67062;
    const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
    const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
    const K_SEC_CS_CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
    const K_SEC_CS_CHECK_NESTED_CODE: u32 = 1 << 3;
    const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 4;
    const K_SEC_CS_RESTRICT_SYMLINKS: u32 = 1 << 7;
    const K_SEC_CS_STRICT_FLAGS: u32 = K_SEC_CS_CHECK_ALL_ARCHITECTURES
        | K_SEC_CS_CHECK_NESTED_CODE
        | K_SEC_CS_STRICT_VALIDATE
        | K_SEC_CS_RESTRICT_SYMLINKS;
    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[allow(
        unsafe_code,
        reason = "CoreFoundation URL, string, dictionary, and release ABI bindings"
    )]
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: *const c_void,
            buffer: *const u8,
            buf_len: isize,
            is_directory: u8,
        ) -> *const c_void;
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    #[allow(
        unsafe_code,
        non_upper_case_globals,
        reason = "Apple Security.framework SecStaticCode and requirement verification ABI bindings"
    )]
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecCodeInfoIdentifier: *const c_void;
        static kSecCodeInfoTeamIdentifier: *const c_void;
        fn SecStaticCodeCreateWithPath(
            path: *const c_void,
            flags: u32,
            static_code: *mut *const c_void,
        ) -> i32;
        fn SecRequirementCreateWithString(
            text: *const c_void,
            flags: u32,
            requirement: *mut *const c_void,
        ) -> i32;
        fn SecCodeCheckValidityWithErrors(
            code: *const c_void,
            flags: u32,
            requirement: *const c_void,
            errors: *mut *const c_void,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: *const c_void,
            flags: u32,
            information: *mut *const c_void,
        ) -> i32;
    }

    struct CfGuard(*const c_void);
    impl Drop for CfGuard {
        #[allow(unsafe_code, reason = "Releases CoreFoundation object on drop")]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated/retained via CoreFoundation/Security APIs.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    let (team_id, id_prefix) = match validate_macos_pin(pin) {
        Ok(v) => v,
        Err(reason) => return Ok(BinarySignatureOutcome::UntrustedChain(reason)),
    };
    let req_dsl = match build_macos_requirement_dsl(team_id, id_prefix) {
        Ok(s) => s,
        Err(reason) => return Ok(BinarySignatureOutcome::UntrustedChain(reason)),
    };

    let raw_bytes = binary_path.as_os_str().as_bytes();
    let len = isize::try_from(raw_bytes.len())
        .map_err(|_| PeerError::PathUnsafe("macOS path exceeds isize".into()))?;
    #[allow(
        unsafe_code,
        reason = "Creates CFURL from validated non-symlink binary path bytes"
    )]
    // SAFETY: `raw_bytes` points to valid path bytes of length `len` for this call.
    let url =
        unsafe { CFURLCreateFromFileSystemRepresentation(null(), raw_bytes.as_ptr(), len, 0) };
    if url.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "CFURLCreateFromFileSystemRepresentation failed for `{}`",
            binary_path.display()
        )));
    }
    let _url_guard = CfGuard(url);

    let mut static_code: *const c_void = null();
    #[allow(
        unsafe_code,
        reason = "Creates SecStaticCode handle for offline validity verification"
    )]
    // SAFETY: `url` is a valid non-null CFURLRef and `static_code` receives the created handle.
    let create_rc =
        unsafe { SecStaticCodeCreateWithPath(url, K_SEC_CS_DEFAULT_FLAGS, &mut static_code) };
    if create_rc != 0 || static_code.is_null() {
        return Ok(BinarySignatureOutcome::InvalidSignature(format!(
            "SecStaticCodeCreateWithPath failed with OSStatus {create_rc}"
        )));
    }
    let _code_guard = CfGuard(static_code);

    let req_len = isize::try_from(req_dsl.len())
        .map_err(|_| PeerError::Unverifiable("macOS requirement string exceeds isize".into()))?;
    #[allow(
        unsafe_code,
        reason = "Creates CFStringRef holding designated Apple code signing requirement DSL"
    )]
    // SAFETY: `req_dsl` points to valid UTF-8 bytes of length `req_len`.
    let req_cf_str = unsafe {
        CFStringCreateWithBytes(
            null(),
            req_dsl.as_bytes().as_ptr(),
            req_len,
            CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    if req_cf_str.is_null() {
        return Err(PeerError::Unverifiable(
            "CFStringCreateWithBytes failed for macOS requirement".into(),
        ));
    }
    let _req_str_guard = CfGuard(req_cf_str);

    let mut requirement: *const c_void = null();
    #[allow(
        unsafe_code,
        reason = "Compiles pinned designated SecRequirementRef for Developer ID and Team ID"
    )]
    // SAFETY: `req_cf_str` is a valid non-null CFStringRef and `requirement` receives a retained handle.
    let req_rc = unsafe {
        SecRequirementCreateWithString(req_cf_str, K_SEC_CS_DEFAULT_FLAGS, &mut requirement)
    };
    if req_rc != 0 || requirement.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "SecRequirementCreateWithString failed with OSStatus {req_rc}"
        )));
    }
    let _req_guard = CfGuard(requirement);

    let mut err_ref: *const c_void = null();
    #[allow(
        unsafe_code,
        reason = "Verifies SecStaticCode Mach-O signature with strict validation and pinned requirement"
    )]
    // SAFETY: `static_code` and `requirement` are valid retained handles; `err_ref` receives any error CFTypeRef.
    let check_rc = unsafe {
        SecCodeCheckValidityWithErrors(
            static_code,
            K_SEC_CS_STRICT_FLAGS,
            requirement,
            &mut err_ref,
        )
    };
    let _err_guard = CfGuard(err_ref);

    match check_rc {
        0 => {
            let mut info_dict: *const c_void = null();
            #[allow(
                unsafe_code,
                reason = "Reads signing identifier and Team ID metadata from verified SecStaticCodeRef"
            )]
            // SAFETY: `static_code` is valid and `info_dict` receives a retained CFDictionaryRef released by CfGuard.
            let info_rc = unsafe {
                SecCodeCopySigningInformation(
                    static_code,
                    K_SEC_CS_SIGNING_INFORMATION,
                    &mut info_dict,
                )
            };
            if info_rc != 0 || info_dict.is_null() {
                return Ok(BinarySignatureOutcome::UntrustedChain(format!(
                    "SecCodeCopySigningInformation failed with OSStatus {info_rc}"
                )));
            }
            let _dict_guard = CfGuard(info_dict);
            let read_dict_str = |key: *const c_void| -> Option<String> {
                #[allow(
                    unsafe_code,
                    reason = "Copies string metadata entry from retained SecStaticCode signing info dictionary"
                )]
                // SAFETY: `info_dict` is valid and `key` is an Apple constant CFStringRef; `buf` holds 512 writable bytes.
                unsafe {
                    let cf_val = CFDictionaryGetValue(info_dict, key);
                    if cf_val.is_null() {
                        return None;
                    }
                    let mut buf = [0u8; 512];
                    let ok = CFStringGetCString(
                        cf_val,
                        buf.as_mut_ptr().cast::<c_char>(),
                        isize::try_from(buf.len()).unwrap_or(512),
                        CF_STRING_ENCODING_UTF8,
                    );
                    if ok == 0 {
                        return None;
                    }
                    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    String::from_utf8(buf.get(..nul)?.to_vec()).ok()
                }
            };

            #[allow(
                unsafe_code,
                reason = "Reads constant Apple CFStringRef keys kSecCodeInfoTeamIdentifier and kSecCodeInfoIdentifier"
            )]
            // SAFETY: Constant symbols exported by Apple Security.framework.
            let (team_key, id_key) =
                unsafe { (kSecCodeInfoTeamIdentifier, kSecCodeInfoIdentifier) };

            let actual_team = read_dict_str(team_key);
            if actual_team.as_deref() != Some(team_id) {
                return Ok(BinarySignatureOutcome::UntrustedChain(
                    "macOS Team ID metadata did not match pinned Team ID".into(),
                ));
            }
            let actual_id = read_dict_str(id_key);
            if let Some(prefix) = id_prefix
                && !actual_id
                    .as_deref()
                    .is_some_and(|id| matches_macos_signing_id_prefix(id, prefix))
            {
                return Ok(BinarySignatureOutcome::UntrustedChain(format!(
                    "macOS signing identifier `{}` does not match pinned prefix `{prefix}`",
                    actual_id.unwrap_or_default()
                )));
            }
            Ok(BinarySignatureOutcome::Verified {
                platform: "macos-sec-static-code".into(),
                signer: format!("{team_id}:{}", actual_id.unwrap_or_default()),
            })
        }
        ERR_SEC_CS_UNSIGNED => Ok(BinarySignatureOutcome::MissingSignature(format!(
            "Mach-O binary `{}` is unsigned",
            binary_path.display()
        ))),
        other => Ok(BinarySignatureOutcome::InvalidSignature(format!(
            "SecCodeCheckValidity failed with OSStatus {other}"
        ))),
    }
}
