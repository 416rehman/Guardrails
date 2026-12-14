// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! macOS `SecStaticCode` binary signature and publisher identity extraction (`D-22`).

use std::ffi::{CStr, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::PeerError;
use crate::binary_sig::BinarySignatureOutcome;

const ERR_SEC_CS_UNSIGNED: i32 = -67062;
const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
const CS_ADHOC: u32 = 0x0000_0002;
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const MAX_LEAF_CERT_DER_BYTES: usize = 65_536;

#[allow(unsafe_code, reason = "CoreFoundation release and lookup ABI bindings")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: *const c_void,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> *mut c_void;
    fn CFRelease(cf: *const c_void);
    fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(the_array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
    fn CFDataGetLength(the_data: *const c_void) -> isize;
    fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
}

#[allow(
    unsafe_code,
    non_upper_case_globals,
    reason = "Apple Security.framework SecStaticCode offline validation and signing-info bindings"
)]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecCodeInfoFlags: *const c_void;
    static kSecCodeInfoTeamIdentifier: *const c_void;
    static kSecCodeInfoCertificates: *const c_void;
    fn SecStaticCodeCreateWithPath(
        path: *const c_void,
        flags: u32,
        static_code: *mut *mut c_void,
    ) -> i32;
    fn SecCodeCheckValidityWithErrors(
        code: *const c_void,
        flags: u32,
        requirement: *const c_void,
        errors: *mut *mut c_void,
    ) -> i32;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut *const c_void,
    ) -> i32;
    fn SecCertificateCopyData(certificate: *const c_void) -> *mut c_void;
}

struct CfGuard(*mut c_void);

impl Drop for CfGuard {
    #[allow(unsafe_code, reason = "Releases CoreFoundation object on drop")]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated/retained via CoreFoundation/Security APIs.
            unsafe { CFRelease(self.0) };
        }
    }
}

pub(crate) fn verify_macos_sec_static_code(
    binary_path: &Path,
) -> Result<BinarySignatureOutcome, PeerError> {
    let raw_bytes = binary_path.as_os_str().as_bytes();
    let len = isize::try_from(raw_bytes.len())
        .map_err(|_| PeerError::PathUnsafe("macOS path exceeds isize".into()))?;
    #[allow(
        unsafe_code,
        reason = "Creates CFURL from validated non-symlink binary path bytes"
    )]
    let url = {
        // SAFETY: `raw_bytes` points to valid path bytes of length `len` for this call.
        unsafe { CFURLCreateFromFileSystemRepresentation(null(), raw_bytes.as_ptr(), len, 0) }
    };
    if url.is_null() {
        return Err(PeerError::Unverifiable(format!(
            "CFURLCreateFromFileSystemRepresentation failed for `{}`",
            binary_path.display()
        )));
    }
    let _url_guard = CfGuard(url);

    let mut static_code: *mut c_void = null_mut();
    #[allow(
        unsafe_code,
        reason = "Creates SecStaticCode handle for offline validity verification"
    )]
    let create_rc = {
        // SAFETY: `url` is a valid non-null CFURLRef and `static_code` receives the created handle.
        unsafe { SecStaticCodeCreateWithPath(url, K_SEC_CS_DEFAULT_FLAGS, &mut static_code) }
    };
    if create_rc != 0 || static_code.is_null() {
        return Ok(BinarySignatureOutcome::InvalidSignature(format!(
            "SecStaticCodeCreateWithPath failed with OSStatus {create_rc}"
        )));
    }
    let _code_guard = CfGuard(static_code);

    let mut err_ref: *mut c_void = null_mut();
    #[allow(
        unsafe_code,
        reason = "Verifies SecStaticCode Mach-O signature without online revocation"
    )]
    // SAFETY: `static_code` is a valid SecStaticCodeRef and `err_ref` receives any error CFTypeRef.
    let check_rc = unsafe {
        SecCodeCheckValidityWithErrors(static_code, K_SEC_CS_DEFAULT_FLAGS, null(), &mut err_ref)
    };
    let _err_guard = CfGuard(err_ref);

    match check_rc {
        0 => Ok(extract_macos_signer_identity(static_code)),
        ERR_SEC_CS_UNSIGNED => Ok(BinarySignatureOutcome::MissingSignature(format!(
            "Mach-O binary `{}` is unsigned",
            binary_path.display()
        ))),
        other => Ok(BinarySignatureOutcome::InvalidSignature(format!(
            "SecCodeCheckValidity failed with OSStatus {other}"
        ))),
    }
}

#[allow(
    unsafe_code,
    reason = "Reads Team ID or leaf certificate DER SHA-256 from verified SecStaticCode signing info"
)]
fn extract_macos_signer_identity(static_code: *const c_void) -> BinarySignatureOutcome {
    let mut info_dict: *const c_void = null();
    // SAFETY: `static_code` passed validity check and `info_dict` receives a retained CFDictionaryRef.
    let info_rc = unsafe {
        SecCodeCopySigningInformation(static_code, K_SEC_CS_SIGNING_INFORMATION, &mut info_dict)
    };
    if info_rc != 0 || info_dict.is_null() {
        return BinarySignatureOutcome::UntrustedChain(format!(
            "SecCodeCopySigningInformation failed with OSStatus {info_rc}"
        ));
    }
    let _info_guard = CfGuard(info_dict.cast_mut());

    // SAFETY: `info_dict` is a valid retained CFDictionaryRef and keys are constant CFStringRefs.
    unsafe {
        if let Some(flags) = cfnumber_to_u32(CFDictionaryGetValue(info_dict, kSecCodeInfoFlags))
            && (flags & CS_ADHOC) != 0
        {
            return BinarySignatureOutcome::UntrustedChain(
                "Mach-O binary has an ad-hoc signature without a trusted publisher".into(),
            );
        }
        if let Some(team_id) =
            cfstring_to_rust(CFDictionaryGetValue(info_dict, kSecCodeInfoTeamIdentifier))
            && !team_id.trim().is_empty()
        {
            return BinarySignatureOutcome::Verified {
                platform: "macos-sec-static-code".into(),
                signer: format!("apple-team:{}", team_id.trim()),
            };
        }
        if let Some(thumbprint) =
            leaf_cert_sha256(CFDictionaryGetValue(info_dict, kSecCodeInfoCertificates))
        {
            return BinarySignatureOutcome::Verified {
                platform: "macos-sec-static-code".into(),
                signer: format!("codesign:sha256:{thumbprint}"),
            };
        }
    }
    BinarySignatureOutcome::UntrustedChain(
        "Mach-O code signature lacks both a Team ID and leaf certificate".into(),
    )
}

#[allow(
    unsafe_code,
    reason = "Reads u32 signing flags from borrowed CFNumberRef"
)]
unsafe fn cfnumber_to_u32(cf_num: *const c_void) -> Option<u32> {
    if cf_num.is_null() {
        return None;
    }
    // SAFETY: `cf_num` is non-null inside retained signing info dictionary.
    if unsafe { CFGetTypeID(cf_num) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out: i64 = 0;
    // SAFETY: `cf_num` is a CFNumberRef and `out` points to initialized stack storage.
    let ok = unsafe {
        CFNumberGetValue(
            cf_num,
            K_CF_NUMBER_SINT64_TYPE,
            (&mut out as *mut i64).cast::<c_void>(),
        )
    };
    (ok != 0).then(|| u32::try_from(out).ok()).flatten()
}

#[allow(unsafe_code, reason = "Reads UTF-8 string from borrowed CFStringRef")]
unsafe fn cfstring_to_rust(cf_str: *const c_void) -> Option<String> {
    if cf_str.is_null() {
        return None;
    }
    // SAFETY: `cf_str` is non-null inside retained signing info dictionary.
    if unsafe { CFGetTypeID(cf_str) != CFStringGetTypeID() } {
        return None;
    }
    let mut buf = [0u8; 256];
    let len = isize::try_from(buf.len()).unwrap_or(256);
    // SAFETY: `cf_str` is a CFStringRef and `buf` holds `len` writable bytes.
    let ok = unsafe {
        CFStringGetCString(
            cf_str,
            buf.as_mut_ptr().cast::<c_char>(),
            len,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return None;
    }
    let cstr = CStr::from_bytes_until_nul(&buf).ok()?;
    cstr.to_str().ok().map(str::to_owned)
}

#[allow(
    unsafe_code,
    reason = "Hashes leaf SecCertificateRef DER bytes from kSecCodeInfoCertificates"
)]
unsafe fn leaf_cert_sha256(cert_array: *const c_void) -> Option<String> {
    if cert_array.is_null() {
        return None;
    }
    // SAFETY: `cert_array` is non-null inside retained signing info dictionary.
    if unsafe { CFGetTypeID(cert_array) != CFArrayGetTypeID() } {
        return None;
    }
    // SAFETY: `cert_array` is a CFArrayRef; check count >= 1 before indexing 0.
    let count = unsafe { CFArrayGetCount(cert_array) };
    if count <= 0 {
        return None;
    }
    // SAFETY: index 0 is within `0..count`.
    let leaf_cert = unsafe { CFArrayGetValueAtIndex(cert_array, 0) };
    if leaf_cert.is_null() {
        return None;
    }
    // SAFETY: `leaf_cert` is a SecCertificateRef; `SecCertificateCopyData` returns retained CFDataRef.
    let der_data = unsafe { SecCertificateCopyData(leaf_cert) };
    if der_data.is_null() {
        return None;
    }
    let _data_guard = CfGuard(der_data);
    // SAFETY: `der_data` is a live CFDataRef.
    let der_len_signed = unsafe { CFDataGetLength(der_data) };
    let der_len = usize::try_from(der_len_signed).ok()?;
    if der_len == 0 || der_len > MAX_LEAF_CERT_DER_BYTES {
        return None;
    }
    // SAFETY: `der_data` holds `der_len` readable DER bytes.
    let ptr = unsafe { CFDataGetBytePtr(der_data) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is valid for `der_len` readable bytes while `_data_guard` lives.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, der_len) };
    Some(grdr_crypto::sha256_hex(bytes))
}
