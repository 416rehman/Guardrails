// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Platform-native binary code signature verification (`D-22`):
//! - Windows: offline cache-only `WinVerifyTrust` Authenticode check
//! - macOS: `Security.framework` `SecStaticCode` check
//! - Linux: OpenPGP detached Ed25519 signature verification

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::PeerError;
use crate::fs_open::{OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file};
use crate::fs_open_trust::verify_open_file_trust;
use crate::openpgp::verify_detached_openpgp;

const MAX_BINARY_SIG_FILE_BYTES: usize = 64 * 1024;
pub const MAX_OPENPGP_KEYRING_BYTES: usize = 64 * 1024;
const MAX_SIGNED_BINARY_BYTES: usize = 64 * 1024 * 1024;
const PLUGIN_PGP_KEYRING_ENV: &str = "GRDR_PLUGIN_PGP_KEYRING";

/// Verification result for a platform-native executable or shared binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BinarySignatureOutcome {
    Verified { platform: String, signer: String },
    MissingSignature(String),
    UntrustedChain(String),
    InvalidSignature(String),
}

impl BinarySignatureOutcome {
    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

/// Verify a staged binary using the host OS's native signature mechanism without network fetches.
pub fn verify_platform_binary_signature(
    binary_path: &Path,
    detached_sig_path: Option<&Path>,
    pgp_keyring: Option<&[u8]>,
) -> Result<BinarySignatureOutcome, PeerError> {
    check_no_ancestor_symlinks(binary_path)?;
    #[cfg(windows)]
    {
        let _ = (detached_sig_path, pgp_keyring);
        verify_windows_authenticode_cache_only(binary_path)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (detached_sig_path, pgp_keyring);
        crate::binary_sig_darwin::verify_macos_sec_static_code(binary_path)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        verify_linux_openpgp_binary(binary_path, detached_sig_path, pgp_keyring)
    }
}

/// Verify a Linux ELF binary against an OpenPGP detached signature and keyring.
pub fn verify_linux_openpgp_binary(
    binary_path: &Path,
    detached_sig_path: Option<&Path>,
    pgp_keyring: Option<&[u8]>,
) -> Result<BinarySignatureOutcome, PeerError> {
    let payload = read_bounded_nofollow(binary_path, MAX_SIGNED_BINARY_BYTES)?;
    let sig_path = match detached_sig_path {
        Some(p) => p.to_path_buf(),
        None => {
            let asc = binary_path.with_extension(append_ext(binary_path, "asc"));
            let sig = binary_path.with_extension(append_ext(binary_path, "sig"));
            if fs::symlink_metadata(&sig).is_ok() {
                sig
            } else if fs::symlink_metadata(&asc).is_ok() {
                asc
            } else {
                return Ok(BinarySignatureOutcome::MissingSignature(format!(
                    "missing detached OpenPGP signature for {}",
                    binary_path.display()
                )));
            }
        }
    };
    let sig_bytes = match read_bounded_nofollow(&sig_path, MAX_BINARY_SIG_FILE_BYTES) {
        Ok(b) => b,
        Err(_) => {
            return Ok(BinarySignatureOutcome::MissingSignature(format!(
                "unreadable OpenPGP signature `{}`",
                sig_path.display()
            )));
        }
    };
    let Some(keyring) = pgp_keyring else {
        return Ok(BinarySignatureOutcome::UntrustedChain(
            "OpenPGP verification keyring not supplied".into(),
        ));
    };
    match verify_detached_openpgp(&payload, &sig_bytes, keyring) {
        Ok(key) => {
            let fp: String = key.iter().map(|b| format!("{b:02x}")).collect();
            Ok(BinarySignatureOutcome::Verified {
                platform: "linux-openpgp".into(),
                signer: format!("openpgp:{fp}"),
            })
        }
        Err(err) => Ok(BinarySignatureOutcome::InvalidSignature(err.to_string())),
    }
}

/// Resolve and verify an OpenPGP keyring from explicit config, `GRDR_PLUGIN_PGP_KEYRING`, or colocated `.pgp`/`.gpg`.
pub fn resolve_trusted_openpgp_keyring(
    binary_path: &Path,
    explicit_keyring_path: Option<&Path>,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, PeerError> {
    if let Some(explicit) = explicit_keyring_path {
        return read_bounded_trusted_nofollow(explicit, max_bytes).map(Some);
    }
    if let Some(raw_env) = std::env::var_os(PLUGIN_PGP_KEYRING_ENV) {
        let trimmed = raw_env.to_string_lossy();
        let trimmed = trimmed.trim();
        if !trimmed.is_empty() {
            return read_bounded_trusted_nofollow(Path::new(trimmed), max_bytes).map(Some);
        }
    }
    for suffix in ["pgp", "gpg"] {
        let candidate = binary_path.with_extension(append_ext(binary_path, suffix));
        if fs::symlink_metadata(&candidate).is_ok() {
            return read_bounded_trusted_nofollow(&candidate, max_bytes).map(Some);
        }
    }
    Ok(None)
}

/// Locate a trust-verified colocated detached OpenPGP signature (`<binary>.sig` or `<binary>.asc`).
pub fn resolve_trusted_openpgp_sig(binary_path: &Path) -> Result<Option<PathBuf>, PeerError> {
    for suffix in ["sig", "asc"] {
        let candidate = binary_path.with_extension(append_ext(binary_path, suffix));
        if fs::symlink_metadata(&candidate).is_ok() {
            check_no_ancestor_symlinks(&candidate)?;
            let opened = open_nofollow_file(&candidate, OpenNofollowAccess::ReadOnly, 0o600)?;
            verify_open_file_trust(&opened, false)?;
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn read_bounded_trusted_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, PeerError> {
    check_no_ancestor_symlinks(path)?;
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)?;
    verify_open_file_trust(&file, false)?;
    read_bounded_from_file(file, path, max_bytes)
}

fn append_ext(path: &Path, suffix: &str) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some(existing) if !existing.is_empty() => format!("{existing}.{suffix}"),
        _ => suffix.to_owned(),
    }
}

fn read_bounded_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, PeerError> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)?;
    read_bounded_from_file(file, path, max_bytes)
}

fn read_bounded_from_file(
    file: fs::File,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, PeerError> {
    let cap = max_bytes.saturating_add(1);
    let mut out = Vec::new();
    file.take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut out)
        .map_err(|e| PeerError::Unverifiable(format!("read `{}`: {e}", path.display())))?;
    if out.len() > max_bytes {
        return Err(PeerError::Unverifiable(format!(
            "`{}` exceeds {} byte cap",
            path.display(),
            max_bytes
        )));
    }
    Ok(out)
}

#[cfg(windows)]
fn verify_windows_authenticode_cache_only(
    binary_path: &Path,
) -> Result<BinarySignatureOutcome, PeerError> {
    use std::ffi::c_void;
    use std::fs::OpenOptions;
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

    let meta = fs::symlink_metadata(binary_path)
        .map_err(|e| PeerError::Unverifiable(format!("stat `{}`: {e}", binary_path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PeerError::PathUnsafe(format!(
            "cannot verify non-regular binary `{}`",
            binary_path.display()
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(binary_path)
        .map_err(|e| PeerError::Unverifiable(format!("open `{}`: {e}", binary_path.display())))?;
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
            match crate::win_tcb_signer::extract_wvt_leaf_signer_identity(wvt.data.h_wvt_state_data)
            {
                Ok(signer) => Ok(BinarySignatureOutcome::Verified {
                    platform: "windows-authenticode".into(),
                    signer,
                }),
                Err(why) => Ok(BinarySignatureOutcome::UntrustedChain(why.to_owned())),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_non_signed_binary_reports_missing_signature() {
        let dir = std::env::temp_dir().join(format!("grdr-binsig-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file_path = dir.join("unsigned-sample.bin");
        fs::write(&file_path, b"not-a-signed-binary").unwrap();

        let out = verify_platform_binary_signature(&file_path, None, None).unwrap();
        assert!(!out.is_verified());

        #[cfg(windows)]
        if let Ok(current_exe) = std::env::current_exe() {
            let exe_out = verify_platform_binary_signature(&current_exe, None, None).unwrap();
            assert!(
                matches!(exe_out, BinarySignatureOutcome::MissingSignature(_)),
                "expected unsigned PE binary to report MissingSignature, got {exe_out:?}"
            );
        }

        let linux_out = verify_linux_openpgp_binary(&file_path, None, None).unwrap();
        assert!(matches!(
            linux_out,
            BinarySignatureOutcome::MissingSignature(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_openpgp_returns_full_pubkey_identity_and_resolves_trusted_keyring() {
        use grdr_crypto::SigningKeypair;
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!("grdr-binsig-openpgp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin_path = dir.join("plugin.bin");
        let sig_path = dir.join("plugin.bin.sig");
        let pgp_path = dir.join("plugin.bin.pgp");
        let payload = b"guardrails-plugin-image";
        fs::write(&bin_path, payload).unwrap();

        let kp = SigningKeypair::generate().unwrap();
        let keyring_bytes = crate::openpgp::tests::build_v4_pubkey_packet(&kp);
        let sig_bytes = crate::openpgp::tests::build_v4_detached_sig_packet(&kp, payload);

        for (path, bytes) in [(&sig_path, &sig_bytes), (&pgp_path, &keyring_bytes)] {
            let mut f =
                open_nofollow_file(path, OpenNofollowAccess::TruncateCreate, 0o600).unwrap();
            f.write_all(bytes).unwrap();
            #[cfg(windows)]
            {
                use std::os::windows::io::AsHandle as _;
                crate::win_peer::restrict_windows_file_handle_dacl(f.as_handle()).unwrap();
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        }

        let resolved_keyring =
            resolve_trusted_openpgp_keyring(&bin_path, None, MAX_OPENPGP_KEYRING_BYTES)
                .unwrap()
                .expect("colocated .pgp keyring resolved");
        let resolved_sig = resolve_trusted_openpgp_sig(&bin_path)
            .unwrap()
            .expect("colocated .sig resolved");
        let out =
            verify_linux_openpgp_binary(&bin_path, Some(&resolved_sig), Some(&resolved_keyring))
                .unwrap();
        let expected_hex: String = kp
            .public_key_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            out,
            BinarySignatureOutcome::Verified {
                platform: "linux-openpgp".into(),
                signer: format!("openpgp:{expected_hex}"),
            }
        );

        let wrong_kp = SigningKeypair::generate().unwrap();
        let wrong_ring = crate::openpgp::tests::build_v4_pubkey_packet(&wrong_kp);
        let wrong_out =
            verify_linux_openpgp_binary(&bin_path, Some(&resolved_sig), Some(&wrong_ring)).unwrap();
        assert!(matches!(
            wrong_out,
            BinarySignatureOutcome::InvalidSignature(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_authenticode_returns_leaf_cert_sha256_not_file_path() {
        let candidates = [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\nodejs\node.exe",
        ];
        let Some(sample) = candidates.iter().map(Path::new).find(|p| p.is_file()) else {
            return;
        };
        let out = verify_platform_binary_signature(sample, None, None).unwrap();
        match out {
            BinarySignatureOutcome::Verified { platform, signer } => {
                assert_eq!(platform, "windows-authenticode");
                assert_ne!(signer, sample.display().to_string());
                let thumb = signer
                    .strip_prefix("authenticode:sha256:")
                    .expect("authenticode sha256 prefix");
                assert_eq!(thumb.len(), 64);
                assert!(thumb.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            other => panic!(
                "expected verified Authenticode signer for {}, got {other:?}",
                sample.display()
            ),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_codesign_returns_team_or_cert_thumbprint_not_file_path() {
        let sample = Path::new("/usr/bin/true");
        if !sample.is_file() {
            return;
        }
        let out = verify_platform_binary_signature(sample, None, None).unwrap();
        match out {
            BinarySignatureOutcome::Verified { platform, signer } => {
                assert_eq!(platform, "macos-sec-static-code");
                assert_ne!(signer, sample.display().to_string());
                assert!(
                    signer.starts_with("apple-team:") || signer.starts_with("codesign:sha256:"),
                    "unexpected macOS signer format: {signer}"
                );
            }
            other => panic!("expected verified macOS signer for /usr/bin/true, got {other:?}"),
        }
    }
}
