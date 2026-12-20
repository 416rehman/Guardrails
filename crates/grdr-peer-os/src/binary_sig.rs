// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pinned platform-native binary code signature verification (`D-22`):
//! - Windows: offline cache-only `WinVerifyTrust` + leaf certificate SHA-256/subject pin
//! - macOS: `Security.framework` `SecStaticCode` + designated Apple Team ID requirement + signing ID prefix
//! - Linux: OpenPGP detached Ed25519 signature verification against pinned keyring bytes

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

pub use grdr_ports::dist::{
    DistTrust, is_valid_apple_team_id, is_valid_macos_signing_id_prefix, is_valid_sha256_lower_hex,
    load_embedded_dist_manifest, matches_macos_signing_id_prefix,
};

use crate::PeerError;
use crate::fs_open::{OpenNofollowAccess, check_no_ancestor_symlinks};
use crate::fs_open_trust::{open_trusted_nofollow_file, verify_parent_dir_trust};
use crate::openpgp::verify_detached_openpgp;

const MAX_BINARY_SIG_FILE_BYTES: usize = 64 * 1024;
pub const MAX_OPENPGP_KEYRING_BYTES: usize = 64 * 1024;
const MAX_SIGNED_BINARY_BYTES: usize = 64 * 1024 * 1024;
const PLUGIN_PGP_KEYRING_ENV: &str = "GRDR_PLUGIN_PGP_KEYRING";

/// Explicit per-OS publisher pin required for native binary signature verification (`D-22`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinarySignaturePin<'a> {
    pub windows_sha256_thumbprints: &'a [&'a str],
    pub windows_subjects: &'a [&'a str],
    pub macos_team_id: Option<&'a str>,
    pub macos_signing_id_prefix: Option<&'a str>,
    pub linux_pgp_keyring: Option<&'a [u8]>,
}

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

/// Verify a staged binary using the host OS's native signature mechanism and explicit publisher pin.
pub fn verify_platform_binary_signature(
    binary_path: &Path,
    detached_sig_path: Option<&Path>,
    pin: &BinarySignaturePin<'_>,
) -> Result<BinarySignatureOutcome, PeerError> {
    verify_platform_binary_signature_pinned(binary_path, None, detached_sig_path, pin)
}

/// Verify a staged binary, reusing an already-open `FILE_SHARE_READ` handle on platforms whose
/// native verifier accepts one (Windows Authenticode, Linux OpenPGP).
pub fn verify_platform_binary_signature_pinned(
    binary_path: &Path,
    pinned_file: Option<&fs::File>,
    detached_sig_path: Option<&Path>,
    pin: &BinarySignaturePin<'_>,
) -> Result<BinarySignatureOutcome, PeerError> {
    check_no_ancestor_symlinks(binary_path)?;
    verify_parent_dir_trust(binary_path, false)?;
    #[cfg(windows)]
    {
        let _ = detached_sig_path;
        crate::binary_sig_os::verify_windows_authenticode_cache_only(binary_path, pinned_file, pin)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (pinned_file, detached_sig_path);
        crate::binary_sig_os::verify_macos_sec_static_code(binary_path, pin)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = pinned_file;
        verify_linux_openpgp_binary(binary_path, detached_sig_path, pin.linux_pgp_keyring)
    }
}

/// Verify an already-opened pinned binary handle against detached OpenPGP signature bytes and keyring.
pub fn verify_linux_openpgp_binary_pinned(
    binary_file: &mut fs::File,
    binary_path: &Path,
    detached_sig_bytes: Option<&[u8]>,
    pgp_keyring: Option<&[u8]>,
) -> Result<BinarySignatureOutcome, PeerError> {
    let Some(keyring) = pgp_keyring.filter(|k| !k.is_empty()) else {
        return Ok(BinarySignatureOutcome::UntrustedChain(
            "OpenPGP verification keyring not supplied".into(),
        ));
    };
    binary_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| PeerError::Unverifiable(format!("seek `{}`: {e}", binary_path.display())))?;
    let payload = read_bounded_from_reader(binary_file, binary_path, MAX_SIGNED_BINARY_BYTES)?;
    binary_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| PeerError::Unverifiable(format!("rewind `{}`: {e}", binary_path.display())))?;
    let owned_sig;
    let sig_bytes = match detached_sig_bytes {
        Some(bytes) => bytes,
        None => match read_trusted_openpgp_sig(binary_path)? {
            Some(bytes) => {
                owned_sig = bytes;
                &owned_sig
            }
            None => {
                return Ok(BinarySignatureOutcome::MissingSignature(format!(
                    "missing detached OpenPGP signature for {}",
                    binary_path.display()
                )));
            }
        },
    };
    Ok(verify_openpgp_payload(&payload, sig_bytes, keyring))
}

/// Verify a Linux ELF binary against an OpenPGP detached signature and non-empty keyring.
pub fn verify_linux_openpgp_binary(
    binary_path: &Path,
    detached_sig_path: Option<&Path>,
    pgp_keyring: Option<&[u8]>,
) -> Result<BinarySignatureOutcome, PeerError> {
    let Some(keyring) = pgp_keyring.filter(|k| !k.is_empty()) else {
        return Ok(BinarySignatureOutcome::UntrustedChain(
            "OpenPGP verification keyring not supplied".into(),
        ));
    };
    let payload = read_bounded_trusted_nofollow(binary_path, MAX_SIGNED_BINARY_BYTES)?;
    let sig_bytes = match detached_sig_path {
        Some(p) => match read_bounded_trusted_nofollow(p, MAX_BINARY_SIG_FILE_BYTES) {
            Ok(b) => b,
            Err(PeerError::PathNotFound(_)) => {
                return Ok(BinarySignatureOutcome::MissingSignature(format!(
                    "unreadable OpenPGP signature `{}`",
                    p.display()
                )));
            }
            Err(err) => return Err(err),
        },
        None => match read_trusted_openpgp_sig(binary_path)? {
            Some(b) => b,
            None => {
                return Ok(BinarySignatureOutcome::MissingSignature(format!(
                    "missing detached OpenPGP signature for {}",
                    binary_path.display()
                )));
            }
        },
    };
    Ok(verify_openpgp_payload(&payload, &sig_bytes, keyring))
}

fn verify_openpgp_payload(
    payload: &[u8],
    sig_bytes: &[u8],
    keyring: &[u8],
) -> BinarySignatureOutcome {
    match verify_detached_openpgp(payload, sig_bytes, keyring) {
        Ok(key) => {
            let fp: String = key.iter().map(|b| format!("{b:02x}")).collect();
            BinarySignatureOutcome::Verified {
                platform: "linux-openpgp".into(),
                signer: format!("openpgp:{fp}"),
            }
        }
        Err(err) => BinarySignatureOutcome::InvalidSignature(err.to_string()),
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
            validate_env_keyring_path(trimmed)?;
            return read_bounded_trusted_nofollow(Path::new(trimmed), max_bytes).map(Some);
        }
    }
    for suffix in ["pgp", "gpg"] {
        let candidate = binary_path.with_extension(append_ext(binary_path, suffix));
        match read_bounded_trusted_nofollow(&candidate, max_bytes) {
            Ok(bytes) => return Ok(Some(bytes)),
            Err(PeerError::PathNotFound(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

fn validate_env_keyring_path(trimmed: &str) -> Result<(), PeerError> {
    let path = Path::new(trimmed);
    if trimmed.chars().any(|c| c == '\0' || c.is_control())
        || !path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
        || grdr_wire::endpoint::is_under_forbidden_temp_prefix(trimmed)
    {
        return Err(PeerError::PathUnsafe(format!(
            "{PLUGIN_PGP_KEYRING_ENV} must be a clean absolute path outside shared temporary directories"
        )));
    }
    Ok(())
}

/// Locate a trust-verified colocated detached OpenPGP signature (`<binary>.sig` or `<binary>.asc`).
pub fn resolve_trusted_openpgp_sig(binary_path: &Path) -> Result<Option<PathBuf>, PeerError> {
    for suffix in ["sig", "asc"] {
        let candidate = binary_path.with_extension(append_ext(binary_path, suffix));
        match open_trusted_nofollow_file(&candidate, OpenNofollowAccess::ReadOnly, 0o600, false) {
            Ok(_file) => return Ok(Some(candidate)),
            Err(PeerError::PathNotFound(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

/// Read a trust-verified colocated detached OpenPGP signature (`<binary>.sig` or `<binary>.asc`) from one open handle.
pub fn read_trusted_openpgp_sig(binary_path: &Path) -> Result<Option<Vec<u8>>, PeerError> {
    for suffix in ["sig", "asc"] {
        let candidate = binary_path.with_extension(append_ext(binary_path, suffix));
        match read_bounded_trusted_nofollow(&candidate, MAX_BINARY_SIG_FILE_BYTES) {
            Ok(bytes) => return Ok(Some(bytes)),
            Err(PeerError::PathNotFound(_)) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

fn read_bounded_trusted_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, PeerError> {
    let mut file = open_trusted_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600, false)?;
    read_bounded_from_reader(&mut file, path, max_bytes)
}

/// Pure-Rust validator checking Windows leaf Authenticode certificate claims against pinned allowlists.
pub fn validate_windows_authenticode_claims(
    leaf_sha256_hex: &str,
    subject: &str,
    is_test_cert: bool,
    pin: &BinarySignaturePin<'_>,
) -> Result<String, BinarySignatureOutcome> {
    if let Err(reason) = validate_windows_authenticode_pin(pin) {
        return Err(BinarySignatureOutcome::UntrustedChain(reason));
    }
    if is_test_cert {
        return Err(BinarySignatureOutcome::UntrustedChain(
            "Windows test-signed Authenticode certificate rejected".into(),
        ));
    }
    if !is_valid_sha256_lower_hex(leaf_sha256_hex) {
        return Err(BinarySignatureOutcome::UntrustedChain(
            "invalid Windows Authenticode leaf signer SHA-256 digest".into(),
        ));
    }
    let thumbprint_matched = pin.windows_sha256_thumbprints.iter().any(|expected| {
        grdr_crypto::constant_time_eq(expected.as_bytes(), leaf_sha256_hex.as_bytes())
    });
    if !thumbprint_matched {
        return Err(BinarySignatureOutcome::UntrustedChain(format!(
            "Windows Authenticode leaf cert thumbprint `{leaf_sha256_hex}` is not in pinned allowlist"
        )));
    }
    let clean_subject = subject.trim();
    if !pin.windows_subjects.is_empty()
        && (clean_subject.is_empty()
            || !pin
                .windows_subjects
                .iter()
                .any(|expected| expected.trim() == clean_subject))
    {
        return Err(BinarySignatureOutcome::UntrustedChain(format!(
            "Windows Authenticode leaf cert subject `{clean_subject}` does not match pinned subjects"
        )));
    }
    if clean_subject.is_empty() {
        Ok(leaf_sha256_hex.to_owned())
    } else {
        Ok(format!("{clean_subject} ({leaf_sha256_hex})"))
    }
}

/// Build an Apple Code Signing designated requirement DSL string anchored to Developer ID + Team ID.
pub fn build_macos_requirement_dsl(
    team_id: &str,
    signing_id_prefix: Option<&str>,
) -> Result<String, String> {
    if !is_valid_apple_team_id(team_id) {
        return Err("missing or malformed macOS Apple Team ID pin".into());
    }
    if let Some(prefix) = signing_id_prefix
        && !is_valid_macos_signing_id_prefix(prefix)
    {
        return Err("malformed macOS signing identifier prefix pin".into());
    }
    Ok(format!(
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{team_id}\""
    ))
}

/// Validate required Windows Authenticode pin syntax without invoking Win32 APIs.
pub fn validate_windows_authenticode_pin(pin: &BinarySignaturePin<'_>) -> Result<(), String> {
    if pin.windows_sha256_thumbprints.is_empty() {
        return Err("Windows Authenticode SHA-256 thumbprint pin not supplied".into());
    }
    if pin
        .windows_sha256_thumbprints
        .iter()
        .any(|tp| !is_valid_sha256_lower_hex(tp))
    {
        return Err("malformed Windows Authenticode SHA-256 thumbprint pin".into());
    }
    if pin
        .windows_subjects
        .iter()
        .any(|s| s.trim().is_empty() || s.chars().any(char::is_control))
    {
        return Err("malformed Windows Authenticode subject pin".into());
    }
    Ok(())
}

pub fn validate_macos_pin<'a>(
    pin: &BinarySignaturePin<'a>,
) -> Result<(&'a str, Option<&'a str>), String> {
    let team_id = pin
        .macos_team_id
        .filter(|tid| is_valid_apple_team_id(tid))
        .ok_or_else(|| "missing or malformed macOS Apple Team ID pin".to_owned())?;
    if let Some(prefix) = pin.macos_signing_id_prefix
        && !is_valid_macos_signing_id_prefix(prefix)
    {
        return Err("malformed macOS signing identifier prefix pin".into());
    }
    Ok((team_id, pin.macos_signing_id_prefix))
}

fn append_ext(path: &Path, suffix: &str) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some(existing) if !existing.is_empty() => format!("{existing}.{suffix}"),
        _ => suffix.to_owned(),
    }
}

fn read_bounded_from_reader(
    reader: &mut impl std::io::Read,
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, PeerError> {
    let cap = max_bytes.saturating_add(1);
    let mut out = Vec::new();
    reader
        .take(u64::try_from(cap).unwrap_or(u64::MAX))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_open::{
        create_private_dir_all, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    };

    fn private_base_dir() -> PathBuf {
        #[cfg(unix)]
        let keys = ["XDG_RUNTIME_DIR", "HOME"];
        #[cfg(windows)]
        let keys = ["LOCALAPPDATA", "USERPROFILE"];
        #[cfg(any(unix, windows))]
        for key in keys {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && check_no_ancestor_symlinks(&candidate).is_ok()
                    && open_nofollow_dir(&candidate)
                        .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
        std::env::temp_dir()
    }

    const SAMPLE_THUMBPRINT_A: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SAMPLE_THUMBPRINT_B: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn empty_or_malformed_pin_fails_closed_before_accepting_binary() {
        let dir = private_base_dir().join(format!("grdr-binsig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).unwrap();
        let file_path = dir.join("unsigned-sample.bin");
        fs::write(&file_path, b"not-a-signed-binary").unwrap();

        let empty_out =
            verify_platform_binary_signature(&file_path, None, &BinarySignaturePin::default())
                .unwrap();
        assert!(matches!(
            empty_out,
            BinarySignatureOutcome::UntrustedChain(_)
        ));

        #[cfg(windows)]
        {
            let bad_hex = BinarySignaturePin {
                windows_sha256_thumbprints: &["not-64-hex"],
                ..BinarySignaturePin::default()
            };
            let bad_out = verify_platform_binary_signature(&file_path, None, &bad_hex).unwrap();
            assert!(matches!(bad_out, BinarySignatureOutcome::UntrustedChain(_)));

            if let Ok(current_exe) = std::env::current_exe() {
                let exe_copy = dir.join("sample-exe.exe");
                fs::copy(&current_exe, &exe_copy).unwrap();
                let unpinned_exe = verify_platform_binary_signature(
                    &exe_copy,
                    None,
                    &BinarySignaturePin::default(),
                )
                .unwrap();
                assert!(matches!(
                    unpinned_exe,
                    BinarySignatureOutcome::UntrustedChain(_)
                ));

                let pinned = BinarySignaturePin {
                    windows_sha256_thumbprints: &[SAMPLE_THUMBPRINT_A],
                    ..BinarySignaturePin::default()
                };
                let exe_out = verify_platform_binary_signature(&exe_copy, None, &pinned).unwrap();
                assert!(
                    matches!(exe_out, BinarySignatureOutcome::MissingSignature(_)),
                    "expected unsigned PE binary with valid pin to report MissingSignature, got {exe_out:?}"
                );
            }
        }

        let no_keyring = verify_linux_openpgp_binary(&file_path, None, None).unwrap();
        assert!(matches!(
            no_keyring,
            BinarySignatureOutcome::UntrustedChain(_)
        ));
        let empty_keyring = verify_linux_openpgp_binary(&file_path, None, Some(b"")).unwrap();
        assert!(matches!(
            empty_keyring,
            BinarySignatureOutcome::UntrustedChain(_)
        ));
        let linux_missing_sig =
            verify_linux_openpgp_binary(&file_path, None, Some(b"nonempty-keyring")).unwrap();
        assert!(matches!(
            linux_missing_sig,
            BinarySignatureOutcome::MissingSignature(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_openpgp_returns_full_pubkey_identity_and_resolves_trusted_keyring() {
        use grdr_crypto::SigningKeypair;
        use std::io::Write as _;

        let dir = private_base_dir().join(format!("grdr-binsig-openpgp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).unwrap();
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

        let mut pinned_bin =
            open_trusted_nofollow_file(&bin_path, OpenNofollowAccess::ExecuteImage, 0, false)
                .unwrap();
        let pinned_out = verify_linux_openpgp_binary_pinned(
            &mut pinned_bin,
            &bin_path,
            None,
            Some(&resolved_keyring),
        )
        .unwrap();
        assert!(pinned_out.is_verified());
        assert_eq!(pinned_bin.stream_position().unwrap(), 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(
                verify_platform_binary_signature(&bin_path, None, &BinarySignaturePin::default())
                    .is_err()
            );
            assert!(resolve_trusted_openpgp_sig(&bin_path).is_err());
            assert!(
                resolve_trusted_openpgp_keyring(
                    &bin_path,
                    Some(&pgp_path),
                    MAX_OPENPGP_KEYRING_BYTES
                )
                .is_err()
            );
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_authenticode_enforces_pinned_thumbprint_and_rejects_unpinned_or_wrong_pin() {
        let candidates = [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\nodejs\node.exe",
        ];
        let Some(sample) = candidates.iter().map(Path::new).find(|p| p.is_file()) else {
            return;
        };
        let empty_out =
            verify_platform_binary_signature(sample, None, &BinarySignaturePin::default()).unwrap();
        assert!(matches!(
            empty_out,
            BinarySignatureOutcome::UntrustedChain(_)
        ));

        let wrong_pin = BinarySignaturePin {
            windows_sha256_thumbprints: &[SAMPLE_THUMBPRINT_B],
            ..BinarySignaturePin::default()
        };
        let wrong_out = verify_platform_binary_signature(sample, None, &wrong_pin).unwrap();
        assert!(matches!(
            wrong_out,
            BinarySignatureOutcome::UntrustedChain(_)
        ));
    }

    #[test]
    fn windows_authenticode_claims_validator_enforces_thumbprint_subject_and_non_test_cert() {
        let pin = BinarySignaturePin {
            windows_sha256_thumbprints: &[SAMPLE_THUMBPRINT_A],
            windows_subjects: &["Example Publisher"],
            ..BinarySignaturePin::default()
        };
        assert!(
            validate_windows_authenticode_claims(
                SAMPLE_THUMBPRINT_A,
                "Example Publisher",
                false,
                &pin
            )
            .is_ok()
        );

        // Test cert flag rejected even with matching thumbprint/subject.
        assert!(matches!(
            validate_windows_authenticode_claims(
                SAMPLE_THUMBPRINT_A,
                "Example Publisher",
                true,
                &pin
            ),
            Err(BinarySignatureOutcome::UntrustedChain(_))
        ));

        // Mismatched thumbprint rejected.
        assert!(matches!(
            validate_windows_authenticode_claims(
                SAMPLE_THUMBPRINT_B,
                "Example Publisher",
                false,
                &pin
            ),
            Err(BinarySignatureOutcome::UntrustedChain(_))
        ));

        // Mismatched subject rejected when windows_subjects is non-empty.
        assert!(matches!(
            validate_windows_authenticode_claims(SAMPLE_THUMBPRINT_A, "Impostor Corp", false, &pin),
            Err(BinarySignatureOutcome::UntrustedChain(_))
        ));
    }

    #[test]
    fn macos_requirement_dsl_and_signing_id_prefix_enforce_strict_pins() {
        let dsl = build_macos_requirement_dsl("ABCDE12345", Some("com.example.grdr")).unwrap();
        assert!(dsl.contains("1[field.1.2.840.113635.100.6.2.6]"));
        assert!(dsl.contains("leaf[field.1.2.840.113635.100.6.1.13]"));
        assert!(dsl.contains("subject.OU] = \"ABCDE12345\""));
        assert!(!dsl.contains('*') || dsl.contains("/* exists */"));

        assert!(build_macos_requirement_dsl("short", None).is_err());
        assert!(build_macos_requirement_dsl("abcde12345", None).is_err());
        assert!(build_macos_requirement_dsl("ABCDE12345", Some("bad space")).is_err());

        assert!(matches_macos_signing_id_prefix(
            "com.example.grdr",
            "com.example.grdr"
        ));
        assert!(matches_macos_signing_id_prefix(
            "com.example.grdr.updater",
            "com.example.grdr"
        ));
        assert!(!matches_macos_signing_id_prefix(
            "com.example.grdr.evil",
            "com.other.grdr"
        ));
        assert!(!matches_macos_signing_id_prefix(
            "com.example.grdrspoof",
            "com.example.grdr"
        ));

        let valid_mac_pin = BinarySignaturePin {
            macos_team_id: Some("ABCDE12345"),
            macos_signing_id_prefix: Some("com.example.grdr"),
            ..BinarySignaturePin::default()
        };
        assert_eq!(
            validate_macos_pin(&valid_mac_pin),
            Ok(("ABCDE12345", Some("com.example.grdr")))
        );
        assert!(validate_macos_pin(&BinarySignaturePin::default()).is_err());
        let bad_prefix_pin = BinarySignaturePin {
            macos_team_id: Some("ABCDE12345"),
            macos_signing_id_prefix: Some(""),
            ..BinarySignaturePin::default()
        };
        assert!(validate_macos_pin(&bad_prefix_pin).is_err());
    }
}
