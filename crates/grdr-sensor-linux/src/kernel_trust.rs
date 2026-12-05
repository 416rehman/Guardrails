// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Decides whether a kernel object file may be loaded. The object runs inside the kernel, so the
//! loader takes only bytes whose digest a signed manifest names, read from a file that cannot have
//! been replaced by an unprivileged user.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, constant_time_eq, sha256_hex, verify_bytes};
use serde::{Deserialize, Serialize};

use crate::SensorError;
use crate::fs_safe::{current_euid, kernel_error, kernel_failure};

pub const MANIFEST_SCHEMA: &str = "grdr.kernel-object.v1";
pub const MANIFEST_SIGNATURE_DOMAIN: &str = "grdr.kernel-object.manifest.v1";
const SEQUENCE_FILE: &str = "kernel-object.sequence";
const SEQUENCE_STAGING_FILE: &str = "kernel-object.sequence.new";
const SEQUENCE_FILE_MAX_BYTES: u64 = 32;
const MANIFEST_MAX_BYTES: u64 = 64 * 1024;
const SIGNATURE_MAX_BYTES: u64 = 4 * 1024;
const MANIFEST_SUFFIX: &str = "manifest.json";
const SIGNATURE_SUFFIX: &str = "manifest.sig";
const FORBIDDEN_MODE_BITS: u32 = 0o022;
const ROOT_UID: u32 = 0;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectManifest {
    pub schema: String,
    pub arch: String,
    pub sha256: String,
    /// Rises with every release; a loader refuses an object whose sequence is below one it accepted.
    pub sequence: u64,
}

/// The release key that signs object manifests, as base64 of the raw Ed25519 public key.
#[derive(Debug, Clone)]
pub struct ObjectTrust {
    pub manifest_public_key_b64: String,
}

/// A manifest and its detached signature, the two files the release writes beside an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    pub manifest: Vec<u8>,
    pub signature: String,
}

/// An object that passed its manifest checks.
#[derive(Debug)]
pub struct VerifiedObject {
    pub bytes: Vec<u8>,
    pub sequence: u64,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

impl ObjectManifest {
    pub fn for_object(object: &[u8], sequence: u64) -> Self {
        Self {
            schema: MANIFEST_SCHEMA.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            sha256: sha256_hex(object),
            sequence,
        }
    }
}

/// Builds the manifest of `object` for the host architecture and signs it with the release key,
/// in the form `read_verified_object` accepts.
pub fn sign_manifest(
    object: &[u8],
    sequence: u64,
    key: &SigningKeypair,
) -> Result<SignedManifest, SensorError> {
    let manifest = serde_json::to_vec(&ObjectManifest::for_object(object, sequence))
        .map_err(|err| kernel_error("kernel object manifest", err))?;
    let signature = key.sign_bytes(MANIFEST_SIGNATURE_DOMAIN, &manifest);
    Ok(SignedManifest {
        manifest,
        signature,
    })
}

pub fn manifest_path(object: &Path) -> PathBuf {
    sibling(object, MANIFEST_SUFFIX)
}

pub fn signature_path(object: &Path) -> PathBuf {
    sibling(object, SIGNATURE_SUFFIX)
}

fn sibling(object: &Path, suffix: &str) -> PathBuf {
    let mut name = object.as_os_str().to_os_string();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// Reads the object after checking its signed manifest. Every file is opened without following a
/// symlink anywhere on its path, must belong to root or the loader user, and must not be writable
/// by anyone else.
pub fn read_verified_object(
    object_path: &Path,
    trust: &ObjectTrust,
    object_max_bytes: u64,
) -> Result<VerifiedObject, SensorError> {
    let manifest_bytes = read_trusted_file(&manifest_path(object_path), MANIFEST_MAX_BYTES)?;
    let signature = read_trusted_file(&signature_path(object_path), SIGNATURE_MAX_BYTES)?;
    let signature = std::str::from_utf8(&signature)
        .map_err(|err| kernel_error(&signature_path(object_path).display().to_string(), err))?;
    verify_bytes(
        &trust.manifest_public_key_b64,
        MANIFEST_SIGNATURE_DOMAIN,
        &manifest_bytes,
        signature,
    )
    .map_err(|err| kernel_error("kernel object manifest signature", err))?;
    let manifest: ObjectManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| kernel_error("kernel object manifest", err))?;
    let object = read_trusted_file(object_path, object_max_bytes)?;
    check_manifest(&manifest, &object)?;
    Ok(VerifiedObject {
        bytes: object,
        sequence: manifest.sequence,
    })
}

/// Refuses an object older than one this host already accepted, so a signed but superseded
/// release cannot be put back.
pub fn check_sequence_floor(floor_dir: &Path, sequence: u64) -> Result<(), SensorError> {
    let accepted = read_sequence_floor(floor_dir)?;
    if sequence < accepted {
        return Err(kernel_failure(
            "kernel object manifest",
            format!("sequence {sequence} is below the accepted {accepted}: rollback refused"),
        ));
    }
    Ok(())
}

/// Raises the floor to `sequence`. The file is replaced whole via openat/renameat on the
/// verified directory fd, so a symlink race or crash cannot weaken or corrupt the floor.
pub fn record_sequence_floor(floor_dir: &Path, sequence: u64) -> Result<(), SensorError> {
    if sequence <= read_sequence_floor(floor_dir)? {
        return Ok(());
    }
    let path = floor_dir.join(SEQUENCE_FILE);
    let display = path.display().to_string();
    verify_ancestors_trusted(&path)?;
    let dir_fd = open_no_symlinks(
        floor_dir,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .map_err(|err| kernel_error(&display, err))?;
    let dir_file = File::from(dir_fd);
    let dir_meta = dir_file
        .metadata()
        .map_err(|err| kernel_error(&display, err))?;
    verify_owner_and_mode(
        dir_meta.uid(),
        dir_meta.mode(),
        &floor_dir.display().to_string(),
    )?;
    let staging_name =
        CString::new(SEQUENCE_STAGING_FILE).map_err(|err| kernel_error(&display, err))?;
    let target_name = CString::new(SEQUENCE_FILE).map_err(|err| kernel_error(&display, err))?;
    replace_file_at(
        dir_file.as_raw_fd(),
        &staging_name,
        &target_name,
        sequence.to_string().as_bytes(),
    )
    .and_then(|()| dir_file.sync_all())
    .map_err(|err| kernel_error(&display, err))
}

#[allow(
    unsafe_code,
    reason = "atomic O_CREAT|O_EXCL|O_NOFOLLOW staging and renameat pinned to verified dir_fd"
)]
fn replace_file_at(
    dir_fd: libc::c_int,
    staging: &CStr,
    target: &CStr,
    bytes: &[u8],
) -> std::io::Result<()> {
    // SAFETY: `dir_fd` is an open directory fd and `staging` is NUL-terminated.
    let _ = unsafe { libc::unlinkat(dir_fd, staging.as_ptr(), 0) };
    // SAFETY: `dir_fd` is an open directory fd, `staging` is NUL-terminated, and mode fits u32.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            staging.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a newly allocated exclusive fd owned here.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        // SAFETY: remove incomplete staging file under `dir_fd`.
        let _ = unsafe { libc::unlinkat(dir_fd, staging.as_ptr(), 0) };
        return Err(err);
    }
    // SAFETY: `dir_fd` is an open directory fd and both C strings are valid and NUL-terminated.
    let renamed = unsafe { libc::renameat(dir_fd, staging.as_ptr(), dir_fd, target.as_ptr()) };
    if renamed != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: remove orphaned staging file after failed rename.
        let _ = unsafe { libc::unlinkat(dir_fd, staging.as_ptr(), 0) };
        return Err(err);
    }
    Ok(())
}

fn read_sequence_floor(floor_dir: &Path) -> Result<u64, SensorError> {
    let path = floor_dir.join(SEQUENCE_FILE);
    let display = path.display().to_string();
    verify_ancestors_trusted(&path)?;
    read_sequence_floor_at(&path, &display)
}

fn read_sequence_floor_at(path: &Path, display: &str) -> Result<u64, SensorError> {
    let file = match open_no_symlinks(path, libc::O_RDONLY | libc::O_CLOEXEC) {
        Ok(fd) => File::from(fd),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(kernel_error(display, err)),
    };
    let bytes = read_opened_trusted_file(file, display, SEQUENCE_FILE_MAX_BYTES)?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or_else(|| kernel_failure(display, "not a sequence number"))
}

fn check_manifest(manifest: &ObjectManifest, object: &[u8]) -> Result<(), SensorError> {
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(kernel_failure(
            "kernel object manifest",
            format!("unsupported schema `{}`", manifest.schema),
        ));
    }
    if manifest.arch != std::env::consts::ARCH {
        return Err(kernel_failure(
            "kernel object manifest",
            format!(
                "object is for `{}`, this host is `{}`",
                manifest.arch,
                std::env::consts::ARCH
            ),
        ));
    }
    let actual = sha256_hex(object);
    if !constant_time_eq(actual.as_bytes(), manifest.sha256.as_bytes()) {
        return Err(kernel_failure(
            "kernel object",
            "digest does not match the signed manifest",
        ));
    }
    Ok(())
}

fn read_trusted_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SensorError> {
    let display = path.display().to_string();
    verify_ancestors_trusted(path)?;
    let file = open_without_symlinks(path)?;
    read_opened_trusted_file(file, &display, max_bytes)
}

fn read_opened_trusted_file(
    mut file: File,
    display: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, SensorError> {
    let meta = file.metadata().map_err(|err| kernel_error(display, err))?;
    if !meta.is_file() {
        return Err(kernel_failure(display, "not a regular file"));
    }
    verify_owner_and_mode(meta.uid(), meta.mode(), display)?;
    if meta.len() > max_bytes {
        return Err(kernel_failure(
            display,
            format!("{} bytes exceeds the limit of {max_bytes}", meta.len()),
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    Read::take(&mut file, max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|err| kernel_error(display, err))?;
    Ok(bytes)
}

fn verify_ancestors_trusted(path: &Path) -> Result<(), SensorError> {
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let display = ancestor.display().to_string();
        let meta =
            std::fs::symlink_metadata(ancestor).map_err(|err| kernel_error(&display, err))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(kernel_failure(
                &display,
                "symlink or non-directory ancestor",
            ));
        }
        verify_owner_and_mode(meta.uid(), meta.mode(), &display)?;
    }
    Ok(())
}

fn verify_owner_and_mode(uid: u32, mode: u32, display: &str) -> Result<(), SensorError> {
    if uid != ROOT_UID && uid != current_euid() {
        return Err(kernel_failure(
            display,
            format!("owned by uid {uid}, which is neither root nor the loader user"),
        ));
    }
    if mode & FORBIDDEN_MODE_BITS != 0 {
        return Err(kernel_failure(
            display,
            format!("mode {:o} lets group or other write", mode & 0o7777),
        ));
    }
    Ok(())
}

/// Opens `path` with `openat2`, which refuses a symlink anywhere on the path, and returns the
/// descriptor. `flags` are `open(2)` flags; `O_PATH` pins an inode without opening it.
#[allow(
    unsafe_code,
    reason = "openat2(2) has no libc wrapper; it is the one call that refuses symlinks on the whole path"
)]
pub(crate) fn open_no_symlinks(path: &Path, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let how = OpenHow {
        flags: u64::try_from(flags).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: `c_path` is a NUL-terminated string and `how` is a live repr(C) open_how of the
    // size passed, both valid for the whole call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    let fd = i32::try_from(fd).map_err(|_| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned `fd` as a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_without_symlinks(path: &Path) -> Result<File, SensorError> {
    open_no_symlinks(path, libc::O_RDONLY | libc::O_CLOEXEC)
        .map(File::from)
        .map_err(|err| kernel_error(&path.display().to_string(), err))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(object: &[u8], key: &SigningKeypair) -> (Vec<u8>, String) {
        let manifest =
            serde_json::to_vec(&ObjectManifest::for_object(object, 1)).expect("manifest");
        let signature = key.sign_bytes(MANIFEST_SIGNATURE_DOMAIN, &manifest);
        (manifest, signature)
    }

    #[test]
    fn a_signed_manifest_verifies_for_its_object_and_key_only() {
        let key = SigningKeypair::generate().expect("key");
        let other = SigningKeypair::generate().expect("other key");
        let object = b"ELF object bytes";
        let signed = sign_manifest(object, 7, &key).expect("signed");
        assert!(
            verify_bytes(
                &key.public_key_b64(),
                MANIFEST_SIGNATURE_DOMAIN,
                &signed.manifest,
                &signed.signature
            )
            .is_ok()
        );
        assert!(
            verify_bytes(
                &other.public_key_b64(),
                MANIFEST_SIGNATURE_DOMAIN,
                &signed.manifest,
                &signed.signature
            )
            .is_err()
        );
        let manifest: ObjectManifest = serde_json::from_slice(&signed.manifest).expect("manifest");
        assert_eq!(manifest.sequence, 7);
        assert!(check_manifest(&manifest, object).is_ok());
        assert!(check_manifest(&manifest, b"ELF other bytes").is_err());
    }

    #[test]
    fn a_matching_digest_passes_and_a_changed_object_fails() {
        let object = b"\x7fELF object bytes";
        let manifest = ObjectManifest::for_object(object, 1);
        assert!(check_manifest(&manifest, object).is_ok());
        assert!(check_manifest(&manifest, b"\x7fELF other bytes").is_err());
    }

    #[test]
    fn a_manifest_for_another_architecture_or_schema_fails() {
        let object = b"obj";
        let mut manifest = ObjectManifest::for_object(object, 1);
        manifest.arch = "not-this-arch".into();
        assert!(check_manifest(&manifest, object).is_err());
        let mut manifest = ObjectManifest::for_object(object, 1);
        manifest.schema = "grdr.kernel-object.v0".into();
        assert!(check_manifest(&manifest, object).is_err());
    }

    #[test]
    fn only_the_release_key_signature_verifies_the_manifest() {
        let key = SigningKeypair::generate().expect("key");
        let other = SigningKeypair::generate().expect("other key");
        let (manifest, signature) = signed(b"obj", &key);
        assert!(
            verify_bytes(
                &key.public_key_b64(),
                MANIFEST_SIGNATURE_DOMAIN,
                &manifest,
                &signature
            )
            .is_ok()
        );
        assert!(
            verify_bytes(
                &other.public_key_b64(),
                MANIFEST_SIGNATURE_DOMAIN,
                &manifest,
                &signature
            )
            .is_err()
        );
    }

    #[test]
    fn group_or_other_write_and_foreign_owners_are_refused() {
        assert!(verify_owner_and_mode(ROOT_UID, 0o100_644, "f").is_ok());
        assert!(verify_owner_and_mode(ROOT_UID, 0o100_664, "f").is_err());
        assert!(verify_owner_and_mode(ROOT_UID, 0o100_646, "f").is_err());
        let foreign = current_euid().saturating_add(1);
        assert!(verify_owner_and_mode(foreign, 0o100_644, "f").is_err());
    }

    #[test]
    fn sibling_paths_append_the_suffix() {
        let object = Path::new("/usr/lib/grdr/kernel.o");
        assert_eq!(
            manifest_path(object),
            Path::new("/usr/lib/grdr/kernel.o.manifest.json")
        );
        assert_eq!(
            signature_path(object),
            Path::new("/usr/lib/grdr/kernel.o.manifest.sig")
        );
    }

    #[test]
    fn dangling_symlink_at_sequence_floor_fails_closed_instead_of_returning_zero() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

        let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let dir = base.join(format!("grdr-seq-floor-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create private test dir");

        let seq_path = dir.join(SEQUENCE_FILE);
        let display = seq_path.display().to_string();
        assert_eq!(
            read_sequence_floor_at(&seq_path, &display).expect("missing file is 0"),
            0
        );

        symlink("/nonexistent/grdr-rollback-target", &seq_path).expect("create dangling symlink");
        assert!(
            read_sequence_floor_at(&seq_path, &display).is_err(),
            "dangling symlink at sequence floor must fail closed, not reset to 0"
        );
        std::fs::remove_file(&seq_path).expect("remove dangling symlink");

        std::fs::write(&seq_path, b"42").expect("write sequence floor");
        std::fs::set_permissions(&seq_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        assert_eq!(
            read_sequence_floor_at(&seq_path, &display).expect("valid sequence"),
            42
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
