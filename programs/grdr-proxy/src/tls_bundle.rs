// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Read-only CA bundle for interception clients: the operating system
//! roots plus the proxy's ephemeral CA, and the trust variables that point at it. The CA is never
//! added to an OS or browser store (SR-38), so a client trusts the leaf only through this file.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use grdr_crypto::{encode_lower_hex, fill_random, sha256_digest};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    verify_open_file_trust,
};
#[cfg(unix)]
use grdr_peer_os::unix_peer::current_effective_ids;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::ProxyError;
use crate::tls_ca::EphemeralMitmCa;

const PEM_LINE_BYTES: usize = 64;
const BUNDLE_FILE_PREFIX: &str = "grdr-ca-bundle-";
const BUNDLE_FILE_SUFFIX: &str = ".pem";
const FINGERPRINT_HEX_CHARS: usize = 16;
#[cfg(unix)]
const BUNDLE_FILE_MODE: u32 = 0o444;

enum BundleLinkError {
    Exists,
    Failed(ProxyError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundle {
    pub path: PathBuf,
    pub generation: u64,
    pub env: BTreeMap<String, String>,
}

impl From<ProxyError> for BundleLinkError {
    fn from(err: ProxyError) -> Self {
        Self::Failed(err)
    }
}

/// Writes `<dir>/grdr-ca-bundle-<content fingerprint>.pem` read-only and returns the variables a
/// session environment must set. A proxy restart creates a new CA, hence a new bundle path;
/// sessions holding the old path fall back to pass-through.
pub fn export_trust_bundle(
    ca: &EphemeralMitmCa,
    env_var_names: &[String],
    dir: &Path,
) -> Result<TrustBundle, ProxyError> {
    if env_var_names.is_empty() {
        return Err(ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: trust_bundle_env_vars is empty; no client could be pointed at the CA"
                .into(),
        ));
    }
    verify_export_dir(dir)?;

    let ca_der = ca.ca_cert_der()?;
    let roots = os_root_certificates()?;
    let pem = render_pem_bundle(roots.iter().chain(std::iter::once(&ca_der)));

    let fingerprint = encode_lower_hex(&sha256_digest(pem.as_bytes()));
    let short = fingerprint
        .get(..FINGERPRINT_HEX_CHARS)
        .unwrap_or(&fingerprint);
    let path = dir.join(format!("{BUNDLE_FILE_PREFIX}{short}{BUNDLE_FILE_SUFFIX}"));
    publish_read_only(&path, pem.as_bytes())?;

    let path_text = path
        .to_str()
        .ok_or_else(|| ProxyError::Transport("trust bundle path is not valid UTF-8".into()))?
        .to_owned();
    let env = env_var_names
        .iter()
        .map(|name| (name.clone(), path_text.clone()))
        .collect();
    Ok(TrustBundle {
        path,
        generation: ca.generation()?,
        env,
    })
}

/// The directory is supplied by a caller, so it must be a real directory that only the proxy's
/// user (or root) can write to, all the way up.
fn verify_export_dir(dir: &Path) -> Result<(), ProxyError> {
    let refused = |why: String| {
        ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: trust bundle directory `{}` refused: {why}",
            dir.display()
        ))
    };
    let handle = open_nofollow_dir(dir).map_err(|e| refused(e.to_string()))?;
    verify_open_dir_trust(&handle, dir, false).map_err(|e| refused(e.to_string()))
}

fn os_root_certificates() -> Result<Vec<CertificateDer<'static>>, ProxyError> {
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err(ProxyError::Transport(
            "no operating system root certificates could be loaded; a CA bundle without them \
             would break every non-intercepted host"
                .into(),
        ));
    }
    Ok(in_stable_order(loaded.certs))
}

/// The platform may list its roots in a different order on every call, and the bundle's file name
/// comes from its content, so the same roots must always render the same bytes.
fn in_stable_order(mut certs: Vec<CertificateDer<'static>>) -> Vec<CertificateDer<'static>> {
    certs.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    certs.dedup_by(|a, b| a.as_ref() == b.as_ref());
    certs
}

fn render_pem_bundle<'a>(certs: impl Iterator<Item = &'a CertificateDer<'a>>) -> String {
    let mut out = String::new();
    for cert in certs {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = BASE64_STANDARD.encode(cert.as_ref());
        for line in encoded.as_bytes().chunks(PEM_LINE_BYTES) {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// Publishes `content` at `path` read-only without ever truncating or replacing a file: the bytes
/// go to an exclusive temporary file, then a hard link publishes it atomically and fails if
/// `path` already exists, in which case the existing file must be ours and identical.
fn publish_read_only(path: &Path, content: &[u8]) -> Result<(), ProxyError> {
    if std::fs::symlink_metadata(path).is_ok() {
        return verify_existing_bundle(path, content);
    }
    let tmp = temp_sibling(path)?;
    let written = write_exclusive(&tmp, content);
    let linked = written.and_then(|()| std::fs::hard_link(&tmp, path).map_err(link_error));
    let removed = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            removed.map_err(|e| ProxyError::Transport(format!("remove bundle temp file: {e}")))
        }
        Err(BundleLinkError::Exists) => verify_existing_bundle(path, content),
        Err(BundleLinkError::Failed(err)) => Err(err),
    }
}

fn link_error(err: std::io::Error) -> BundleLinkError {
    if err.kind() == std::io::ErrorKind::AlreadyExists {
        BundleLinkError::Exists
    } else {
        BundleLinkError::Failed(ProxyError::Transport(format!(
            "publish trust bundle: {err}"
        )))
    }
}

fn temp_sibling(path: &Path) -> Result<PathBuf, ProxyError> {
    let mut nonce = [0u8; 8];
    fill_random(&mut nonce)
        .map_err(|e| ProxyError::Transport(format!("CSPRNG bundle temp name failed: {e}")))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ProxyError::Transport("trust bundle path has no file name".into()))?;
    Ok(path.with_file_name(format!(".{name}.{}.tmp", encode_lower_hex(&nonce))))
}

fn write_exclusive(path: &Path, content: &[u8]) -> Result<(), BundleLinkError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(BUNDLE_FILE_MODE);
    }
    let mut file = options
        .open(path)
        .map_err(|e| ProxyError::Transport(format!("create trust bundle temp file: {e}")))?;
    let sealed = |file: &mut std::fs::File| {
        file.write_all(content)?;
        file.sync_all()?;
        let mut perms = file.metadata()?.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)
    };
    sealed(&mut file).map_err(|e| ProxyError::Transport(format!("write trust bundle: {e}")))?;
    Ok(())
}

fn verify_existing_bundle(path: &Path, content: &[u8]) -> Result<(), ProxyError> {
    let untrusted = |why: &str| {
        ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: existing trust bundle `{}` refused: {why}",
            path.display()
        ))
    };
    let mut file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0)
        .map_err(|e| untrusted(&e.to_string()))?;
    verify_open_file_trust(&file, false).map_err(|e| untrusted(&e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file
            .metadata()
            .map_err(|e| ProxyError::Transport(format!("stat trust bundle: {e}")))?;
        let owner_is_us = current_effective_ids().is_some_and(|(euid, _)| meta.uid() == euid);
        if !owner_is_us {
            return Err(untrusted("owner is not the proxy's effective user"));
        }
        if meta.nlink() != 1 {
            return Err(untrusted("file has more than one hard link"));
        }
    }
    let mut existing = Vec::new();
    file.read_to_end(&mut existing)
        .map_err(|e| ProxyError::Transport(format!("read trust bundle: {e}")))?;
    if existing == content {
        Ok(())
    } else {
        Err(untrusted("content differs"))
    }
}

#[cfg(test)]
mod tests {
    use grdr_wire::peer_auth::Profile;

    use super::*;
    use crate::tls_policy::load_swg_coexistence_manifest;

    /// A per-user directory: `/tmp` is world-writable, which the export directory check refuses.
    fn trusted_base() -> PathBuf {
        let vars: &[&str] = if cfg!(windows) {
            &["LOCALAPPDATA"]
        } else {
            &["XDG_RUNTIME_DIR", "HOME"]
        };
        vars.iter()
            .find_map(std::env::var_os)
            .map_or_else(std::env::temp_dir, PathBuf::from)
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = trusted_base().join(format!(
            "grdr-trust-bundle-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(manifest: &crate::tls_policy::SwgCoexistenceManifest) -> Vec<String> {
        manifest.trust_bundle_env_vars.clone()
    }

    #[test]
    fn exports_os_roots_plus_the_proxy_ca_read_only_and_names_every_trust_variable() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, 1_760_000_000).unwrap();
        let dir = scratch_dir("export");
        let bundle = export_trust_bundle(&ca, &names(&manifest), &dir).unwrap();

        for var in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "DENO_CERT",
        ] {
            assert_eq!(
                bundle.env.get(var).map(String::as_str),
                bundle.path.to_str(),
                "{var} must point at the bundle"
            );
        }
        let pem = std::fs::read_to_string(&bundle.path).unwrap();
        let ca_b64 = BASE64_STANDARD.encode(ca.ca_cert_der().unwrap().as_ref());
        assert!(pem.replace('\n', "").contains(&ca_b64), "proxy CA missing");
        assert!(
            pem.matches("BEGIN CERTIFICATE").count() > 1,
            "operating system roots missing"
        );
        assert!(
            std::fs::metadata(&bundle.path)
                .unwrap()
                .permissions()
                .readonly()
        );

        let again = export_trust_bundle(&ca, &names(&manifest), &dir).unwrap();
        assert_eq!(
            again.path, bundle.path,
            "same CA keeps the same bundle path"
        );

        let restarted =
            EphemeralMitmCa::generate(Profile::Protected, &manifest, 1_760_000_000).unwrap();
        let after_restart = export_trust_bundle(&restarted, &names(&manifest), &dir).unwrap();
        assert_ne!(after_restart.path, bundle.path, "a new CA gets a new path");
    }

    #[test]
    fn the_same_roots_render_the_same_bundle_in_any_order() {
        let cert = |bytes: &[u8]| CertificateDer::from(bytes.to_vec());
        let forward = in_stable_order(vec![cert(b"c"), cert(b"a"), cert(b"b"), cert(b"a")]);
        let backward = in_stable_order(vec![cert(b"b"), cert(b"a"), cert(b"c")]);
        assert_eq!(forward, backward);
        assert_eq!(forward.len(), 3);
        assert_eq!(
            render_pem_bundle(forward.iter()),
            render_pem_bundle(backward.iter())
        );
    }

    #[test]
    fn refuses_empty_variable_lists_and_non_directories() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, 1_760_000_000).unwrap();
        let dir = scratch_dir("refuse");
        assert!(export_trust_bundle(&ca, &[], &dir).is_err());
        let file = dir.join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(export_trust_bundle(&ca, &names(&manifest), &file).is_err());
        assert!(export_trust_bundle(&ca, &names(&manifest), &dir.join("missing")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_an_export_directory_that_others_can_write() {
        use std::os::unix::fs::PermissionsExt as _;

        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, 1_760_000_000).unwrap();
        let dir = scratch_dir("open-dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = export_trust_bundle(&ca, &names(&manifest), &dir).unwrap_err();
        assert!(err.to_string().contains("directory"), "{err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[cfg(unix)]
    fn exported(dir: &Path) -> (EphemeralMitmCa, Vec<String>, TrustBundle) {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, 1_760_000_000).unwrap();
        let names = names(&manifest);
        let bundle = export_trust_bundle(&ca, &names, dir).unwrap();
        (ca, names, bundle)
    }

    #[cfg(unix)]
    fn unseal(path: &Path) {
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt as _;
        perms.set_mode(0o644);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn leaves_no_temporary_files_and_never_replaces_a_tampered_bundle() {
        let dir = scratch_dir("tamper");
        let (ca, names, bundle) = exported(&dir);
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "temporary files must be removed");

        unseal(&bundle.path);
        std::fs::write(&bundle.path, b"tampered").unwrap();
        let err = export_trust_bundle(&ca, &names, &dir).unwrap_err();
        assert!(err.to_string().contains("content differs"), "{err}");
        assert_eq!(std::fs::read(&bundle.path).unwrap(), b"tampered");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_an_existing_bundle_that_others_can_write_or_that_is_hard_linked() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("modes");
        let (ca, names, bundle) = exported(&dir);

        let mut perms = std::fs::metadata(&bundle.path).unwrap().permissions();
        perms.set_mode(0o664);
        std::fs::set_permissions(&bundle.path, perms).unwrap();
        assert!(export_trust_bundle(&ca, &names, &dir).is_err());

        let mut perms = std::fs::metadata(&bundle.path).unwrap().permissions();
        perms.set_mode(0o444);
        std::fs::set_permissions(&bundle.path, perms).unwrap();
        assert!(export_trust_bundle(&ca, &names, &dir).is_ok());

        std::fs::hard_link(&bundle.path, dir.join("alias.pem")).unwrap();
        let err = export_trust_bundle(&ca, &names, &dir).unwrap_err();
        assert!(err.to_string().contains("hard link"), "{err}");
    }
}
