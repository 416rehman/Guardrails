// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::x509_ca::parse_x509_sig_parts;
use rustls::RootCertStore;
use rustls::client::verify_server_name;
use rustls::crypto::CryptoProvider;
use rustls::server::{ParsedCertificate, WebPkiClientVerifier, danger::ClientCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName};
use x509_parser::{certificate::X509Certificate, prelude::FromDer as _};
use zeroize::Zeroizing;

pub(crate) fn invalid(err: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("GRDR-TLS-0001: {err}"))
}

pub(crate) fn read_pem_verified(
    path: &Path,
    max_bytes: u64,
    require_private: bool,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let abs_path = normalize_abs_no_parent_dir(path)?;
    verify_parent_dir_trust(&abs_path)?;
    let file = match open_nofollow_file(&abs_path, OpenNofollowAccess::ReadOnly, 0o600) {
        Ok(file) => file,
        Err(err) => match resolve_projected_secret_leaf(&abs_path)? {
            Some(target) => {
                open_nofollow_file(&target, OpenNofollowAccess::ReadOnly, 0o600).map_err(invalid)?
            }
            None => return Err(invalid(err)),
        },
    };
    verify_open_file_permissions(&file, require_private)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_err(invalid)? > max_bytes {
        return Err(invalid("TLS PEM file exceeds size limit"));
    }
    Ok(bytes)
}

fn normalize_abs_no_parent_dir(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid("TLS path must be non-empty without `..` traversal"));
    }
    std::path::absolute(path).map_err(invalid)
}

fn verify_parent_dir_trust(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| invalid("TLS file path requires a parent directory"))?;
    check_no_ancestor_symlinks(parent).map_err(invalid)?;
    let dir = open_nofollow_dir(parent).map_err(invalid)?;
    verify_open_dir_trust(&dir, parent, false).map_err(invalid)
}

fn resolve_projected_secret_leaf(path: &Path) -> io::Result<Option<PathBuf>> {
    if !matches!(fs::symlink_metadata(path), Ok(meta) if meta.file_type().is_symlink()) {
        return Ok(None);
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let Some(leaf_name) = path.file_name().filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    let link_target = fs::read_link(path).map_err(invalid)?;
    let mut comps = link_target.components();
    let expected_data_dir = comps.next() == Some(Component::Normal(std::ffi::OsStr::new("..data")));
    let expected_leaf = comps.next() == Some(Component::Normal(leaf_name));
    if !expected_data_dir || !expected_leaf || comps.next().is_some() {
        return Ok(None);
    }
    let data_link = parent.join("..data");
    let data_meta = fs::symlink_metadata(&data_link).map_err(invalid)?;
    if !data_meta.file_type().is_symlink() {
        return Ok(None);
    }
    let version_rel = fs::read_link(&data_link).map_err(invalid)?;
    let mut v_comps = version_rel.components();
    let Some(Component::Normal(version_dir)) = v_comps.next() else {
        return Err(invalid("projected secret ..data target must be relative"));
    };
    if v_comps.next().is_some()
        || !version_dir
            .to_str()
            .is_some_and(|s| s.starts_with("..") && s.len() > 2)
    {
        return Err(invalid("invalid projected secret ..data target directory"));
    }
    let resolved_dir = parent.join(version_dir);
    let dir_handle = open_nofollow_dir(&resolved_dir).map_err(invalid)?;
    verify_open_dir_trust(&dir_handle, &resolved_dir, false).map_err(invalid)?;
    let resolved = resolved_dir.join(leaf_name);
    check_no_ancestor_symlinks(&resolved).map_err(invalid)?;
    Ok(Some(resolved))
}

fn verify_open_file_permissions(file: &File, require_private: bool) -> io::Result<()> {
    verify_open_file_trust(file, false).map_err(invalid)?;
    if !require_private {
        return Ok(());
    }
    #[cfg(windows)]
    {
        grdr_peer_os::fs_open::verify_open_private_file(file).map_err(invalid)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let metadata = file.metadata()?;
        let mode = metadata.permissions().mode();
        let (_, service_group) = grdr_peer_os::unix_peer::current_effective_ids()
            .ok_or_else(|| invalid("effective uid/gid unavailable"))?;
        // Allow root/group fsGroup (0640 for Kubernetes Secret mounts) while blocking world or foreign-group access.
        if (mode & 0o027) != 0 || ((mode & 0o040) != 0 && metadata.gid() != service_group) {
            return Err(invalid(
                "TLS private key file permissions must restrict group/world access",
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_certificate<'a>(
    der: &'a CertificateDer<'_>,
) -> io::Result<X509Certificate<'a>> {
    let (remaining, cert) = X509Certificate::from_der(der.as_ref()).map_err(invalid)?;
    if !remaining.is_empty() || !cert.validity().is_valid() {
        return Err(invalid(
            "TLS certificate must be a currently valid X.509 certificate",
        ));
    }
    Ok(cert)
}

pub(crate) fn validate_ca_extensions(
    cert: &X509Certificate<'_>,
    subordinate_cas: Option<u32>,
    label: &str,
) -> io::Result<()> {
    let ca_ku = cert
        .key_usage()
        .map_err(invalid)?
        .ok_or_else(|| invalid(format!("{label} must include KeyUsage keyCertSign")))?;
    if !cert.is_ca() || !ca_ku.value.key_cert_sign() {
        return Err(invalid(format!(
            "{label} must be a CA certificate with keyCertSign"
        )));
    }
    if let Some(sub_count) = subordinate_cas
        && let Some(bc) = cert.basic_constraints().map_err(invalid)?
        && let Some(path_len) = bc.value.path_len_constraint
        && sub_count > path_len
    {
        return Err(invalid(format!(
            "{label} exceeds BasicConstraints pathLenConstraint"
        )));
    }
    Ok(())
}

pub(crate) fn reject_unknown_critical_extensions(
    cert: &X509Certificate<'_>,
    allowed_oids: &[&str],
    label: &str,
) -> io::Result<()> {
    if let Some(ext) = cert
        .extensions()
        .iter()
        .find(|ext| ext.critical && !allowed_oids.contains(&ext.oid.to_id_string().as_str()))
    {
        return Err(invalid(format!(
            "{label} carries unsupported critical extension {}",
            ext.oid.to_id_string()
        )));
    }
    Ok(())
}

pub(crate) fn validate_server_chain(
    certs: &[CertificateDer<'static>],
    name: Option<&ServerName<'_>>,
    forbidden_peer_name: Option<&ServerName<'_>>,
    provider: &CryptoProvider,
) -> io::Result<()> {
    let (leaf_der, intermediates) = certs
        .split_first()
        .ok_or_else(|| invalid("empty TLS certificate bundle"))?;
    let leaf = parse_certificate(leaf_der)?;
    let eku = leaf.extended_key_usage().map_err(invalid)?.ok_or_else(|| {
        invalid("TLS leaf certificate must include ExtendedKeyUsage for serverAuth")
    })?;
    let ku = leaf.key_usage().map_err(invalid)?.ok_or_else(|| {
        invalid("TLS leaf certificate must include KeyUsage for digitalSignature")
    })?;
    if leaf.is_ca() || (!eku.value.server_auth && !eku.value.any) || !ku.value.digital_signature() {
        return Err(invalid(
            "TLS leaf certificate must permit server authentication",
        ));
    }
    if name.is_some() || forbidden_peer_name.is_some() {
        let parsed = ParsedCertificate::try_from(leaf_der).map_err(invalid)?;
        if let Some(name) = name {
            verify_server_name(&parsed, name).map_err(invalid)?;
        }
        if let Some(peer_name) = forbidden_peer_name
            && verify_server_name(&parsed, peer_name).is_ok()
        {
            return Err(invalid(
                "TLS leaf certificate must not also validate for the peer plane hostname (D-70)",
            ));
        }
    }

    for (idx, intermediate) in intermediates.iter().enumerate() {
        let ca = parse_certificate(intermediate)?;
        let subordinate_cas = u32::try_from(idx).ok().unwrap_or(u32::MAX);
        validate_ca_extensions(&ca, Some(subordinate_cas), "intermediate CA certificate")?;
    }

    verify_chain_signatures(certs, provider)?;
    Ok(())
}

pub(crate) fn verify_chain_signatures(
    certs: &[CertificateDer<'static>],
    provider: &CryptoProvider,
) -> io::Result<()> {
    if let [single] = certs {
        let parts = parse_x509_sig_parts(single.as_ref()).map_err(invalid)?;
        if parts.issuer_full == parts.subject_full {
            verify_signature_by_issuer(single, single, provider)?;
        }
        return Ok(());
    }
    for pair in certs.windows(2) {
        let [child_der, issuer_der] = pair else {
            continue;
        };
        verify_signature_by_issuer(child_der, issuer_der, provider)?;
    }
    Ok(())
}

pub(crate) fn verify_signature_by_issuer(
    child_der: &CertificateDer<'_>,
    issuer_der: &CertificateDer<'_>,
    provider: &CryptoProvider,
) -> io::Result<()> {
    let child = parse_x509_sig_parts(child_der.as_ref()).map_err(invalid)?;
    let issuer = parse_x509_sig_parts(issuer_der.as_ref()).map_err(invalid)?;
    if child.issuer_full != issuer.subject_full {
        return Err(invalid(
            "TLS certificate chain issuer does not match parent subject",
        ));
    }
    let matched = provider
        .signature_verification_algorithms
        .all
        .iter()
        .filter(|alg| {
            alg.public_key_alg_id().as_ref() == issuer.spki_alg_val
                && alg.signature_alg_id().as_ref() == child.sig_alg_val
        })
        .any(|alg| {
            alg.verify_signature(issuer.spki_key_bytes, child.tbs_full, child.sig_bytes)
                .is_ok()
        });
    if !matched {
        return Err(invalid(
            "TLS certificate chain signature verification failed",
        ));
    }
    Ok(())
}

pub(crate) fn build_client_verifier(
    certs: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
) -> io::Result<Arc<dyn ClientCertVerifier>> {
    let mut roots = RootCertStore::empty();
    for certificate in &certs {
        let parsed = parse_certificate(certificate)?;
        validate_ca_extensions(&parsed, None, "Operator client CA")?;
        let parts = parse_x509_sig_parts(certificate.as_ref()).map_err(invalid)?;
        if parts.issuer_full == parts.subject_full {
            verify_signature_by_issuer(certificate, certificate, &provider)?;
        }
    }
    for certificate in certs {
        roots.add(certificate).map_err(invalid)?;
    }
    if roots.is_empty() {
        return Err(invalid(
            "Operator client CA bundle contains no certificates",
        ));
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(invalid)
}
