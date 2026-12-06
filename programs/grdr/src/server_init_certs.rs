// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(windows)]
use grdr_peer_os::fs_open::verify_open_private_file;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::x509_ca::{
    X509BasicRole, parse_x509_ca_constraints_der, parse_x509_der_meta, parse_x509_sig_parts,
    validate_x509_ca_der_at,
};
use rustls::RootCertStore;
use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier as _};
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, ServerName, SignatureVerificationAlgorithm, UnixTime,
    pem::PemObject as _,
};
use url::Host;
use zeroize::Zeroizing;

const DER_BYTES_PER_PEM_LINE: usize = 48;

pub(super) struct TlsCertFiles {
    pub(super) cert_file: PathBuf,
    pub(super) key_file: PathBuf,
}

pub(super) fn mounted_identity(
    cert: Option<&Path>,
    key: Option<&Path>,
    host: &Host,
    forbidden_peer_host: Option<&Host>,
    roots: Option<&RootCertStore>,
    max_pem_bytes: u64,
) -> Result<TlsCertFiles, String> {
    let cert_file =
        absolute(cert.ok_or("a mounted certificate file is required for each listener")?)?;
    let key_file =
        absolute(key.ok_or("a mounted private key file is required for each listener")?)?;
    let certs =
        CertificateDer::pem_slice_iter(&read_mounted_pem(&cert_file, max_pem_bytes, false)?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| setup_failure("invalid server certificate PEM"))?;
    let key_pem = read_mounted_pem(&key_file, max_pem_bytes, true)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_pem);
    let key = keys
        .next()
        .ok_or("empty TLS private key")?
        .map_err(|_| setup_failure("invalid TLS private key PEM"))?;
    if keys.next().is_some() {
        return Err("provide exactly one TLS private key".into());
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)
        .map_err(|_| setup_failure("TLS certificate and private key failed validation"))?;
    certified
        .keys_match()
        .map_err(|_| setup_failure("TLS certificate does not match private key"))?;
    validate_mounted_chain(&certified.cert, host, forbidden_peer_host, roots)?;
    Ok(TlsCertFiles {
        cert_file,
        key_file,
    })
}

pub(super) fn validate_mounted_chain(
    chain: &[CertificateDer<'_>],
    host: &Host,
    forbidden_peer_host: Option<&Host>,
    roots: Option<&RootCertStore>,
) -> Result<(), String> {
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or("empty server certificate chain")?;
    let now_s = jiff::Timestamp::now().as_second();
    let leaf_meta = parse_x509_der_meta(leaf.as_ref())
        .map_err(|_| setup_failure("failed to parse X.509 certificate"))?;
    if now_s < leaf_meta.not_before_s || now_s > leaf_meta.not_after_s {
        return Err(setup_failure(
            "server certificate is expired or not yet valid",
        ));
    }
    if matches!(leaf_meta.role, X509BasicRole::Ca { .. })
        || !leaf_meta.key_usage.digital_signature
        || !leaf_meta.server_auth_eku_present
    {
        return Err(setup_failure(
            "leaf certificate must not be a CA and must include digitalSignature and serverAuth",
        ));
    }

    let name = server_name_for_host(host)?;
    let parsed_leaf = webpki::EndEntityCert::try_from(leaf)
        .map_err(|_| setup_failure("certificate is not a valid end-entity leaf"))?;
    parsed_leaf
        .verify_is_valid_for_subject_name(&name)
        .map_err(|_| setup_failure("certificate is not valid for configured hostname"))?;
    if let Some(peer_host) = forbidden_peer_host {
        let peer_name = server_name_for_host(peer_host)?;
        if parsed_leaf
            .verify_is_valid_for_subject_name(&peer_name)
            .is_ok()
        {
            return Err(setup_failure(
                "certificate must not also validate for the peer plane hostname (D-70)",
            ));
        }
    }

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let algs = provider.signature_verification_algorithms.all;
    for (idx, inter) in intermediates.iter().enumerate() {
        let ca_meta = validate_x509_ca_der_at(inter.as_ref(), now_s)
            .map_err(|_| setup_failure("invalid intermediate CA certificate"))?;
        if let X509BasicRole::Ca {
            path_len_constraint: Some(max_len),
        } = ca_meta.role
            && idx > max_len
        {
            return Err(setup_failure(
                "intermediate CA exceeds BasicConstraints pathLenConstraint",
            ));
        }
    }
    verify_chain_links(chain, algs)?;
    if intermediates.is_empty() && roots.is_none() {
        let leaf_parts = parse_x509_sig_parts(leaf.as_ref())
            .map_err(|_| setup_failure("failed to inspect certificate signature"))?;
        if leaf_parts.issuer_full == leaf_parts.subject_full {
            verify_signature(leaf.as_ref(), leaf.as_ref(), algs)?;
        }
    }
    if let Some(roots) = roots {
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::new(provider),
        )
        .build()
        .map_err(|_| setup_failure("failed to build TLS certificate verifier"))?;
        verifier
            .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
            .map_err(|_| setup_failure("certificate chain failed trust anchor verification"))?;
    }
    Ok(())
}

pub(super) fn read_ca(path: &Path, max_pem_bytes: u64) -> Result<(String, RootCertStore), String> {
    let raw = read_mounted_pem(path, max_pem_bytes, false)?;
    let algs = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;
    let mut roots = RootCertStore::empty();
    let mut anchors = String::new();
    for cert in CertificateDer::pem_slice_iter(&raw) {
        let cert = cert.map_err(|_| setup_failure("invalid CA certificate PEM"))?;
        let meta = parse_x509_ca_constraints_der(cert.as_ref())
            .map_err(|_| setup_failure("invalid CA certificate constraints"))?;
        if meta.issuer_full == meta.subject_full {
            verify_signature(cert.as_ref(), cert.as_ref(), algs)?;
        }
        anchors.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in cert.as_ref().chunks(DER_BYTES_PER_PEM_LINE) {
            anchors.push_str(&STANDARD.encode(line));
            anchors.push('\n');
        }
        anchors.push_str("-----END CERTIFICATE-----\n");
        roots
            .add(cert)
            .map_err(|_| setup_failure("untrusted CA certificate anchor"))?;
    }
    if roots.is_empty() {
        return Err("empty CA certificate bundle".into());
    }
    Ok((anchors, roots))
}

pub(super) fn read_mounted_pem(
    path: &Path,
    max_pem_bytes: u64,
    require_private: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let abs_path = absolute(path)?;
    check_no_ancestor_symlinks(&abs_path)
        .map_err(|_| setup_failure("mounted TLS PEM path contains symlinked ancestors"))?;
    let parent = abs_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "mounted TLS PEM file requires a parent directory".to_owned())?;
    let dir = open_nofollow_dir(parent)
        .map_err(|_| setup_failure("cannot safely open mounted TLS PEM directory"))?;
    verify_open_dir_trust(&dir, parent, false)
        .map_err(|_| setup_failure("mounted TLS PEM parent directory failed trust check"))?;
    let file = open_nofollow_file(&abs_path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|_| setup_failure("cannot safely open mounted TLS PEM file"))?;
    verify_open_file_trust(&file, false)
        .map_err(|_| setup_failure("mounted TLS PEM file failed trust check"))?;
    if require_private {
        #[cfg(windows)]
        verify_open_private_file(&file)
            .map_err(|_| setup_failure("mounted private key permissions must restrict access"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let meta = file
                .metadata()
                .map_err(|_| setup_failure("cannot inspect mounted private key permissions"))?;
            let mode = meta.permissions().mode();
            let (_, service_group) = grdr_peer_os::unix_peer::current_effective_ids()
                .ok_or_else(|| "effective uid/gid unavailable".to_owned())?;
            if (mode & 0o027) != 0 || ((mode & 0o040) != 0 && meta.gid() != service_group) {
                return Err(
                    "mounted private key permissions must restrict group/world access".into(),
                );
            }
        }
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_pem_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|_| setup_failure("cannot read mounted TLS PEM file"))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_pem_bytes {
        return Err("mounted TLS PEM file exceeds size limit".into());
    }
    Ok(raw)
}

fn verify_chain_links(
    chain: &[CertificateDer<'_>],
    algs: &[&dyn SignatureVerificationAlgorithm],
) -> Result<(), String> {
    for pair in chain.windows(2) {
        let [child, issuer] = pair else {
            continue;
        };
        verify_signature(child.as_ref(), issuer.as_ref(), algs)?;
    }
    Ok(())
}

fn verify_signature(
    child_der: &[u8],
    issuer_der: &[u8],
    algs: &[&dyn SignatureVerificationAlgorithm],
) -> Result<(), String> {
    let child = parse_x509_sig_parts(child_der)
        .map_err(|_| setup_failure("failed to parse child certificate signature"))?;
    let issuer = parse_x509_sig_parts(issuer_der)
        .map_err(|_| setup_failure("failed to parse issuer certificate public key"))?;
    if child.issuer_full != issuer.subject_full {
        return Err(setup_failure(
            "certificate chain issuer does not match parent subject",
        ));
    }
    let matched = algs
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
        return Err(setup_failure("certificate signature verification failed"));
    }
    Ok(())
}

fn server_name_for_host(host: &Host) -> Result<ServerName<'static>, String> {
    match host {
        Host::Domain(name) => ServerName::try_from(name.trim_end_matches('.').to_owned())
            .map_err(|_| setup_failure("invalid TLS server hostname")),
        Host::Ipv4(ip) => Ok(ServerName::from(IpAddr::from(*ip))),
        Host::Ipv6(ip) => Ok(ServerName::from(IpAddr::from(*ip))),
    }
}

pub(super) fn absolute(path: &Path) -> Result<PathBuf, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refusing parent-dir traversal in TLS file path".into());
    }
    std::path::absolute(path).map_err(|_| "cannot resolve TLS file path".to_owned())
}

pub(super) fn setup_failure(reason: &'static str) -> String {
    format!("certificate setup failed: {reason}")
}
