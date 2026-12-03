// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Component, Path, PathBuf, Prefix};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use rustls_pki_types::CertificateDer;

use crate::fs_safe;

pub(crate) fn env_ssl_cert_file() -> Option<PathBuf> {
    std::env::var_os("SSL_CERT_FILE")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn verify_path_form(path: &Path, label: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{label} `{}` must be an absolute path.",
            path.display()
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!(
                    "{label} `{}` must not contain parent-dir traversal.",
                    path.display()
                ));
            }
            Component::Prefix(p)
                if matches!(
                    p.kind(),
                    Prefix::UNC(..) | Prefix::VerbatimUNC(..) | Prefix::DeviceNS(..)
                ) =>
            {
                return Err(format!(
                    "{label} `{}` must not reference a UNC or device namespace path.",
                    path.display()
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(unix)]
fn verify_unix_node(
    path: &Path,
    expect_dir: bool,
    allow_sticky_shared: bool,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting `{}` metadata: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Canonicalized path `{}` must not be a symlink.",
            path.display()
        ));
    }
    if expect_dir && !meta.is_dir() || !expect_dir && !meta.is_file() {
        return Err(format!(
            "Path `{}` has unexpected file type.",
            path.display()
        ));
    }
    let mode = meta.permissions().mode();
    let sticky = (mode & 0o1000) != 0;
    if (mode & 0o022) != 0 && !(allow_sticky_shared && sticky) {
        return Err(format!(
            "Trust path `{}` must not be group/world writable.",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_unix_node(
    _path: &Path,
    _expect_dir: bool,
    _allow_sticky_shared: bool,
) -> Result<(), String> {
    Ok(())
}

pub(crate) fn resolve_ssl_cert_file(raw: &Path) -> Result<PathBuf, String> {
    verify_path_form(raw, "SSL_CERT_FILE")?;
    let canon = std::fs::canonicalize(raw).map_err(|e| {
        format!(
            "Failed resolving certificate `{}` for SSL_CERT_FILE trust store: {e}",
            raw.display()
        )
    })?;
    verify_path_form(&canon, "Canonical SSL_CERT_FILE")?;
    fs_safe::verify_regular_non_reparse(&canon)
        .map_err(|e| format!("Canonical SSL_CERT_FILE path rejected: {e}"))?;
    verify_unix_node(&canon, false, false)?;
    let mut depth = 0usize;
    let mut cur = canon.parent();
    while let Some(dir) = cur.filter(|p| !p.as_os_str().is_empty()) {
        // Require strict non-writability on the immediate parent, while allowing sticky shared roots (e.g. /tmp).
        verify_unix_node(dir, true, depth > 0)?;
        depth = depth.saturating_add(1);
        cur = dir.parent();
    }
    Ok(canon)
}

pub fn load_pem_certs_strict(
    path: &Path,
    max_cert_pem_bytes: u64,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let entries = load_pem_cert_entries(path, max_cert_pem_bytes)?;
    if entries.is_empty() {
        return Err("No PEM CERTIFICATE blocks present.".into());
    }
    entries.into_iter().collect()
}

pub(super) fn load_pem_cert_entries(
    path: &Path,
    max_cert_pem_bytes: u64,
) -> Result<Vec<Result<CertificateDer<'static>, String>>, String> {
    let raw = fs_safe::read_bounded_utf8(path, max_cert_pem_bytes)
        .map_err(|e| format!("Failed reading PEM `{}`: {e}", path.display()))?;
    let mut out = Vec::new();
    let mut block = None::<String>;
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            if block.replace(String::new()).is_some() {
                out.push(Err("Nested BEGIN CERTIFICATE block.".into()));
            }
        } else if line == "-----END CERTIFICATE-----" {
            out.push(match block.take() {
                Some(b64) => B64_STD
                    .decode(b64.as_bytes())
                    .map(CertificateDer::from)
                    .map_err(|e| format!("Invalid Base64 in PEM certificate: {e}")),
                None => Err("Unexpected END CERTIFICATE marker.".into()),
            });
        } else if let Some(b64) = &mut block {
            b64.push_str(line);
        }
    }
    if block.is_some() {
        out.push(Err("Unclosed PEM CERTIFICATE block.".into()));
    }
    Ok(out)
}
