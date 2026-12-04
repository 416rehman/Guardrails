// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
use grdr_peer_os::fs_open::verify_open_private_file;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_ports::server_boot::BootConfig;
use grdr_schema::limits::load_embedded_limits;
use rustls_pki_types::ServerName;
use zeroize::{Zeroize as _, Zeroizing};

use crate::Args;
use crate::auth::SecretToken;
use crate::tls_listener::Transport;

pub fn apply_config(args: &mut Args) -> Result<(), String> {
    let Some(config_path) = args.config.clone() else {
        return Ok(());
    };
    let abs_config = normalize_abs_no_parent_dir(&config_path, "server.toml")?;
    let limits = load_embedded_limits().map_err(|e| e.to_string())?;
    let root = abs_config.parent();
    let raw = read_verified_bytes(
        &abs_config,
        limits.server.tls.boot_config_max_bytes,
        false,
        "server.toml",
    )?;
    let text =
        String::from_utf8(raw.to_vec()).map_err(|_| "server.toml must be UTF-8".to_owned())?;
    let config: BootConfig = toml::from_str(&text).map_err(|_| "invalid server.toml")?;
    let server = config.server;
    let operator = config.operator;

    args.bind = args.bind.or(server.bind);
    args.public_url = args.public_url.take().or(server.public_url);
    args.operator_bind = args.operator_bind.or(operator.bind);
    args.operator_host = args.operator_host.take().or(operator.host);
    args.profile = args.profile.take().or(server.profile);
    if args.data_dir.is_none() {
        args.data_dir = resolve_config_path(root, server.data_dir)?;
    }
    if args.tls_cert_file.is_none() {
        args.tls_cert_file = resolve_config_path(root, server.tls.cert_file)?;
    }
    if args.tls_key_file.is_none() {
        args.tls_key_file = resolve_config_path(root, server.tls.key_file)?;
    }
    if args.operator_tls_cert_file.is_none() {
        args.operator_tls_cert_file = resolve_config_path(root, operator.tls.cert_file)?;
    }
    if args.operator_tls_key_file.is_none() {
        args.operator_tls_key_file = resolve_config_path(root, operator.tls.key_file)?;
    }
    if args.operator_client_ca_file.is_none() {
        args.operator_client_ca_file = resolve_config_path(root, operator.client_ca_file)?;
    }
    let token_limit = limits.endpoint.enrolment.credential_file_max_bytes;
    load_token(
        &mut args.api_token,
        resolve_config_path(root, server.api_token_file)?,
        token_limit,
    )?;
    load_token(
        &mut args.operator_token,
        resolve_config_path(root, operator.token_file)?,
        token_limit,
    )?;
    load_token(
        &mut args.enroll_token,
        resolve_config_path(root, server.enrol_token_file)?,
        token_limit,
    )?;
    Ok(())
}

pub fn transports(
    args: &mut Args,
    console_bind: SocketAddr,
    operator_bind: SocketAddr,
    startup_mode: grdr_crypto::FipsStartupMode,
) -> Result<(Transport, Transport), String> {
    let console_name = parse_console_name(args.public_url.as_deref())?;
    let operator_tls_configured =
        args.operator_tls_cert_file.is_some() || args.operator_tls_key_file.is_some();
    let raw_operator_host = args
        .operator_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if operator_tls_configured && raw_operator_host.is_none() {
        return Err(
            "GRDR-BOOT-0001: Operator TLS requires --operator-host / GRDR_OPERATOR_HOST".into(),
        );
    }
    let operator_name = raw_operator_host.map(tls_name).transpose()?;
    if operator_name.is_some() && operator_name == console_name {
        return Err("GRDR-BOOT-0001: Console and Operator hostnames must be distinct".into());
    }
    let console = Transport::configure(
        console_bind,
        args.tls_cert_file.take(),
        args.tls_key_file.take(),
        None,
        console_name,
        startup_mode,
    )
    .map_err(|err| format!("Console: {err}"))?;
    let operator = Transport::configure(
        operator_bind,
        args.operator_tls_cert_file.take(),
        args.operator_tls_key_file.take(),
        args.operator_client_ca_file.as_deref(),
        operator_name,
        startup_mode,
    )
    .map_err(|err| format!("Operator: {err}"))?;
    Ok((console, operator))
}

fn parse_console_name(public_url: Option<&str>) -> Result<Option<ServerName<'static>>, String> {
    let Some(origin) = public_url else {
        return Ok(None);
    };
    let url = url::Url::parse(origin)
        .map_err(|_| "GRDR-BOOT-0001: invalid --public-url origin".to_owned())?;
    let host = url
        .host_str()
        .ok_or_else(|| "GRDR-BOOT-0001: --public-url missing host".to_owned())?;
    tls_name(host).map(Some)
}

fn resolve_config_path(
    root: Option<&Path>,
    raw: Option<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    let Some(path) = raw else {
        return Ok(None);
    };
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("GRDR-BOOT-0001: server.toml path must not contain `..` traversal".into());
    }
    if path.is_absolute() {
        return Ok(Some(path));
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            normalized.push(comp.as_os_str());
        }
    }
    Ok(Some(match root {
        Some(base) => base.join(normalized),
        None => normalized,
    }))
}

fn normalize_abs_no_parent_dir(path: &Path, label: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err(format!("GRDR-BOOT-0001: {label} path must not be empty"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "GRDR-BOOT-0001: {label} path must not contain `..` traversal"
        ));
    }
    std::path::absolute(path).map_err(|e| format!("{label}: {e}"))
}

fn read_verified_bytes(
    path: &Path,
    max_bytes: u64,
    require_private: bool,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let abs_path = normalize_abs_no_parent_dir(path, label)?;
    check_no_ancestor_symlinks(&abs_path).map_err(|e| format!("{label}: {e}"))?;
    let parent = abs_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("{label}: path requires a parent directory"))?;
    let dir = open_nofollow_dir(parent).map_err(|e| format!("{label}: {e}"))?;
    verify_open_dir_trust(&dir, parent, false).map_err(|e| format!("{label}: {e}"))?;
    let file = open_nofollow_file(&abs_path, OpenNofollowAccess::ReadOnly, 0)
        .map_err(|e| format!("{label}: {e}"))?;
    verify_open_file_trust(&file, false).map_err(|e| format!("{label}: {e}"))?;
    if require_private {
        #[cfg(windows)]
        verify_open_private_file(&file).map_err(|e| format!("{label}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let meta = file.metadata().map_err(|e| format!("{label}: {e}"))?;
            let mode = meta.permissions().mode();
            let (_, service_group) = grdr_peer_os::unix_peer::current_effective_ids()
                .ok_or_else(|| format!("{label}: effective uid/gid unavailable"))?;
            if (mode & 0o027) != 0 || ((mode & 0o040) != 0 && meta.gid() != service_group) {
                return Err(format!(
                    "{label}: file permissions must restrict group/world access"
                ));
            }
        }
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("{label}: {e}"))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!("{label} exceeds maximum {max_bytes} bytes"));
    }
    Ok(raw)
}

fn tls_name(host: &str) -> Result<ServerName<'static>, String> {
    let hostname = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    ServerName::try_from(hostname).map_err(|_| "GRDR-BOOT-0001: invalid TLS hostname".into())
}

fn load_token(
    token: &mut Option<SecretToken>,
    file: Option<PathBuf>,
    max_bytes: u64,
) -> Result<(), String> {
    let Some(path) = file.filter(|_| token.is_none()) else {
        return Ok(());
    };
    let mut raw = read_verified_bytes(&path, max_bytes, true, "token file")?;
    let trimmed = {
        let s = std::str::from_utf8(&raw).map_err(|_| "token file must be UTF-8".to_owned())?;
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            raw.zeroize();
            return Err("token file must contain one non-empty credential".into());
        }
        Zeroizing::new(trimmed.to_owned())
    };
    raw.zeroize();
    *token = Some(SecretToken::from_zeroizing(trimmed));
    Ok(())
}
