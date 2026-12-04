// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Native OS proxy parsers (Windows Registry / `WinHttpSettings`, macOS `scutil`, and `NO_PROXY`
//! matching) backing [`crate::proxy_resolver::SystemProxyResolver`].

use std::net::IpAddr;

use crate::allowlist::{AllowEntry, parse_proxy_host};
use crate::error::UplinkError;
use crate::proxy_pac::parse_host_or_url;
use crate::proxy_resolver::{ProxyAuthHeader, ProxyScheme, ResolvedProxy};

/// Check whether `target_host` / `target_port` matches a `NO_PROXY` / `ProxyOverride` bypass list.
#[must_use]
pub fn matches_no_proxy(no_proxy: &str, target_host: &str, target_port: u16) -> bool {
    let target_lc = target_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target_ip = target_lc
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();

    for raw_rule in no_proxy.split([',', ';']) {
        let rule = raw_rule.trim();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if rule.eq_ignore_ascii_case("<local>") {
            if !target_lc.contains('.') || target_ip.is_some_and(|ip| ip.is_loopback()) {
                return true;
            }
            continue;
        }
        if rule.contains('/') {
            if let Ok(entry) = AllowEntry::parse(rule)
                && target_ip.is_some_and(|ip| entry.matches_ip(ip))
            {
                return true;
            }
            continue;
        }
        let (rule_host, rule_port) = split_optional_rule_port(rule);
        if let Some(port) = rule_port
            && port != target_port
        {
            continue;
        }
        let clean_rule = rule_host.trim_end_matches('.').to_ascii_lowercase();
        if clean_rule.is_empty() {
            continue;
        }
        if let (Some(rip), Some(tip)) = (
            clean_rule
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok(),
            target_ip,
        ) {
            if rip == tip {
                return true;
            }
            continue;
        }
        let domain = clean_rule
            .strip_prefix("*.")
            .or_else(|| clean_rule.strip_prefix('.'))
            .unwrap_or(&clean_rule);
        if target_lc == domain || target_lc.ends_with(&format!(".{domain}")) {
            return true;
        }
    }
    false
}

/// Parse Windows Registry `ProxyServer` value (`"p:8080"` or `"http=p1:80;https=p2:443"`).
pub fn parse_windows_proxy_server(
    raw: &str,
    auth: ProxyAuthHeader,
) -> Result<Option<ResolvedProxy>, UplinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('=') {
        let mut https_candidate: Option<&str> = None;
        let mut http_candidate: Option<&str> = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some((proto, addr)) = part.split_once('=') {
                if proto.eq_ignore_ascii_case("https") {
                    https_candidate = Some(addr.trim());
                } else if proto.eq_ignore_ascii_case("http") {
                    http_candidate = Some(addr.trim());
                }
            }
        }
        if let Some(addr) = https_candidate.or(http_candidate) {
            let (scheme, host, port) = parse_host_or_url(addr, 8080)?;
            return Ok(Some(ResolvedProxy::Endpoint {
                scheme,
                host,
                port,
                resolved_ips: Vec::new(),
                auth,
            }));
        }
        return Ok(None);
    }
    let (scheme, host, port) = parse_host_or_url(trimmed, 8080)?;
    Ok(Some(ResolvedProxy::Endpoint {
        scheme,
        host,
        port,
        resolved_ips: Vec::new(),
        auth,
    }))
}

/// Parse Windows `WinHttpSettings` registry binary blob (`Connections\WinHttpSettings`).
pub fn parse_winhttp_binary_settings(
    blob: &[u8],
    target_host: &str,
    target_port: u16,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    if blob.len() < 16 {
        return Err(UplinkError::InvalidEndpoint {
            detail: "WinHTTP binary settings blob truncated".to_string(),
        });
    }
    let flags = read_le_u32_at(blob, 8)?;
    if (flags & 0x02u32) == 0 {
        return Ok(ResolvedProxy::Direct);
    }
    let proxy_len = usize::try_from(read_le_u32_at(blob, 12)?).unwrap_or(usize::MAX);
    let proxy_end = 16usize
        .checked_add(proxy_len)
        .ok_or_else(|| UplinkError::InvalidEndpoint {
            detail: "WinHTTP proxy string length overflow".to_string(),
        })?;
    let proxy_bytes = blob
        .get(16..proxy_end)
        .ok_or_else(|| UplinkError::InvalidEndpoint {
            detail: "WinHTTP proxy string exceeds binary blob bounds".to_string(),
        })?;
    let proxy_str = std::str::from_utf8(proxy_bytes).map_err(|_| UplinkError::InvalidEndpoint {
        detail: "WinHTTP proxy string is not valid UTF-8".to_string(),
    })?;

    if blob.len() > proxy_end {
        if blob.len() < proxy_end.saturating_add(4) {
            return Err(UplinkError::InvalidEndpoint {
                detail: "WinHTTP binary settings bypass length truncated".to_string(),
            });
        }
        let bypass_len = usize::try_from(read_le_u32_at(blob, proxy_end)?).unwrap_or(usize::MAX);
        let bypass_start = proxy_end.saturating_add(4);
        let bypass_end =
            bypass_start
                .checked_add(bypass_len)
                .ok_or_else(|| UplinkError::InvalidEndpoint {
                    detail: "WinHTTP bypass list length overflow".to_string(),
                })?;
        let bypass_bytes =
            blob.get(bypass_start..bypass_end)
                .ok_or_else(|| UplinkError::InvalidEndpoint {
                    detail: "WinHTTP bypass list exceeds binary blob bounds".to_string(),
                })?;
        let bypass =
            std::str::from_utf8(bypass_bytes).map_err(|_| UplinkError::InvalidEndpoint {
                detail: "WinHTTP bypass list is not valid UTF-8".to_string(),
            })?;
        if matches_no_proxy(bypass, target_host, target_port) {
            return Ok(ResolvedProxy::Direct);
        }
    }

    Ok(parse_windows_proxy_server(proxy_str, auth)?.unwrap_or(ResolvedProxy::Direct))
}

/// Parse macOS `scutil --proxy` stdout dictionary into a [`ResolvedProxy`].
pub fn parse_scutil_proxy_output(
    stdout: &str,
    target_host: &str,
    target_port: u16,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    let mut https_enabled = false;
    let mut https_host: Option<String> = None;
    let mut https_port: Option<u16> = None;
    let mut http_enabled = false;
    let mut http_host: Option<String> = None;
    let mut http_port: Option<u16> = None;
    let mut exceptions: Vec<String> = Vec::new();
    let mut in_exceptions = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
                continue;
            }
            if let Some((_, val)) = line.split_once(':') {
                let item = val.trim();
                if !item.is_empty() {
                    exceptions.push(item.to_string());
                }
            }
            continue;
        }
        if line.starts_with("ExceptionsList") && line.contains('{') {
            in_exceptions = true;
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "HTTPSEnable" => https_enabled = v.trim() == "1",
            "HTTPSProxy" => https_host = Some(v.trim().to_string()),
            "HTTPSPort" => https_port = Some(parse_scutil_port(v.trim(), "macOS HTTPSPort")?),
            "HTTPEnable" => http_enabled = v.trim() == "1",
            "HTTPProxy" => http_host = Some(v.trim().to_string()),
            "HTTPPort" => http_port = Some(parse_scutil_port(v.trim(), "macOS HTTPPort")?),
            _ => {}
        }
    }

    if !exceptions.is_empty() && matches_no_proxy(&exceptions.join(","), target_host, target_port) {
        return Ok(ResolvedProxy::Direct);
    }
    if https_enabled && let Some(host) = https_host {
        let parsed = parse_proxy_host(&host)?;
        let port = https_port.unwrap_or(443);
        if port == 0 {
            return Err(UplinkError::InvalidEndpoint {
                detail: "macOS HTTPSProxy port cannot be zero".to_string(),
            });
        }
        return Ok(ResolvedProxy::Endpoint {
            scheme: ProxyScheme::Https,
            host: parsed.host,
            port,
            resolved_ips: Vec::new(),
            auth,
        });
    }
    if http_enabled && let Some(host) = http_host {
        let parsed = parse_proxy_host(&host)?;
        let port = http_port.unwrap_or(8080);
        if port == 0 {
            return Err(UplinkError::InvalidEndpoint {
                detail: "macOS HTTPProxy port cannot be zero".to_string(),
            });
        }
        return Ok(ResolvedProxy::Endpoint {
            scheme: ProxyScheme::Http,
            host: parsed.host,
            port,
            resolved_ips: Vec::new(),
            auth,
        });
    }
    Ok(ResolvedProxy::Direct)
}

pub(crate) fn resolve_os_native_proxy(
    target_host: &str,
    target_port: u16,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    #[cfg(target_os = "windows")]
    {
        resolve_windows_registry_proxy(target_host, target_port, auth)
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .output()
            && output.status.success()
            && let Ok(text) = std::str::from_utf8(&output.stdout)
        {
            return parse_scutil_proxy_output(text, target_host, target_port, auth);
        }
        let _ = (target_host, target_port, auth);
        Ok(ResolvedProxy::Direct)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (target_host, target_port, auth);
        Ok(ResolvedProxy::Direct)
    }
}

#[cfg(target_os = "windows")]
fn resolve_windows_registry_proxy(
    target_host: &str,
    target_port: u16,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    use grdr_peer_os::fs_open::{
        OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
        verify_open_dir_trust, verify_open_file_trust,
    };

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let root_path = std::path::Path::new(&sys_root);
    if !root_path.is_absolute() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "SystemRoot for Windows proxy lookup must be an absolute path".to_string(),
        });
    }
    let system32 = root_path.join("System32");
    let reg_exe = system32.join("reg.exe");
    check_no_ancestor_symlinks(&reg_exe).map_err(|e| UplinkError::InvalidEndpoint {
        detail: format!("untrusted SystemRoot path for reg.exe: {e}"),
    })?;
    let sys32_dir = open_nofollow_dir(&system32).map_err(|e| UplinkError::InvalidEndpoint {
        detail: format!("open trusted System32 dir failed: {e}"),
    })?;
    verify_open_dir_trust(&sys32_dir, &system32, true).map_err(|e| {
        UplinkError::InvalidEndpoint {
            detail: format!("untrusted System32 dir: {e}"),
        }
    })?;
    let reg_file =
        open_nofollow_file(&reg_exe, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
            UplinkError::InvalidEndpoint {
                detail: format!("open trusted reg.exe failed: {e}"),
            }
        })?;
    verify_open_file_trust(&reg_file, true).map_err(|e| UplinkError::InvalidEndpoint {
        detail: format!("untrusted reg.exe binary: {e}"),
    })?;
    drop(reg_file);
    drop(sys32_dir);

    for key_path in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    ] {
        let Ok(out) = std::process::Command::new(&reg_exe)
            .args(["query", key_path])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(resolved) =
            parse_windows_reg_internet_settings(&text, target_host, target_port, auth.clone())?
        {
            return Ok(resolved);
        }
    }
    Ok(ResolvedProxy::Direct)
}

fn parse_scutil_port(raw: &str, label: &str) -> Result<u16, UplinkError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| UplinkError::InvalidEndpoint {
            detail: format!("invalid {label} port '{raw}'"),
        })?;
    if port == 0 {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("{label} cannot be zero"),
        });
    }
    Ok(port)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_windows_reg_internet_settings(
    reg_output: &str,
    target_host: &str,
    target_port: u16,
    auth: ProxyAuthHeader,
) -> Result<Option<ResolvedProxy>, UplinkError> {
    let mut proxy_enable = false;
    let mut proxy_server: Option<String> = None;
    let mut proxy_override: Option<String> = None;
    for raw_line in reg_output.lines() {
        let parts: Vec<&str> = raw_line.split_whitespace().collect();
        let (Some(&name), Some(&kind)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        let value = parts.get(2..).map(|s| s.join(" ")).unwrap_or_default();
        if name.eq_ignore_ascii_case("ProxyEnable") && kind == "REG_DWORD" {
            proxy_enable = value.trim() == "0x1" || value.trim() == "1";
        } else if name.eq_ignore_ascii_case("ProxyServer") && kind == "REG_SZ" {
            proxy_server = Some(value);
        } else if name.eq_ignore_ascii_case("ProxyOverride") && kind == "REG_SZ" {
            proxy_override = Some(value);
        }
    }
    if !proxy_enable {
        return Ok(None);
    }
    if let Some(ref bypass) = proxy_override
        && matches_no_proxy(bypass, target_host, target_port)
    {
        return Ok(Some(ResolvedProxy::Direct));
    }
    let Some(server) = proxy_server else {
        return Ok(None);
    };
    parse_windows_proxy_server(&server, auth)
}

fn split_optional_rule_port(rule: &str) -> (&str, Option<u16>) {
    if rule.starts_with('[') {
        if let Some((bracketed, after)) = rule.split_once(']')
            && let Some(port_raw) = after.strip_prefix(':')
            && let Ok(port) = port_raw.parse::<u16>()
        {
            return (bracketed, Some(port));
        }
        return (rule, None);
    }
    if let Some((host, port_raw)) = rule.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_raw.parse::<u16>()
    {
        return (host, Some(port));
    }
    (rule, None)
}

fn read_le_u32_at(buf: &[u8], offset: usize) -> Result<u32, UplinkError> {
    let slice =
        buf.get(offset..offset.saturating_add(4))
            .ok_or_else(|| UplinkError::InvalidEndpoint {
                detail: "truncated WinHTTP integer field".to_string(),
            })?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| UplinkError::InvalidEndpoint {
        detail: "WinHTTP integer conversion failed".to_string(),
    })?;
    Ok(u32::from_le_bytes(arr))
}
