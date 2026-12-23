// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use grdr_schema::limits::{LimitsConfig, load_embedded_limits};
use grdr_server_config::ObjectStoreCredentials;
use serde::Serialize;

pub const CODE_PG_DSN: &str = "GRDR-PREFLIGHT-0001";
pub const CODE_NATS_URL: &str = "GRDR-PREFLIGHT-0002";
pub const CODE_OBJECT_STORE: &str = "GRDR-PREFLIGHT-0003";
pub const CODE_STORAGE: &str = "GRDR-PREFLIGHT-0004";
pub const CODE_PG_TCP: &str = "GRDR-PREFLIGHT-0005";
pub const CODE_NATS_TCP: &str = "GRDR-PREFLIGHT-0006";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3AddressingStyle {
    VirtualHosted,
    PathStyle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcomeKind {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrCodeSlot {
    None,
    PgConfig,
    ObjectStore,
    Storage,
    PgTcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgClockProbe {
    Skip,
    Enforce,
}

/// Whether preflight writes, reads and deletes scratch objects in the lake bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectStoreDataProbe {
    Skip,
    Run,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskHeadroomProbe {
    Skip,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightThresholds {
    pub pitr_window_days: u64,
    pub backup_max_age_hours: u64,
    pub sqlite_backup_max_age_minutes: u64,
    pub restore_drill_warn_days: u64,
    pub restore_drill_fail_days: u64,
    pub cert_min_validity_days: i64,
    pub clock_skew_pg_fail_s: u64,
    pub clock_skew_http_warn_s: u64,
    pub clock_skew_http_fail_s: u64,
    pub disk_headroom_min_pct: u64,
    pub tcp_probe_timeout_ms: u64,
    pub pg_wire_timeout_ms: u64,
    pub probe_http_timeout_s: u64,
    pub s3_data_probe_timeout_s: u64,
    pub max_pg_wire_frame_bytes: usize,
    pub max_pg_frames: usize,
    pub max_pg_query_rows: usize,
    pub max_ca_chain_depth: usize,
    pub max_s3_response_bytes: usize,
    pub max_cert_pem_bytes: u64,
    pub max_drill_marker_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProbeResult {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: ProbeOutcomeKind,
    pub err_slot: ErrCodeSlot,
    pub detail: String,
    pub remedy: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightCheck {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub outcome: CheckOutcome,
    pub detail: String,
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightReport {
    pub profile: String,
    pub overall: CheckOutcome,
    pub checks: Vec<PreflightCheck>,
}

#[derive(Debug, Clone, Copy)]
pub struct TlsTrust<'a> {
    pub cert_files: &'a [PathBuf],
    pub ssl_cert_file: Option<&'a Path>,
    pub boot_ca_pem: Option<&'a str>,
}

pub struct PreflightOptions<'a> {
    pub profile: &'a str,
    pub data_dir: Option<&'a Path>,
    pub backup_dir: Option<&'a Path>,
    pub postgres_dsn: Option<&'a str>,
    /// The operator realm's DSN; checked when set.
    pub operator_postgres_dsn: Option<&'a str>,
    pub boot_ca_pem: Option<&'a str>,
    pub nats_url: Option<&'a str>,
    pub nats_credentials: Option<&'a str>,
    pub object_store_dir: Option<&'a Path>,
    pub object_store_endpoint: Option<&'a str>,
    pub object_store_bucket: Option<&'a str>,
    pub backup_bucket: Option<&'a str>,
    pub object_store_region: Option<&'a str>,
    pub object_store_addressing: S3AddressingStyle,
    pub object_store_prefix: Option<&'a str>,
    pub object_store_credentials: Option<&'a ObjectStoreCredentials>,
    pub cert_files: &'a [PathBuf],
    pub ssl_cert_file: Option<&'a Path>,
    pub pg_clock_probe: PgClockProbe,
    pub disk_headroom_probe: DiskHeadroomProbe,
    pub object_store_data_probe: ObjectStoreDataProbe,
    pub restore_drill_marker: Option<&'a Path>,
    pub from_version: Option<&'a str>,
    pub target_version: Option<&'a str>,
    pub upgrade_hops: &'a [String],
}

impl<'a> PreflightOptions<'a> {
    pub fn for_profile(profile: &'a str) -> Self {
        Self {
            profile,
            data_dir: None,
            backup_dir: None,
            postgres_dsn: None,
            operator_postgres_dsn: None,
            boot_ca_pem: None,
            nats_url: None,
            nats_credentials: None,
            object_store_dir: None,
            object_store_endpoint: None,
            object_store_bucket: None,
            backup_bucket: None,
            object_store_region: None,
            object_store_addressing: S3AddressingStyle::VirtualHosted,
            object_store_prefix: None,
            object_store_credentials: None,
            cert_files: &[],
            ssl_cert_file: None,
            pg_clock_probe: PgClockProbe::Skip,
            disk_headroom_probe: DiskHeadroomProbe::Skip,
            object_store_data_probe: ObjectStoreDataProbe::Skip,
            restore_drill_marker: None,
            from_version: None,
            target_version: None,
            upgrade_hops: &[],
        }
    }

    pub fn tls_trust(&self) -> TlsTrust<'a> {
        TlsTrust {
            cert_files: self.cert_files,
            ssl_cert_file: self
                .ssl_cert_file
                .filter(|p| !p.to_string_lossy().trim().is_empty()),
            boot_ca_pem: self.boot_ca_pem.filter(|p| !p.trim().is_empty()),
        }
    }
}

pub fn load_preflight_thresholds() -> Result<PreflightThresholds, String> {
    let cfg = load_embedded_limits().map_err(|e| e.to_string())?;
    thresholds_from_limits(&cfg)
}

fn thresholds_from_limits(cfg: &LimitsConfig) -> Result<PreflightThresholds, String> {
    let pf = &cfg.server.preflight;
    Ok(PreflightThresholds {
        pitr_window_days: u64::from(cfg.server.tenancy.pitr_window_days),
        backup_max_age_hours: u64::from(pf.backup_max_age_hours),
        sqlite_backup_max_age_minutes: u64::from(pf.sqlite_backup_max_age_minutes),
        restore_drill_warn_days: u64::from(pf.restore_drill_warn_days),
        restore_drill_fail_days: u64::from(pf.restore_drill_fail_days),
        cert_min_validity_days: i64::from(pf.cert_min_validity_days),
        clock_skew_pg_fail_s: pf.clock_skew_pg_fail_s,
        clock_skew_http_warn_s: pf.clock_skew_http_warn_s,
        clock_skew_http_fail_s: pf.clock_skew_http_fail_s,
        disk_headroom_min_pct: u64::from(pf.disk_headroom_min_pct),
        tcp_probe_timeout_ms: pf.tcp_probe_timeout_ms,
        pg_wire_timeout_ms: pf.pg_wire_timeout_ms,
        probe_http_timeout_s: pf.probe_http_timeout_s,
        s3_data_probe_timeout_s: pf.s3_data_probe_timeout_s,
        max_pg_wire_frame_bytes: pf.max_pg_wire_frame_bytes,
        max_pg_frames: pf.max_pg_frames,
        max_pg_query_rows: pf.max_pg_query_rows,
        max_ca_chain_depth: pf.max_ca_chain_depth,
        max_s3_response_bytes: pf.max_s3_response_bytes,
        max_cert_pem_bytes: u64::try_from(pf.max_cert_pem_bytes)
            .map_err(|_| "max_cert_pem_bytes exceeds u64 range".to_string())?,
        max_drill_marker_bytes: u64::try_from(pf.max_drill_marker_bytes)
            .map_err(|_| "max_drill_marker_bytes exceeds u64 range".to_string())?,
    })
}

pub fn current_unix_s() -> Result<i64, String> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("Host clock precedes Unix epoch: {e}"))?;
    i64::try_from(dur.as_secs()).map_err(|_| "Host clock seconds exceed i64 range.".into())
}

pub fn parse_host_and_optional_port(
    raw: &str,
    require_port: bool,
) -> Result<(String, Option<u16>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err("Endpoint authority contains forbidden characters or userinfo.".into());
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err("Unclosed bracketed IPv6 literal.".into());
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| "Invalid IPv6 address literal.".to_string())?;
        if !matches!(ip, IpAddr::V6(_)) {
            return Err("Bracketed literal must be an IPv6 address.".into());
        }
        if rest.is_empty() {
            if require_port {
                return Err("Missing TCP port after bracketed IPv6 host.".into());
            }
            return Ok((ip_str.to_string(), None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err("Unexpected trailing characters after bracketed IPv6 host.".into());
        };
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid TCP port.".to_string())?;
        return Ok((ip_str.to_string(), Some(port)));
    }

    if let Some((host, port_str)) = trimmed.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return Err("Invalid host:port authority.".into());
        }
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid TCP port.".to_string())?;
        Ok((host.to_string(), Some(port)))
    } else {
        if require_port {
            return Err("Missing TCP port in endpoint.".into());
        }
        Ok((trimmed.to_string(), None))
    }
}

pub fn is_loopback_hostport(hostport: &str) -> bool {
    let Ok((host, _)) = parse_host_and_optional_port(hostport, false) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn push_raw(raw: Vec<RawProbeResult>, checks: &mut Vec<PreflightCheck>) {
    for item in raw {
        checks.push(raw_to_check(item));
    }
}

pub fn mk_check(
    id: &str,
    name: &str,
    outcome: CheckOutcome,
    detail: String,
    code: Option<String>,
    remedy: Option<&str>,
) -> PreflightCheck {
    PreflightCheck {
        id: Some(id.to_string()),
        name: name.to_string(),
        outcome,
        detail,
        code,
        remedy: remedy.map(str::to_string),
    }
}

pub fn raw_to_check(item: RawProbeResult) -> PreflightCheck {
    let outcome = match item.kind {
        ProbeOutcomeKind::Pass => CheckOutcome::Pass,
        ProbeOutcomeKind::Warn => CheckOutcome::Warn,
        ProbeOutcomeKind::Fail => CheckOutcome::Fail,
    };
    let code = if matches!(outcome, CheckOutcome::Pass) {
        None
    } else {
        slot_to_code(item.err_slot).map(str::to_string)
    };
    PreflightCheck {
        id: Some(item.id.to_string()),
        name: item.name.to_string(),
        outcome,
        detail: item.detail,
        code,
        remedy: item.remedy.map(str::to_string),
    }
}

fn slot_to_code(slot: ErrCodeSlot) -> Option<&'static str> {
    match slot {
        ErrCodeSlot::None => None,
        ErrCodeSlot::PgConfig => Some(CODE_PG_DSN),
        ErrCodeSlot::ObjectStore => Some(CODE_OBJECT_STORE),
        ErrCodeSlot::Storage => Some(CODE_STORAGE),
        ErrCodeSlot::PgTcp => Some(CODE_PG_TCP),
    }
}

pub fn probe_tcp_reachability(
    name: &'static str,
    endpoint: &str,
    err_slot: ErrCodeSlot,
    thresholds: &PreflightThresholds,
) -> RawProbeResult {
    let timeout = Duration::from_millis(thresholds.tcp_probe_timeout_ms);
    let resolved: Vec<SocketAddr> = match endpoint.to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(err) => {
            return RawProbeResult {
                id: "PF-03",
                name,
                kind: ProbeOutcomeKind::Fail,
                err_slot,
                detail: format!("Failed resolving endpoint `{endpoint}`: {err}"),
                remedy: None,
            };
        }
    };
    if resolved
        .into_iter()
        .any(|addr| TcpStream::connect_timeout(&addr, timeout).is_ok())
    {
        RawProbeResult {
            id: "PF-03",
            name,
            kind: ProbeOutcomeKind::Pass,
            err_slot: ErrCodeSlot::None,
            detail: format!("TCP endpoint `{endpoint}` is reachable."),
            remedy: None,
        }
    } else {
        RawProbeResult {
            id: "PF-03",
            name,
            kind: ProbeOutcomeKind::Fail,
            err_slot,
            detail: format!("TCP endpoint `{endpoint}` is unreachable."),
            remedy: None,
        }
    }
}

pub fn normalize_path_for_overlap(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let clean: PathBuf = stack.into_iter().collect();
    let mut probe = clean.as_path();
    let mut tail = Vec::new();
    loop {
        if probe.exists()
            && let Ok(canon) = std::fs::canonicalize(probe)
        {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = probe.file_name() else {
            return clean;
        };
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return clean;
        };
        probe = parent;
    }
}

#[cfg(test)]
pub fn parse_preflight_thresholds_from(toml_text: &str) -> Result<PreflightThresholds, String> {
    let cfg = grdr_schema::limits::parse_limits_toml(toml_text).map_err(|e| e.to_string())?;
    thresholds_from_limits(&cfg)
}
