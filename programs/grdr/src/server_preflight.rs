// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "server_preflight_boot.rs"]
pub(crate) mod boot;
#[path = "server_preflight_ca.rs"]
mod ca_bundles;
#[path = "server_preflight_cert.rs"]
mod cert_probes;
#[path = "server_preflight_compat.rs"]
mod compat_probes;
#[path = "server_preflight_der.rs"]
mod der_parse;
#[path = "server_preflight_disk.rs"]
mod disk_probes;
#[path = "server_preflight_ha.rs"]
mod ha_probes;
#[path = "server_preflight_nats.rs"]
mod nats_probes;
#[cfg(test)]
#[path = "server_preflight_operator_tests.rs"]
mod operator_tests;
#[path = "server_preflight_pg_scram.rs"]
mod pg_scram;
#[path = "server_preflight_pg_tls.rs"]
mod pg_tls_probes;
#[path = "server_preflight_pg_version.rs"]
mod pg_version;
#[path = "server_preflight_types.rs"]
mod probe_types;
#[path = "server_preflight_s3_auth.rs"]
mod s3_auth;
#[path = "server_preflight_s3_data.rs"]
mod s3_data;
#[path = "server_preflight_s3_http.rs"]
mod s3_http;
#[path = "server_preflight_s3.rs"]
mod s3_probes;
#[path = "server_preflight_schema.rs"]
mod schema_probes;
#[path = "server_preflight_ssl_env.rs"]
mod ssl_env;
#[path = "server_preflight_storage.rs"]
mod storage_probes;
#[path = "server_preflight_tls.rs"]
mod tls_probes;
#[cfg(test)]
#[path = "server_preflight_transport_tests.rs"]
mod transport_tests;

use std::process::ExitCode;

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use grdr_ports::transport::BackendTransportPolicy;

pub(crate) use ssl_env::env_ssl_cert_file;

pub(crate) fn probe_https_endpoint_tls(
    host: &str,
    port: u16,
    cert_files: &[std::path::PathBuf],
    ssl_cert_file: Option<&std::path::Path>,
) -> Result<(), String> {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let thresholds = load_preflight_thresholds()?;
    let dial_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = dial_target
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for `{dial_target}`: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No addresses resolved for `{dial_target}`."));
    }
    let timeout = Duration::from_millis(thresholds.tcp_probe_timeout_ms);
    let trust = probe_types::TlsTrust {
        cert_files,
        ssl_cert_file,
    };
    let mut last_err = String::from("no reachable non-forbidden address");
    for addr in addrs {
        if crate::enrol_tls::is_forbidden_origin_ip(addr.ip()) {
            return Err(format!(
                "Resolved address `{}` for `{host}` is a forbidden loopback, link-local, or metadata IP.",
                addr.ip()
            ));
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(tcp) => match tls_probes::connect_tls_on_tcp(host, tcp, trust, &thresholds) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = err,
            },
            Err(err) => last_err = format!("TCP connect failed: {err}"),
        }
    }
    Err(last_err)
}

use probe_types::{
    CODE_STORAGE, current_unix_s, load_preflight_thresholds, mk_check, normalize_path_for_overlap,
    push_raw, raw_to_check,
};
pub use probe_types::{
    CheckOutcome, DiskHeadroomProbe, ObjectStoreDataProbe, PgClockProbe, PreflightOptions,
    PreflightReport, S3AddressingStyle,
};

pub fn run_preflight(opts: &PreflightOptions<'_>, json: bool, strict: bool) -> ExitCode {
    print_report(
        &build_preflight_report_with_probes(opts, true),
        json,
        strict,
    )
}

pub fn run_boot_config_failure(err: &CodedError, json: bool) -> ExitCode {
    let report = PreflightReport {
        profile: String::new(),
        overall: CheckOutcome::Fail,
        checks: vec![mk_check(
            "PF-00",
            "boot_configuration",
            CheckOutcome::Fail,
            err.message.clone(),
            Some(err.code.clone()),
            Some(err.next_step.as_str()),
        )],
    };
    print_report(&report, json, true)
}

fn print_report(report: &PreflightReport, json: bool, strict: bool) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("GRDR-CLI-0005: failed serializing preflight report: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "Guardrails server preflight (profile: {}, overall: {:?})",
            report.profile, report.overall
        );
        for chk in &report.checks {
            let id_prefix = chk
                .id
                .as_deref()
                .map(|id| format!("{id} "))
                .unwrap_or_default();
            let code_suffix = chk
                .code
                .as_deref()
                .map(|c| format!(" [{c}]"))
                .unwrap_or_default();
            println!(
                "  - {:?} {}{}{}: {}",
                chk.outcome, id_prefix, chk.name, code_suffix, chk.detail
            );
        }
    }

    match report.overall {
        CheckOutcome::Fail => ExitCode::FAILURE,
        CheckOutcome::Warn if strict => ExitCode::FAILURE,
        CheckOutcome::Pass | CheckOutcome::Warn => ExitCode::SUCCESS,
    }
}

pub fn build_preflight_report_with_probes(
    opts: &PreflightOptions<'_>,
    probe_network: bool,
) -> PreflightReport {
    let mut checks = Vec::new();
    let thresholds = match load_preflight_thresholds() {
        Ok(cfg) => cfg,
        Err(detail) => {
            checks.push(mk_check(
                "PF-01",
                "preflight_limits_contract",
                CheckOutcome::Fail,
                detail,
                Some(CODE_STORAGE.into()),
                Some("Restore valid [server.tenancy] and [server.preflight] entries in contracts/limits.toml."),
            ));
            return PreflightReport {
                profile: opts.profile.to_string(),
                overall: CheckOutcome::Fail,
                checks,
            };
        }
    };
    let now_s = match current_unix_s() {
        Ok(s) => s,
        Err(detail) => {
            checks.push(mk_check(
                "PF-08",
                "host_system_clock",
                CheckOutcome::Fail,
                detail,
                Some(CODE_STORAGE.into()),
                Some("Synchronize host clock before starting server."),
            ));
            return PreflightReport {
                profile: opts.profile.to_string(),
                overall: CheckOutcome::Fail,
                checks,
            };
        }
    };

    let parsed_profile = match ProfileKind::parse(opts.profile) {
        Ok(p) => {
            checks.push(mk_check(
                "PF-01",
                "profile_selection",
                CheckOutcome::Pass,
                format!("Validated profile `{}` (P6/D-33).", p.as_str()),
                None,
                None,
            ));
            Some(p)
        }
        Err(err) => {
            checks.push(mk_check(
                "PF-01",
                "profile_selection",
                CheckOutcome::Fail,
                err.message,
                Some(err.code),
                Some("Specify embedded, ha, or distributed."),
            ));
            None
        }
    };

    let profile_and_policy =
        parsed_profile.and_then(
            |profile| match BackendTransportPolicy::for_profile(profile) {
                Ok(policy) => Some((profile, policy)),
                Err(err) => {
                    checks.push(mk_check(
                        "PF-01",
                        "backend_transport_policy",
                        CheckOutcome::Fail,
                        err.message,
                        Some(err.code),
                        Some(err.next_step.as_str()),
                    ));
                    None
                }
            },
        );

    if let Some((profile, policy)) = profile_and_policy {
        let probe = ha_probes::BackendProbe {
            opts,
            policy,
            probe_network,
            thresholds: &thresholds,
        };
        match profile {
            ProfileKind::Embedded => ha_probes::check_embedded(opts, &mut checks),
            ProfileKind::Ha => {
                probe.check_postgres(&mut checks);
                probe.check_object_store(now_s, &mut checks);
            }
            ProfileKind::Distributed => {
                probe.check_postgres(&mut checks);
                probe.check_nats(&mut checks);
                probe.check_object_store(now_s, &mut checks);
            }
        }
        if opts.backup_dir.is_some() || opts.restore_drill_marker.is_some() {
            push_raw(
                storage_probes::probe_backup_and_drill(
                    profile,
                    opts.backup_dir,
                    opts.data_dir,
                    opts.restore_drill_marker,
                    &thresholds,
                    now_s,
                ),
                &mut checks,
            );
        }
        if profile == ProfileKind::Embedded
            && let Some(check) = schema_probes::check_embedded_schema(opts)
        {
            checks.push(check);
        }
        let trust = opts.tls_trust();
        if !trust.cert_files.is_empty() || trust.ssl_cert_file.is_some() {
            push_raw(
                cert_probes::probe_pem_certificates(trust, &thresholds, now_s),
                &mut checks,
            );
        }
        if opts.disk_headroom_probe == DiskHeadroomProbe::Enforce {
            let clean_obj_dir = opts.object_store_dir.filter(|d| !d.as_os_str().is_empty());
            if let Some(dir) = opts.data_dir {
                checks.push(raw_to_check(disk_probes::probe_disk_headroom(
                    dir,
                    &thresholds,
                )));
            } else if clean_obj_dir.is_none() {
                checks.push(mk_check(
                    "PF-12",
                    "disk_headroom",
                    CheckOutcome::Fail,
                    "Disk headroom probe enabled without --data-dir or --object-store-dir.".into(),
                    Some(CODE_STORAGE.into()),
                    Some("Supply --data-dir or --object-store-dir when using --check-disk."),
                ));
            }
            if let Some(dir) = clean_obj_dir
                && opts.data_dir.is_none_or(|d| {
                    normalize_path_for_overlap(d) != normalize_path_for_overlap(dir)
                })
            {
                checks.push(raw_to_check(disk_probes::probe_disk_headroom(
                    dir,
                    &thresholds,
                )));
            }
        }
    }

    compat_probes::check_upgrade_compat(opts, &mut checks);

    let overall = if checks.iter().any(|c| c.outcome == CheckOutcome::Fail) {
        CheckOutcome::Fail
    } else if checks.iter().any(|c| c.outcome == CheckOutcome::Warn) {
        CheckOutcome::Warn
    } else {
        CheckOutcome::Pass
    };
    PreflightReport {
        profile: opts.profile.to_string(),
        overall,
        checks,
    }
}

#[cfg(test)]
pub fn evaluate_disk_headroom_sample(
    label: &str,
    total_bytes: u64,
    avail_bytes: u64,
    min_pct: u64,
) -> probe_types::PreflightCheck {
    raw_to_check(disk_probes::evaluate_disk_headroom_bytes(
        label,
        total_bytes,
        avail_bytes,
        min_pct,
    ))
}

#[cfg(test)]
pub fn build_preflight_report(opts: &PreflightOptions<'_>) -> PreflightReport {
    build_preflight_report_with_probes(opts, false)
}

#[cfg(test)]
pub fn sign_s3_test_headers(
    method: &str,
    url: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    now_unix_s: i64,
) -> Result<Vec<(String, String)>, String> {
    let creds = s3_auth::S3Credentials {
        access_key: access_key.to_string(),
        secret_key: secret_key.to_string(),
        session_token: None,
        region: region.to_string(),
    };
    s3_auth::sign_aws_sigv4_headers(method, url, &creds, now_unix_s)
}

#[cfg(test)]
pub fn parse_limits_thresholds_test(toml_text: &str) -> Result<(), String> {
    probe_types::parse_preflight_thresholds_from(toml_text).map(|_| ())
}

#[cfg(test)]
pub fn check_loopback_test(hostport: &str) -> bool {
    probe_types::is_loopback_hostport(hostport)
}

#[cfg(test)]
pub fn probe_certs_with_builtin_roots_test(
    cert_files: &[std::path::PathBuf],
    builtin_roots: &[rustls_pki_types::CertificateDer<'static>],
    now_unix_s: i64,
) -> Vec<probe_types::PreflightCheck> {
    let thresholds = load_preflight_thresholds().expect("valid embedded limits.toml");
    cert_probes::probe_pem_certificates_with_roots_and_ssl(
        cert_files,
        builtin_roots,
        None,
        &thresholds,
        now_unix_s,
    )
    .into_iter()
    .map(raw_to_check)
    .collect()
}

#[cfg(test)]
pub fn probe_certs_with_ssl_test(
    cert_files: &[std::path::PathBuf],
    ssl_cert_file: Option<&std::path::Path>,
    now_unix_s: i64,
) -> Vec<probe_types::PreflightCheck> {
    let thresholds = load_preflight_thresholds().expect("valid embedded limits.toml");
    cert_probes::probe_pem_certificates_with_roots_and_ssl(
        cert_files,
        webpki_root_certs::TLS_SERVER_ROOT_CERTS,
        ssl_cert_file,
        &thresholds,
        now_unix_s,
    )
    .into_iter()
    .map(raw_to_check)
    .collect()
}

#[cfg(test)]
pub fn build_tls_cfg_with_ssl_test(
    cert_files: &[std::path::PathBuf],
    ssl_cert_file: Option<&std::path::Path>,
) -> Result<(), String> {
    let thresholds = load_preflight_thresholds().expect("valid embedded limits.toml");
    tls_probes::build_rustls_client_config_with_ssl(cert_files, ssl_cert_file, &thresholds)
        .map(|_| ())
}

#[cfg(test)]
pub fn build_s3_client_with_ssl_test(
    cert_files: &[std::path::PathBuf],
    ssl_cert_file: Option<&std::path::Path>,
) -> Result<(), String> {
    let thresholds = load_preflight_thresholds().expect("valid embedded limits.toml");
    s3_http::build_s3_client_with_ssl(cert_files, ssl_cert_file, &thresholds).map(|_| ())
}
