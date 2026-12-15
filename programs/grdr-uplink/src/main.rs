// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Unprivileged Guardrails fleet uplink binary (`grdr-uplink`).

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use grdr_os_clock::{Clock, SystemClock};
use tracing_subscriber::EnvFilter;

use grdr_uplink::allowlist::{AllowEntry, parse_https_target};
use grdr_uplink::auth::{FleetTrustAnchor, OutboundAuth};
use grdr_uplink::dialer::{
    DialPurpose, DialTarget, Dialer, NetworkMode, ProxyCredentialKind, ProxySelection,
};
use grdr_uplink::herd_sim::{HerdSimConfig, run_s23_suite};
use grdr_uplink::tls_pin::{
    TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy, load_tls_ca_file_der, resolve_host_bounded,
};
use grdr_uplink::worker::{
    UplinkWorkerConfig, run_named_pipe_daemon_worker, run_stdio_daemon_worker_with_config,
};

#[derive(Debug, Parser)]
#[command(
    name = "grdr-uplink",
    version,
    about = "Guardrails ADR low-privilege fleet transport"
)]
struct Cli {
    #[command(subcommand)]
    command: UplinkCommand,
}

#[derive(Debug, Subcommand)]
enum UplinkCommand {
    /// Validate a target URL (plus resolved DNS/explicit IPs) against the Dialer egress policy.
    CheckEgress {
        #[arg(long)]
        uri: String,
        #[arg(long, default_value_t = false)]
        isolated: bool,
        #[arg(long = "allow")]
        allow_list: Vec<String>,
        #[arg(long = "resolved-ip")]
        resolved_ips: Vec<IpAddr>,
    },
    /// Execute the S-23 Fleet Herd Simulator across 1,000,000+ logical devices.
    HerdSim {
        #[arg(long, default_value_t = 1_000_000)]
        devices: usize,
        #[arg(long, default_value_t = 100)]
        cells: usize,
        #[arg(long, default_value_t = 1_200)]
        duration_secs: usize,
    },
    /// Verify clock, schedule defaults, and HTTP client assembly locally.
    SelfTest,
    /// Run supervised inherited-IPC or SCM named-pipe worker loop attached to `grdr-daemon`.
    DaemonWorker(Box<DaemonWorkerArgs>),
}

// grdr:allow-s4 independent CLI boolean flags parsed by clap
#[derive(Debug, Args)]
struct DaemonWorkerArgs {
    #[arg(long)]
    staging_root: Option<PathBuf>,
    #[arg(long)]
    device_id: Option<String>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long, default_value_t = false)]
    isolated: bool,
    #[arg(long = "allow")]
    allow_list: Vec<String>,
    #[arg(long)]
    deployment_id: Option<String>,
    #[arg(long = "pinned-key")]
    pinned_keys: Vec<String>,
    #[arg(long = "spki-pin")]
    spki_pins: Vec<String>,
    #[arg(long)]
    tls_ca_file: Option<PathBuf>,
    #[arg(long)]
    auth_file: Option<PathBuf>,
    #[arg(long)]
    proxy: Option<String>,
    #[arg(long, default_value_t = false)]
    tls12_fallback_unpinned: bool,
    #[arg(long, default_value_t = false)]
    protected: bool,
    #[arg(long)]
    ipc_pipe: Option<String>,
    #[arg(long, default_value_t = false)]
    service: bool,
}

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init()
        .is_err()
    {
        tracing::debug!("tracing subscriber already initialized");
    }
    if let Err(error) = grdr_peer_os::process_name::adopt_launch_name() {
        tracing::debug!(%error, "cannot set the process name");
    }

    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            tracing::error!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: Cli) -> Result<(), String> {
    let clock = SystemClock::new();
    let now_mono_ms = clock
        .boot_uptime()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .map_err(|e| format!("clock failed: {e}"))?;

    match cli.command {
        UplinkCommand::CheckEgress {
            uri,
            isolated,
            allow_list,
            resolved_ips,
        } => {
            let parsed = parse_https_target(&uri).map_err(|e| e.to_string())?;
            let mode = if isolated {
                let mut entries = Vec::with_capacity(allow_list.len());
                for item in allow_list {
                    entries.push(AllowEntry::parse(&item).map_err(|e| e.to_string())?);
                }
                NetworkMode::Isolated {
                    allow_list: entries,
                }
            } else {
                NetworkMode::Standard
            };
            let dialer = Dialer::new(mode, ProxySelection::Direct);
            // Enforce Isolated allowlist BEFORE any DNS query leaks unlisted hostnames (P16).
            dialer
                .check_host_allowed(
                    &parsed.host,
                    "target destination not in isolated allow_list",
                )
                .map_err(|e| e.to_string())?;

            let resolved = if !resolved_ips.is_empty() || parsed.host_ip.is_some() {
                resolved_ips
            } else {
                let addrs =
                    resolve_host_bounded(&parsed.host, parsed.port).map_err(|e| e.to_string())?;
                if addrs.is_empty() {
                    return Err(format!(
                        "DNS resolution returned zero addresses for {}:{}",
                        parsed.host, parsed.port
                    ));
                }
                addrs
            };

            let target = DialTarget {
                uri,
                purpose: DialPurpose::FleetControl,
                resolved_ips: resolved,
            };
            let plan = dialer
                .authorize_dial(&target, None, now_mono_ms)
                .map_err(|e| e.to_string())?;
            let _client = dialer
                .build_http_client_for_plan(Some(&plan))
                .map_err(|e| e.to_string())?;
            tracing::info!(
                host = %plan.host,
                port = plan.port,
                rung = ?plan.rung,
                "egress target authorized"
            );
            Ok(())
        }
        UplinkCommand::HerdSim {
            devices,
            cells,
            duration_secs,
        } => {
            let cfg = HerdSimConfig {
                device_count: devices,
                cell_count: cells,
                duration_secs,
                ..HerdSimConfig::default()
            };
            let reports = run_s23_suite(&cfg).map_err(|e| e.to_string())?;
            for r in reports {
                tracing::info!(
                    scenario = ?r.scenario,
                    devices = r.device_count,
                    peak_tls_per_cell = r.peak_new_tls_per_sec_per_cell,
                    hb_ratio = r.peak_hb_ratio,
                    kill_10s = r.kill_reach_10s_ratio,
                    "s23 scenario passed"
                );
            }
            Ok(())
        }
        UplinkCommand::SelfTest => {
            let dialer = Dialer::new(NetworkMode::Standard, ProxySelection::Direct);
            let _client = dialer
                .build_http_client_for_plan(None)
                .map_err(|e| e.to_string())?;
            tracing::info!(uptime_ms = now_mono_ms, "grdr-uplink self-test passed");
            Ok(())
        }
        UplinkCommand::DaemonWorker(mut args) => {
            #[cfg(windows)]
            if grdr_peer_os::win_worker_containment::should_dispatch_as_scm_worker(
                grdr_wire::windows_identity::WindowsServiceRole::Uplink,
                args.service,
                args.ipc_pipe.as_deref(),
            ) {
                let service_name =
                    grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()?
                        .service(grdr_wire::windows_identity::WindowsServiceRole::Uplink)
                        .map(|svc| svc.service_name.clone())
                        .ok_or_else(|| "missing declared uplink SCM service name".to_string())?;
                let service_label = service_name.clone();
                let outcome = grdr_os_service::win_scm::try_dispatch_service_with_args(
                    &service_name,
                    move |scm_args| {
                        let tail = match scm_args.first().map(String::as_str) {
                            Some("daemon-worker") => scm_args.get(1..).unwrap_or(&[]),
                            _ => scm_args.as_slice(),
                        };
                        let argv = ["grdr-uplink".to_string(), "daemon-worker".to_string()]
                            .into_iter()
                            .chain(tail.iter().cloned());
                        let parsed = Cli::try_parse_from(argv).map_err(|err| {
                            grdr_os_service::ServiceError::NotifyFailed(format!(
                                "invalid SCM start arguments for {service_label}: {err}"
                            ))
                        })?;
                        let UplinkCommand::DaemonWorker(scm_worker_args) = parsed.command else {
                            return Err(grdr_os_service::ServiceError::NotifyFailed(
                                "expected daemon-worker command".to_string(),
                            ));
                        };
                        run_daemon_worker_command(*scm_worker_args, true)
                            .map_err(grdr_os_service::ServiceError::NotifyFailed)
                    },
                )
                .map_err(|e| e.to_string())?;
                if outcome == grdr_os_service::win_scm::ScmDispatchOutcome::Dispatched {
                    return Ok(());
                }
            }
            #[cfg(not(windows))]
            let _ = &args.service;
            args.service = false;
            run_daemon_worker_command(*args, false)
        }
    }
}

fn run_daemon_worker_command(
    args: DaemonWorkerArgs,
    notify_scm_running: bool,
) -> Result<(), String> {
    let DaemonWorkerArgs {
        staging_root,
        device_id,
        server,
        isolated,
        allow_list,
        deployment_id,
        pinned_keys,
        spki_pins,
        tls_ca_file,
        auth_file,
        proxy,
        tls12_fallback_unpinned,
        protected,
        ipc_pipe,
        service: _,
    } = args;
    let staging_root =
        staging_root.ok_or_else(|| "--staging-root is required for daemon-worker".to_string())?;
    if protected && tls12_fallback_unpinned {
        return Err("--protected prohibits --tls12-fallback-unpinned".to_string());
    }
    let network_mode = if isolated {
        let parsed = allow_list
            .iter()
            .map(|raw| AllowEntry::parse(raw))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        NetworkMode::Isolated { allow_list: parsed }
    } else {
        NetworkMode::Standard
    };
    let pinned_anchor = match deployment_id {
        Some(dep_id) => {
            let anchor = FleetTrustAnchor::from_pinned_specs(dep_id, &pinned_keys)
                .map_err(|e| e.to_string())?;
            anchor.validate().map_err(|e| e.to_string())?;
            Some(anchor)
        }
        None if !pinned_keys.is_empty() => {
            return Err("--pinned-key requires --deployment-id".to_string());
        }
        None => None,
    };
    let resolved_device_id = match device_id {
        Some(id) if !id.trim().is_empty() => id,
        _ => format!("uplink-{}", uuid::Uuid::now_v7().simple()),
    };
    let normalized_server = server.filter(|s| !s.trim().is_empty());
    let pinned_certs_der = match tls_ca_file.as_deref() {
        Some(path) => load_tls_ca_file_der(path).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let tls_pins = TlsPinPolicy {
        pinned_spki_sha256: spki_pins,
        pinned_certs_der,
    };
    tls_pins.validate().map_err(|e| e.to_string())?;
    if protected && (pinned_anchor.is_none() || tls_pins.pinned_spki_sha256.is_empty()) {
        return Err("--protected requires --deployment-id/--pinned-key and --spki-pin".to_string());
    }
    let outbound_auth = match auth_file {
        Some(ref path) => {
            OutboundAuth::from_verified_file(path, protected).map_err(|e| e.to_string())?
        }
        None => OutboundAuth::default(),
    };
    let proxy_selection = match proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_proxy) => {
            let sel = ProxySelection::from_proxy_url(
                raw_proxy,
                Vec::new(),
                ProxyCredentialKind::ProtectedMachine,
            )
            .map_err(|e| e.to_string())?;
            match sel {
                ProxySelection::Explicit {
                    scheme,
                    host,
                    port,
                    credential,
                    ..
                } => {
                    Dialer::new(network_mode.clone(), ProxySelection::Direct)
                        .check_host_allowed(&host, "explicit proxy host not in isolated allow_list")
                        .map_err(|e| e.to_string())?;
                    let ips = if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
                        Vec::new()
                    } else {
                        resolve_host_bounded(&host, port).map_err(|e| e.to_string())?
                    };
                    ProxySelection::Explicit {
                        scheme,
                        host,
                        port,
                        resolved_ips: ips,
                        credential,
                    }
                }
                other => other,
            }
        }
        None => ProxySelection::Direct,
    };
    let tls_options = TlsTransportOptions {
        version_policy: if tls12_fallback_unpinned && !protected {
            TlsVersionPolicy::AllowTls12FallbackWhenUnpinned
        } else {
            TlsVersionPolicy::Tls13Only
        },
        ..TlsTransportOptions::default()
    };
    let config = UplinkWorkerConfig {
        device_id: resolved_device_id,
        server_url: normalized_server,
        network_mode,
        proxy: proxy_selection,
        pinned_anchor,
        tls_pins,
        tls_options,
        transport_signer: None,
        outbound_auth,
        protected,
    };
    if notify_scm_running && ipc_pipe.is_none() {
        return Err("SCM daemon-worker start requires --ipc-pipe".to_string());
    }
    match ipc_pipe {
        Some(pipe_name) => {
            run_named_pipe_daemon_worker(&pipe_name, staging_root, config, notify_scm_running)
        }
        None => run_stdio_daemon_worker_with_config(staging_root, config),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_mode_refuses_tls12_fallback_and_unpinned_server() {
        let tls12_cli = Cli::try_parse_from([
            "grdr-uplink",
            "daemon-worker",
            "--staging-root",
            "stage",
            "--protected",
            "--tls12-fallback-unpinned",
        ])
        .expect("parse");
        assert!(
            run_cli(tls12_cli).is_err(),
            "--protected must reject --tls12-fallback-unpinned"
        );

        let unpinned_no_srv = Cli::try_parse_from([
            "grdr-uplink",
            "daemon-worker",
            "--staging-root",
            "stage",
            "--protected",
        ])
        .expect("parse");
        assert!(
            run_cli(unpinned_no_srv).is_err(),
            "--protected without --server must still reject missing pins and deployment anchor"
        );

        let unpinned_srv = Cli::try_parse_from([
            "grdr-uplink",
            "daemon-worker",
            "--staging-root",
            "stage",
            "--protected",
            "--server",
            "https://fleet.example.com",
        ])
        .expect("parse");
        assert!(
            run_cli(unpinned_srv).is_err(),
            "--protected with --server must reject missing pins and deployment anchor"
        );
    }
}
