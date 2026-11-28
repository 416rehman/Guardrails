// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use grdr_rel_postgres::{
    PostgresConfig, PostgresSslMode, PostgresTransport, tls_server_end_point_binding,
};

use crate::server_preflight::pg_scram::query_pg_epoch_over_io_with_binding;
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PgClockProbe, PreflightThresholds, ProbeOutcomeKind, RawProbeResult,
    parse_host_and_optional_port,
};
use crate::server_preflight::tls_probes::connect_tls_on_tcp;

const PG_SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F];

pub fn probe_postgres_wire_and_clock(
    cfg: &PostgresConfig,
    cert_files: &[PathBuf],
    clock_probe: PgClockProbe,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> Vec<RawProbeResult> {
    let mut out = Vec::new();
    let PostgresTransport::TcpWire {
        endpoint,
        user,
        database,
        password,
    } = &cfg.transport
    else {
        return out;
    };

    if cfg.ssl_mode != PostgresSslMode::VerifyFull {
        out.push(pg_res(
            "PF-07",
            "postgres_tls_negotiation",
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgConfig,
            format!(
                "PostgreSQL sslmode={} rejected; docs/design/24 section 6 requires verify-full TLS.",
                cfg.ssl_mode.as_str()
            ),
            Some("Set sslmode=verify-full on GRDR_POSTGRES_DSN."),
        ));
        return out;
    }

    let (host, _) = match parse_host_and_optional_port(endpoint, true) {
        Ok(hp) => hp,
        Err(msg) => {
            out.push(pg_res(
                "PF-07",
                "postgres_tls_negotiation",
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgTcp,
                format!("Invalid PostgreSQL endpoint `{endpoint}`: {msg}"),
                Some("Verify PostgreSQL host:port in GRDR_POSTGRES_DSN."),
            ));
            return out;
        }
    };
    match upgrade_pg_ssl_and_tls(&host, endpoint, cert_files, thresholds) {
        Ok(mut tls_stream) => {
            out.push(pg_res(
                "PF-07",
                "postgres_tls_negotiation",
                ProbeOutcomeKind::Pass,
                ErrCodeSlot::None,
                format!(
                    "PostgreSQL `{endpoint}` accepted SSLRequest and verified rustls handshake (verify-full)."
                ),
                None,
            ));
            if clock_probe == PgClockProbe::Enforce {
                let peer_binding = tls_stream
                    .conn
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|leaf| tls_server_end_point_binding(leaf.as_ref()));
                let res = query_pg_epoch_over_io_with_binding(
                    &mut tls_stream,
                    user,
                    database,
                    password.as_deref().map(String::as_str),
                    peer_binding.as_deref(),
                    thresholds,
                );
                let write_res = tls_stream.write_all(&[b'X', 0, 0, 0, 4]);
                tls_stream.conn.send_close_notify();
                let close_res = write_res.and_then(|()| tls_stream.flush());
                match (res, close_res) {
                    (Ok(_), Err(err))
                        if !matches!(
                            err.kind(),
                            ErrorKind::BrokenPipe
                                | ErrorKind::ConnectionReset
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::UnexpectedEof
                        ) =>
                    {
                        out.push(pg_res(
                            "PF-06",
                            "postgres_clock_skew",
                            ProbeOutcomeKind::Fail,
                            ErrCodeSlot::PgTcp,
                            format!("PostgreSQL TLS session termination failed: {err}"),
                            Some("Verify PostgreSQL TLS connection stability."),
                        ));
                    }
                    (res, _) => out.push(evaluate_pg_epoch_result(res, thresholds, now_unix_s)),
                }
            }
        }
        Err(detail) => {
            out.push(pg_res(
                "PF-07",
                "postgres_tls_negotiation",
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgTcp,
                detail,
                Some("Enable ssl = on with valid certificates on PostgreSQL 18."),
            ));
        }
    }
    out
}

fn pg_res(
    id: &'static str,
    name: &'static str,
    kind: ProbeOutcomeKind,
    err_slot: ErrCodeSlot,
    detail: String,
    remedy: Option<&'static str>,
) -> RawProbeResult {
    RawProbeResult {
        id,
        name,
        kind,
        err_slot,
        detail,
        remedy,
    }
}

fn evaluate_pg_epoch_result(
    res: Result<i64, String>,
    thresholds: &PreflightThresholds,
    now_unix_s: i64,
) -> RawProbeResult {
    match res {
        Ok(pg_s) => {
            let skew_s = now_unix_s.saturating_sub(pg_s).unsigned_abs();
            if skew_s > thresholds.clock_skew_pg_fail_s {
                pg_res(
                    "PF-06",
                    "postgres_clock_skew",
                    ProbeOutcomeKind::Fail,
                    ErrCodeSlot::PgConfig,
                    format!(
                        "PostgreSQL clock skew {skew_s}s exceeds {}s threshold.",
                        thresholds.clock_skew_pg_fail_s
                    ),
                    Some("Synchronize PostgreSQL and server host clocks within 1s."),
                )
            } else {
                pg_res(
                    "PF-06",
                    "postgres_clock_skew",
                    ProbeOutcomeKind::Pass,
                    ErrCodeSlot::None,
                    format!("PostgreSQL NOW() clock skew is {skew_s}s."),
                    None,
                )
            }
        }
        Err(detail) => pg_res(
            "PF-06",
            "postgres_clock_skew",
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgTcp,
            detail,
            Some("Verify PostgreSQL TLS authentication and wire connectivity."),
        ),
    }
}

fn upgrade_pg_ssl_and_tls(
    host: &str,
    endpoint: &str,
    cert_files: &[PathBuf],
    thresholds: &PreflightThresholds,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let timeout = Duration::from_millis(thresholds.pg_wire_timeout_ms);
    let addrs: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|_| format!("Failed resolving PostgreSQL endpoint `{endpoint}` for SSLRequest."))?
        .collect();
    let mut last_err = String::from("no addresses");
    for addr in addrs {
        let mut tcp = match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        if let Err(e) = tcp.set_read_timeout(Some(timeout)) {
            last_err = format!("Failed setting read timeout: {e}");
            continue;
        }
        if let Err(e) = tcp.set_write_timeout(Some(timeout)) {
            last_err = format!("Failed setting write timeout: {e}");
            continue;
        }
        if let Err(e) = tcp.write_all(&PG_SSL_REQUEST) {
            last_err = e.to_string();
            continue;
        }
        let mut byte = [0u8; 1];
        if let Err(e) = tcp.read_exact(&mut byte) {
            last_err = e.to_string();
            continue;
        }
        match byte[0] {
            b'S' => return connect_tls_on_tcp(host, tcp, cert_files, thresholds),
            b'N' => {
                return Err(format!(
                    "PostgreSQL `{endpoint}` refused TLS SSLRequest ('N') while sslmode requires TLS."
                ));
            }
            other => last_err = format!("unexpected SSLRequest response byte 0x{other:02x}"),
        }
    }
    Err(format!(
        "PostgreSQL TLS negotiation failed for `{endpoint}`: {last_err}"
    ))
}
