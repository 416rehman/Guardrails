// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use grdr_model::CodedError;
use grdr_ports::transport::BackendTransportPolicy;
use grdr_rel_postgres::{
    CODE_PG_IO, PostgresConfig, PostgresSslMode, PostgresTransport,
    inspect_postgres_runtime_schema, tls_server_end_point_binding, verify_operator_role,
};

use crate::server_preflight::pg_scram::{authenticate_pg, query_pg_epoch, query_pg_rows};
use crate::server_preflight::pg_version::{probe_postgres_version, probe_unfinished_import};
use crate::server_preflight::probe_types::{
    ErrCodeSlot, PgClockProbe, PreflightCheck, PreflightThresholds, ProbeOutcomeKind,
    RawProbeResult, current_unix_s, raw_to_check,
};
use crate::server_preflight::schema_probes::schema_check;

const PG_SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F];

/// Database time with the host clock read just before the query and just after
/// the reply. The database time is correct when it falls inside that window, so
/// a slow round trip is never reported as clock skew.
#[derive(Clone, Copy)]
struct PgClockSample {
    db_time: i64,
    host_before: i64,
    host_after: i64,
}

impl PgClockSample {
    fn skew_s(self) -> u64 {
        if self.db_time < self.host_before {
            self.host_before.saturating_sub(self.db_time).unsigned_abs()
        } else if self.db_time > self.host_after {
            self.db_time.saturating_sub(self.host_after).unsigned_abs()
        } else {
            0
        }
    }
}

pub(super) fn probe_postgres(
    cfg: &PostgresConfig,
    clock_probe: PgClockProbe,
    thresholds: &PreflightThresholds,
    checks: &mut Vec<PreflightCheck>,
) {
    let PostgresTransport::TcpWire {
        endpoint,
        user,
        database,
        password,
    } = &cfg.transport
    else {
        return;
    };

    if cfg.ssl_mode == PostgresSslMode::Disable {
        let (outcome, code) = match cfg.transport_policy {
            BackendTransportPolicy::RequireVerifiedTls => {
                (ProbeOutcomeKind::Fail, ErrCodeSlot::PgConfig)
            }
            BackendTransportPolicy::AdapterDefault => (ProbeOutcomeKind::Warn, ErrCodeSlot::None),
        };
        checks.push(raw_to_check(pg_res(
            "PF-07",
            "postgres_tls_negotiation",
            outcome,
            code,
            "PostgreSQL sslmode=disable: TLS negotiation and authentication were not probed."
                .into(),
            Some("Set sslmode=verify-full on GRDR_POSTGRES_DSN."),
        )));
        return;
    }

    match upgrade_pg_ssl_and_tls(cfg, endpoint, thresholds) {
        Ok(mut tls_stream) => {
            checks.push(raw_to_check(pg_res(
                "PF-07",
                "postgres_tls_negotiation",
                ProbeOutcomeKind::Pass,
                ErrCodeSlot::None,
                format!(
                    "PostgreSQL `{endpoint}` accepted SSLRequest and verified rustls handshake (verify-full)."
                ),
                None,
            )));
            let peer_binding = tls_stream
                .conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|leaf| tls_server_end_point_binding(leaf.as_ref()));
            let auth = authenticate_pg(
                &mut tls_stream,
                user,
                database,
                password.as_deref().map(String::as_str),
                peer_binding.as_deref(),
                thresholds,
            );
            if auth.is_ok() {
                checks.push(raw_to_check(probe_postgres_version(
                    &mut tls_stream,
                    thresholds,
                )));
                checks.push(raw_to_check(probe_unfinished_import(
                    &mut tls_stream,
                    thresholds,
                )));
            }
            match (auth, clock_probe) {
                (Ok(()), PgClockProbe::Skip) => {
                    checks.push(check_postgres_schema(&mut tls_stream, thresholds));
                }
                (Ok(()), PgClockProbe::Enforce) => {
                    let clock = current_unix_s().and_then(|host_before| {
                        let db_time = query_pg_epoch(&mut tls_stream, thresholds)?;
                        let host_after = current_unix_s()?;
                        Ok(PgClockSample {
                            db_time,
                            host_before,
                            host_after,
                        })
                    });
                    let result = evaluate_pg_epoch_result(clock, thresholds);
                    let clock_passed = result.kind == ProbeOutcomeKind::Pass;
                    checks.push(raw_to_check(result));
                    if clock_passed {
                        checks.push(check_postgres_schema(&mut tls_stream, thresholds));
                    }
                }
                (Err(detail), PgClockProbe::Skip) => {
                    checks.push(schema_check(Err(schema_query_error(detail))));
                }
                (Err(detail), PgClockProbe::Enforce) => {
                    checks.push(raw_to_check(evaluate_pg_epoch_result(
                        Err(detail),
                        thresholds,
                    )));
                }
            }
            close_session(&mut tls_stream, checks);
        }
        Err(detail) => {
            checks.push(raw_to_check(pg_res(
                "PF-07",
                "postgres_tls_negotiation",
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgTcp,
                detail,
                Some("Enable ssl = on with valid certificates on PostgreSQL 18."),
            )));
        }
    }
}

/// Logs in as the operator role and checks it holds `operator_kv` and nothing more.
pub(super) fn probe_operator_login(
    cfg: &PostgresConfig,
    thresholds: &PreflightThresholds,
    checks: &mut Vec<PreflightCheck>,
) {
    let PostgresTransport::TcpWire {
        endpoint,
        user,
        database,
        password,
    } = &cfg.transport
    else {
        return;
    };
    let mut report = |kind, err_slot, detail: String, remedy| {
        checks.push(raw_to_check(pg_res(
            "PF-06",
            "postgres_operator_role",
            kind,
            err_slot,
            detail,
            remedy,
        )));
    };
    if cfg.ssl_mode == PostgresSslMode::Disable {
        report(
            ProbeOutcomeKind::Warn,
            ErrCodeSlot::None,
            "PostgreSQL sslmode=disable: the operator login was not probed.".into(),
            Some("Set sslmode=verify-full on GRDR_POSTGRES_OPERATOR_DSN."),
        );
        return;
    }
    let mut stream = match upgrade_pg_ssl_and_tls(cfg, endpoint, thresholds) {
        Ok(stream) => stream,
        Err(detail) => {
            report(
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgTcp,
                detail,
                Some("Enable ssl = on with valid certificates on PostgreSQL 18."),
            );
            return;
        }
    };
    let peer_binding = stream
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|leaf| tls_server_end_point_binding(leaf.as_ref()));
    let login = authenticate_pg(
        &mut stream,
        user,
        database,
        password.as_deref().map(String::as_str),
        peer_binding.as_deref(),
        thresholds,
    );
    match login {
        Err(detail) => report(
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgTcp,
            detail,
            Some("Check the grdr_operator password and that the role may connect to the database."),
        ),
        Ok(()) => match verify_operator_role(|sql| {
            query_pg_rows(&mut stream, sql, thresholds).map_err(schema_query_error)
        }) {
            Ok(()) => report(
                ProbeOutcomeKind::Pass,
                ErrCodeSlot::None,
                "The operator role holds operator_kv and nothing more.".into(),
                None,
            ),
            Err(err) => report(
                ProbeOutcomeKind::Fail,
                ErrCodeSlot::PgConfig,
                err.message,
                Some(
                    "Migrate the schema as the owner role so the operator role is granted operator_kv only.",
                ),
            ),
        },
    }
    close_session(&mut stream, checks);
}

fn close_session(
    stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    checks: &mut Vec<PreflightCheck>,
) {
    let write_res = stream.write_all(&[b'X', 0, 0, 0, 4]);
    stream.conn.send_close_notify();
    if let Err(err) = write_res.and_then(|()| stream.flush())
        && !matches!(
            err.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::UnexpectedEof
        )
    {
        checks.push(raw_to_check(pg_res(
            "PF-07",
            "postgres_tls_termination",
            ProbeOutcomeKind::Fail,
            ErrCodeSlot::PgTcp,
            format!("PostgreSQL TLS session termination failed: {err}"),
            Some("Verify PostgreSQL TLS connection stability."),
        )));
    }
}

fn check_postgres_schema(
    io: &mut (impl Read + Write),
    thresholds: &PreflightThresholds,
) -> PreflightCheck {
    schema_check(inspect_postgres_runtime_schema(|sql| {
        query_pg_rows(io, sql, thresholds).map_err(schema_query_error)
    }))
}

fn schema_query_error(detail: String) -> CodedError {
    CodedError::new(
        CODE_PG_IO,
        detail,
        "Check PostgreSQL credentials and read access to the schema ledger.",
    )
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
    res: Result<PgClockSample, String>,
    thresholds: &PreflightThresholds,
) -> RawProbeResult {
    match res {
        Ok(sample) => {
            let skew_s = sample.skew_s();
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
    config: &PostgresConfig,
    endpoint: &str,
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
        match byte {
            [b'S'] => return config.connect_tls(tcp).map_err(|err| err.message),
            [b'N'] => {
                return Err(format!(
                    "PostgreSQL `{endpoint}` refused TLS SSLRequest ('N') while sslmode requires TLS."
                ));
            }
            [other] => last_err = format!("unexpected SSLRequest response byte 0x{other:02x}"),
        }
    }
    Err(format!(
        "PostgreSQL TLS negotiation failed for `{endpoint}`: {last_err}"
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use grdr_rel_postgres::{CODE_PG_RLS, POSTGRES_MIGRATIONS};

    use super::*;
    use crate::server_preflight::probe_types::{CheckOutcome, load_preflight_thresholds};

    struct ScriptedStream {
        rx: Cursor<Vec<u8>>,
    }

    impl ScriptedStream {
        fn new(frames: Vec<Vec<u8>>) -> Self {
            let mut joined = Vec::new();
            for frame in frames {
                joined.extend_from_slice(&frame);
            }
            Self {
                rx: Cursor::new(joined),
            }
        }
    }

    impl Read for ScriptedStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for ScriptedStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(4usize.saturating_add(payload.len())).unwrap_or(u32::MAX);
        let mut out = vec![tag];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn data_row(cols: &[&str]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
        for col in cols {
            body.extend_from_slice(&(col.len() as i32).to_be_bytes());
            body.extend_from_slice(col.as_bytes());
        }
        frame(b'D', &body)
    }

    #[test]
    fn check_postgres_schema_fails_when_runtime_role_check_returns_false() {
        let thresholds = load_preflight_thresholds().unwrap();
        let mut frames = vec![
            data_row(&["true"]),
            frame(b'C', b"SELECT 1\0"),
            frame(b'Z', b"I"),
        ];
        for migration in POSTGRES_MIGRATIONS {
            let step = migration.step;
            let version = step.version.to_string();
            let requires = step.requires.to_string();
            frames.push(data_row(&[
                &version,
                step.name,
                step.phase.as_str(),
                step.release,
                &requires,
                "2026-01-01T00:00:00Z",
                "f",
            ]));
        }
        frames.extend([
            frame(b'C', b"SELECT 4\0"),
            frame(b'Z', b"I"),
            data_row(&["false"]),
            frame(b'C', b"SELECT 1\0"),
            frame(b'Z', b"I"),
        ]);
        let mut io = ScriptedStream::new(frames);
        let check = check_postgres_schema(&mut io, &thresholds);
        assert_eq!(check.outcome, CheckOutcome::Fail);
        assert_eq!(check.code.as_deref(), Some(CODE_PG_RLS));
    }
}

#[cfg(test)]
mod clock_sample_tests {
    use super::PgClockSample;

    fn sample(db_time: i64, host_before: i64, host_after: i64) -> PgClockSample {
        PgClockSample {
            db_time,
            host_before,
            host_after,
        }
    }

    #[test]
    fn slow_round_trip_is_not_skew() {
        assert_eq!(sample(100, 100, 103).skew_s(), 0);
        assert_eq!(sample(101, 100, 103).skew_s(), 0);
    }

    #[test]
    fn database_outside_the_window_is_skew() {
        assert_eq!(sample(97, 100, 103).skew_s(), 3);
        assert_eq!(sample(110, 100, 103).skew_s(), 7);
    }
}
