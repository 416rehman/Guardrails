// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, s3_endpoint_verification};
use grdr_rel_postgres::{
    OPERATOR_DATABASE_ROLE, POSTGRES_MIGRATIONS, PostgresConfig, PostgresTransport,
    check_operator_connection,
};

use crate::server_preflight::nats_probes;
use crate::server_preflight::pg_tls_probes;
use crate::server_preflight::probe_types::{
    CODE_NATS_TCP, CODE_NATS_URL, CODE_OBJECT_STORE, CODE_PG_DSN, CODE_STORAGE, CheckOutcome,
    ErrCodeSlot, PreflightCheck, PreflightOptions, PreflightThresholds, mk_check,
    normalize_path_for_overlap, probe_tcp_reachability, push_raw, raw_to_check,
};
use crate::server_preflight::s3_auth;
use crate::server_preflight::s3_data;
use crate::server_preflight::s3_probes;
use crate::server_preflight::storage_probes;

const MISSING_OBJECT_STORE: &str =
    "Missing --object-store-dir or --object-store-endpoint for HA/Distributed lake storage.";

pub(super) fn check_embedded(opts: &PreflightOptions<'_>, checks: &mut Vec<PreflightCheck>) {
    match opts.data_dir {
        Some(dir) => {
            checks.push(raw_to_check(storage_probes::check_directory_writable(
                "embedded_data_dir",
                dir,
                false,
            )));
            if let Some(backup) = opts.backup_dir {
                let norm_dir = normalize_path_for_overlap(dir);
                let norm_backup = normalize_path_for_overlap(backup);
                let same_root =
                    norm_backup.starts_with(&norm_dir) || norm_dir.starts_with(&norm_backup);
                let (outcome, detail, remedy) = if same_root {
                    (
                        CheckOutcome::Warn,
                        "backup/ shares a normalized root with data_dir; place backups on a separate volume.".to_string(),
                        Some("Mount backups on a separate volume."),
                    )
                } else {
                    (
                        CheckOutcome::Pass,
                        "Backup directory is isolated from data_dir.".to_string(),
                        None,
                    )
                };
                checks.push(mk_check(
                    "PF-02",
                    "backup_volume_isolation",
                    outcome,
                    detail,
                    None,
                    remedy,
                ));
            }
        }
        None => checks.push(mk_check(
            "PF-02",
            "embedded_data_dir",
            CheckOutcome::Warn,
            "No --data-dir provided; ephemeral memory mode will not persist lake segments.".into(),
            None,
            None,
        )),
    }
}

/// Back-end checks for one preflight run under the profile's transport rule.
#[derive(Clone, Copy)]
pub(super) struct BackendProbe<'a> {
    pub opts: &'a PreflightOptions<'a>,
    pub policy: BackendTransportPolicy,
    pub probe_network: bool,
    pub thresholds: &'a PreflightThresholds,
}

impl BackendProbe<'_> {
    pub(super) fn check_postgres(&self, checks: &mut Vec<PreflightCheck>) {
        let Self {
            opts,
            policy,
            probe_network,
            thresholds,
        } = *self;
        let Some(dsn) = opts.postgres_dsn else {
            checks.push(mk_check(
                "PF-06",
                "postgres_18_dsn",
                CheckOutcome::Fail,
                "Missing --postgres-dsn for HA/Distributed profile.".into(),
                Some(CODE_PG_DSN.into()),
                Some("Provide GRDR_POSTGRES_DSN."),
            ));
            return;
        };
        match PostgresConfig::parse_dsn_for_policy(dsn, policy, opts.boot_ca_pem) {
            Ok(cfg) => {
                checks.push(mk_check(
                    "PF-06",
                    "postgres_18_dsn",
                    CheckOutcome::Pass,
                    format!(
                        "Parsed PostgreSQL 18 DSN (sslmode={}, migrations={}).",
                        cfg.ssl_mode.as_str(),
                        POSTGRES_MIGRATIONS.len()
                    ),
                    None,
                    None,
                ));
                if probe_network && let PostgresTransport::TcpWire { endpoint, .. } = &cfg.transport
                {
                    checks.push(raw_to_check(probe_tcp_reachability(
                        "postgres_tcp_reachability",
                        endpoint,
                        ErrCodeSlot::PgTcp,
                        thresholds,
                    )));
                    pg_tls_probes::probe_postgres(&cfg, opts.pg_clock_probe, thresholds, checks);
                }
                self.check_operator_login(&cfg, checks);
            }
            Err(err) => checks.push(mk_check(
                "PF-06",
                "postgres_18_dsn",
                CheckOutcome::Fail,
                err.message,
                Some(err.code),
                Some(err.next_step.as_str()),
            )),
        }
    }

    /// The Operator Plane connects as its own database role, never as the application's.
    fn check_operator_login(&self, application: &PostgresConfig, checks: &mut Vec<PreflightCheck>) {
        let Self {
            opts,
            policy,
            probe_network,
            thresholds,
        } = *self;
        let Some(dsn) = opts.operator_dsn else {
            checks.push(mk_check(
                "PF-06",
                "postgres_operator_dsn",
                CheckOutcome::Fail,
                format!(
                    "Missing the operator PostgreSQL DSN for the `{OPERATOR_DATABASE_ROLE}` login."
                ),
                Some(CODE_PG_DSN.into()),
                Some("Provide GRDR_POSTGRES_OPERATOR_DSN or storage.database.operator_dsn_file."),
            ));
            return;
        };
        let parsed = PostgresConfig::parse_dsn_for_policy(dsn, policy, opts.boot_ca_pem).and_then(
            |operator| check_operator_connection(application, &operator).map(|()| operator),
        );
        match parsed {
            Ok(operator) => {
                checks.push(mk_check(
                    "PF-06",
                    "postgres_operator_dsn",
                    CheckOutcome::Pass,
                    format!("The operator DSN logs in as `{OPERATOR_DATABASE_ROLE}` on the application database."),
                    None,
                    None,
                ));
                if probe_network {
                    pg_tls_probes::probe_operator_login(&operator, thresholds, checks);
                }
            }
            Err(err) => checks.push(mk_check(
                "PF-06",
                "postgres_operator_dsn",
                CheckOutcome::Fail,
                err.message,
                Some(err.code),
                Some(err.next_step.as_str()),
            )),
        }
    }

    pub(super) fn check_nats(&self, checks: &mut Vec<PreflightCheck>) {
        let Self {
            opts,
            policy,
            probe_network,
            thresholds,
        } = *self;
        let Some(url) = opts.nats_url else {
            checks.push(mk_check(
                "PF-03",
                "nats_jetstream_url",
                CheckOutcome::Fail,
                "Missing --nats-url for Distributed profile.".into(),
                Some(CODE_NATS_URL.into()),
                Some("Provide GRDR_NATS_URL."),
            ));
            return;
        };
        let config = NatsConfig::for_policy(url, opts.boot_ca_pem, opts.nats_credentials, policy);
        match config {
            Ok(cfg) => {
                checks.push(mk_check(
                    "PF-03",
                    "nats_jetstream_url",
                    CheckOutcome::Pass,
                    format!("Validated NATS JetStream URL (replicas={}).", cfg.replicas),
                    None,
                    None,
                ));
                if probe_network {
                    let probe = match NatsJetStreamBus::connect(cfg)
                        .and_then(|bus| bus.check_connectivity())
                    {
                        Ok(account) => {
                            checks.extend(nats_probes::release_and_listener_checks(
                                url,
                                account.server_version.as_deref(),
                                thresholds,
                            ));
                            mk_check(
                                "PF-03",
                                "nats_tls_handshake",
                                CheckOutcome::Pass,
                                format!(
                                    "Verified TLS and JetStream for this account (streams={}, consumers={}, max_storage={}).",
                                    account.streams,
                                    account.consumers,
                                    account.max_file_storage_bytes
                                ),
                                None,
                                None,
                            )
                        }
                        Err(err) => mk_check(
                            "PF-03",
                            "nats_tls_handshake",
                            CheckOutcome::Fail,
                            format!(
                                "Could not reach JetStream over verified TLS: {}",
                                err.message
                            ),
                            Some(CODE_NATS_TCP.into()),
                            Some(err.next_step.as_str()),
                        ),
                    };
                    checks.push(probe);
                }
            }
            Err(err) => checks.push(mk_check(
                "PF-03",
                "nats_jetstream_url",
                CheckOutcome::Fail,
                err.message,
                Some(err.code),
                None,
            )),
        }
    }

    pub(super) fn check_object_store(&self, now_s: i64, checks: &mut Vec<PreflightCheck>) {
        let Self {
            opts,
            policy,
            probe_network,
            thresholds,
        } = *self;
        let has_dir = opts
            .object_store_dir
            .is_some_and(|d| !d.as_os_str().is_empty());
        let has_s3_endpoint = opts
            .object_store_endpoint
            .is_some_and(|e| !e.trim().is_empty());

        if let Some(dir) = opts.data_dir {
            checks.push(raw_to_check(storage_probes::check_directory_writable(
                "state_dir",
                dir,
                true,
            )));
        }
        if let Some(dir) = opts.object_store_dir.filter(|d| !d.as_os_str().is_empty()) {
            checks.push(raw_to_check(storage_probes::check_directory_writable(
                "object_store_conformance",
                dir,
                true,
            )));
            if let Some(state) = opts.data_dir {
                let norm_state = normalize_path_for_overlap(state);
                let norm_dir = normalize_path_for_overlap(dir);
                if norm_state == norm_dir
                    || norm_state.starts_with(&norm_dir)
                    || norm_dir.starts_with(&norm_state)
                {
                    checks.push(mk_check(
                        "PF-04",
                        "state_key_isolation",
                        CheckOutcome::Fail,
                        "State directory (--data-dir) must not overlap --object-store-dir.".into(),
                        Some(CODE_STORAGE.into()),
                        None,
                    ));
                }
            }
        }

        if let Some(endpoint) = opts
            .object_store_endpoint
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            if let Err(err) =
                policy.check(BackendConnection::S3, s3_endpoint_verification(endpoint))
            {
                checks.push(mk_check(
                    "PF-04",
                    "object_store_endpoint_transport",
                    CheckOutcome::Fail,
                    err.message,
                    Some(err.code),
                    Some(err.next_step.as_str()),
                ));
            } else if probe_network {
                push_raw(
                    s3_probes::probe_s3_object_store(endpoint, opts, thresholds, now_s),
                    checks,
                );
                if s3_auth::validate_s3_endpoint_url(endpoint).is_ok() {
                    push_raw(
                        s3_data::data_plane_checks(endpoint, opts, thresholds),
                        checks,
                    );
                }
            } else if let Err(msg) = s3_auth::validate_s3_endpoint_url(endpoint) {
                checks.push(mk_check(
                    "PF-04",
                    "object_store_endpoint_reachability",
                    CheckOutcome::Fail,
                    msg.into(),
                    Some(CODE_OBJECT_STORE.into()),
                    None,
                ));
            }
        }

        if !has_dir && !has_s3_endpoint && opts.data_dir.is_none() {
            checks.push(mk_check(
                "PF-04",
                "object_store_conformance",
                CheckOutcome::Fail,
                MISSING_OBJECT_STORE.into(),
                Some(CODE_OBJECT_STORE.into()),
                None,
            ));
        }
    }
}
