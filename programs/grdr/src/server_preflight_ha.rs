// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_model::CodedError;
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, s3_endpoint_verification};
use grdr_rel_postgres::{
    CODE_PG_CONFIG, POSTGRES_MIGRATIONS, PairingIdentity, PostgresConfig, PostgresOperatorStore,
    PostgresTransport,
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
            if opts.operator_postgres_dsn.is_none() {
                checks.push(missing_operator_dsn_check());
            }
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
                let runtime_pairing = if probe_network
                    && let PostgresTransport::TcpWire { endpoint, .. } = &cfg.transport
                {
                    checks.push(raw_to_check(probe_tcp_reachability(
                        "postgres_tcp_reachability",
                        endpoint,
                        ErrCodeSlot::PgTcp,
                        thresholds,
                    )));
                    pg_tls_probes::probe_postgres(
                        &cfg,
                        opts.pg_clock_probe,
                        thresholds,
                        checks,
                        opts.operator_postgres_dsn.is_some(),
                    )
                } else {
                    None
                };
                match opts.operator_postgres_dsn {
                    Some(operator_dsn) => {
                        self.check_operator_postgres(dsn, operator_dsn, runtime_pairing, checks);
                    }
                    None => checks.push(missing_operator_dsn_check()),
                }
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

    /// The operator realm's own role: the DSN must name the runtime database with another
    /// role and, when probing, that role must hold `operator_kv` and nothing else, paired to
    /// the same database, schema, and `operator_kv` relation as the runtime session.
    fn check_operator_postgres(
        &self,
        runtime_dsn: &str,
        operator_dsn: &str,
        runtime_pairing: Option<Result<PairingIdentity, CodedError>>,
        checks: &mut Vec<PreflightCheck>,
    ) {
        let config = match PostgresOperatorStore::config_for(
            runtime_dsn,
            operator_dsn,
            self.policy,
            self.opts.boot_ca_pem,
        ) {
            Ok(config) => config,
            Err(err) => {
                checks.push(mk_check(
                    "PF-06",
                    "postgres_operator_dsn",
                    CheckOutcome::Fail,
                    err.message,
                    Some(err.code),
                    Some(err.next_step.as_str()),
                ));
                return;
            }
        };
        checks.push(mk_check(
            "PF-06",
            "postgres_operator_dsn",
            CheckOutcome::Pass,
            "The operator DSN names the runtime database with a separate role.".into(),
            None,
            None,
        ));
        if !self.probe_network {
            return;
        }
        let operator = match PostgresOperatorStore::connect(config) {
            Ok(operator) => {
                checks.push(mk_check(
                    "PF-06",
                    "postgres_operator_role",
                    CheckOutcome::Pass,
                    "The operator role holds operator_kv and nothing else.".into(),
                    None,
                    None,
                ));
                operator
            }
            Err(err) => {
                checks.push(mk_check(
                    "PF-06",
                    "postgres_operator_role",
                    CheckOutcome::Fail,
                    err.message,
                    Some(err.code),
                    Some(err.next_step.as_str()),
                ));
                return;
            }
        };
        let pairing = match runtime_pairing {
            Some(Ok(identity)) => operator.verify_paired_with_identity(&identity),
            Some(Err(err)) => Err(err),
            None => Err(CodedError::new(
                CODE_PG_CONFIG,
                "Could not read the runtime PostgreSQL session identity to verify pairing with the operator role.",
                "Fix runtime PostgreSQL TLS and authentication errors reported by preflight, then rerun.",
            )),
        };
        checks.push(match pairing {
            Ok(()) => mk_check(
                "PF-06",
                "postgres_operator_pairing",
                CheckOutcome::Pass,
                "The operator and runtime sessions share the database, schema, and operator_kv table under distinct roles.".into(),
                None,
                None,
            ),
            Err(err) => mk_check(
                "PF-06",
                "postgres_operator_pairing",
                CheckOutcome::Fail,
                err.message,
                Some(err.code),
                Some(err.next_step.as_str()),
            ),
        });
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

fn missing_operator_dsn_check() -> PreflightCheck {
    mk_check(
        "PF-06",
        "postgres_operator_dsn",
        CheckOutcome::Fail,
        "Missing --operator-postgres-dsn for HA/Distributed profile.".into(),
        Some(CODE_PG_DSN.into()),
        Some("Provide GRDR_OPERATOR_POSTGRES_DSN."),
    )
}
