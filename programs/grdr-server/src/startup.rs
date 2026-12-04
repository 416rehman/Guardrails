// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use grdr_model::CodedError;
use tracing::{error, info};

use crate::store::AppState;

pub(crate) fn init_fips_crypto_policy() -> Result<(), ExitCode> {
    let fips_report = match grdr_crypto::startup_crypto_self_test_from_env() {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Startup cryptographic self-test failed");
            return Err(ExitCode::FAILURE);
        }
    };
    let tls_policy = grdr_crypto::FipsTlsPolicy::for_startup_mode(fips_report.startup_mode);
    if let Err(err) = grdr_crypto::filter_tls_cipher_suites(
        fips_report.startup_mode,
        &tls_policy.allowed_cipher_suites,
    ) {
        error!(error = %err, "FIPS TLS cipher suite policy check failed");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) =
        grdr_crypto::filter_tls_kx_groups(fips_report.startup_mode, &tls_policy.allowed_kx_groups)
    {
        error!(error = %err, "FIPS TLS key-exchange policy check failed");
        return Err(ExitCode::FAILURE);
    }
    info!(
        fips_profile = fips_report.profile.as_str(),
        fips_state = fips_report.state.as_str(),
        tls_suites = tls_policy.allowed_cipher_suites.len(),
        tls_kx_groups = tls_policy.allowed_kx_groups.len(),
        tls_termination = "reverse-proxy-http-listener-pending-wave-tls",
        "Cryptographic self-test and FIPS TLS policy seam initialized"
    );
    Ok(())
}

pub(crate) fn run_postgres_migrations(postgres_dsn: Option<&str>) -> ExitCode {
    let result = postgres_dsn
        .ok_or_else(|| {
            CodedError::new(
                grdr_rel_postgres::CODE_PG_CONFIG,
                "A PostgreSQL DSN is required for migrations.",
                "Set GRDR_POSTGRES_DSN for the schema owner.",
            )
        })
        .and_then(|dsn| {
            let config = grdr_rel_postgres::PostgresConfig::parse_dsn(dsn)?;
            if config.ssl_mode != grdr_rel_postgres::PostgresSslMode::VerifyFull {
                return Err(CodedError::new(
                    grdr_rel_postgres::CODE_PG_CONFIG,
                    "PostgreSQL migrations require verified TLS.",
                    "Use sslmode=verify-full in the schema owner DSN.",
                ));
            }
            grdr_rel_postgres::PostgresRelationalStore::connect(config)?.run_migrations()
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(code = %err.code, "PostgreSQL migration failed");
            ExitCode::FAILURE
        }
    }
}

pub(crate) async fn start_background_services(
    state: &AppState,
    console_url: Option<&str>,
) -> Result<(), ExitCode> {
    if let Some(url) = console_url
        && let Err(err) = state.feed.set_console_base_url(url)
    {
        error!(code = %err.code, message = %err.message, "Invalid console URL");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) = state.start_event_feed().await {
        error!(code = %err.code, message = %err.message, "Failed starting the event feed");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) = state.start_outbox_delivery().await {
        error!(code = %err.code, message = %err.message, "Failed starting outbox delivery worker");
        return Err(ExitCode::FAILURE);
    }
    match state.start_vpa_hooks() {
        Ok(instances) => info!(instances, "Vendor hook instances loaded"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the vendor hook instances");
            return Err(ExitCode::FAILURE);
        }
    }
    match state.start_chat_callbacks() {
        Ok(instances) => info!(instances, "Chat callback instances loaded"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the chat callback instances");
            return Err(ExitCode::FAILURE);
        }
    }
    match state.start_pollers() {
        Ok(sources) => info!(sources, "Poller sources started"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed starting the pollers");
            return Err(ExitCode::FAILURE);
        }
    }
    Ok(())
}
