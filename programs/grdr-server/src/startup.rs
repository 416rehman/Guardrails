// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axum::Router;
use grdr_crypto::{FipsSelfTestReport, FipsStartupMode, FipsTlsPolicy};
use grdr_model::CodedError;
use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresConfig, PostgresRelationalStore, PostgresSslMode};
use grdr_server_config::BootConfig;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{error, info};
use zeroize::Zeroizing;

use crate::store::AppState;

pub(crate) fn attach_static_dir(router: Router, web_dir: Option<PathBuf>) -> Router {
    if let Some(dir) = web_dir.filter(|dir| has_web_index(dir)) {
        let serve = ServeDir::new(&dir).fallback(ServeFile::new(dir.join("index.html")));
        return router.fallback_service(serve);
    }
    router
}

pub fn has_web_index(web_dir: &Path) -> bool {
    web_dir.join("index.html").is_file()
}

pub(crate) fn verify_startup_crypto() -> Option<(FipsSelfTestReport, FipsTlsPolicy)> {
    let fips_report = match grdr_crypto::startup_crypto_self_test_from_env() {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Startup cryptographic self-test failed");
            return None;
        }
    };
    let tls_policy = FipsTlsPolicy::for_startup_mode(fips_report.startup_mode);
    if let Err(err) = grdr_crypto::filter_tls_cipher_suites(
        fips_report.startup_mode,
        &tls_policy.allowed_cipher_suites,
    ) {
        error!(error = %err, "FIPS TLS cipher suite policy check failed");
        return None;
    }
    if let Err(err) =
        grdr_crypto::filter_tls_kx_groups(fips_report.startup_mode, &tls_policy.allowed_kx_groups)
    {
        error!(error = %err, "FIPS TLS key-exchange policy check failed");
        return None;
    }
    let _: FipsStartupMode = fips_report.startup_mode;
    Some((fips_report, tls_policy))
}

pub(crate) fn prepare_postgres_migration_config(
    boot: &BootConfig,
    override_dsn: Option<Zeroizing<String>>,
) -> Result<PostgresConfig, CodedError> {
    let (database_dsn, ca_pem) =
        boot.resolve_database_and_ca(override_dsn, &crate::boot_config::verify_boot_file_trust)?;
    let dsn = database_dsn.ok_or_else(|| {
        CodedError::new(
            CODE_PG_CONFIG,
            "A PostgreSQL DSN is required for migrations.",
            "Set GRDR_POSTGRES_DSN, --postgres-dsn, or storage.database.dsn_file for the schema owner.",
        )
    })?;
    let config =
        PostgresConfig::parse_dsn(dsn.as_str())?.with_default_ca_cert_pem(ca_pem.as_deref());
    if config.ssl_mode != PostgresSslMode::VerifyFull {
        return Err(CodedError::new(
            CODE_PG_CONFIG,
            "PostgreSQL migrations require verified TLS.",
            "Use sslmode=verify-full in the schema owner DSN.",
        ));
    }
    Ok(config)
}

pub(crate) fn run_postgres_migrations(
    boot: &BootConfig,
    override_dsn: Option<Zeroizing<String>>,
) -> ExitCode {
    let result = prepare_postgres_migration_config(boot, override_dsn)
        .and_then(|config| PostgresRelationalStore::connect(config)?.run_migrations());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "PostgreSQL migration failed");
            ExitCode::FAILURE
        }
    }
}

pub(crate) async fn provision_outbox_secret_from_stdin(state: &AppState, target: &str) -> ExitCode {
    let value = match std::io::read_to_string(std::io::stdin()).map(Zeroizing::new) {
        Ok(text) => Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_owned()),
        Err(err) => {
            error!(error = %err, "Failed reading the secret from stdin");
            return ExitCode::FAILURE;
        }
    };
    match state.provision_outbox_secret(target, &value).await {
        Ok(()) => {
            info!("Outbox secret stored in the OS keystore");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed storing the outbox secret");
            ExitCode::FAILURE
        }
    }
}

pub(crate) async fn start_background_services(
    state: &AppState,
    console_base_url: Option<&str>,
) -> Result<(), ExitCode> {
    if let Some(url) = console_base_url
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
