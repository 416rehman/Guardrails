// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use axum::Router;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{error, info};
use zeroize::Zeroizing;

use crate::auth::{SecretToken, ServerSecurityConfig, constant_time_eq, valid_bearer_token};
use crate::principals;
use crate::step_up;
use crate::store::AppState;

const CODE_STARTUP_AUTH: &str = "GRDR-AUTH-0002";

pub(crate) fn load_security_config(
    principals_file: Option<&std::path::Path>,
    api_token: Option<SecretToken>,
    operator_token: Option<SecretToken>,
    enroll_token: Option<SecretToken>,
    cors_origins: Vec<String>,
    operator_cors_origins: Vec<String>,
    max_body_bytes: usize,
) -> Option<ServerSecurityConfig> {
    let principals = match principals_file.map(principals::load_principals) {
        Some(Ok(loaded)) => loaded,
        Some(Err(err)) => {
            error!(error = %err.message, "Failed loading the principals file");
            return None;
        }
        None => principals::LoadedPrincipals::default(),
    };
    let security = ServerSecurityConfig {
        api_token: api_token.filter(|t| !t.trim().is_empty()),
        operator_token: operator_token.filter(|t| !t.trim().is_empty()),
        console_launch: None,
        enroll_token: enroll_token.filter(|t| !t.trim().is_empty()),
        cors_origins,
        operator_cors_origins,
        max_body_bytes: max_body_bytes.max(16 * 1024),
        principal_tokens: BTreeMap::new(),
        principal_token_hashes: principals.by_token_sha256,
        step_up_public_keys: principals.step_up_public_keys,
    };
    if ![
        &security.api_token,
        &security.operator_token,
        &security.enroll_token,
    ]
    .into_iter()
    .flatten()
    .all(|token| valid_bearer_token(token))
    {
        error!(
            code = CODE_STARTUP_AUTH,
            "Use valid bearer token characters in --api-token, --operator-token and --enroll-token"
        );
        return None;
    }
    if !credentials_are_distinct(&security) {
        error!(
            code = CODE_STARTUP_AUTH,
            "Console, Operator and enrollment credentials must be distinct from each other and from configured principal credentials"
        );
        return None;
    }
    if security.step_up_public_keys.is_empty() {
        tracing::warn!(
            code = step_up::CODE_STEP_UP_KEY,
            "Step-up approvals require step_up_public_key for each approver in --principals-file."
        );
    }
    Some(security)
}

pub(crate) async fn start_subsystems(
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

pub(crate) fn attach_static_dir(router: Router, web_dir: Option<PathBuf>) -> Router {
    if let Some(dir) = web_dir.filter(|dir| has_web_index(dir)) {
        let serve = ServeDir::new(&dir).fallback(ServeFile::new(dir.join("index.html")));
        return router.fallback_service(serve);
    }
    router
}

pub fn has_web_index(web_dir: &std::path::Path) -> bool {
    web_dir.join("index.html").is_file()
}

pub(crate) fn init_crypto_and_fips_policy()
-> Option<(grdr_crypto::FipsSelfTestReport, grdr_crypto::FipsTlsPolicy)> {
    let fips_report = match grdr_crypto::startup_crypto_self_test_from_env() {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Startup cryptographic self-test failed");
            return None;
        }
    };
    let tls_policy = grdr_crypto::FipsTlsPolicy::for_startup_mode(fips_report.startup_mode);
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
    Some((fips_report, tls_policy))
}

pub(crate) fn run_postgres_migrations(postgres_dsn: Option<&str>) -> ExitCode {
    let result = postgres_dsn
        .ok_or_else(|| {
            grdr_model::CodedError::new(
                grdr_rel_postgres::CODE_PG_CONFIG,
                "A PostgreSQL DSN is required for migrations.",
                "Set GRDR_POSTGRES_DSN for the schema owner.",
            )
        })
        .and_then(|dsn| {
            let config = grdr_rel_postgres::PostgresConfig::parse_dsn(dsn)?;
            if config.ssl_mode != grdr_rel_postgres::PostgresSslMode::VerifyFull {
                return Err(grdr_model::CodedError::new(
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

pub(crate) fn credentials_are_distinct(security: &ServerSecurityConfig) -> bool {
    let api = security.api_token.as_deref();
    let operator = security.operator_token.as_deref();
    let enroll = security.enroll_token.as_deref();
    let configured = |token: &str| {
        security
            .principal_token_hashes
            .contains_key(&grdr_crypto::sha256_hex(token.as_bytes()))
    };
    let match_token =
        |a: Option<&str>, b: Option<&str>| a.zip(b).is_some_and(|(a, b)| constant_time_eq(a, b));
    ![api, operator, enroll]
        .into_iter()
        .flatten()
        .any(configured)
        && !match_token(api, operator)
        && !match_token(api, enroll)
        && !match_token(operator, enroll)
}
