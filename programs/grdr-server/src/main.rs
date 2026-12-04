// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod aip;
mod auth;
mod auth_principals;
mod chat;
mod connect_codec;
mod connect_error;
#[cfg(test)]
mod connect_tests;
mod console_launch;
mod demo;
mod demo_devices;
mod exports;
#[deny(clippy::arithmetic_side_effects)]
mod federation;
mod feed;
mod fleet_reply;
#[cfg(test)]
mod fleet_reply_tests;
mod pollers;
mod principals;
mod public_url;
mod routes;
mod rpc;
mod step_up;
mod store;
#[cfg(test)]
mod surfaces_tests;
mod vpa;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_ports::ProfileKind;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::auth::{
    AuthPlane, DEFAULT_MAX_BODY_BYTES, ServerSecurityConfig, constant_time_eq, valid_bearer_token,
};
use crate::store::{AppState, StorageBackend};

const CODE_STARTUP_AUTH: &str = "GRDR-AUTH-0002";

#[derive(Parser)]
#[command(
    name = "grdr-server",
    about = "Guardrails ADR API server and isolated Operator Plane host"
)]
struct Args {
    // grdr:allow-s4 clap parses independent CLI flags
    #[arg(long, env = "GRDR_SERVER_BIND")]
    bind: String,

    /// Externally visible origin of the Console and token service.
    #[arg(long, env = "GRDR_PUBLIC_URL")]
    public_url: Option<String>,

    /// Optional runtime limits contract for federation.
    #[arg(long, env = "GRDR_FEDERATION_LIMITS_FILE")]
    federation_limits_file: Option<PathBuf>,

    #[arg(long, env = "GRDR_OPERATOR_BIND")]
    operator_bind: String,

    #[arg(long, env = "GRDR_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[arg(long, env = "GRDR_SERVER_PROFILE", default_value = "embedded")]
    profile: String,

    #[arg(long, env = "GRDR_POSTGRES_DSN")]
    postgres_dsn: Option<String>,

    /// Apply PostgreSQL migrations in a separate process using the schema owner DSN.
    #[arg(long, requires = "postgres_dsn")]
    migrate_postgres: bool,

    /// Apply the destinations file to the shared delivery queue and exit.
    #[arg(long, conflicts_with_all = ["migrate_postgres", "memory", "provision_outbox_secret"])]
    apply_outbox_config: bool,

    #[arg(long, env = "GRDR_NATS_URL")]
    nats_url: Option<String>,

    #[arg(long, env = "GRDR_OBJECT_STORE_DIR")]
    object_store_dir: Option<PathBuf>,

    /// Store one outbox SecretRef value (read from stdin) in the OS keystore, then exit.
    #[arg(long, value_name = "ORG:KEY")]
    provision_outbox_secret: Option<String>,

    #[arg(long, default_value_t = false)]
    memory: bool,

    /// Acknowledge that memory storage drops queued deliveries on restart.
    #[arg(long)]
    ephemeral_outbox: bool,

    /// JSON file of configured principals (token digests, planes, scopes, GitOps approval keys).
    #[arg(long, env = "GRDR_PRINCIPALS_FILE")]
    principals_file: Option<PathBuf>,

    #[arg(long, env = "GRDR_WEB_DIR")]
    web_dir: Option<PathBuf>,

    #[arg(long, env = "GRDR_OPERATOR_WEB_DIR")]
    operator_web_dir: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    demo_seed: bool,

    #[arg(long, env = "GRDR_API_TOKEN", hide_env_values = true)]
    api_token: Option<String>,

    #[arg(long, env = "GRDR_OPERATOR_TOKEN", hide_env_values = true)]
    operator_token: Option<String>,

    /// The console's https address, the base of the links in chat and paging alerts.
    #[arg(long, env = "GRDR_CONSOLE_URL")]
    console_url: Option<String>,

    #[arg(long, env = "GRDR_ENROLL_TOKEN", hide_env_values = true)]
    enroll_token: Option<String>,

    #[arg(long, env = "GRDR_CORS_ORIGINS", value_delimiter = ',')]
    cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_OPERATOR_CORS_ORIGINS", value_delimiter = ',')]
    operator_cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_MAX_BODY_BYTES", default_value_t = DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: usize,
}

async fn provision_outbox_secret_from_stdin(state: &AppState, target: &str) -> ExitCode {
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

fn credentials_are_distinct(security: &ServerSecurityConfig) -> bool {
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

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("grdr_server=info,tower_http=info")),
        )
        .init();

    let args = Args::parse();
    let fips_report = match grdr_crypto::startup_crypto_self_test_from_env() {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Startup cryptographic self-test failed");
            return ExitCode::FAILURE;
        }
    };
    let tls_policy = grdr_crypto::FipsTlsPolicy::for_startup_mode(fips_report.startup_mode);
    if let Err(err) = grdr_crypto::filter_tls_cipher_suites(
        fips_report.startup_mode,
        &tls_policy.allowed_cipher_suites,
    ) {
        error!(error = %err, "FIPS TLS cipher suite policy check failed");
        return ExitCode::FAILURE;
    }
    if let Err(err) =
        grdr_crypto::filter_tls_kx_groups(fips_report.startup_mode, &tls_policy.allowed_kx_groups)
    {
        error!(error = %err, "FIPS TLS key-exchange policy check failed");
        return ExitCode::FAILURE;
    }
    info!(
        fips_profile = fips_report.profile.as_str(),
        fips_state = fips_report.state.as_str(),
        tls_suites = tls_policy.allowed_cipher_suites.len(),
        tls_kx_groups = tls_policy.allowed_kx_groups.len(),
        tls_termination = "reverse-proxy-http-listener-pending-wave-tls",
        "Cryptographic self-test and FIPS TLS policy seam initialized"
    );
    if args.migrate_postgres {
        let result = args
            .postgres_dsn
            .as_deref()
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
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(code = %err.code, "PostgreSQL migration failed");
                ExitCode::FAILURE
            }
        };
    }
    if args.bind.trim() == args.operator_bind.trim() && !args.bind.ends_with(":0") {
        error!(
            bind = %args.bind,
            operator_bind = %args.operator_bind,
            "Console --bind and --operator-bind listeners must be distinct (D-70)"
        );
        return ExitCode::FAILURE;
    }

    let profile = match ProfileKind::parse(&args.profile) {
        Ok(p) => p,
        Err(err) => {
            error!(error = %err, "Invalid --profile flag");
            return ExitCode::FAILURE;
        }
    };
    let backend = match StorageBackend::from_profile_flags(
        profile,
        args.memory,
        args.data_dir,
        args.postgres_dsn,
        args.nats_url,
        args.object_store_dir,
    ) {
        Ok(b) => b,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid profile storage configuration");
            return ExitCode::FAILURE;
        }
    };
    let mut state = match AppState::init_with_profile(profile, backend, args.demo_seed) {
        Ok(s) => s,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed initializing server state");
            return ExitCode::FAILURE;
        }
    };
    state.ephemeral_outbox = args.ephemeral_outbox;
    if args.apply_outbox_config {
        return match state.apply_shared_outbox_config().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Could not apply outbox configuration");
                ExitCode::FAILURE
            }
        };
    }
    info!(
        deployment_id = %state.fleet_replies.deployment_id(),
        fleet_key_id = %state.signing_key.key_id(),
        pinned_key = %state
            .signing_key
            .public_info_for(&KeyPurpose::fleet_delegable())
            .pinned_spec(),
        "Fleet trust anchor: enrol an endpoint with --deployment-id and this --pinned-key"
    );
    if let Some(target) = args.provision_outbox_secret.as_deref() {
        return provision_outbox_secret_from_stdin(&state, target).await;
    }
    let principals = match args
        .principals_file
        .as_deref()
        .map(principals::load_principals)
    {
        Some(Ok(loaded)) => loaded,
        Some(Err(err)) => {
            error!(error = %err.message, "Failed loading the principals file");
            return ExitCode::FAILURE;
        }
        None => principals::LoadedPrincipals::default(),
    };

    let mut security = ServerSecurityConfig {
        api_token: args.api_token.filter(|t| !t.trim().is_empty()),
        operator_token: args.operator_token.filter(|t| !t.trim().is_empty()),
        console_launch: None,
        enroll_token: args.enroll_token.filter(|t| !t.trim().is_empty()),
        cors_origins: args.cors_origins,
        operator_cors_origins: args.operator_cors_origins,
        max_body_bytes: args.max_body_bytes.max(16 * 1024),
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
        return ExitCode::FAILURE;
    }
    if !credentials_are_distinct(&security) {
        error!(
            code = CODE_STARTUP_AUTH,
            "Console, Operator and enrollment credentials must be distinct from each other and from configured principal credentials"
        );
        return ExitCode::FAILURE;
    }

    let console_listener = match TcpListener::bind(&args.bind).await {
        Ok(l) => l,
        Err(err) => {
            error!(bind = %args.bind, error = %err, "Failed binding console listener");
            return ExitCode::FAILURE;
        }
    };
    let operator_listener = match TcpListener::bind(&args.operator_bind).await {
        Ok(l) => l,
        Err(err) => {
            error!(operator_bind = %args.operator_bind, error = %err, "Failed binding operator plane listener");
            return ExitCode::FAILURE;
        }
    };
    let (Ok(console_address), Ok(operator_address)) = (
        console_listener.local_addr(),
        operator_listener.local_addr(),
    ) else {
        error!(
            code = CODE_STARTUP_AUTH,
            "Failed resolving the bound listener addresses"
        );
        return ExitCode::FAILURE;
    };

    let has_console_credential = security.api_token.is_some()
        || security
            .principal_token_hashes
            .values()
            .any(|id| id.plane == AuthPlane::Console);
    let has_operator_credential = security.operator_token.is_some()
        || security
            .principal_token_hashes
            .values()
            .any(|id| id.plane == AuthPlane::Operator);
    let allows_launch = profile == ProfileKind::Embedded && console_address.ip().is_loopback();
    if !has_console_credential && !allows_launch {
        error!(
            code = CODE_STARTUP_AUTH,
            "Configure --api-token or a Console principal in --principals-file to start outside embedded loopback"
        );
        return ExitCode::FAILURE;
    }
    if !has_operator_credential && !operator_address.ip().is_loopback() {
        error!(
            code = CODE_STARTUP_AUTH,
            "Configure --operator-token or an Operator principal in --principals-file to start the Operator listener off loopback"
        );
        return ExitCode::FAILURE;
    }
    if !has_operator_credential {
        info!(
            "Operator sign-in is disabled. Configure --operator-token or an Operator principal in --principals-file to enable it."
        );
    }
    if security.step_up_public_keys.is_empty() {
        tracing::warn!(
            code = step_up::CODE_STEP_UP_KEY,
            "Step-up approvals require step_up_public_key for each approver in --principals-file."
        );
    }
    let public_url = match public_url::resolve_public_url(
        args.public_url.as_deref(),
        profile,
        console_address,
    ) {
        Ok(url) => url,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid federation public URL");
            return ExitCode::FAILURE;
        }
    };
    let federation = match federation::FederationState::try_new(
        state.clone(),
        public_url,
        args.federation_limits_file.as_deref(),
    ) {
        Ok(federation) => federation,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed initializing federation state");
            return ExitCode::FAILURE;
        }
    };
    if let Some(url) = args.console_url.as_deref()
        && let Err(err) = state.feed.set_console_base_url(url)
    {
        error!(code = %err.code, message = %err.message, "Invalid console URL");
        return ExitCode::FAILURE;
    }
    if let Err(err) = state.start_event_feed().await {
        error!(code = %err.code, message = %err.message, "Failed starting the event feed");
        return ExitCode::FAILURE;
    }
    if let Err(err) = state.start_outbox_delivery().await {
        error!(code = %err.code, message = %err.message, "Failed starting outbox delivery worker");
        return ExitCode::FAILURE;
    }

    match state.start_vpa_hooks() {
        Ok(instances) => info!(instances, "Vendor hook instances loaded"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the vendor hook instances");
            return ExitCode::FAILURE;
        }
    }
    match state.start_chat_callbacks() {
        Ok(instances) => info!(instances, "Chat callback instances loaded"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the chat callback instances");
            return ExitCode::FAILURE;
        }
    }
    match state.start_pollers() {
        Ok(sources) => info!(sources, "Poller sources started"),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed starting the pollers");
            return ExitCode::FAILURE;
        }
    }

    let launch_link = if has_console_credential {
        None
    } else {
        let overview = if args.web_dir.as_deref().is_some_and(routes::has_web_index) {
            None
        } else {
            info!(
                "Set --web-dir to the built Console to open the web app. The launch link opens the Console API."
            );
            Some(format!("{}?encoding=json", routes::CONSOLE_OVERVIEW_PATH))
        };
        let Some((launch, token)) = console_launch::ConsoleLaunch::new(
            console_address,
            &state.limits.server.rest,
            overview,
        ) else {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed generating the Console launch link"
            );
            return ExitCode::FAILURE;
        };
        let link = launch.link(&token);
        security.console_launch = Some(Arc::new(launch));
        Some(link)
    };
    let console_router = routes::build_console_router_with_federation(
        state.clone(),
        args.web_dir.clone(),
        security.clone(),
        federation,
    );
    let operator_router = routes::build_operator_router_with_security(
        state.clone(),
        args.operator_web_dir.clone(),
        security,
    );

    info!(
        bind = %console_address,
        operator_bind = %operator_address,
        profile = %profile.as_str(),
        storage = %state.backend.storage_mode().label(),
        outbox = state.outbox_mode().status(),
        web_dir = ?args.web_dir,
        operator_web_dir = ?args.operator_web_dir,
        demo_seed = args.demo_seed,
        "Guardrails ADR Console and isolated Operator Plane listeners ready"
    );
    if let Some(link) = launch_link {
        eprintln!(
            "Open the Console once within {} seconds: {}",
            state.limits.server.rest.console_launch_secs,
            link.as_str()
        );
    }

    if let Err(err) = tokio::try_join!(
        axum::serve(
            console_listener,
            console_router.into_make_service_with_connect_info::<SocketAddr>()
        ),
        axum::serve(operator_listener, operator_router),
    ) {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
