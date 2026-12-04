// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod aip;
mod auth;
mod auth_principals;
mod boot_config;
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
mod listeners;
mod pollers;
mod principals;
mod routes;
mod rpc;
mod startup;
mod step_up;
mod store;
#[cfg(test)]
mod surfaces_tests;
mod tls_listener;
#[cfg(test)]
mod tls_tests;
mod tls_verify;
mod vpa;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_ports::ProfileKind;
use grdr_server_config::{BootReferences, CODE_BOOT_CONFIG_INVALID, ServerTlsConfig};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::auth::{AuthPlane, DEFAULT_MAX_BODY_BYTES, SecretToken, ServerSecurityConfig};
use crate::boot_config::BootFlags;
use crate::store::{AppState, StorageBackend};
use crate::tls_listener::Transport;

const CODE_STARTUP_AUTH: &str = "GRDR-AUTH-0002";
const CODE_BOOT_TRANSPORT: &str = "GRDR-BOOT-0001";

#[derive(Parser)]
#[command(
    name = "grdr-server",
    about = "Guardrails ADR API server and isolated Operator Plane host"
)]
// grdr:allow-s4 clap parses independent CLI flags
struct Args {
    #[command(flatten)]
    boot: BootFlags,

    /// Optional runtime limits contract for federation.
    #[arg(long, env = "GRDR_FEDERATION_LIMITS_FILE")]
    federation_limits_file: Option<PathBuf>,

    #[arg(long, env = "GRDR_POSTGRES_DSN", hide_env_values = true)]
    postgres_dsn: Option<SecretToken>,

    /// Apply PostgreSQL migrations in a separate process using the schema owner DSN.
    #[arg(long)]
    migrate_postgres: bool,

    /// Apply the destinations file to the shared delivery queue and exit.
    #[arg(long, conflicts_with_all = ["migrate_postgres", "memory", "provision_outbox_secret"])]
    apply_outbox_config: bool,

    /// Store one outbox SecretRef value (read from stdin) in the OS keystore, then exit.
    #[arg(long, value_name = "ORG:KEY")]
    provision_outbox_secret: Option<String>,

    #[arg(long, default_value_t = false)]
    memory: bool,

    /// Acknowledge that memory storage drops queued deliveries on restart.
    #[arg(long)]
    ephemeral_outbox: bool,

    #[arg(long, default_value_t = false)]
    demo_seed: bool,

    #[arg(long, env = "GRDR_API_TOKEN", hide_env_values = true)]
    api_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_OPERATOR_TOKEN", hide_env_values = true)]
    operator_token: Option<SecretToken>,

    /// The console's https address, the base of the links in chat and paging alerts.
    #[arg(long, env = "GRDR_CONSOLE_URL")]
    console_url: Option<String>,

    #[arg(long, env = "GRDR_ENROLL_TOKEN", hide_env_values = true)]
    enroll_token: Option<SecretToken>,

    #[arg(long, env = "GRDR_CORS_ORIGINS", value_delimiter = ',')]
    cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_OPERATOR_CORS_ORIGINS", value_delimiter = ',')]
    operator_cors_origins: Vec<String>,

    #[arg(long, env = "GRDR_MAX_BODY_BYTES", default_value_t = DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: usize,
}

fn token_overlaps_principal(security: &ServerSecurityConfig) -> bool {
    [
        &security.api_token,
        &security.operator_token,
        &security.enroll_token,
    ]
    .into_iter()
    .flatten()
    .any(|token| {
        security
            .principal_token_hashes
            .contains_key(&grdr_crypto::sha256_hex(token.as_bytes()))
    })
}

fn split_tls_files(cfg: &ServerTlsConfig) -> (Option<PathBuf>, Option<PathBuf>) {
    match cfg {
        ServerTlsConfig::Disabled => (None, None),
        ServerTlsConfig::KeyPair {
            cert_file,
            key_file,
        } => (Some(cert_file.clone()), Some(key_file.clone())),
    }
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
    let Some((fips_report, tls_policy)) = startup::verify_startup_crypto() else {
        return ExitCode::FAILURE;
    };
    let env = |name: &str| std::env::var(name).ok();
    let mut boot = match args.boot.resolve(&env) {
        Ok(boot) => boot,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration");
            return ExitCode::FAILURE;
        }
    };
    if args.migrate_postgres {
        return startup::run_postgres_migrations(
            &boot,
            args.postgres_dsn.map(SecretToken::expose_for_boot),
        );
    }
    if let Err(err) = boot.validate_server_support() {
        error!(code = %err.code, message = %err.message, "Unsupported boot configuration");
        return ExitCode::FAILURE;
    }
    let BootReferences {
        database_dsn,
        bus_credentials,
        tokens,
        ca_pem,
    } = match boot.resolve_references(
        args.postgres_dsn.map(SecretToken::expose_for_boot),
        args.api_token.map(SecretToken::expose_for_boot),
        args.operator_token.map(SecretToken::expose_for_boot),
        args.enroll_token.map(SecretToken::expose_for_boot),
        &crate::boot_config::verify_boot_file_trust,
    ) {
        Ok(references) => references,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration reference");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = boot.validate_storage(database_dsn.is_some()) {
        error!(code = %err.code, message = %err.message, "Invalid boot storage configuration");
        return ExitCode::FAILURE;
    }
    let profile = boot.profile;
    let backend = match StorageBackend::from_profile_flags(
        profile,
        args.memory,
        boot.data_dir.take(),
        database_dsn,
        boot.bus_url.take(),
        boot.object_store.dir.take(),
    ) {
        Ok(b) => b,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid profile storage configuration");
            return ExitCode::FAILURE;
        }
    };
    let mut state = match AppState::init_with_boot_trust(
        profile,
        backend,
        args.demo_seed,
        ca_pem.as_deref(),
        bus_credentials.as_deref().map(String::as_str),
    ) {
        Ok(s) => s,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed initializing server state");
            return ExitCode::FAILURE;
        }
    };
    state.ephemeral_outbox = args.ephemeral_outbox;
    state.outbox_key_file = boot.outbox_key_file.clone();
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
        return startup::provision_outbox_secret_from_stdin(&state, target).await;
    }
    let bound = match listeners::bind(&boot).await {
        Ok(bound) => bound,
        Err(failure) => {
            error!(code = CODE_BOOT_CONFIG_INVALID, key = failure.key, addr = %failure.addr, error = %failure.error, "Failed binding a listener");
            return ExitCode::FAILURE;
        }
    };

    let principals = match principals::load_principals(&boot) {
        Ok(loaded) => loaded,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the principals file");
            return ExitCode::FAILURE;
        }
    };

    let mut security = ServerSecurityConfig {
        api_token: tokens.api.map(SecretToken::from_zeroizing),
        operator_token: tokens.operator.map(SecretToken::from_zeroizing),
        console_launch: None,
        enroll_token: tokens.enrolment.map(SecretToken::from_zeroizing),
        cors_origins: args.cors_origins,
        operator_cors_origins: args.operator_cors_origins,
        max_body_bytes: args.max_body_bytes.max(16 * 1024),
        principal_tokens: std::collections::BTreeMap::new(),
        principal_token_hashes: principals.by_token_sha256,
        step_up_public_keys: principals.step_up_public_keys,
    };

    if token_overlaps_principal(&security) {
        error!(
            code = CODE_STARTUP_AUTH,
            "Console, Operator and enrollment credentials must be distinct from each other and from configured principal credentials"
        );
        return ExitCode::FAILURE;
    }

    let (Ok(console_address), Ok(operator_address)) =
        (bound.console.local_addr(), bound.operator.local_addr())
    else {
        error!(
            code = CODE_STARTUP_AUTH,
            "Failed resolving the bound listener addresses"
        );
        return ExitCode::FAILURE;
    };

    let console_name = match boot.console_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Console TLS hostname");
            return ExitCode::FAILURE;
        }
    };
    let operator_name = match boot.operator_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Operator TLS hostname");
            return ExitCode::FAILURE;
        }
    };
    let (console_cert, console_key) = split_tls_files(&boot.tls.server);
    let (operator_cert, operator_key) = split_tls_files(&boot.tls.operator);
    let console_transport = match Transport::configure(
        console_address,
        console_cert,
        console_key,
        None,
        console_name.clone(),
        operator_name.clone(),
        fips_report.startup_mode,
    ) {
        Ok(transport) => transport,
        Err(err) => {
            error!(code = CODE_BOOT_TRANSPORT, error = %err, "Invalid Console listener transport configuration");
            return ExitCode::FAILURE;
        }
    };
    let operator_transport = match Transport::configure(
        operator_address,
        operator_cert,
        operator_key,
        boot.tls.operator_client_ca_file.as_deref(),
        operator_name,
        console_name,
        fips_report.startup_mode,
    ) {
        Ok(transport) => transport,
        Err(err) => {
            error!(code = CODE_BOOT_TRANSPORT, error = %err, "Invalid Operator listener transport configuration");
            return ExitCode::FAILURE;
        }
    };
    info!(
        fips_profile = fips_report.profile.as_str(),
        fips_state = fips_report.state.as_str(),
        tls_suites = tls_policy.allowed_cipher_suites.len(),
        tls_kx_groups = tls_policy.allowed_kx_groups.len(),
        console_tls = if console_transport.is_tls() {
            "https"
        } else {
            "loopback-http"
        },
        operator_tls = if operator_transport.is_tls() {
            "https"
        } else {
            "loopback-http"
        },
        "Cryptographic self-test and FIPS TLS listeners initialized"
    );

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
    let allows_launch =
        profile == ProfileKind::Embedded && matches!(console_transport, Transport::LoopbackHttp);
    if !has_console_credential && !allows_launch {
        error!(
            code = CODE_STARTUP_AUTH,
            "Configure --api-token or a Console principal in --principals-file to start outside embedded loopback HTTP"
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
    let public_origin =
        match boot.public_origin_for_transport(console_address, console_transport.is_tls()) {
            Ok(origin) => origin,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Invalid Console origin");
                return ExitCode::FAILURE;
            }
        };
    let federation = match federation::FederationState::try_new(
        state.clone(),
        public_origin,
        args.federation_limits_file.as_deref(),
    ) {
        Ok(federation) => federation,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed initializing federation state");
            return ExitCode::FAILURE;
        }
    };
    let feed_console_url = args
        .console_url
        .as_deref()
        .or_else(|| boot.public_url_https());
    if let Err(code) = startup::start_background_services(&state, feed_console_url).await {
        return code;
    }

    let launch_link = if has_console_credential {
        None
    } else {
        let overview = if boot
            .api
            .web_dir
            .as_deref()
            .is_some_and(routes::has_web_index)
        {
            None
        } else {
            info!(
                "Set --web-dir to the built Console to open the web app. The launch link opens the Console API."
            );
            Some(format!("{}?encoding=json", routes::CONSOLE_OVERVIEW_PATH))
        };
        let Some((launch, token)) = console_launch::ConsoleLaunch::new(
            console_address,
            console_transport.is_tls(),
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
        boot.api.web_dir.clone(),
        security.clone(),
        federation,
    );
    let operator_router = routes::build_operator_router_with_security(
        state.clone(),
        boot.operator.web_dir.clone(),
        security,
    );

    info!(
        bind = %console_address,
        operator_bind = %operator_address,
        management_bind = ?boot.management_listen,
        profile = %profile.as_str(),
        storage = %state.backend.storage_mode().label(),
        outbox = state.outbox_mode().status(),
        web_dir = ?boot.api.web_dir,
        operator_web_dir = ?boot.operator.web_dir,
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
        console_transport.serve(bound.console, console_router, "console"),
        operator_transport.serve(bound.operator, operator_router, "operator"),
        listeners::serve_management(bound.management),
    ) {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
