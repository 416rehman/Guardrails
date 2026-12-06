// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(all(feature = "demo-seed", not(debug_assertions)))]
compile_error!(
    "The `demo-seed` feature is for development builds and cannot be enabled in a release build."
);

mod aip;
mod auth;
mod auth_principals;
mod bff;
mod boot_config;
mod chat;
mod connect_codec;
mod connect_error;
#[cfg(test)]
mod connect_tests;
mod console_launch;
#[cfg(any(test, feature = "demo-seed"))]
mod demo;
#[cfg(any(test, feature = "demo-seed"))]
mod demo_devices;
mod device_auth;
#[cfg(test)]
mod device_auth_hardening_tests;
#[cfg(test)]
mod device_auth_tests;
mod exports;
#[deny(clippy::arithmetic_side_effects)]
mod federation;
mod feed;
mod fleet_reply;
#[cfg(test)]
mod fleet_reply_tests;
mod listeners;
#[cfg(test)]
mod operator_ha_pg_tests;
mod pollers;
mod principals;
mod routes;
mod rpc;
mod shutdown;
mod startup;
mod step_up;
mod store;
#[cfg(test)]
mod surfaces_tests;
mod tls_identity;
mod tls_listener;
mod tls_rotation;
#[cfg(test)]
mod tls_rotation_tests;
#[cfg(test)]
mod tls_tests;
mod tls_verify;
mod vpa;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_ports::ProfileKind;
use grdr_server_config::{BootReferences, CODE_BOOT_CONFIG_INVALID};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::auth::{AuthPlane, DEFAULT_MAX_BODY_BYTES, SecretToken, ServerSecurityConfig};
use crate::boot_config::BootFlags;
use crate::store::{AppState, SeedMode, StorageBackend};
use crate::tls_listener::Transport;

const CODE_STARTUP_AUTH: &str = "GRDR-AUTH-0002";
pub(crate) const CODE_BOOT_TRANSPORT: &str = "GRDR-BOOT-0001";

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

    /// Read a separate PostgreSQL migration DSN from stdin at boot.
    #[arg(long, conflicts_with_all = ["apply_outbox_config", "memory", "provision_outbox_secret"])]
    postgres_migration_dsn_stdin: bool,

    /// Apply the destinations file to the shared delivery queue and exit.
    #[arg(long, conflicts_with_all = ["postgres_migration_dsn_stdin", "memory", "provision_outbox_secret"])]
    apply_outbox_config: bool,

    /// Store one outbox SecretRef value (read from stdin) in the OS keystore, then exit.
    #[arg(long, value_name = "ORG:KEY")]
    provision_outbox_secret: Option<String>,

    #[arg(long, default_value_t = false)]
    memory: bool,

    /// JSON file defining the browser sign-in configuration for each listener.
    #[arg(long, env = "GRDR_BROWSER_AUTH_FILE")]
    browser_auth_file: Option<PathBuf>,

    /// Acknowledge that memory storage drops queued deliveries on restart.
    #[arg(long)]
    ephemeral_outbox: bool,

    /// Seed sample devices, integrations and browser policies. Development builds only.
    #[cfg(feature = "demo-seed")]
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

    #[arg(long, env = "GRDR_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<String>,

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
    let mut settings = match args.boot.load(&env) {
        Ok(settings) => settings,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration");
            return ExitCode::FAILURE;
        }
    };
    let browser_cfg = match bff::config::read(args.browser_auth_file.as_deref()) {
        Ok(cfg) => cfg,
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Invalid or unavailable browser sign-in configuration"
            );
            return ExitCode::FAILURE;
        }
    };
    if !settings.has_public_url()
        && let Some(origin) = browser_cfg.console_origin()
        && let Err(err) = settings.set("server.public_url", origin.as_str())
    {
        error!(code = %err.code, message = %err.message, "Invalid boot configuration");
        return ExitCode::FAILURE;
    }
    let mut boot = match settings.resolve() {
        Ok(boot) => boot,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration");
            return ExitCode::FAILURE;
        }
    };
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
    if args.postgres_migration_dsn_stdin
        && let Err(err) = backend.migrate_postgres_from_stdin(ca_pem.as_deref())
    {
        error!(
            code = %err.code,
            message = %err.message,
            next_step = %err.next_step,
            "Failed migrating the relational schema"
        );
        return ExitCode::FAILURE;
    }
    #[cfg(feature = "demo-seed")]
    let seed_mode = if args.demo_seed {
        tracing::warn!(
            "Seeding sample data for local development; do not use this server for real traffic"
        );
        SeedMode::Demo
    } else {
        SeedMode::Empty
    };
    #[cfg(not(feature = "demo-seed"))]
    let seed_mode = SeedMode::Empty;
    let mut state = match AppState::init_with_boot_trust(
        profile,
        backend,
        seed_mode,
        ca_pem.as_deref(),
        bus_credentials.as_deref().map(String::as_str),
    ) {
        Ok(s) => s,
        Err(err) => {
            error!(
                code = %err.code,
                message = %err.message,
                next_step = %err.next_step,
                "Failed initializing server state"
            );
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

    if let Err(reason) = device_auth::parse_trusted_proxies(&args.trusted_proxies) {
        error!(code = CODE_STARTUP_AUTH, reason = %reason, "Invalid --trusted-proxies entry");
        return ExitCode::FAILURE;
    }

    let mut security = ServerSecurityConfig {
        api_token: tokens.api.map(SecretToken::from_zeroizing),
        operator_token: tokens.operator.map(SecretToken::from_zeroizing),
        bff: None,
        console_launch: None,
        enroll_token: tokens.enrolment.map(SecretToken::from_zeroizing),
        cors_origins: args.cors_origins,
        operator_cors_origins: args.operator_cors_origins,
        trusted_proxies: args.trusted_proxies,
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

    let storage_mode = match state.storage_mode().await {
        Ok(mode) => mode,
        Err(err) => {
            error!(
                code = %err.code,
                message = %err.message,
                next_step = %err.next_step,
                "Could not verify the relational schema"
            );
            return ExitCode::FAILURE;
        }
    };
    let (Ok(console_address), Ok(operator_address)) =
        (bound.console.local_addr(), bound.operator.local_addr())
    else {
        error!(
            code = CODE_STARTUP_AUTH,
            "Failed resolving the bound listener addresses"
        );
        return ExitCode::FAILURE;
    };

    let (console_transport, operator_transport) = match startup::configure_transports(
        &boot,
        console_address,
        operator_address,
        &fips_report,
        &tls_policy,
    ) {
        Ok((console, operator)) => match startup::gate_console_transport(&state, &boot, console) {
            Ok(console) => (console, operator),
            Err(code) => return code,
        },
        Err(code) => return code,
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
    let allows_launch =
        profile == ProfileKind::Embedded && matches!(console_transport, Transport::LoopbackHttp);
    let browser = match browser_cfg.build(
        &state,
        profile,
        console_address,
        operator_address,
        allows_launch && !has_console_credential,
    ) {
        Ok(browser) => browser,
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Invalid or unavailable browser sign-in configuration"
            );
            return ExitCode::FAILURE;
        }
    };
    let console_sign_in = browser
        .console
        .as_deref()
        .is_some_and(bff::Bff::has_sign_in);
    let operator_sign_in = browser
        .operator
        .as_deref()
        .is_some_and(bff::Bff::has_sign_in);
    if !has_console_credential && !console_sign_in && !allows_launch {
        error!(
            code = CODE_STARTUP_AUTH,
            "Configure --api-token or a Console principal in --principals-file to start outside embedded loopback HTTP"
        );
        return ExitCode::FAILURE;
    }
    if !has_operator_credential && !operator_sign_in && !operator_address.ip().is_loopback() {
        error!(
            code = CODE_STARTUP_AUTH,
            "Configure --operator-token or an Operator principal in --principals-file to start the Operator listener off loopback"
        );
        return ExitCode::FAILURE;
    }
    if !has_operator_credential && !operator_sign_in {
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
    let public_origin = match bff::config::console_public_url(&browser, &boot, console_address) {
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
    if let Err(code) =
        startup::start_runtime_services(&state, feed_console_url, security.enroll_token.as_deref())
            .await
    {
        return code;
    }

    let launch_link = if has_console_credential || console_sign_in {
        None
    } else if let Some((launch, link)) = console_launch::ConsoleLaunch::prepare_for_server(
        console_address,
        &state.limits.server.rest,
        boot.api.web_dir.as_deref(),
        browser.console.clone(),
    ) {
        security.console_launch = Some(launch);
        Some(link)
    } else {
        error!(
            code = CODE_STARTUP_AUTH,
            "Failed generating the Console launch link"
        );
        return ExitCode::FAILURE;
    };
    for bff in browser.console.iter().chain(browser.operator.iter()) {
        bff.start_expiry_worker();
    }
    let console_router = routes::build_console_router_with_federation(
        state.clone(),
        boot.api.web_dir.clone(),
        ServerSecurityConfig {
            bff: browser.console,
            ..security.clone()
        },
        federation,
    );
    let bootstrap_token = match browser
        .operator
        .as_deref()
        .map(bff::Bff::bootstrap_token)
        .transpose()
    {
        Ok(token) => token.flatten(),
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed initializing the Operator bootstrap credential"
            );
            return ExitCode::FAILURE;
        }
    };
    security.bff = browser.operator;
    let operator_router = routes::build_operator_router_with_security(
        state.clone(),
        boot.operator.web_dir.clone(),
        security,
    );
    state.monitor_storage_schema();

    info!(
        bind = %console_address,
        operator_bind = %operator_address,
        management_bind = ?boot.management_listen,
        profile = %profile.as_str(),
        storage = %storage_mode.label(),
        outbox = state.outbox_mode().status(),
        web_dir = ?boot.api.web_dir,
        operator_web_dir = ?boot.operator.web_dir,
        "Guardrails ADR Console and isolated Operator Plane listeners ready"
    );
    if let Some(token) = bootstrap_token {
        eprintln!(
            "Register the first Operator passkey with this one-time token: {}",
            token.as_str()
        );
    }
    if let Some(link) = launch_link {
        eprintln!(
            "Open the Console once within {} seconds: {}",
            state.limits.server.rest.console_launch_secs,
            link.as_str()
        );
    }

    let shutdown = shutdown::Shutdown::new();
    let servers = async {
        tokio::try_join!(
            console_transport.serve(
                bound.console,
                console_router,
                "console",
                shutdown.requested()
            ),
            operator_transport.serve(
                bound.operator,
                operator_router,
                "operator",
                shutdown.requested()
            ),
            listeners::serve_management(bound.management, state.clone(), shutdown.requested()),
        )
    };
    let drain = std::time::Duration::from_millis(state.limits.server.rest.shutdown_drain_ms);
    let served = shutdown.serve(servers, drain).await;
    // Free the event-store lease however the listeners ended, so the next process writes
    // at once instead of waiting for the lease to lapse.
    state.release_store_writer();
    if let Err(err) = served {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }
    info!("Server stopped");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::Args;
    use crate::store::{AppState, SeedMode, StorageBackend};

    #[cfg(not(feature = "demo-seed"))]
    #[test]
    fn release_flags_refuse_demo_seed() {
        assert!(Args::try_parse_from(["grdr-server", "--demo-seed"]).is_err());
    }

    #[cfg(feature = "demo-seed")]
    #[test]
    fn development_flags_accept_demo_seed() {
        let args = Args::try_parse_from(["grdr-server", "--demo-seed"]).expect("flags");
        assert!(args.demo_seed);
    }

    #[test]
    fn empty_seed_leaves_the_store_without_sample_data() {
        let state = AppState::init_with_boot_trust(
            grdr_ports::ProfileKind::Embedded,
            StorageBackend::Memory,
            SeedMode::Empty,
            None,
            None,
        )
        .expect("state");
        let data = state.inner.blocking_read();
        assert!(data.devices.is_empty());
        assert!(data.attempts.is_empty());
        assert!(data.integrations.is_empty());
        assert!(data.browser_policies.is_empty());
    }

    #[test]
    fn demo_seed_populates_sample_data() {
        let state = AppState::init_with_boot_trust(
            grdr_ports::ProfileKind::Embedded,
            StorageBackend::Memory,
            SeedMode::Demo,
            None,
            None,
        )
        .expect("state");
        let data = state.inner.blocking_read();
        assert!(!data.devices.is_empty());
        assert!(!data.integrations.is_empty());
        assert!(!data.browser_policies.is_empty());
    }
}
