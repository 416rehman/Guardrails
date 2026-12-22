// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(all(feature = "demo-seed", not(debug_assertions)))]
compile_error!(
    "The `demo-seed` feature is for development builds and cannot be enabled in a release build."
);

mod access;
mod aip;
mod auth;
mod auth_context;
mod auth_principals;
mod bff;
mod boot_config;
mod chat;
mod cli_args;
mod confirm;
mod confirm_helpers;
mod confirm_targets;
#[cfg(test)]
mod confirm_tests;
mod connect_codec;
mod connect_error;
#[cfg(test)]
mod connect_tests;
mod console_launch;
mod cors;
#[cfg(any(test, feature = "demo-seed"))]
mod demo;
#[cfg(any(test, feature = "demo-seed"))]
mod demo_devices;
mod detect;
mod device_auth;
#[cfg(test)]
mod device_auth_hardening_tests;
#[cfg(test)]
mod device_auth_tests;
mod enrolment_verify;
#[cfg(test)]
mod enum_filter_tests;
mod exports;
#[deny(clippy::arithmetic_side_effects)]
mod federation;
mod feed;
mod fleet_key;
#[cfg(test)]
mod fleet_key_tests;
mod fleet_reply;
#[cfg(test)]
mod fleet_reply_tests;
mod http_routes;
#[cfg(test)]
mod inventory_totals_tests;
#[cfg(test)]
mod lake_health_tests;
mod listeners;
mod metrics;
#[cfg(test)]
mod operator_ha_pg_tests;
#[cfg(test)]
mod operator_migrate_tests;
#[cfg(test)]
mod policy_audit_tests;
mod pollers;
mod principals;
mod routes;
mod rpc;
#[cfg(test)]
mod rpc_contract_tests;
mod shutdown;
mod startup;
mod step_up;
mod store;
#[cfg(test)]
mod surfaces_operator_preflight_tests;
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
mod wire_headers;

use std::process::ExitCode;
use std::sync::Arc;

use grdr_ports::ProfileKind;
use grdr_server_config::{BootReferences, ClusterLake, DatabaseReferences};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::auth::{AuthPlane, SecretToken};
use crate::cli_args::Args;
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};
use crate::tls_listener::Transport;

pub(crate) const CODE_STARTUP_AUTH: &str = "GRDR-AUTH-0002";
pub(crate) const CODE_BOOT_TRANSPORT: &str = "GRDR-BOOT-0001";

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("grdr_server=info,tower_http=info")),
        )
        .init();

    let args = Args::parse_branded();
    let Some((fips_report, tls_policy)) = startup::verify_startup_crypto() else {
        return ExitCode::FAILURE;
    };
    if let Err(code) = startup::preflight_contracts() {
        return code;
    }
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
        Err(_) => return startup::invalid_browser_sign_in(),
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
        operator_database_dsn,
        bus_credentials,
        tokens,
        ca_pem,
    } = match boot.resolve_references(
        args.postgres_dsn.map(SecretToken::expose_for_boot),
        args.operator_postgres_dsn.map(SecretToken::expose_for_boot),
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

    if let Err(err) = boot.validate_storage(DatabaseReferences {
        runtime: database_dsn.is_some(),
        operator: operator_database_dsn.is_some(),
    }) {
        error!(code = %err.code, message = %err.message, "Invalid boot storage configuration");
        return ExitCode::FAILURE;
    }
    let keys_config = match boot.read_keys_config(&crate::boot_config::verify_boot_file_trust) {
        Ok(text) => text,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration reference");
            return ExitCode::FAILURE;
        }
    };
    let profile = boot.profile;
    let lake = match boot.resolve_s3_lake(
        &env,
        ca_pem.as_deref(),
        &crate::boot_config::verify_boot_file_trust,
    ) {
        Ok(Some(s3)) => Some(ClusterLake::S3(s3)),
        Ok(None) => boot.object_store.dir.take().map(ClusterLake::Dir),
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid object-store configuration");
            return ExitCode::FAILURE;
        }
    };
    let backend = match StorageBackend::from_profile_flags(
        profile,
        args.memory,
        boot.data_dir.take(),
        database_dsn,
        operator_database_dsn,
        boot.bus_url.take(),
        lake,
    ) {
        Ok(b) => b,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid profile storage configuration");
            return ExitCode::FAILURE;
        }
    };
    if let Some(endpoint) = boot
        .object_store
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|endpoint| !endpoint.is_empty())
    {
        let policy_check = backend.transport_policy().and_then(|policy| {
            policy.check(
                grdr_ports::transport::BackendConnection::S3,
                grdr_ports::transport::s3_endpoint_verification(endpoint),
            )
        });
        if let Err(err) = policy_check {
            error!(
                code = %err.code,
                message = %err.message,
                next_step = %err.next_step,
                "Invalid object-store transport configuration"
            );
            return ExitCode::FAILURE;
        }
    }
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
        BackendTrust {
            ca_pem: ca_pem.as_deref(),
            bus_credentials: bus_credentials.as_deref().map(String::as_str),
            object_store_endpoint: boot.object_store.endpoint.as_deref(),
            keys_config: keys_config.as_deref(),
        },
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
    let _release_writer = state.release_store_writer_on_return();
    state.ephemeral_outbox = args.ephemeral_outbox;
    state.outbox_key_file = boot.outbox_key_file.clone();
    let installers = match boot.release_manifest.as_deref() {
        Some(path) => {
            match crate::store::InstallerCatalog::load(path, &boot_config::verify_boot_file_trust) {
                Ok(catalog) => catalog,
                Err(err) => {
                    error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Invalid release manifest");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => crate::store::InstallerCatalog::default(),
    };
    state.device_endpoint = crate::store::DeviceEndpoint {
        origin: boot.public_url_https().map(str::to_owned),
        tls_anchors: ca_pem.as_deref().map(str::to_owned),
        installers,
    };
    state.org_policy_signers =
        match routes::gitops::offline_bundle::parse_org_policy_signers(&args.trusted_org_signers) {
            Ok(signers) => signers,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Invalid --trusted-org-signer");
                return ExitCode::FAILURE;
            }
        };
    if args.apply_outbox_config {
        return match state.apply_shared_outbox_config().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Could not apply outbox configuration");
                ExitCode::FAILURE
            }
        };
    }
    state.announce_fleet_trust();
    if let Some(target) = args.provision_outbox_secret.as_deref() {
        return startup::provision_outbox_secret_from_stdin(&state, target).await;
    }
    let mut security = match startup::build_security_config(
        &state,
        &boot,
        tokens,
        startup::SecurityOptions {
            operator_cors_origins: args.operator_cors_origins,
            trusted_proxies: args.trusted_proxies,
            max_body_bytes: args.max_body_bytes,
        },
    ) {
        Ok(security) => security,
        Err(code) => return code,
    };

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
    let planned = match listeners::resolve(&boot).await {
        Ok(planned) => planned,
        Err(failure) => return failure.refuse("Failed resolving a listen address"),
    };

    let (console_transport, operator_transport) = match startup::configure_transports(
        &boot,
        planned.console.addr(),
        planned.operator.addr(),
        &fips_report,
        &tls_policy,
    ) {
        Ok((console, operator)) => match startup::gate_console_transport(&state, &boot, console) {
            Ok(console) => (console, operator),
            Err(code) => return code,
        },
        Err(code) => return code,
    };

    let allows_launch =
        profile == ProfileKind::Embedded && matches!(console_transport, Transport::LoopbackHttp);
    let has_console_credential = startup::has_credential(&security, AuthPlane::Console);
    let local_launch = allows_launch && !has_console_credential;
    let mut browser = match browser_cfg.build(
        &state,
        profile,
        planned.console.addr(),
        planned.operator.addr(),
    ) {
        Ok(browser) => browser,
        Err(_) => return startup::invalid_browser_sign_in(),
    };
    if local_launch
        && browser
            .attach_local_console(&state, profile, planned.console.addr())
            .is_err()
    {
        return startup::invalid_browser_sign_in();
    }
    let sign_in = startup::SignIn::of(&browser);
    if let Err(code) =
        startup::check_credentials(&security, sign_in, allows_launch, planned.operator.addr())
    {
        return code;
    }
    let needs_launch_link = local_launch && !sign_in.console;
    if needs_launch_link
        && let Err(code) = startup::check_console_launch(&browser, &planned.console)
    {
        return code;
    }
    let public_origin = match startup::console_origin(&browser, &boot, &planned.console) {
        Ok(origin) => origin,
        Err(code) => return code,
    };
    let federation =
        match federation::load_limits(args.federation_limits_file.as_deref()).and_then(|limits| {
            federation::FederationState::try_new(state.clone(), public_origin.url, limits)
        }) {
            Ok(federation) => federation,
            Err(err) => return startup::federation_failure(&err),
        };
    let feed_console_url = args
        .console_url
        .as_deref()
        .or_else(|| boot.public_url_https());
    if let Err(code) = startup::set_console_url(&state, feed_console_url) {
        return code;
    }
    let launch_code = if needs_launch_link {
        match console_launch::LaunchCode::new(&state.limits.server.rest) {
            Some(code) => Some(code),
            None => {
                error!(
                    code = CODE_STARTUP_AUTH,
                    "Failed generating the Console launch link"
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    // Opening the delivery store writes, so it comes after every step that only checks.
    let integrations = match startup::prepare_integrations(
        &state,
        browser.operator.as_deref(),
        security.enroll_token.as_deref(),
    ) {
        Ok(integrations) => integrations,
        Err(code) => return code,
    };

    let bound = match listeners::bind(&planned).await {
        Ok(bound) => bound,
        Err(failure) => return failure.refuse("Failed binding a listener"),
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
    // A port-0 listen learns its port once bound, and a listen name may bind a later address.
    // The checks judged every such address, and the launch realm was proved movable.
    match startup::follow_bound_console(
        &mut browser,
        &boot,
        public_origin.follows_listen,
        planned.console.addr(),
        console_address,
    ) {
        Ok(Some(issuer)) => federation.set_issuer(issuer).await,
        Ok(None) => {}
        Err(code) => return code,
    }
    let launch_link = if let Some(code) = launch_code {
        let Some((launch, link)) = console_launch::ConsoleLaunch::prepare_for_server(
            console_address,
            code,
            boot.api.web_dir.as_deref(),
            browser.console.clone(),
        ) else {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed generating the Console launch link"
            );
            return ExitCode::FAILURE;
        };
        security.console_launch = Some(Arc::clone(&launch));
        Some((launch, link))
    } else {
        None
    };
    let services = match startup::prepare_runtime_services(
        &state,
        browser.operator.as_deref(),
        security.enroll_token.as_deref(),
        integrations,
    )
    .await
    {
        Ok(services) => services,
        Err(code) => return code,
    };
    access::custom_roles::recover_pending_audit(&state).await;
    access::service_accounts::recover_pending_audit(&state).await;
    access::custom_roles::warn_unresolved(&state);
    let bootstrap_notice = services.start(&state);
    if let Some(operator) = &browser.operator {
        operator.start_bootstrap_worker();
    }
    for bff in browser.console.iter().chain(browser.operator.iter()) {
        bff.start_expiry_worker();
    }
    federation.start_prune_worker();
    let (console_router, operator_router) =
        match startup::build_server_routers(&state, &boot, browser, security, federation) {
            Ok(routers) => routers,
            Err(code) => return code,
        };
    state.monitor_storage_schema();

    let brand_name = grdr_schema::brand::embedded().map_or(grdr_strings::BRAND_NAME, |b| {
        b.identity.product_name.as_str()
    });
    info!(
        bind = %console_address,
        operator_bind = %operator_address,
        management_bind = ?boot.management_listen,
        profile = %profile.as_str(),
        storage = %storage_mode.label(),
        outbox = state.outbox_mode().status(),
        web_dir = ?boot.api.web_dir,
        operator_web_dir = ?boot.operator.web_dir,
        "{brand_name} Console and isolated Operator Plane listeners ready"
    );
    if let Some(notice) = bootstrap_notice {
        notice.announce();
    }
    if let Some((launch, link)) = launch_link {
        launch.start_expiry();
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
    if let Err(err) = served {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }
    flush_lake_on_stop(&state).await;
    info!("Server stopped");
    ExitCode::SUCCESS
}

/// Flushes the trace rows this replica buffered, so a clean stop leaves no replay work. The bus
/// still holds every acknowledged event if the flush fails.
async fn flush_lake_on_stop(state: &AppState) {
    let stopping = state.clone();
    let flushed = tokio::task::spawn_blocking(move || {
        stopping.shutdown_lake(jiff::Timestamp::now().as_millisecond())
    })
    .await;
    match flushed {
        Ok(Ok(Some(result))) => info!(rows = result.rows_flushed, "Lake flushed on stop"),
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            error!(code = %err.code, message = %err.message, "Lake flush on stop failed");
        }
        Err(err) => error!(error = %err, "Lake flush on stop aborted"),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::cli_args::Args;
    use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};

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
            BackendTrust::default(),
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
            BackendTrust::default(),
        )
        .expect("state");
        let data = state.inner.blocking_read();
        assert!(!data.devices.is_empty());
        assert!(!data.integrations.is_empty());
        assert!(!data.browser_policies.is_empty());
    }
}
