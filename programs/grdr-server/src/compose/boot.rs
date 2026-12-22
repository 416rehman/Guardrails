// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use grdr_crypto::{FipsSelfTestReport, FipsTlsPolicy};
use grdr_model::StorageMode;
use grdr_ports::ProfileKind;
use grdr_server_config::{
    BootConfig, BootReferences, ClusterLake, DatabaseReferences, TokenRealms,
};
use tracing::error;

use crate::auth::{SecretToken, ServerSecurityConfig};
use crate::bff::config::ParsedConfig;
use crate::cli_args::Args;
use crate::router::{self, RouterFlags};
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend, StoreWriterRelease};
use crate::targets::{ListenerRole, Selection, TargetChoice, Task};
use crate::{bff, startup};

/// Everything the serving half needs once the boot configuration, the storage backend and the
/// server state have been checked and opened.
pub(super) struct Prepared {
    pub(super) selection: Arc<Selection>,
    pub(super) boot: BootConfig,
    pub(super) state: AppState,
    pub(super) security: ServerSecurityConfig,
    pub(super) browser_cfg: ParsedConfig,
    pub(super) profile: ProfileKind,
    pub(super) storage_mode: StorageMode,
    pub(super) fips_report: FipsSelfTestReport,
    pub(super) tls_policy: FipsTlsPolicy,
    pub(super) ca_pem: Option<String>,
    pub(super) router: RouterFlags,
    pub(super) federation_limits_file: Option<PathBuf>,
    pub(super) console_url: Option<String>,
    pub(super) _release_writer: StoreWriterRelease,
}

/// Reads and checks the boot configuration, opens the storage and the server state. An `Err`
/// ends the process with that code: a refused start, a one-shot command that finished, or the
/// router target that ran to completion without the server store.
pub(super) async fn prepare(args: Args) -> Result<Prepared, ExitCode> {
    let Some((fips_report, tls_policy)) = startup::verify_startup_crypto() else {
        return Err(ExitCode::FAILURE);
    };
    startup::preflight_contracts()?;
    let selection = resolve_selection(&args.target, &args.router)?;
    if let Err(err) = args.router.validate_partial() {
        error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Invalid router configuration");
        return Err(ExitCode::FAILURE);
    }
    let env = |name: &str| std::env::var(name).ok();
    let mut settings = args.boot.load(&env).map_err(|err| {
        error!(code = %err.code, message = %err.message, "Invalid boot configuration");
        ExitCode::FAILURE
    })?;
    let serves_console = selection.runs_listener(ListenerRole::Api);
    let serves_operator = selection.runs_listener(ListenerRole::Operator);
    let needs_browser = serves_console
        || serves_operator
        || selection.runs_task(Task::ConsoleSessionExpiry)
        || selection.runs_task(Task::OperatorSessionExpiry)
        || selection.runs_task(Task::OperatorBootstrap);
    let browser_cfg = if selection.router_only()
        || args.router.router_directory_import.is_some()
        || !needs_browser
    {
        ParsedConfig::default()
    } else {
        bff::config::read(args.browser_auth_file.as_deref())
            .map_err(|_| startup::invalid_browser_sign_in())?
    };
    if serves_console
        && !settings.has_public_url()
        && let Some(origin) = browser_cfg.console_origin()
        && let Err(err) = settings.set("server.public_url", origin.as_str())
    {
        error!(code = %err.code, message = %err.message, "Invalid boot configuration");
        return Err(ExitCode::FAILURE);
    }
    let mut boot = settings.resolve().map_err(|err| {
        error!(code = %err.code, message = %err.message, "Invalid boot configuration");
        ExitCode::FAILURE
    })?;
    if let Err(err) = boot.validate_server_support() {
        error!(code = %err.code, message = %err.message, "Unsupported boot configuration");
        return Err(ExitCode::FAILURE);
    }
    if let Some(declaration) = args.router.router_directory_import.as_deref() {
        return Err(router::import_directory(
            &args.router,
            declaration,
            boot.profile,
        ));
    }
    if selection.router_only() {
        return Err(router::run_standalone(
            &args.router,
            &args.trusted_proxies,
            &boot,
            &fips_report,
            &tls_policy,
        )
        .await);
    }
    let BootReferences {
        database_dsn,
        operator_database_dsn,
        bus_credentials,
        tokens,
        ca_pem,
    } = boot
        .resolve_references_for(
            args.postgres_dsn.map(SecretToken::expose_for_boot),
            args.operator_postgres_dsn.map(SecretToken::expose_for_boot),
            serves_console
                .then_some(args.api_token)
                .flatten()
                .map(SecretToken::expose_for_boot),
            serves_operator
                .then_some(args.operator_token)
                .flatten()
                .map(SecretToken::expose_for_boot),
            serves_console
                .then_some(args.enroll_token)
                .flatten()
                .map(SecretToken::expose_for_boot),
            TokenRealms {
                api: serves_console,
                operator: serves_operator,
                enrolment: serves_console,
            },
            &crate::boot_config::verify_boot_file_trust,
        )
        .map_err(|err| {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration reference");
            ExitCode::FAILURE
        })?;

    if let Err(err) = boot.validate_storage(DatabaseReferences {
        runtime: database_dsn.is_some(),
        operator: operator_database_dsn.is_some(),
    }) {
        error!(code = %err.code, message = %err.message, "Invalid boot storage configuration");
        return Err(ExitCode::FAILURE);
    }
    let keys_config = boot
        .read_keys_config(&crate::boot_config::verify_boot_file_trust)
        .map_err(|err| {
            error!(code = %err.code, message = %err.message, "Invalid boot configuration reference");
            ExitCode::FAILURE
        })?;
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
            return Err(ExitCode::FAILURE);
        }
    };
    let backend = StorageBackend::from_profile_flags(
        profile,
        args.memory,
        boot.data_dir.take(),
        database_dsn,
        operator_database_dsn,
        boot.bus_url.take(),
        lake,
    )
    .map_err(|err| {
        error!(code = %err.code, message = %err.message, "Invalid profile storage configuration");
        ExitCode::FAILURE
    })?;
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
            return Err(ExitCode::FAILURE);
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
        return Err(ExitCode::FAILURE);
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
    let mut state = AppState::init_with_boot_trust(
        profile,
        backend,
        seed_mode,
        BackendTrust {
            ca_pem: ca_pem.as_deref(),
            bus_credentials: bus_credentials.as_deref().map(String::as_str),
            object_store_endpoint: boot.object_store.endpoint.as_deref(),
            keys_config: keys_config.as_deref(),
        },
    )
    .map_err(|err| {
        error!(
            code = %err.code,
            message = %err.message,
            next_step = %err.next_step,
            "Failed initializing server state"
        );
        ExitCode::FAILURE
    })?;
    let release_writer = state.release_store_writer_on_return();
    state.ephemeral_outbox = args.ephemeral_outbox;
    state.outbox_key_file = boot.outbox_key_file.clone();
    let installers = match boot.release_manifest.as_deref() {
        Some(path) => match crate::store::InstallerCatalog::load(
            path,
            &crate::boot_config::verify_boot_file_trust,
        ) {
            Ok(catalog) => catalog,
            Err(err) => {
                error!(
                    code = %err.code,
                    message = %err.message,
                    next_step = %err.next_step,
                    "Invalid release manifest"
                );
                return Err(ExitCode::FAILURE);
            }
        },
        None => crate::store::InstallerCatalog::default(),
    };
    state.device_endpoint = crate::store::DeviceEndpoint {
        origin: boot.public_url_https().map(str::to_owned),
        tls_anchors: ca_pem.as_deref().map(str::to_owned),
        installers,
    };
    state.org_policy_signers = match crate::routes::gitops::offline_bundle::parse_org_policy_signers(
        &args.trusted_org_signers,
    ) {
        Ok(signers) => signers,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid --trusted-org-signer");
            return Err(ExitCode::FAILURE);
        }
    };
    if args.apply_outbox_config {
        return Err(match state.apply_shared_outbox_config().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Could not apply outbox configuration");
                ExitCode::FAILURE
            }
        });
    }
    if serves_console {
        state.announce_fleet_trust();
    }
    if let Some(target) = args.provision_outbox_secret.as_deref() {
        return Err(startup::provision_outbox_secret_from_stdin(&state, target).await);
    }
    let security = startup::build_security_config(
        &state,
        &boot,
        tokens,
        startup::SecurityOptions {
            operator_cors_origins: args.operator_cors_origins,
            trusted_proxies: args.trusted_proxies,
            max_body_bytes: args.max_body_bytes,
        },
    )?;
    let storage_mode = state.storage_mode().await.map_err(|err| {
        error!(
            code = %err.code,
            message = %err.message,
            next_step = %err.next_step,
            "Could not verify the relational schema"
        );
        ExitCode::FAILURE
    })?;
    Ok(Prepared {
        selection,
        boot,
        state,
        security,
        browser_cfg,
        profile,
        storage_mode,
        fips_report,
        tls_policy,
        ca_pem: ca_pem.as_deref().map(str::to_owned),
        router: args.router,
        federation_limits_file: args.federation_limits_file,
        console_url: args.console_url,
        _release_writer: release_writer,
    })
}

fn resolve_selection(
    choice: &TargetChoice,
    router: &RouterFlags,
) -> Result<Arc<Selection>, ExitCode> {
    let configured: &[&str] = if router.is_configured() {
        &["router"]
    } else {
        &[]
    };
    Selection::resolve(choice, configured)
        .map(Arc::new)
        .map_err(|err| {
            error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Invalid server target");
            ExitCode::FAILURE
        })
}
