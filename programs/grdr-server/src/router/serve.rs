// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use grdr_crypto::{FipsSelfTestReport, FipsTlsPolicy};
use grdr_model::CodedError;
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};
use grdr_server_config::BootConfig;
use tokio::net::TcpListener;
use tracing::{error, info};

use super::client::RouterClient;
use super::declaration::DirectoryDeclaration;
use super::directory::Directory;
use super::fanout::{DirectoryShard, FanOut, FanOutBounds};
use super::flags::RouterFlags;
use super::guard::CellGuard;
use super::route::RouteSigner;
use super::service::{Caching, RouterState, router_app};
use super::{CODE_ROUTER_CONFIG, CODE_ROUTER_DIRECTORY};
use crate::listeners;
use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter};
use crate::shutdown::Shutdown;
use crate::targets::{ListenerRole, Selection};
use crate::tls_listener::Transport;

/// The router target bound to its listener inside a process that also runs other targets.
pub(crate) struct EmbeddedRouter {
    listener: TcpListener,
    transport: Transport,
    app: Router,
}

/// Binds the router listener when the selected targets include the router.
pub(crate) async fn bind_embedded(
    selection: &Selection,
    flags: &RouterFlags,
    boot: &BootConfig,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> Result<Option<EmbeddedRouter>, ExitCode> {
    if !selection.runs_listener(ListenerRole::Router) {
        return Ok(None);
    }
    let limits = load_limits().map_err(|err| refuse(&err))?;
    let app = build_app(flags, &limits).map_err(|err| refuse(&err))?;
    let Some(bind) = flags.router_bind.as_deref() else {
        return Err(refuse(&missing("--router-bind")));
    };
    let address = listeners::resolve_listen("server.router.listen", bind)
        .await
        .map_err(|failure| failure.refuse("Failed resolving the router listen address"))?;
    let transport =
        crate::startup::configure_router_transport(boot, address.addr(), fips_report, tls_policy)?;
    let listener = listeners::bind_listen("server.router.listen", &address)
        .await
        .map_err(|failure| failure.refuse("Failed binding the router listener"))?;
    Ok(Some(EmbeddedRouter {
        listener,
        transport,
        app,
    }))
}

/// Serves the router until `stop`, or waits for it when the process does not run the router.
pub(crate) async fn serve_embedded(
    router: Option<EmbeddedRouter>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    match router {
        Some(EmbeddedRouter {
            listener,
            transport,
            app,
        }) => transport.serve(listener, app, "router", stop).await,
        None => {
            stop.await;
            Ok(())
        }
    }
}

/// Runs a process that is only the router: it needs no server store, only its directory shards
/// and signing key.
pub(crate) async fn run_standalone(
    flags: &RouterFlags,
    boot: &BootConfig,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> ExitCode {
    let selection =
        match Selection::resolve(&crate::targets::TargetChoice::Named("router".into()), &[]) {
            Ok(selection) => selection,
            Err(err) => return refuse(&err),
        };
    let router = match bind_embedded(&selection, flags, boot, fips_report, tls_policy).await {
        Ok(router) => router,
        Err(code) => return code,
    };
    let drain = match load_limits() {
        Ok(limits) => Duration::from_millis(limits.server.rest.shutdown_drain_ms),
        Err(err) => return refuse(&err),
    };
    let shutdown = Shutdown::new();
    let served = shutdown
        .serve(serve_embedded(router, shutdown.requested()), drain)
        .await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "Router terminated unexpectedly");
            ExitCode::FAILURE
        }
    }
}

/// Replaces the first directory shard with the declaration file, then ends the process.
pub(crate) fn import_directory(
    flags: &RouterFlags,
    declaration_file: &std::path::Path,
) -> ExitCode {
    let result = load_limits().and_then(|limits| {
        let shard = flags
            .router_directory
            .first()
            .ok_or_else(|| missing("--router-directory"))?;
        let declaration = DirectoryDeclaration::read(
            declaration_file,
            limits.server.router.directory_file_max_bytes,
        )?;
        if declaration.organisation.len() > limits.server.router.directory_organisations_max {
            return Err(CodedError::new(
                CODE_ROUTER_DIRECTORY,
                "The directory declaration holds more organisations than the router allows.",
                "Split the directory into shards, one per region.",
            ));
        }
        Directory::open(shard)?.replace(&declaration)
    });
    match result {
        Ok(revision) => {
            info!(revision, "Imported the router directory");
            ExitCode::SUCCESS
        }
        Err(err) => refuse(&err),
    }
}

/// The check a cell runs on every request that names an organisation, when the operator set
/// this cell up behind a router.
pub(crate) fn cell_guard(flags: &RouterFlags) -> Result<Option<CellGuard>, CodedError> {
    let (Some(cell_id), Some(origin), Some(key)) = (
        flags.cell_id.as_deref(),
        flags.cell_router_url.as_deref(),
        flags.cell_router_key.as_deref(),
    ) else {
        return Ok(None);
    };
    let limits = load_limits()?;
    let router = &limits.server.router;
    let client = RouterClient::new(
        origin,
        key,
        Duration::from_millis(router.fanout_timeout_ms),
        router.route_cache_entries,
        router.route_stale_if_error_secs,
    )?;
    Ok(Some(CellGuard::new(cell_id, Arc::new(client))))
}

pub(super) fn build_app(flags: &RouterFlags, limits: &LimitsConfig) -> Result<Router, CodedError> {
    let router = &limits.server.router;
    let rest = &limits.server.rest;
    let key_file = flags
        .router_key_file
        .as_deref()
        .ok_or_else(|| missing("--router-key-file"))?;
    if flags.router_directory.is_empty() {
        return Err(missing("--router-directory"));
    }
    let shards = flags
        .router_directory
        .iter()
        .map(|path| Directory::open(path).map(|d| Arc::new(d) as Arc<dyn DirectoryShard>))
        .collect::<Result<Vec<_>, _>>()?;
    let signer = RouteSigner::open(key_file, router.route_ttl_secs)?;
    info!(
        router_key = %signer.public_key_b64(),
        shards = shards.len(),
        "Pin this router key in every cell with --cell-router-key"
    );
    let window_secs = i64::try_from(router.lookup_rate_window_secs).unwrap_or(i64::MAX);
    Ok(router_app(RouterState {
        fanout: Arc::new(FanOut::new(
            shards,
            FanOutBounds {
                timeout: Duration::from_millis(router.fanout_timeout_ms),
                parallel_max: router.fanout_parallel_max,
            },
        )),
        signer: Arc::new(signer),
        limiter: TenantRateLimiter::new(RateLimitConfig {
            window_seconds: window_secs,
            default_limit: router.lookup_rate_per_window,
            max_buckets: rest.rate_limit_buckets,
            bulk_shed_percent: rest.shed_bulk_percent,
            standard_shed_percent: rest.shed_standard_percent,
        }),
        caching: Caching {
            max_age_s: router.route_ttl_secs,
            stale_if_error_s: router.route_stale_if_error_secs,
        },
        lookup_rate_per_window: router.lookup_rate_per_window,
        window_secs,
        max_body_bytes: rest.min_body_bytes,
    }))
}

fn load_limits() -> Result<LimitsConfig, CodedError> {
    load_embedded_limits().map_err(|err| {
        CodedError::new(
            CODE_ROUTER_CONFIG,
            format!("The limits could not be loaded: {err}."),
            "Reinstall the server; the limits ship inside it.",
        )
    })
}

fn missing(flag: &str) -> CodedError {
    CodedError::new(
        CODE_ROUTER_CONFIG,
        format!("The router target needs {flag}."),
        "Set the flag or its environment variable.",
    )
}

fn refuse(err: &CodedError) -> ExitCode {
    error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Invalid router configuration");
    ExitCode::FAILURE
}
