// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::File;
use std::future::Future;
use std::io::{self, Read as _};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use grdr_crypto::{FipsSelfTestReport, FipsStartupMode, FipsTlsPolicy};
use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};
use grdr_server_config::{BootConfig, BootFileKind};
use tokio::net::TcpListener;
use tracing::{error, info};
use zeroize::Zeroizing;

use super::CODE_ROUTER_CONFIG;
use super::client::{RouterClient, RouterClientConfig};
use super::declaration::DirectoryDeclaration;
use super::directory::Directory;
use super::fanout::{DirectoryShard, FanOut, FanOutBounds};
use super::flags::RouterFlags;
use super::guard::{CellGuard, CellGuardControls};
use super::route::RouteSigner;
use super::service::{Caching, RouterState, ShardedLimiter, router_app};
use crate::auth::SecretToken;
use crate::device_auth::{TrustedProxyCidr, parse_trusted_proxies};
use crate::listeners;
use crate::shutdown::Shutdown;
use crate::targets::{ListenerRole, Selection, TargetTable};
use crate::tls_listener::Transport;

const PROVIDER_TOKEN_MAX_BYTES: u64 = 4096;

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
    trusted_proxies: &[String],
    boot: &BootConfig,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> Result<Option<EmbeddedRouter>, ExitCode> {
    if !selection.runs_listener(ListenerRole::Router) {
        return Ok(None);
    }
    if let Err(err) = flags.validate_partial() {
        return Err(refuse(&err));
    }
    let limits = load_limits().map_err(|err| refuse(&err))?;
    let proxies = parse_proxies(trusted_proxies).map_err(|err| refuse(&err))?;
    let app = build_app(flags, &limits, proxies).map_err(|err| refuse(&err))?;
    let Some(bind) = flags.router_bind.as_deref() else {
        return Err(refuse(&missing("--router-bind")));
    };
    let address = listeners::resolve_listen("server.router.listen", bind)
        .await
        .map_err(|failure| failure.refuse("Failed resolving the router listen address"))?;
    let transport = crate::startup::configure_router_transport(
        boot,
        flags,
        address.addr(),
        fips_report,
        tls_policy,
    )?;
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
    trusted_proxies: &[String],
    boot: &BootConfig,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> ExitCode {
    let selection =
        match Selection::resolve(&crate::targets::TargetChoice::Named("router".into()), &[]) {
            Ok(selection) => selection,
            Err(err) => return refuse(&err),
        };
    let router = match bind_embedded(
        &selection,
        flags,
        trusted_proxies,
        boot,
        fips_report,
        tls_policy,
    )
    .await
    {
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
    declaration_file: &Path,
    profile: ProfileKind,
) -> ExitCode {
    let result = load_limits().and_then(|limits| {
        let shard = flags
            .router_directory
            .first()
            .ok_or_else(|| missing("--router-directory"))?;
        let allow_plaintext_loopback = profile == ProfileKind::Embedded;
        let declaration = DirectoryDeclaration::read(
            declaration_file,
            limits.server.router.directory_file_max_bytes,
            limits.server.router.directory_organisations_max,
            allow_plaintext_loopback,
        )?;
        Directory::open_with_timeout(
            shard,
            Duration::from_millis(limits.server.router.fanout_timeout_ms),
        )?
        .replace(&declaration)
    });
    match result {
        Ok(revision) => {
            info!(revision, "Imported the router directory");
            ExitCode::SUCCESS
        }
        Err(err) => refuse(&err),
    }
}

/// What a cell needs to configure its [`CellGuard`] against a router.
pub(crate) struct CellGuardSettings<'a> {
    pub(crate) flags: &'a RouterFlags,
    pub(crate) profile: ProfileKind,
    pub(crate) ca_pem: Option<&'a [u8]>,
    pub(crate) fips_mode: FipsStartupMode,
    pub(crate) trusted_proxies: &'a [String],
    pub(crate) table: Arc<TargetTable>,
}

/// The check a cell runs on authenticated non-Tier-0 requests that name an organisation, when
/// the operator set this cell up behind a router.
pub(crate) fn cell_guard(settings: CellGuardSettings<'_>) -> Result<Option<CellGuard>, CodedError> {
    settings.flags.validate_partial()?;
    let (Some(cell_id), Some(origin), Some(key)) = (
        settings.flags.cell_id.as_deref(),
        settings.flags.cell_router_url.as_deref(),
        settings.flags.cell_router_key.as_deref(),
    ) else {
        return Ok(None);
    };
    let limits = load_limits()?;
    let router = &limits.server.router;
    let rest = &limits.server.rest;
    let max_pem_bytes = limits.server.tls.max_pem_bytes;
    let client_identity_bytes = match (
        settings.flags.cell_router_client_cert_file.as_deref(),
        settings.flags.cell_router_client_key_file.as_deref(),
    ) {
        (Some(cert_path), Some(key_path)) => Some((
            read_trusted_bytes(
                cert_path,
                BootFileKind::BootConfig,
                max_pem_bytes,
                "--cell-router-client-cert-file",
            )?,
            read_trusted_bytes(
                key_path,
                BootFileKind::Secret,
                max_pem_bytes,
                "--cell-router-client-key-file",
            )?,
        )),
        _ => None,
    };
    let client_identity =
        client_identity_bytes
            .as_ref()
            .map(|(cert, key)| grdr_egress::ClientIdentityPem {
                cert_pem: cert.as_slice(),
                key_pem: key.as_slice(),
            });
    let client = RouterClient::new(RouterClientConfig {
        origin,
        public_key_b64: key,
        timeout: Duration::from_millis(router.fanout_timeout_ms),
        max_response_bytes: router.response_max_bytes,
        max_clock_skew_secs: router.max_clock_skew_secs,
        max_ttl_secs: router.route_ttl_secs,
        negative_ttl_secs: router.negative_cache_ttl_secs,
        capacity: router.route_cache_entries,
        stale_if_error_s: router.route_stale_if_error_secs,
        ca_pem: settings.ca_pem,
        client_identity,
        fips_mode: settings.fips_mode,
        allow_plaintext_loopback: settings.profile == ProfileKind::Embedded,
    })?;
    let window_secs = i64::try_from(router.lookup_rate_window_secs).unwrap_or(i64::MAX);
    let limiter = ShardedLimiter::new(
        "_cell_guard",
        router.lookup_rate_per_window,
        window_secs,
        rest.rate_limit_buckets,
        rest.shed_bulk_percent,
        rest.shed_standard_percent,
    );
    let trusted_proxies = Arc::new(parse_proxies(settings.trusted_proxies)?);
    Ok(Some(CellGuard::with_controls(
        cell_id,
        Arc::new(client),
        CellGuardControls {
            table: settings.table,
            limiter,
            trusted_proxies,
        },
    )))
}

pub(super) fn build_app(
    flags: &RouterFlags,
    limits: &LimitsConfig,
    trusted_proxies: Vec<TrustedProxyCidr>,
) -> Result<Router, CodedError> {
    let router = &limits.server.router;
    let rest = &limits.server.rest;
    let key_file = flags
        .router_key_file
        .as_deref()
        .ok_or_else(|| missing("--router-key-file"))?;
    if flags.router_directory.is_empty() {
        return Err(missing("--router-directory"));
    }
    let busy_timeout = Duration::from_millis(router.fanout_timeout_ms);
    let shards = flags
        .router_directory
        .iter()
        .map(|path| {
            Directory::open_with_timeout(path, busy_timeout)
                .map(|d| Arc::new(d) as Arc<dyn DirectoryShard>)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let signer = RouteSigner::open(key_file, router.route_ttl_secs)?;
    let provider_token = flags
        .router_provider_token_file
        .as_deref()
        .map(read_provider_token)
        .transpose()?;
    info!(
        router_key = %signer.public_key_b64(),
        shards = shards.len(),
        provider_lookup_enabled = provider_token.is_some(),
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
        limiter: ShardedLimiter::new(
            "_router_lookup",
            router.lookup_rate_per_window,
            window_secs,
            rest.rate_limit_buckets,
            rest.shed_bulk_percent,
            rest.shed_standard_percent,
        ),
        trusted_proxies: Arc::new(trusted_proxies),
        provider_token,
        provider_routes_max: router.provider_routes_max,
        caching: Caching {
            max_age_s: router.route_ttl_secs,
            stale_if_error_s: router.route_stale_if_error_secs,
        },
        max_body_bytes: router.request_max_bytes,
        max_json_depth: rest.json_max_depth,
    }))
}

fn read_trusted_bytes(
    path: &Path,
    kind: BootFileKind,
    max_bytes: u64,
    flag: &str,
) -> Result<Zeroizing<Vec<u8>>, CodedError> {
    let file = File::open(path).map_err(|err| {
        CodedError::new(
            CODE_ROUTER_CONFIG,
            format!("{flag} could not be opened: {err}."),
            format!("Check that {flag} is readable by this process."),
        )
    })?;
    crate::boot_config::verify_boot_file_trust(&file, path, kind)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| {
            CodedError::new(
                CODE_ROUTER_CONFIG,
                format!("{flag} could not be read: {err}."),
                format!("Check that {flag} is readable and not corrupt."),
            )
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(CodedError::new(
            CODE_ROUTER_CONFIG,
            format!("{flag} exceeds {max_bytes} bytes."),
            format!("Reduce {flag} to at most {max_bytes} bytes."),
        ));
    }
    Ok(bytes)
}

fn read_provider_token(path: &Path) -> Result<SecretToken, CodedError> {
    let bytes = read_trusted_bytes(
        path,
        BootFileKind::Secret,
        PROVIDER_TOKEN_MAX_BYTES,
        "--router-provider-token-file",
    )?;
    let text = std::str::from_utf8(bytes.as_slice()).map_err(|err| {
        CodedError::new(
            CODE_ROUTER_CONFIG,
            format!("The router provider token file could not be read: {err}."),
            "Check that --router-provider-token-file contains a valid UTF-8 bearer token.",
        )
    })?;
    let trimmed = Zeroizing::new(text.trim().to_owned());
    if !grdr_server_config::valid_bearer_token(&trimmed) {
        return Err(CodedError::new(
            CODE_ROUTER_CONFIG,
            "The router provider token file does not contain a valid bearer token.",
            "Write a valid bearer token with no whitespace to --router-provider-token-file.",
        ));
    }
    Ok(SecretToken::from_zeroizing(trimmed))
}

fn parse_proxies(raw: &[String]) -> Result<Vec<TrustedProxyCidr>, CodedError> {
    parse_trusted_proxies(raw).map_err(|reason| {
        CodedError::new(
            CODE_ROUTER_CONFIG,
            format!("Invalid --trusted-proxies entry: {reason}."),
            "Provide CIDR entries or IP addresses for trusted proxies.",
        )
    })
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
