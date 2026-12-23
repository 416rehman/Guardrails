// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "startup_services.rs"]
mod services;

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axum::Router;
use grdr_crypto::{FipsSelfTestReport, FipsStartupMode, FipsTlsPolicy};
use grdr_model::CodedError;
#[cfg(test)]
use grdr_rel_postgres::{CODE_PG_CONFIG, PostgresConfig};
use grdr_server_config::{BootConfig, ServerTlsConfig};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{error, info};
use zeroize::Zeroizing;

use crate::auth::{AuthPlane, ServerSecurityConfig};
use crate::bff::Bff;
use crate::bff::config::{Listeners, console_public_url};
use crate::listeners::ListenAddress;
use crate::router::RouterFlags;
use crate::store::AppState;
use crate::targets::ListenerRole;
use crate::tls_identity::KeyPairFiles;
use crate::tls_listener::Transport;
use crate::{CODE_BOOT_TRANSPORT, CODE_STARTUP_AUTH};
pub(crate) use services::{
    IntegrationScope, RuntimeServiceScope, RuntimeServices, SecurityOptions, build_security_config,
    prepare_integrations_for, prepare_runtime_services_for,
};
#[cfg(test)]
pub(crate) use services::{prepare_integrations, prepare_runtime_services};

/// Which realms offer a browser sign-in.
#[derive(Clone, Copy)]
pub(crate) struct SignIn {
    pub console: bool,
    pub operator: bool,
}

/// The Console public origin, and whether it came from the listen address and so follows the
/// address the listen binds. A configured origin never moves.
pub(crate) struct ConsoleOrigin {
    pub url: String,
    pub follows_listen: bool,
}

impl SignIn {
    pub(crate) fn of(browser: &Listeners) -> Self {
        Self {
            console: browser.console.as_deref().is_some_and(Bff::has_sign_in),
            operator: browser.operator.as_deref().is_some_and(Bff::has_sign_in),
        }
    }
}

pub(crate) fn attach_static_dir(router: Router, web_dir: Option<PathBuf>) -> Router {
    if let Some(dir) = web_dir.filter(|dir| has_web_index(dir)) {
        let serve = ServeDir::new(&dir).fallback(ServeFile::new(dir.join("index.html")));
        return crate::http_routes::refuse_operational_paths(router.fallback_service(serve));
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

#[cfg(test)]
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
            "Set GRDR_POSTGRES_DSN, --postgres-dsn, or storage.database.dsn_file.",
        )
    })?;
    let policy = grdr_ports::transport::BackendTransportPolicy::for_profile(boot.profile)?;
    PostgresConfig::parse_dsn_for_policy(dsn.as_str(), policy, ca_pem.as_deref())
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

/// Whether `plane` has a bearer token or a principal configured.
pub(crate) fn has_credential(security: &ServerSecurityConfig, plane: AuthPlane) -> bool {
    let token = match plane {
        AuthPlane::Console => &security.api_token,
        AuthPlane::Operator => &security.operator_token,
        AuthPlane::Device => &security.enroll_token,
    };
    token.is_some()
        || security
            .principal_token_hashes
            .values()
            .any(|id| id.plane == plane)
}

/// Refuses a start whose served listeners would accept callers with no way to authenticate. Runs
/// before any port opens, so a refused start never listens.
#[cfg(test)]
pub(crate) fn check_credentials(
    security: &ServerSecurityConfig,
    sign_in: SignIn,
    allows_launch: bool,
    operator_address: SocketAddr,
) -> Result<(), ExitCode> {
    check_credentials_for(
        security,
        sign_in,
        allows_launch,
        operator_address,
        true,
        true,
    )
}

pub(crate) fn check_credentials_for(
    security: &ServerSecurityConfig,
    sign_in: SignIn,
    allows_launch: bool,
    operator_address: SocketAddr,
    serves_console: bool,
    serves_operator: bool,
) -> Result<(), ExitCode> {
    if serves_console {
        let console_credential = has_credential(security, AuthPlane::Console);
        if !console_credential && !sign_in.console && !allows_launch {
            error!(
                code = CODE_STARTUP_AUTH,
                "Configure --api-token or a Console principal in --principals-file to start outside embedded loopback HTTP"
            );
            return Err(ExitCode::FAILURE);
        }
        if security.step_up_public_keys.is_empty() {
            tracing::warn!(
                code = crate::step_up::CODE_STEP_UP_KEY,
                "Step-up approvals require step_up_public_key for each approver in --principals-file."
            );
        }
    }
    if serves_operator {
        let operator_credential = has_credential(security, AuthPlane::Operator);
        if !operator_credential && !sign_in.operator && !operator_address.ip().is_loopback() {
            error!(
                code = CODE_STARTUP_AUTH,
                "Configure --operator-token or an Operator principal in --principals-file to start the Operator listener off loopback"
            );
            return Err(ExitCode::FAILURE);
        }
        if !operator_credential && !sign_in.operator {
            info!(
                "Operator sign-in is disabled. Configure --operator-token or an Operator principal in --principals-file to enable it."
            );
        }
    }
    Ok(())
}

/// The Console public origin for the address `listen` is checked on, logging why it is
/// refused. Every other address the listen may bind must give a valid origin too.
pub(crate) fn console_origin(
    browser: &Listeners,
    boot: &BootConfig,
    listen: &ListenAddress,
) -> Result<ConsoleOrigin, ExitCode> {
    let refuse = |err: CodedError| {
        error!(code = %err.code, message = %err.message, "Invalid Console origin");
        ExitCode::FAILURE
    };
    let url = console_public_url(browser, boot, listen.addr()).map_err(refuse)?;
    for addr in listen.all().skip(1) {
        console_public_url(browser, boot, addr).map_err(refuse)?;
    }
    Ok(ConsoleOrigin {
        url,
        follows_listen: boot.configured_public_url().is_none()
            && !browser.has_configured_console_origin(),
    })
}

/// Moves the Console launch realm to the address the listen bound, when that differs from the
/// planned one, and returns the issuer to set when the origin follows the listen. Refuses
/// rather than serve a launch link or issuer for an address the Console is not on.
pub(crate) fn follow_bound_console(
    browser: &mut Listeners,
    boot: &BootConfig,
    follows_listen: bool,
    planned: SocketAddr,
    bound: SocketAddr,
) -> Result<Option<String>, ExitCode> {
    if bound == planned {
        return Ok(None);
    }
    if browser.move_local_console(bound).is_err() {
        error!(
            code = CODE_STARTUP_AUTH,
            "Failed moving the Console launch realm to the bound address"
        );
        return Err(ExitCode::FAILURE);
    }
    if !follows_listen {
        return Ok(None);
    }
    console_public_url(browser, boot, bound)
        .map(Some)
        .map_err(|err| {
            error!(code = %err.code, message = %err.message, "Invalid Console origin");
            ExitCode::FAILURE
        })
}

/// Gates the Console listener's key on the devices that pin it, after reading the switch the
/// shared store decided, so a restarted replica serves the same key as the others.
pub(crate) fn gate_console_transport(
    state: &AppState,
    boot: &BootConfig,
    console: Transport,
) -> Result<Transport, ExitCode> {
    if let Err(err) = state.load_server_certificate_switch() {
        error!(code = %err.code, message = %err.message, "Could not read the server certificate rotation");
        return Err(ExitCode::FAILURE);
    }
    let next = match &boot.tls.next_server {
        ServerTlsConfig::Disabled => None,
        ServerTlsConfig::KeyPair {
            cert_file,
            key_file,
        } => Some(KeyPairFiles {
            cert: cert_file.clone(),
            key: key_file.clone(),
        }),
    };
    console
        .with_rotation(std::sync::Arc::clone(&state.tls_rotation), next)
        .map_err(|err| {
            error!(code = CODE_BOOT_TRANSPORT, error = %err, "Invalid staged Console certificate");
            ExitCode::FAILURE
        })
}

pub(crate) fn configure_console_transport(
    boot: &BootConfig,
    console_address: SocketAddr,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> Result<Transport, ExitCode> {
    let console_name = match boot.console_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Console TLS hostname");
            return Err(ExitCode::FAILURE);
        }
    };
    let operator_name = match boot.operator_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Operator TLS hostname");
            return Err(ExitCode::FAILURE);
        }
    };
    let (console_cert, console_key) = split_tls_files(&boot.tls.server);
    let console_transport = match Transport::configure(
        console_address,
        console_cert,
        console_key,
        None,
        console_name,
        operator_name,
        fips_report.startup_mode,
    ) {
        Ok(transport) => transport,
        Err(err) => {
            error!(code = CODE_BOOT_TRANSPORT, error = %err, "Invalid Console listener transport configuration");
            return Err(ExitCode::FAILURE);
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
        "Console listener transport initialized"
    );
    Ok(console_transport)
}

pub(crate) fn configure_operator_transport(
    boot: &BootConfig,
    operator_address: SocketAddr,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> Result<Transport, ExitCode> {
    let console_name = match boot.console_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Console TLS hostname");
            return Err(ExitCode::FAILURE);
        }
    };
    let operator_name = match boot.operator_tls_name() {
        Ok(name) => name,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid Operator TLS hostname");
            return Err(ExitCode::FAILURE);
        }
    };
    let (operator_cert, operator_key) = split_tls_files(&boot.tls.operator);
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
            return Err(ExitCode::FAILURE);
        }
    };
    info!(
        fips_profile = fips_report.profile.as_str(),
        fips_state = fips_report.state.as_str(),
        tls_suites = tls_policy.allowed_cipher_suites.len(),
        tls_kx_groups = tls_policy.allowed_kx_groups.len(),
        operator_tls = if operator_transport.is_tls() {
            "https"
        } else {
            "loopback-http"
        },
        "Operator listener transport initialized"
    );
    Ok(operator_transport)
}

/// The transport of the router listener, using its own optional TLS settings without coupling to
/// the Operator Plane hostname. Falls back to the Console certificate only when dedicated router
/// cert/key flags are unset.
pub(crate) fn configure_router_transport(
    boot: &BootConfig,
    flags: &RouterFlags,
    address: SocketAddr,
    fips_report: &FipsSelfTestReport,
    tls_policy: &FipsTlsPolicy,
) -> Result<Transport, ExitCode> {
    let (cert, key, host, client_ca) =
        if flags.router_tls_cert_file.is_some() || flags.router_tls_key_file.is_some() {
            let name = flags
                .router_tls_host
                .as_deref()
                .map(grdr_server_config::tls_server_name)
                .transpose()
                .map_err(|err| {
                    error!(code = %err.code, message = %err.message, "Invalid router TLS hostname");
                    ExitCode::FAILURE
                })?;
            (
                flags.router_tls_cert_file.clone(),
                flags.router_tls_key_file.clone(),
                name,
                flags.router_client_ca_file.as_deref(),
            )
        } else {
            let console_name = boot.console_tls_name().map_err(|err| {
                error!(code = %err.code, message = %err.message, "Invalid Console TLS hostname");
                ExitCode::FAILURE
            })?;
            let (cert, key) = split_tls_files(&boot.tls.server);
            (cert, key, console_name, None)
        };
    let transport = Transport::configure(
        address,
        cert,
        key,
        client_ca,
        host,
        None,
        fips_report.startup_mode,
    )
    .map_err(|err| {
        error!(code = CODE_BOOT_TRANSPORT, error = %err, "Invalid router listener transport configuration");
        ExitCode::FAILURE
    })?;
    info!(
        tls_suites = tls_policy.allowed_cipher_suites.len(),
        router_tls = if transport.is_tls() {
            "https"
        } else {
            "loopback-http"
        },
        "Router listener transport initialized"
    );
    Ok(transport)
}

pub(crate) fn read_bounded_stdin(reader: impl std::io::Read) -> Result<Zeroizing<String>, String> {
    let max_bytes = grdr_schema::limits::load_embedded_limits()
        .map_err(|err| format!("failed loading limits: {err}"))?
        .server
        .operator
        .boot_file_max_bytes;
    let cap = usize::try_from(max_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed reading stdin: {err}"))?;
    if u64::try_from(raw.len()).is_ok_and(|len| len > max_bytes) {
        return Err(format!("stdin input exceeds {max_bytes} bytes"));
    }
    if std::str::from_utf8(&raw).is_err() {
        return Err("stdin input is not valid UTF-8".to_owned());
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| "stdin input is not valid UTF-8".to_owned())?;
    Ok(Zeroizing::new(text))
}

pub(crate) async fn provision_outbox_secret_from_stdin(state: &AppState, target: &str) -> ExitCode {
    let mut value = match read_bounded_stdin(std::io::stdin()) {
        Ok(text) => text,
        Err(err) => {
            error!(error = %err, "Failed reading the secret from stdin");
            return ExitCode::FAILURE;
        }
    };
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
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

/// Refuses a start whose one-time Console launch link could not be redeemed: the Console
/// realm must be plain HTTP on every address the Console listen may bind. Runs before any
/// port opens.
pub(crate) fn check_console_launch(
    browser: &Listeners,
    console: &ListenAddress,
) -> Result<(), ExitCode> {
    if console.all().all(|addr| browser.console_takes_launch(addr)) {
        return Ok(());
    }
    error!(
        code = CODE_STARTUP_AUTH,
        "Configure Console OIDC or SAML sign-in or --api-token, or set the Console browser origin to plain HTTP on the Console listen address"
    );
    Err(ExitCode::FAILURE)
}

/// Checks and sets the console URL before any port opens.
pub(crate) fn set_console_url(
    state: &AppState,
    console_base_url: Option<&str>,
) -> Result<(), ExitCode> {
    if let Some(url) = console_base_url
        && let Err(err) = state.feed.set_console_base_url(url)
    {
        error!(code = %err.code, message = %err.message, "Invalid console URL");
        return Err(ExitCode::FAILURE);
    }
    Ok(())
}

pub(crate) fn token_overlaps_principal(security: &ServerSecurityConfig) -> bool {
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

pub(crate) fn invalid_browser_sign_in() -> ExitCode {
    error!(
        code = CODE_STARTUP_AUTH,
        "Invalid or unavailable browser sign-in configuration"
    );
    ExitCode::FAILURE
}

pub(crate) fn federation_failure(err: &CodedError) -> ExitCode {
    error!(code = %err.code, message = %err.message, "Failed initializing federation state");
    ExitCode::FAILURE
}

/// Validates the permission catalogue and HTTP route manifest before any store write or bind.
pub(crate) fn preflight_contracts() -> Result<(), ExitCode> {
    if let Err(message) = crate::access::preflight() {
        error!(message = %message, "The permission catalogue did not load");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) = crate::http_routes::validate_boot_routes() {
        error!(
            code = crate::http_routes::CODE_API_ROUTE_TABLE,
            error = %err,
            "Invalid HTTP route manifest"
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(())
}

pub(crate) struct RouterBuildOptions<'a> {
    pub(crate) serves_console: bool,
    pub(crate) serves_operator: bool,
    pub(crate) federation: Option<crate::federation::FederationState>,
    pub(crate) cell_guard: Option<crate::router::CellGuard>,
    pub(crate) layers: &'a crate::targets::TargetLayers,
}

pub(crate) fn build_server_routers_for(
    state: &AppState,
    boot: &BootConfig,
    browser: Listeners,
    security: ServerSecurityConfig,
    opts: RouterBuildOptions<'_>,
) -> Result<(Router, Router), ExitCode> {
    let console_router = if opts.serves_console {
        let Some(federation) = opts.federation else {
            error!(
                code = CODE_STARTUP_AUTH,
                "Federation state missing for Console listener"
            );
            return Err(ExitCode::FAILURE);
        };
        let console_security = ServerSecurityConfig {
            operator_token: None,
            bff: browser.console,
            operator_cors_origins: Vec::new(),
            ..security.clone()
        };
        let built = crate::routes::try_build_console_router_with_cell_guard(
            state.clone(),
            boot.api.web_dir.clone(),
            console_security,
            federation,
            opts.cell_guard,
        )
        .map_err(|err| {
            error!(
                code = crate::http_routes::CODE_API_ROUTE_TABLE,
                error = %err,
                "Failed building Console router"
            );
            ExitCode::FAILURE
        })?;
        opts.layers.wrap(built, ListenerRole::Api)
    } else {
        Router::new()
    };
    let operator_router = if opts.serves_operator {
        let operator_security = ServerSecurityConfig {
            api_token: None,
            enroll_token: None,
            console_launch: None,
            bff: browser.operator,
            allowed_origins: Vec::new(),
            ..security
        };
        let built = crate::routes::try_build_operator_router_with_security(
            state.clone(),
            boot.operator.web_dir.clone(),
            operator_security,
        )
        .map_err(|err| {
            error!(
                code = crate::http_routes::CODE_API_ROUTE_TABLE,
                error = %err,
                "Failed building Operator router"
            );
            ExitCode::FAILURE
        })?;
        opts.layers.wrap(built, ListenerRole::Operator)
    } else {
        Router::new()
    };
    Ok((console_router, operator_router))
}

#[cfg(test)]
#[path = "startup_tests.rs"]
mod tests;
