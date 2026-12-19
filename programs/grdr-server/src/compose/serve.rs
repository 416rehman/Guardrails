// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;
use std::sync::Arc;

use grdr_ports::ProfileKind;
use tracing::{error, info};

use super::boot::Prepared;
use crate::auth::AuthPlane;
use crate::targets::{ListenerRole, TierRuntimes};
use crate::tls_listener::Transport;
use crate::{
    CODE_STARTUP_AUTH, access, console_launch, federation, listeners, router, shutdown, startup,
};

/// Checks the listeners and sign-in, starts the background tasks of the selected targets and
/// serves until a stop signal arrives.
pub(super) async fn serve(prepared: Prepared) -> ExitCode {
    let Prepared {
        selection,
        boot,
        state,
        mut security,
        browser_cfg,
        profile,
        storage_mode,
        fips_report,
        tls_policy,
        router: router_flags,
        federation_limits_file,
        console_url,
        _release_writer,
    } = prepared;
    let tiers = match start_tiers(&selection, &state) {
        Ok(tiers) => tiers,
        Err(code) => return code,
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
    let serves_console = selection.runs_listener(ListenerRole::Api);
    let needs_launch_link = local_launch && !sign_in.console && serves_console;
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
        match federation::load_limits(federation_limits_file.as_deref()).and_then(|limits| {
            federation::FederationState::try_new(state.clone(), public_origin.url, limits)
        }) {
            Ok(federation) => federation,
            Err(err) => return startup::federation_failure(&err),
        };
    let feed_console_url = console_url.as_deref().or_else(|| boot.public_url_https());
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

    let router_listener =
        match router::bind_embedded(&selection, &router_flags, &boot, &fips_report, &tls_policy)
            .await
        {
            Ok(listener) => listener,
            Err(code) => return code,
        };
    let bound = match listeners::bind(
        &planned,
        listeners::Serves {
            console: serves_console,
            operator: selection.runs_listener(ListenerRole::Operator),
        },
    )
    .await
    {
        Ok(bound) => bound,
        Err(failure) => return failure.refuse("Failed binding a listener"),
    };
    let console_address = match bound.console.as_ref().map(|l| l.local_addr()).transpose() {
        Ok(address) => address.unwrap_or_else(|| planned.console.addr()),
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed resolving the bound listener addresses"
            );
            return ExitCode::FAILURE;
        }
    };
    let operator_address = match bound.operator.as_ref().map(|l| l.local_addr()).transpose() {
        Ok(address) => address.unwrap_or_else(|| planned.operator.addr()),
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed resolving the bound listener addresses"
            );
            return ExitCode::FAILURE;
        }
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
    access::custom_roles::warn_unresolved(&state);
    let starter = crate::targets::TaskStarter::new(Arc::clone(&selection), tiers.clone());
    let bootstrap_notice = super::tasks::start(&starter, &state, services, &browser, &federation);
    let cell_guard = match router::cell_guard(&router_flags) {
        Ok(guard) => guard,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Invalid cell router configuration");
            return ExitCode::FAILURE;
        }
    };
    let (console_router, operator_router) = match startup::build_server_routers(
        &state,
        &boot,
        browser,
        security,
        federation,
        &crate::targets::TargetLayers::new(Arc::clone(&selection), tiers),
    ) {
        Ok(routers) => routers,
        Err(code) => return code,
    };
    let console_router = match &cell_guard {
        Some(guard) => guard.wrap(console_router),
        None => console_router,
    };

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
        targets = %selection.describe(),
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
            listeners::serve_listener(
                console_transport,
                bound.console,
                console_router,
                "console",
                shutdown.requested()
            ),
            listeners::serve_listener(
                operator_transport,
                bound.operator,
                operator_router,
                "operator",
                shutdown.requested()
            ),
            listeners::serve_management(bound.management, state.clone(), shutdown.requested()),
            router::serve_embedded(router_listener, shutdown.requested()),
        )
    };
    let drain = std::time::Duration::from_millis(state.limits.server.rest.shutdown_drain_ms);
    let served = shutdown.serve(servers, drain).await;
    if let Err(err) = served {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }
    info!("Server stopped");
    ExitCode::SUCCESS
}

fn start_tiers(
    selection: &crate::targets::Selection,
    state: &crate::store::AppState,
) -> Result<Option<Arc<TierRuntimes>>, ExitCode> {
    if !selection.isolates_tiers() {
        return Ok(None);
    }
    TierRuntimes::start(&state.limits.server.tiers)
        .map(|tiers| Some(Arc::new(tiers)))
        .map_err(|err| {
            error!(code = crate::targets::CODE_TIER_START, error = %err, "Failed starting the tier runtimes");
            ExitCode::FAILURE
        })
}
