// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;
use std::sync::Arc;

use grdr_ports::ProfileKind;
use tracing::{error, info};

use super::boot::Prepared;
use super::observe::Observability;
use crate::auth::AuthPlane;
use crate::metrics::{self, Plane};
use crate::targets::{ListenerRole, Task, TierRuntimes};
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
        ca_pem,
        router: router_flags,
        federation_limits_file,
        console_url,
        _release_writer,
    } = prepared;
    let serves_console = selection.runs_listener(ListenerRole::Api);
    let serves_operator = selection.runs_listener(ListenerRole::Operator);
    let runs_outbox = selection.runs_task(Task::OutboxDelivery);
    let runs_pollers = selection.runs_task(Task::Pollers);
    let runs_operator_bootstrap = selection.runs_task(Task::OperatorBootstrap);
    let needs_console_browser = serves_console || selection.runs_task(Task::ConsoleSessionExpiry);
    let needs_operator_browser = serves_operator
        || runs_operator_bootstrap
        || selection.runs_task(Task::OperatorSessionExpiry);
    let needs_federation = serves_console || selection.runs_task(Task::FederationPrune);

    let tiers = match start_tiers(&selection, &state) {
        Ok(tiers) => tiers,
        Err(code) => return code,
    };
    let planned = match listeners::resolve(&boot).await {
        Ok(planned) => planned,
        Err(failure) => return failure.refuse("Failed resolving a listen address"),
    };

    let console_transport = if serves_console {
        match startup::configure_console_transport(
            &boot,
            planned.console.addr(),
            &fips_report,
            &tls_policy,
        ) {
            Ok(console) => match startup::gate_console_transport(&state, &boot, console) {
                Ok(console) => console,
                Err(code) => return code,
            },
            Err(code) => return code,
        }
    } else {
        Transport::LoopbackHttp
    };
    let operator_transport = if serves_operator {
        match startup::configure_operator_transport(
            &boot,
            planned.operator.addr(),
            &fips_report,
            &tls_policy,
        ) {
            Ok(operator) => operator,
            Err(code) => return code,
        }
    } else {
        Transport::LoopbackHttp
    };

    let allows_launch = serves_console
        && profile == ProfileKind::Embedded
        && matches!(console_transport, Transport::LoopbackHttp);
    let has_console_credential = startup::has_credential(&security, AuthPlane::Console);
    let local_launch = allows_launch && !has_console_credential;
    let mut browser = if needs_console_browser || needs_operator_browser {
        match browser_cfg.build(
            &state,
            profile,
            planned.console.addr(),
            planned.operator.addr(),
        ) {
            Ok(mut browser) => {
                if !needs_console_browser {
                    browser.console = None;
                }
                if !needs_operator_browser {
                    browser.operator = None;
                }
                browser
            }
            Err(_) => return startup::invalid_browser_sign_in(),
        }
    } else {
        crate::bff::config::Listeners::default()
    };
    if local_launch
        && browser
            .attach_local_console(&state, profile, planned.console.addr())
            .is_err()
    {
        return startup::invalid_browser_sign_in();
    }
    let sign_in = startup::SignIn::of(&browser);
    if let Err(code) = startup::check_credentials_for(
        &security,
        sign_in,
        allows_launch,
        planned.operator.addr(),
        serves_console,
        serves_operator,
    ) {
        return code;
    }
    let needs_launch_link = local_launch && !sign_in.console && serves_console;
    if needs_launch_link
        && let Err(code) = startup::check_console_launch(&browser, &planned.console)
    {
        return code;
    }
    let (public_origin, federation) = if needs_federation {
        let public_origin = match startup::console_origin(&browser, &boot, &planned.console) {
            Ok(origin) => origin,
            Err(code) => return code,
        };
        let federation =
            match federation::load_limits(federation_limits_file.as_deref()).and_then(|limits| {
                federation::FederationState::try_new(
                    state.clone(),
                    public_origin.url.clone(),
                    limits,
                )
            }) {
                Ok(federation) => federation,
                Err(err) => return startup::federation_failure(&err),
            };
        (Some(public_origin), Some(federation))
    } else {
        (None, None)
    };
    if serves_console {
        let feed_console_url = console_url.as_deref().or_else(|| boot.public_url_https());
        if let Err(code) = startup::set_console_url(&state, feed_console_url) {
            return code;
        }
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
    let integration_scope = startup::IntegrationScope {
        check_operator_bootstrap: runs_operator_bootstrap,
        check_device_credentials: serves_console,
        load_pollers: runs_pollers,
        load_hooks_and_callbacks: serves_console,
        open_outbox: runs_outbox || runs_pollers,
    };
    let integrations = match startup::prepare_integrations_for(
        &state,
        browser.operator.as_deref(),
        security.enroll_token.as_deref(),
        integration_scope,
    ) {
        Ok(integrations) => integrations,
        Err(code) => return code,
    };

    let router_listener = match router::bind_embedded(
        &selection,
        &router_flags,
        &security.trusted_proxies,
        &boot,
        &fips_report,
        &tls_policy,
    )
    .await
    {
        Ok(listener) => listener,
        Err(code) => return code,
    };
    let bound = match listeners::bind(
        &planned,
        listeners::Serves {
            console: serves_console,
            operator: serves_operator,
        },
    )
    .await
    {
        Ok(bound) => bound,
        Err(failure) => return failure.refuse("Failed binding a listener"),
    };
    let console_address = match bound.console.as_ref().map(|l| l.local_addr()).transpose() {
        Ok(address) => address,
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed resolving the bound listener addresses"
            );
            return ExitCode::FAILURE;
        }
    };
    let operator_address = match bound.operator.as_ref().map(|l| l.local_addr()).transpose() {
        Ok(address) => address,
        Err(_) => {
            error!(
                code = CODE_STARTUP_AUTH,
                "Failed resolving the bound listener addresses"
            );
            return ExitCode::FAILURE;
        }
    };
    if let (Some(bound_console), Some(origin)) = (console_address, public_origin.as_ref()) {
        // A port-0 listen learns its port once bound, and a listen name may bind a later address.
        // The checks judged every such address, and the launch realm was proved movable.
        match startup::follow_bound_console(
            &mut browser,
            &boot,
            origin.follows_listen,
            planned.console.addr(),
            bound_console,
        ) {
            Ok(Some(issuer)) => {
                if let Some(federation) = federation.as_ref() {
                    federation.set_issuer(issuer).await;
                }
            }
            Ok(None) => {}
            Err(code) => return code,
        }
    }
    let launch_link = if let (Some(code), Some(bound_console)) = (launch_code, console_address) {
        let Some((launch, link)) = console_launch::ConsoleLaunch::prepare_for_server(
            bound_console,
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
    let service_scope = startup::RuntimeServiceScope {
        register_deployment_key: serves_console,
        install_outbox: runs_outbox || integrations.outbox.is_some(),
        build_pollers: runs_pollers,
        start_event_feed: serves_console || runs_outbox,
        issue_operator_bootstrap: runs_operator_bootstrap,
    };
    let services = match startup::prepare_runtime_services_for(
        &state,
        browser.operator.as_deref(),
        security.enroll_token.as_deref(),
        integrations,
        service_scope,
    )
    .await
    {
        Ok(services) => services,
        Err(code) => return code,
    };
    if serves_operator {
        state.recover_interrupted_apply().await;
    }
    if serves_console {
        access::custom_roles::recover_pending_audit(&state).await;
        access::service_accounts::recover_pending_audit(&state).await;
        access::custom_roles::warn_unresolved(&state);
    }
    let starter = crate::targets::TaskStarter::new(Arc::clone(&selection), tiers.clone());
    let bootstrap_notice =
        super::tasks::start(&starter, &state, services, &browser, federation.as_ref());
    let cell_guard = if serves_console {
        match router::cell_guard(router::CellGuardSettings {
            flags: &router_flags,
            profile,
            ca_pem: ca_pem.as_deref().map(str::as_bytes),
            fips_mode: fips_report.startup_mode,
            trusted_proxies: &security.trusted_proxies,
            table: Arc::new(selection.table().clone()),
        }) {
            Ok(guard) => guard,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Invalid cell router configuration");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let tiers_for_shutdown = tiers.clone();
    let layers = crate::targets::TargetLayers::new(Arc::clone(&selection), tiers);
    let (console_router, operator_router) = match startup::build_server_routers_for(
        &state,
        &boot,
        browser,
        security,
        startup::RouterBuildOptions {
            serves_console,
            serves_operator,
            federation,
            cell_guard,
            layers: &layers,
        },
    ) {
        Ok(routers) => routers,
        Err(code) => return code,
    };
    let observability = match Observability::prepare(&state, &boot) {
        Ok(observability) => observability,
        Err(code) => return code,
    };
    let registry = observability.registry;

    let brand_name = grdr_schema::brand::embedded().map_or(grdr_strings::BRAND_NAME, |b| {
        b.identity.product_name.as_str()
    });
    let console_bind_field = console_address.map_or_else(|| "none".to_owned(), |a| a.to_string());
    let operator_bind_field = operator_address.map_or_else(|| "none".to_owned(), |a| a.to_string());
    let ready_message = if serves_console && serves_operator {
        format!("{brand_name} Console and isolated Operator Plane listeners ready")
    } else {
        format!("{brand_name} server target listeners ready")
    };
    info!(
        bind = %console_bind_field,
        operator_bind = %operator_bind_field,
        management_bind = ?boot.management_listen,
        metrics_bind = ?boot.metrics.listen,
        profile = %profile.as_str(),
        storage = %storage_mode.label(),
        outbox = state.outbox_mode().status(),
        web_dir = ?boot.api.web_dir,
        operator_web_dir = ?boot.operator.web_dir,
        targets = %selection.describe(),
        "{ready_message}"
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
    let observed = observability.start(&starter, &shutdown);
    // Boxed so the join holds pointers: the listeners' state would overflow the main thread's
    // stack in a debug build.
    let servers = async {
        tokio::try_join!(
            Box::pin(listeners::serve_listener(
                console_transport,
                bound.console,
                metrics::instrument(console_router, Plane::Console, registry),
                "console",
                shutdown.requested()
            )),
            Box::pin(listeners::serve_listener(
                operator_transport,
                bound.operator,
                metrics::instrument(operator_router, Plane::Operator, registry),
                "operator",
                shutdown.requested()
            )),
            Box::pin(listeners::serve_management(
                bound.management,
                state.clone(),
                shutdown.requested()
            )),
            Box::pin(metrics::serve(
                bound.metrics,
                state.clone(),
                shutdown.requested()
            )),
            Box::pin(router::serve_embedded(
                router_listener,
                shutdown.requested()
            )),
        )
    };
    let drain = std::time::Duration::from_millis(state.limits.server.rest.shutdown_drain_ms);
    let served = shutdown.serve(servers, drain).await;
    observed.stop();
    if let Some(tiers) = tiers_for_shutdown {
        tiers.shutdown_async(drain).await;
    }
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
