// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;
use std::sync::Arc;

use grdr_model::CodedError;
use grdr_rel_postgres::PostgresRelationalStore;
use grdr_server_config::{BootConfig, BootTokens, CODE_BOOT_CONFIG_INVALID, parse_allowed_origins};
use tracing::{error, info};

use crate::CODE_STARTUP_AUTH;
use crate::auth::{SecretToken, ServerSecurityConfig};
use crate::bff::{Bff, Notice};
use crate::chat::{ChatCallbackSpec, declared_callbacks};
use crate::intel::IntelMirror;
use crate::pollers::{Poller, PollerSourceSpec};
use crate::store::AppState;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::OpenedOutbox;
use crate::store::outbox::store::SharedMetadata;
use crate::targets::{Task, TaskStarter};
use crate::vpa::{VpaInstanceSpec, declared_instances};

/// The operator's integration files, read, checked and, for vendor hooks and chat callbacks,
/// loaded into memory, and the delivery store opened, before any port opens, so a malformed
/// file, organisations the embedded store cannot serve, a store that cannot open or a shared
/// outbox key that differs from the cluster's refuses the start without listening.
pub(crate) struct Integrations {
    pub(crate) outbox: Option<OpenedOutbox>,
    pub(super) poller_sources: Vec<PollerSourceSpec>,
    pub(super) intel_mirror: Option<IntelMirror>,
}

/// The workers a start built after bind and has not started, and the Operator bootstrap
/// credential it issued, so a start refused while building them has sent and polled nothing.
pub(crate) struct RuntimeServices {
    outbox: Option<Arc<OutboxWorker>>,
    pollers: Option<Poller>,
    intel_mirror: Option<IntelMirror>,
    pub(super) bootstrap_notice: Option<Notice>,
}

#[derive(Default)]
pub(super) struct IntegrationDeclarations {
    pub(super) poller_sources: Vec<PollerSourceSpec>,
    pub(super) vpa_hooks: Vec<VpaInstanceSpec>,
    pub(super) chat_callbacks: Vec<ChatCallbackSpec>,
    pub(super) intel_mirror: Option<IntelMirror>,
}

/// Which integration checks and stores this process target set actually owns.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IntegrationScope {
    pub(crate) check_operator_bootstrap: bool,
    pub(crate) check_device_credentials: bool,
    pub(crate) load_pollers: bool,
    pub(crate) load_hooks_and_callbacks: bool,
    pub(crate) load_intel_mirror: bool,
    pub(crate) open_outbox: bool,
}

#[cfg(test)]
impl IntegrationScope {
    pub(crate) const fn all() -> Self {
        Self {
            check_operator_bootstrap: true,
            check_device_credentials: true,
            load_pollers: true,
            load_hooks_and_callbacks: true,
            load_intel_mirror: true,
            open_outbox: true,
        }
    }
}

/// Which post-bind runtime service steps this process target set owns.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RuntimeServiceScope {
    pub(crate) register_deployment_key: bool,
    pub(crate) install_outbox: bool,
    pub(crate) build_pollers: bool,
    pub(crate) start_event_feed: bool,
    pub(crate) issue_operator_bootstrap: bool,
}

#[cfg(test)]
impl RuntimeServiceScope {
    pub(crate) const fn all() -> Self {
        Self {
            register_deployment_key: true,
            install_outbox: true,
            build_pollers: true,
            start_event_feed: true,
            issue_operator_bootstrap: true,
        }
    }
}

/// CLI network and request-body limits bound into `ServerSecurityConfig` at startup.
pub(crate) struct SecurityOptions {
    pub operator_cors_origins: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub max_body_bytes: Option<usize>,
}

impl RuntimeServices {
    /// Starts outbox delivery, the server certificate pin gate, the operator ceiling sync,
    /// the expired configuration apply reaper, the stuck GitOps operation sweep, support retention
    /// the pollers and the intel mirror, each only when its target runs in this process, and
    /// hands back where to find the bootstrap credential, if one is open.
    pub(crate) fn start(self, state: &AppState, starter: &TaskStarter) -> Option<Notice> {
        starter.start(Task::OutboxDelivery, || {
            state.start_outbox_delivery(self.outbox.as_ref());
        });
        starter.start(Task::ServerCertificateGate, || {
            tokio::spawn(crate::store::tls_pins::run_server_certificate_gate(
                state.clone(),
            ))
        });
        starter.start(Task::OperatorCeilingSync, || {
            tokio::spawn(crate::store::operator_ceiling::run_operator_ceiling_sync(
                state.clone(),
            ))
        });
        starter.start(Task::OperatorApplyReaper, || {
            tokio::spawn(
                crate::store::surfaces_operator_rollout::run_expired_apply_reaper(state.clone()),
            )
        });
        starter.start(Task::GitopsSweep, || {
            tokio::spawn(
                crate::routes::gitops::lock_sweep::run_stuck_operation_sweep(state.clone()),
            )
        });
        starter.start(Task::SupportRetention, || {
            tokio::spawn(crate::store::support_access_audit::run_support_retention(
                state.clone(),
            ))
        });
        if let Some(pollers) = self.pollers {
            starter.start(Task::Pollers, || pollers.spawn());
        }
        if let Some(mirror) = self.intel_mirror {
            starter.start(Task::IntelMirror, || mirror.spawn());
        }
        self.bootstrap_notice
    }
}

/// Logs why `step` failed and fails the start.
fn failed(step: &'static str) -> impl FnOnce(CodedError) -> ExitCode {
    move |err| {
        error!(code = %err.code, message = %err.message, "{step}");
        ExitCode::FAILURE
    }
}

pub(crate) fn build_security_config(
    state: &AppState,
    boot: &BootConfig,
    tokens: BootTokens,
    opts: SecurityOptions,
) -> Result<ServerSecurityConfig, ExitCode> {
    let principals = match crate::principals::load_principals(boot) {
        Ok(loaded) => loaded,
        Err(err) => {
            error!(code = %err.code, message = %err.message, "Failed loading the principals file");
            return Err(ExitCode::FAILURE);
        }
    };
    if let Err(reason) = crate::device_auth::parse_trusted_proxies(&opts.trusted_proxies) {
        error!(code = CODE_STARTUP_AUTH, reason = %reason, "Invalid --trusted-proxies entry");
        return Err(ExitCode::FAILURE);
    }
    if let Err(conflict) = state
        .role_bindings
        .bind_principals(principals.by_token_sha256.values())
    {
        error!(
            code = crate::access::CODE_ROLE_BINDING_CONFLICT,
            %conflict,
            "Conflicting role bindings"
        );
        return Err(ExitCode::FAILURE);
    }
    let operator_cors_origins =
        match parse_allowed_origins("--operator-cors-origins", &opts.operator_cors_origins) {
            Ok(origins) => origins,
            Err(err) => {
                error!(code = %err.code, message = %err.message, "Invalid Operator Plane origin");
                return Err(ExitCode::FAILURE);
            }
        };
    let rest_limits = &state.limits.server.rest;
    let max_body_bytes = opts.max_body_bytes.unwrap_or(rest_limits.max_body_bytes);
    if max_body_bytes < rest_limits.min_body_bytes {
        error!(
            code = CODE_BOOT_CONFIG_INVALID,
            max_body_bytes,
            min_body_bytes = rest_limits.min_body_bytes,
            "--max-body-bytes is below server.rest.min_body_bytes"
        );
        return Err(ExitCode::FAILURE);
    }
    let security = ServerSecurityConfig {
        api_token: tokens.api.map(SecretToken::from_zeroizing),
        operator_token: tokens.operator.map(SecretToken::from_zeroizing),
        bff: None,
        console_launch: None,
        enroll_token: tokens.enrolment.map(SecretToken::from_zeroizing),
        allowed_origins: boot.api.allowed_origins.clone(),
        operator_cors_origins,
        trusted_proxies: opts.trusted_proxies,
        max_body_bytes,
        principal_tokens: std::collections::BTreeMap::new(),
        principal_token_hashes: principals.by_token_sha256,
        step_up_public_keys: principals.step_up_public_keys,
    };
    if super::token_overlaps_principal(&security) {
        error!(
            code = CODE_STARTUP_AUTH,
            "Console, Operator and enrollment credentials must be distinct from each other and from configured principal credentials"
        );
        return Err(ExitCode::FAILURE);
    }
    Ok(security)
}

#[cfg(test)]
pub(crate) fn prepare_integrations(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
) -> Result<Integrations, ExitCode> {
    prepare_integrations_for(state, operator, enroll_token, IntegrationScope::all())
}

pub(crate) fn prepare_integrations_for(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
    scope: IntegrationScope,
) -> Result<Integrations, ExitCode> {
    prepare_integrations_with_shared_for(state, operator, enroll_token, None, scope)
}

#[cfg(test)]
pub(super) fn prepare_integrations_with_shared(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
    shared: Option<(Arc<PostgresRelationalStore>, Arc<dyn SharedMetadata>)>,
) -> Result<Integrations, ExitCode> {
    prepare_integrations_with_shared_for(
        state,
        operator,
        enroll_token,
        shared,
        IntegrationScope::all(),
    )
}

pub(super) fn prepare_integrations_with_shared_for(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
    shared: Option<(Arc<PostgresRelationalStore>, Arc<dyn SharedMetadata>)>,
    scope: IntegrationScope,
) -> Result<Integrations, ExitCode> {
    if scope.check_operator_bootstrap
        && let Some(operator) = operator
        && operator.check_bootstrap_record().is_err()
    {
        error!(
            code = CODE_STARTUP_AUTH,
            "The stored Operator bootstrap credential cannot be read"
        );
        return Err(ExitCode::FAILURE);
    }
    if scope.check_device_credentials && enroll_token.is_some() {
        state
            .check_device_credentials()
            .map_err(failed("The stored device credentials cannot be read"))?;
    }
    let poller_sources = if scope.load_pollers {
        state
            .declared_poller_sources()
            .map_err(failed("Invalid poller sources file"))?
    } else {
        Vec::new()
    };
    let vpa_hooks = if scope.load_hooks_and_callbacks {
        declared_instances().map_err(failed("Invalid vendor hook instances file"))?
    } else {
        Vec::new()
    };
    let chat_callbacks = if scope.load_hooks_and_callbacks {
        declared_callbacks().map_err(failed("Invalid chat callback instances file"))?
    } else {
        Vec::new()
    };
    let intel_mirror = if scope.load_intel_mirror {
        IntelMirror::from_environment(state).map_err(failed("Invalid intel feed list"))?
    } else {
        None
    };
    if !scope.open_outbox
        && poller_sources.is_empty()
        && vpa_hooks.is_empty()
        && chat_callbacks.is_empty()
    {
        return Ok(Integrations {
            outbox: None,
            poller_sources,
            intel_mirror,
        });
    }
    prepare_integrations_with_declarations(
        state,
        IntegrationDeclarations {
            poller_sources,
            vpa_hooks,
            chat_callbacks,
            intel_mirror,
        },
        shared,
    )
}

pub(super) fn prepare_integrations_with_declarations(
    state: &AppState,
    declared: IntegrationDeclarations,
    shared: Option<(Arc<PostgresRelationalStore>, Arc<dyn SharedMetadata>)>,
) -> Result<Integrations, ExitCode> {
    let IntegrationDeclarations {
        poller_sources,
        vpa_hooks,
        chat_callbacks,
        intel_mirror,
    } = declared;
    let poller_orgs = poller_sources
        .iter()
        .map(PollerSourceSpec::org)
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed("Invalid poller sources file"))?;
    let worker_needed =
        !poller_sources.is_empty() || !vpa_hooks.is_empty() || !chat_callbacks.is_empty();
    let inputs = state
        .outbox_inputs(worker_needed)
        .map_err(failed("Invalid outbox delivery settings"))?;
    // Opened after configuration checks: opening creates the embedded outbox database or stores the cluster seed.
    let outbox = inputs
        .map(|inputs| match shared {
            Some(shared) => inputs.open_with_shared(state, Some(shared)),
            None => inputs.open(state),
        })
        .transpose()
        .map_err(failed("Failed opening the outbox delivery store"))?;
    if let Some(opened) = &outbox {
        opened
            .check_declared_organisations(&poller_orgs)
            .map_err(failed("Invalid outbox delivery settings"))?;
    }
    let count = state
        .start_vpa_hooks(vpa_hooks)
        .map_err(failed("Failed loading the vendor hook instances"))?;
    info!(count, "Vendor hook instances loaded");
    let count = state
        .start_chat_callbacks(chat_callbacks)
        .map_err(failed("Failed loading the chat callback instances"))?;
    info!(count, "Chat callback instances loaded");
    Ok(Integrations {
        outbox,
        poller_sources,
        intel_mirror,
    })
}

/// Runs, after bind, every step that writes: the startup enrolment key, the declared outbox
/// destinations and audited egress settings, and last the Operator bootstrap credential.
/// Builds the workers but starts none.
#[cfg(test)]
pub(crate) async fn prepare_runtime_services(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
    integrations: Integrations,
) -> Result<RuntimeServices, ExitCode> {
    prepare_runtime_services_for(
        state,
        operator,
        enroll_token,
        integrations,
        RuntimeServiceScope::all(),
    )
    .await
}

pub(crate) async fn prepare_runtime_services_for(
    state: &AppState,
    operator: Option<&Bff>,
    enroll_token: Option<&str>,
    integrations: Integrations,
    scope: RuntimeServiceScope,
) -> Result<RuntimeServices, ExitCode> {
    if scope.register_deployment_key
        && let Some(token) = enroll_token
        && let Err(err) = state.register_bootstrap_deployment_key(token)
    {
        error!(code = %err.code, "Failed to register the server enrollment key");
        return Err(ExitCode::FAILURE);
    }
    let outbox = if scope.install_outbox {
        state
            .install_outbox_delivery(integrations.outbox)
            .await
            .map_err(failed("Failed starting outbox delivery worker"))?
    } else {
        None
    };
    let pollers = if scope.build_pollers {
        let count = integrations.poller_sources.len();
        let built = state
            .build_pollers(outbox.clone(), integrations.poller_sources)
            .map_err(failed("Failed starting the pollers"))?;
        info!(count, "Poller sources loaded");
        built
    } else {
        None
    };
    if scope.start_event_feed {
        state
            .start_event_feed()
            .await
            .map_err(failed("Failed starting the event feed"))?;
    }
    // Last fallible step, so a start that fails after bind never issues a token it cannot show.
    let bootstrap_notice = if scope.issue_operator_bootstrap {
        operator
            .map(Bff::bootstrap_notice)
            .transpose()
            .map(Option::flatten)
            .map_err(|_| {
                error!(
                    code = CODE_STARTUP_AUTH,
                    "Failed initializing the Operator bootstrap credential"
                );
                ExitCode::FAILURE
            })?
    } else {
        None
    };
    Ok(RuntimeServices {
        outbox,
        pollers,
        intel_mirror: integrations.intel_mirror,
        bootstrap_notice,
    })
}
