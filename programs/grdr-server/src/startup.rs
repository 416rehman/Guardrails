// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use tracing::{error, info};

use crate::store::AppState;

type StartWorkerFn = fn(&AppState) -> Result<usize, grdr_model::CodedError>;

/// Registers startup enrollment bootstrap credentials and starts background feed,
/// outbox, webhook, and poller workers once listeners are bound.
pub(crate) async fn start_runtime_services(
    state: &AppState,
    console_url: Option<&str>,
    enroll_token: Option<&str>,
) -> Result<(), ExitCode> {
    if let Some(token) = enroll_token
        && let Err(err) = state.register_bootstrap_deployment_key(token)
    {
        error!(code = %err.code, "Failed to register the server enrollment key");
        return Err(ExitCode::FAILURE);
    }
    if let Some(url) = console_url
        && let Err(err) = state.feed.set_console_base_url(url)
    {
        error!(code = %err.code, message = %err.message, "Invalid console URL");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) = state.start_event_feed().await {
        error!(code = %err.code, message = %err.message, "Failed starting the event feed");
        return Err(ExitCode::FAILURE);
    }
    if let Err(err) = state.start_outbox_delivery().await {
        error!(code = %err.code, message = %err.message, "Failed starting outbox delivery worker");
        return Err(ExitCode::FAILURE);
    }
    start_ingest_workers(state)
}

fn start_ingest_workers(state: &AppState) -> Result<(), ExitCode> {
    let workers: [(&str, StartWorkerFn, &str); 3] = [
        (
            "Vendor hook instances loaded",
            AppState::start_vpa_hooks,
            "Failed loading the vendor hook instances",
        ),
        (
            "Chat callback instances loaded",
            AppState::start_chat_callbacks,
            "Failed loading the chat callback instances",
        ),
        (
            "Poller sources started",
            AppState::start_pollers,
            "Failed starting the pollers",
        ),
    ];
    for (ok_msg, start_fn, err_msg) in workers {
        match start_fn(state) {
            Ok(count) => info!(count, "{ok_msg}"),
            Err(err) => {
                error!(code = %err.code, message = %err.message, "{err_msg}");
                return Err(ExitCode::FAILURE);
            }
        }
    }
    Ok(())
}
