// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Starting while the relational store is unreachable (`20-O-3`, `D-56`). The server loads the
//! runtime settings revision it saved locally and answers only `/livez` and `/readyz`, with
//! `/readyz` refusing, while it asks for the store again on the schema health interval. When the
//! store answers, it starts normally in the same process, so an orchestrator sees a server that
//! is alive but not ready instead of one that crash-loops.

use std::io;
use std::process::ExitCode;
use std::time::Duration;

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use grdr_rel_postgres::CODE_PG_UNREACHABLE;
use grdr_server_config::{BootConfig, CODE_BOOT_CONFIG_INVALID};
use tracing::{error, info, warn};

use crate::listeners::{self, BindFailure};
use crate::shutdown::Shutdown;
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};

/// Opens the server state, waiting for the relational store when the start fell back to the
/// locally saved settings revision. `None` means a stop signal came first.
pub(crate) async fn open_state(
    boot: &BootConfig,
    profile: ProfileKind,
    backend: StorageBackend,
    seed: SeedMode,
    trust: BackendTrust<'_>,
) -> Result<Option<AppState>, CodedError> {
    let first = AppState::init_with_boot_trust(profile, backend.clone(), seed, trust)?;
    if first.snapshot_only_revision().is_none() {
        return Ok(Some(first));
    }
    let interval = Duration::from_millis(first.limits.server.relational.schema_health_interval_ms);
    let reopen = || AppState::retry_init_with_boot_trust(profile, backend.clone(), seed, trust);
    hold_until_store_returns(boot, first, interval, reopen).await
}

async fn hold_until_store_returns(
    boot: &BootConfig,
    degraded: AppState,
    interval: Duration,
    mut reopen: impl FnMut() -> Result<AppState, CodedError>,
) -> Result<Option<AppState>, CodedError> {
    let listener = listeners::bind_management(boot).await.map_err(bind_error)?;
    let drain = Duration::from_millis(degraded.limits.server.rest.shutdown_drain_ms);
    let shutdown = Shutdown::new();
    let mut serving = tokio::spawn(listeners::serve_management(
        listener,
        degraded,
        shutdown.requested(),
    ));
    let served = async {
        match (&mut serving).await {
            Ok(result) => result,
            Err(err) => Err(io::Error::other(err)),
        }
    };
    let waiting = async {
        loop {
            tokio::time::sleep(interval).await;
            match tokio::task::block_in_place(&mut reopen) {
                Ok(state) if state.snapshot_only_revision().is_none() => return Ok(state),
                Ok(_) => {}
                Err(err) if err.code == CODE_PG_UNREACHABLE => {
                    warn!(code = %err.code, "the relational store is still unavailable");
                }
                Err(err) => return Err(err),
            }
        }
    };
    let outcome = tokio::select! {
        result = shutdown.serve(served, drain) => {
            result.map_err(|err| CodedError::new(
                CODE_BOOT_CONFIG_INVALID,
                format!("The status listener stopped: {err}"),
                "Check server.management.listen.",
            ))?;
            info!("Server stopped");
            Ok(None)
        }
        state = waiting => state.map(Some),
    };
    serving.abort();
    let _ = serving.await;
    let outcome = outcome?;
    if outcome.is_some() {
        info!("the relational store is reachable again; starting normally");
    }
    Ok(outcome)
}

/// Logs why the server state could not be opened and ends the start.
pub(crate) fn refuse(err: &CodedError) -> ExitCode {
    error!(
        code = %err.code,
        message = %err.message,
        next_step = %err.next_step,
        "Failed initializing server state"
    );
    ExitCode::FAILURE
}

fn bind_error(failure: BindFailure) -> CodedError {
    CodedError::new(
        CODE_BOOT_CONFIG_INVALID,
        format!(
            "Could not listen on {} for {}: {}",
            failure.addr, failure.key, failure.error
        ),
        "Choose a free address for server.management.listen.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot() -> BootConfig {
        let env = |_: &str| None;
        grdr_server_config::BootSettings::load_from_str(
            "[server.management]\nlisten = \"127.0.0.1:0\"\n",
            std::path::Path::new("server.toml"),
            &env,
        )
        .and_then(grdr_server_config::BootSettings::resolve)
        .expect("boot configuration")
    }

    fn live_state() -> AppState {
        AppState::init(StorageBackend::Memory, false).expect("state")
    }

    #[tokio::test]
    async fn a_state_with_its_store_starts_without_waiting() {
        let started = open_state(
            &boot(),
            ProfileKind::Embedded,
            StorageBackend::Memory,
            SeedMode::Empty,
            BackendTrust::default(),
        )
        .await
        .expect("start");
        assert!(started.is_some_and(|state| state.snapshot_only_revision().is_none()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_without_the_store_waits_and_then_starts_normally() {
        let degraded = crate::store::snapshot_only_state_for_tests();
        assert!(degraded.snapshot_only_revision().is_some());
        let mut attempts = 0_u32;
        let started =
            hold_until_store_returns(&boot(), degraded, Duration::from_millis(10), || {
                attempts += 1;
                if attempts < 3 {
                    Err(CodedError::new(
                        CODE_PG_UNREACHABLE,
                        "unreachable",
                        "Restore the database.",
                    ))
                } else {
                    Ok(live_state())
                }
            })
            .await
            .expect("hold");
        assert!(started.is_some_and(|state| state.snapshot_only_revision().is_none()));
        assert_eq!(attempts, 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn non_connectivity_errors_fail_fast_instead_of_retrying() {
        for code in [
            grdr_rel_postgres::CODE_PG_WIRE,
            grdr_rel_postgres::CODE_PG_CONFIG,
            grdr_rel_postgres::CODE_PG_MIGRATION,
            grdr_rel_postgres::CODE_PG_RLS,
            grdr_model::error::CODE_STORE_CORRUPT,
        ] {
            let degraded = crate::store::snapshot_only_state_for_tests();
            let mut attempts = 0_u32;
            let err = hold_until_store_returns(&boot(), degraded, Duration::from_millis(5), || {
                attempts += 1;
                Err(CodedError::new(
                    code,
                    "permanent failure",
                    "Fix the configuration.",
                ))
            })
            .await
            .err()
            .expect("permanent failure stops degraded wait");
            assert_eq!(err.code, code);
            assert_eq!(attempts, 1, "must not retry {code}");
        }
    }
}
