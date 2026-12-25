// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(all(feature = "demo-seed", not(debug_assertions)))]
compile_error!(
    "The `demo-seed` feature is for development builds and cannot be enabled in a release build."
);

mod access;
mod aip;
mod audit_export;
#[cfg(test)]
mod audit_history_tests;
#[cfg(test)]
mod audit_source_scan_tests;
mod auth;
mod auth_context;
mod auth_principals;
mod bff;
mod boot_config;
mod chat;
mod cli_args;
mod compose;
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
mod listeners;
#[cfg(test)]
mod operator_ha_pg_tests;
#[cfg(test)]
mod operator_migrate_tests;
#[cfg(test)]
mod policy_audit_tests;
mod pollers;
mod principals;
mod router;
mod routes;
mod rpc;
#[cfg(test)]
mod rpc_contract_tests;
mod shutdown;
mod startup;
mod startup_degraded;
mod step_up;
mod store;
#[cfg(test)]
mod surfaces_operator_preflight_tests;
#[cfg(test)]
mod surfaces_tests;
mod targets;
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

use tracing_subscriber::EnvFilter;

use crate::cli_args::Args;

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
    compose::run(Args::parse_branded()).await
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
