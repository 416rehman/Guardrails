// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keys port back ends and the organisation KEK/DEK hierarchy.
//!
//! Every call here may block on a root back end. From async code, call through
//! `tokio::task::spawn_blocking`.

mod bucket;
mod cipher;
mod config;
mod deployment;
mod kek;
mod keyring;
mod local;
mod maintain;
mod openbao;
mod openbao_http;
mod retry;
mod slot;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use config::{KeyBackendConfig, open_key_port};
pub use deployment::{OnlineKeyRecord, OnlineKeySet, OnlineSigners};
pub use kek::{KekVersionRecord, KekWrappedSecret, KeyMode, data_key_purpose};
pub use keyring::KeyRing;
pub use local::{LocalRootKeys, LocalRootSource};
pub use maintain::{Maintenance, MaintenanceReport};
pub use openbao::{OpenBaoTransit, TransitMethod, TransitReply, TransitTransport};
pub use openbao_http::{HttpTransit, OpenBaoEndpoint};
pub use slot::OrgKeyState;

use grdr_ports::KeyError;

pub(crate) fn foreign_key() -> KeyError {
    KeyError::invalid(
        "Wrapped key was made by a different root key.",
        "Configure the Keys back end that wrapped this record.",
    )
}
