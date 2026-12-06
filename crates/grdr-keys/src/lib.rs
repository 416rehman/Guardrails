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
mod envelope;
mod kek;
mod keyring;
mod local;
mod maintain;
mod openbao;
mod openbao_http;
mod pkcs11;
pub mod pkcs11_wire;
mod retry;
mod slot;

pub use config::{KeyBackendConfig, open_key_port};
pub use envelope::{malformed_envelope_error, root_envelope, split_root_envelope};
pub use kek::{KekVersionRecord, KekWrappedSecret, KeyMode, data_key_purpose};
pub use keyring::KeyRing;
pub use local::{LocalRootKeys, LocalRootSource};
pub use maintain::{Maintenance, MaintenanceReport};
pub use openbao::{OpenBaoTransit, TransitMethod, TransitReply, TransitTransport};
pub use openbao_http::{HttpTransit, OpenBaoEndpoint};
pub use pkcs11::{Pkcs11Endpoint, Pkcs11Helper};
pub use slot::OrgKeyState;

use grdr_ports::KeyError;

/// A wrapped key that names a root key other than the one configured.
pub fn foreign_key_error() -> KeyError {
    KeyError::invalid(
        "Wrapped key was made by a different root key.",
        "Configure the Keys back end that wrapped this record.",
    )
}
