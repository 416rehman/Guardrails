// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keys port back ends and the organisation KEK/DEK hierarchy.

mod config;
mod kek;
mod keyring;
mod local;
mod openbao;
mod openbao_http;
mod retry;

pub use config::{KeyBackendConfig, open_key_port};
pub use kek::{KekVersionRecord, KekWrappedSecret, KeyMode, data_key_purpose};
pub use keyring::{KeyRing, OrgKeyState};
pub use local::{LocalRootKeys, LocalRootSource};
pub use openbao::{OpenBaoTransit, TransitMethod, TransitReply, TransitTransport};
pub use openbao_http::{HttpTransit, OpenBaoEndpoint};

use grdr_ports::KeyError;

pub(crate) fn foreign_key() -> KeyError {
    KeyError::invalid(
        "Wrapped key was made by a different root key.",
        "Configure the Keys back end that wrapped this record.",
    )
}
