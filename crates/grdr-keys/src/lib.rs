// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keys port back ends and the organisation KEK/DEK hierarchy.
//!
//! Every call here may block on a root back end. From async code, call through
//! `tokio::task::spawn_blocking`.

mod aws_fault;
mod aws_kms;
mod aws_sdk;
mod bucket;
mod cipher;
mod cloud;
mod config;
mod crc32c;
mod deployment;
mod gcp_fault;
mod gcp_kms;
mod gcp_rest;
mod http_reply;
mod kek;
mod keyring;
mod local;
mod maintain;
mod openbao;
mod openbao_http;
mod retry;
mod runtime;
mod slot;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use aws_kms::{AwsKeyInfo, AwsKms, AwsKmsApi};
pub use aws_sdk::AwsSdkKms;
pub use cloud::{CloudFault, PROBE_ORGANISATION, RotationWait, TransportFault};
pub use config::{KeyBackendConfig, open_existing_key_port, open_key_port};
pub use deployment::{OnlineKeyRecord, OnlineKeySet, OnlineSigners};
pub use gcp_kms::{GcpKeyInfo, GcpKms, GcpKmsApi};
pub use gcp_rest::GcpRestKms;
pub use kek::{KekVersionRecord, KekWrappedSecret, KeyMode, data_key_purpose};
pub use keyring::KeyRing;
pub use local::{LocalRootKeys, LocalRootSource, max_root_key_file_bytes};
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
