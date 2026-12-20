// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! The one outbound delivery transport: address rules, pinned DNS, TLS, timeouts and the
//! delivery outcome shared by SIEM exports, chat, paging, webhooks and mail.

mod address;
mod enrol_verify;
mod error;
mod http;
mod outcome;
mod policy;
mod retry_after;
mod target;
mod tls;

#[cfg(test)]
mod tests;

pub use address::{is_internal_ip, is_metadata_ip, is_valid_dns_suffix, matches_dns_suffix};
pub use enrol_verify::{
    EnrolmentTlsTrust, EnrolmentVerdict, enrolment_tls_config, verify_enrolment,
};
pub use error::EgressError;
pub use http::{HttpRequest, HttpResponse, proxy_applies_to, read_bounded_body, send, send_pinned};
pub use outcome::DeliveryOutcome;
pub use policy::{EgressPolicy, OrgEgressSettings};
pub use target::{
    PinnedSocket, PinnedTarget, check_resolved, pin_host_port, pin_url, plaintext_permitted,
    validate_host_port, validate_url,
};
pub use tls::{
    ClientIdentityPem, connect_tcp, connect_tls, default_tls_client_config, fips_rustls_provider,
    rustls_provider_for_mode, tls_client_config_for_mode, tls_client_config_for_mode_with_identity,
    tls_client_config_with_roots,
};
