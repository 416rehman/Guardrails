// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The request and response headers a browser client of each served protocol needs, declared once.

use crate::confirm::{CONFIRM_HEADER, NONCE_HEADER, PREVIEW_HEADER, TYPED_HEADER};
use crate::connect_error::REQUEST_ID_HEADER;
use crate::step_up::{CHALLENGE_HEADER, PROOF_HEADER};

const AUTHORIZATION: &str = "authorization";
const CONTENT_TYPE: &str = "content-type";
const IF_NONE_MATCH: &str = "if-none-match";
const IDEMPOTENCY_KEY: &str = "idempotency-key";
const ETAG: &str = "etag";

/// Request headers of the Guardrails API contract, whichever protocol carries the call.
const GRDR_REQUEST: &[&str] = &[
    AUTHORIZATION,
    CONTENT_TYPE,
    IF_NONE_MATCH,
    IDEMPOTENCY_KEY,
    REQUEST_ID_HEADER,
    CONFIRM_HEADER,
    PREVIEW_HEADER,
    NONCE_HEADER,
    TYPED_HEADER,
    CHALLENGE_HEADER,
    PROOF_HEADER,
];

/// Response headers a browser client reads from any Guardrails API answer.
const GRDR_RESPONSE: &[&str] = &[ETAG, REQUEST_ID_HEADER];

const CONNECT_REQUEST: &[&str] = &["connect-protocol-version", "connect-timeout-ms"];

const GRPC_WEB_REQUEST: &[&str] = &["x-grpc-web", "grpc-timeout", "x-user-agent"];
const GRPC_WEB_RESPONSE: &[&str] = &["grpc-status", "grpc-message", "grpc-status-details-bin"];

pub(crate) const CONNECT: ProtocolHeaders = ProtocolHeaders {
    served: true,
    request: CONNECT_REQUEST,
    response: &[],
};

pub(crate) const GRPC_WEB: ProtocolHeaders = ProtocolHeaders {
    served: false,
    request: GRPC_WEB_REQUEST,
    response: GRPC_WEB_RESPONSE,
};

pub(crate) const API_PROTOCOLS: &[ProtocolHeaders] = &[CONNECT, GRPC_WEB];

/// The headers one wire protocol adds to the Guardrails contract. A protocol the listener does
/// not answer yet is declared with `served: false` and joins the lists when it is switched on.
pub(crate) struct ProtocolHeaders {
    served: bool,
    request: &'static [&'static str],
    response: &'static [&'static str],
}

impl ProtocolHeaders {
    #[cfg(test)]
    pub(crate) fn switched_on(self) -> Self {
        Self {
            served: true,
            ..self
        }
    }
}

/// Request headers a cross-origin page may send to a listener answering `protocols`.
pub(crate) fn allowed_request_headers(protocols: &[ProtocolHeaders]) -> Vec<&'static str> {
    merged(GRDR_REQUEST, protocols, |protocol| protocol.request)
}

/// Response headers a cross-origin page may read from a listener answering `protocols`.
pub(crate) fn exposed_response_headers(protocols: &[ProtocolHeaders]) -> Vec<&'static str> {
    merged(GRDR_RESPONSE, protocols, |protocol| protocol.response)
}

fn merged(
    base: &'static [&'static str],
    protocols: &[ProtocolHeaders],
    pick: fn(&ProtocolHeaders) -> &'static [&'static str],
) -> Vec<&'static str> {
    let mut names = base.to_vec();
    for protocol in protocols.iter().filter(|protocol| protocol.served) {
        for name in pick(protocol) {
            if !names.contains(name) {
                names.push(*name);
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_needs_its_protocol_headers_and_no_device_enrolment_headers() {
        let request = allowed_request_headers(API_PROTOCOLS);
        for name in [
            "connect-protocol-version",
            "authorization",
            "x-grdr-confirm",
        ] {
            assert!(request.contains(&name), "{name}");
        }
        assert!(!request.contains(&"x-grpc-web"));
        for name in [
            grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER,
            grdr_wire::device_request::ENROL_TOKEN_HEADER,
        ] {
            assert!(!request.contains(&name), "{name}");
        }
    }

    #[test]
    fn grpc_web_adds_its_request_headers_and_exposes_the_status_trailers() {
        let both = [CONNECT, GRPC_WEB.switched_on()];
        let request = allowed_request_headers(&both);
        for name in ["x-grpc-web", "grpc-timeout", "x-user-agent"] {
            assert!(request.contains(&name), "{name}");
        }
        let response = exposed_response_headers(&both);
        for name in [
            "grpc-status",
            "grpc-message",
            "grpc-status-details-bin",
            "etag",
        ] {
            assert!(response.contains(&name), "{name}");
        }
        assert!(!exposed_response_headers(API_PROTOCOLS).contains(&"grpc-status"));
    }
}
