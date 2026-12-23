// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg_attr(test, allow(clippy::expect_used))]

//! A check-in between the real `grdr-server` binary and the real `grdr-uplink` worker over TLS.
//!
//! The server runs as its own process. A TLS front built on the uplink test certificates relays to
//! its plain loopback listener. The worker pins that certificate authority, the fleet key and the
//! deployment id the server logs at start, and uses its own HTTP client.

mod device;
mod front;
mod server;

use device::Device;
use front::{Interference, TlsFront};
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_CONTENT_DIGEST, HEADER_RESPONSE_CERT, HEADER_SERVER_TIME,
    HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT,
};
use grdr_wire::messages::{CheckinIntent, UplinkEventFrame};
use server::RunningServer;

/// The code the worker gives a reply whose proof of origin fails.
const REPLY_UNVERIFIED: &str = "GRDR-UPLINK-0006";

const SIGNATURE_HEADERS: [&str; 6] = [
    HEADER_CONTENT_DIGEST,
    HEADER_SIGNATURE_INPUT,
    HEADER_SIGNATURE,
    HEADER_RESPONSE_CERT,
    HEADER_SERVER_TIME,
    HEADER_CHECKIN_SIGNATURE,
];

struct Deployment {
    _server: RunningServer,
    front: TlsFront,
    device: Device,
}

impl Deployment {
    fn start() -> Self {
        let server = RunningServer::start();
        let front = TlsFront::start(server.console);
        let device = Device::new(&server, &front);
        Self {
            _server: server,
            front,
            device,
        }
    }

    fn joined() -> Self {
        let mut deployment = Self::start();
        let joined = deployment.device.join();
        assert!(joined.degraded_reason.is_empty(), "{joined:?}");
        deployment
    }
}

fn assert_refused(event: &UplinkEventFrame, what: &str) {
    assert_eq!(event.error_code, REPLY_UNVERIFIED, "{what}: {event:?}");
    assert!(event.refusal_final, "{what}: {event:?}");
    assert!(event.checkin_blob.is_empty(), "{what}: {event:?}");
}

#[test]
fn a_device_joins_and_checks_in_with_a_real_server_over_tls() {
    let mut deployment = Deployment::start();

    let joined = deployment.device.join();
    assert!(joined.degraded_reason.is_empty(), "{joined:?}");
    let reply = deployment.device.open(&joined).expect("joined reply opens");
    assert_eq!(reply.device.id, deployment.device.id);

    let routine = deployment.device.check_in(CheckinIntent::Routine);
    assert!(routine.degraded_reason.is_empty(), "{routine:?}");
    let reply = deployment
        .device
        .open(&routine)
        .expect("the daemon opens the forwarded reply");
    assert_eq!(reply.device.id, deployment.device.id);
    assert!(!reply.trusted_keys.is_empty());
}

#[test]
fn a_reply_altered_by_a_proxy_is_refused_and_the_next_honest_one_is_accepted() {
    let mut deployment = Deployment::joined();

    deployment.front.interfere(Interference::AppendNewline);
    let altered = deployment.device.check_in(CheckinIntent::Routine);
    assert_refused(&altered, "a reply with an altered body");

    deployment.front.interfere(Interference::Relay);
    let honest = deployment.device.check_in(CheckinIntent::Routine);
    assert!(honest.degraded_reason.is_empty(), "{honest:?}");
}

#[test]
fn a_reply_that_loses_any_signature_header_is_refused() {
    let mut deployment = Deployment::joined();

    for header in SIGNATURE_HEADERS {
        deployment.front.interfere(Interference::DropHeader(header));
        let stripped = deployment.device.check_in(CheckinIntent::Routine);
        assert_refused(&stripped, &format!("a reply without {header}"));
    }

    deployment.front.interfere(Interference::Relay);
    let honest = deployment.device.check_in(CheckinIntent::Routine);
    assert!(honest.degraded_reason.is_empty(), "{honest:?}");
}
