// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_compat::SemVer;

use crate::server_preflight::probe_types::{
    CODE_NATS_TCP, CheckOutcome, PreflightCheck, PreflightThresholds, mk_check,
};

/// Checks the NATS release and its unused listeners against `contracts/support.toml`.
pub(super) fn release_and_listener_checks(
    url: &str,
    server_version: Option<&str>,
    thresholds: &PreflightThresholds,
) -> Vec<PreflightCheck> {
    let platform = match grdr_compat::load_embedded_support_contract() {
        Ok(contract) => contract.platform,
        Err(err) => {
            return vec![fail(
                "nats_server_version",
                format!("The embedded support contract failed to load: {err}"),
                "Rebuild grdr from a tree with a valid contracts/support.toml.",
            )];
        }
    };
    let timeout = Duration::from_millis(thresholds.tcp_probe_timeout_ms);
    let listeners = match grdr_bus_nats::open_listener_ports(
        url,
        &platform.nats_unused_listener_ports,
        timeout,
    ) {
        Ok(open) => listener_check(&open),
        Err(err) => fail("nats_unused_listeners", err.message, "Check the NATS URL."),
    };
    vec![
        version_check(server_version, &platform.nats_server_version),
        listeners,
    ]
}

/// The tested release passes, as does a later patch of the same minor; anything else is
/// untested and refused.
pub(super) fn version_check(server_version: Option<&str>, tested: &SemVer) -> PreflightCheck {
    let tested_text = format!("{}.{}.{}", tested.major, tested.minor, tested.patch);
    let Some(raw) = server_version else {
        return fail(
            "nats_server_version",
            "The NATS server did not report its version.".into(),
            "Connect to a NATS server rather than a proxy that hides its INFO greeting.",
        );
    };
    match SemVer::parse(raw.trim_start_matches('v')) {
        Ok(v) if v.major == tested.major && v.minor == tested.minor && v.patch >= tested.patch => {
            mk_check(
                "PF-03",
                "nats_server_version",
                CheckOutcome::Pass,
                format!("NATS server {raw} matches the tested NATS {tested_text} release line."),
                None,
                None,
            )
        }
        _ => fail(
            "nats_server_version",
            format!(
                "NATS server {raw} has not been tested; this release supports NATS {tested_text}."
            ),
            "Run the tested NATS server release line.",
        ),
    }
}

pub(super) fn listener_check(open: &[u16]) -> PreflightCheck {
    if open.is_empty() {
        return mk_check(
            "PF-03",
            "nats_unused_listeners",
            CheckOutcome::Pass,
            "The NATS host does not answer on the leafnode or MQTT ports.".into(),
            None,
            None,
        );
    }
    let ports: Vec<String> = open.iter().map(u16::to_string).collect();
    fail(
        "nats_unused_listeners",
        format!(
            "The NATS host accepts connections on unused listener ports {}.",
            ports.join(", ")
        ),
        "Turn off the leafnode, MQTT and WebSocket listeners in the NATS server configuration.",
    )
}

fn fail(name: &str, detail: String, remedy: &str) -> PreflightCheck {
    mk_check(
        "PF-03",
        name,
        CheckOutcome::Fail,
        detail,
        Some(CODE_NATS_TCP.into()),
        Some(remedy),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nats_release_must_match_the_tested_line_and_listeners_must_be_closed() {
        let tested = SemVer {
            major: 2,
            minor: 15,
            patch: 2,
        };
        let outcome = |v: Option<&str>| version_check(v, &tested).outcome;
        assert_eq!(outcome(Some("2.15.2")), CheckOutcome::Pass);
        assert_eq!(outcome(Some("v2.15.4")), CheckOutcome::Pass);
        assert_eq!(outcome(Some("2.15.1")), CheckOutcome::Fail);
        assert_eq!(outcome(Some("2.16.0")), CheckOutcome::Fail);
        assert_eq!(outcome(Some("2.10.22")), CheckOutcome::Fail);
        assert_eq!(outcome(None), CheckOutcome::Fail);
        assert_eq!(listener_check(&[]).outcome, CheckOutcome::Pass);
        let open = listener_check(&[7422]);
        assert_eq!(open.outcome, CheckOutcome::Fail);
        assert!(open.detail.contains("7422"));
    }
}
