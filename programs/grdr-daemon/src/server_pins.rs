// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Server certificate pins the fleet server published in a verified check-in reply: its serving
//! key and, during a rotation, the next one. They only extend a device that already pins its
//! server; they never turn pinning on, so a server behind a TLS-terminating proxy cannot lock its
//! devices out with the pins of its own certificate.

use std::path::Path;

use serde::{Deserialize, Serialize};

use grdr_store_local::fs_hardening::reject_traversal;
use grdr_wire::limits::embedded_limits;

use crate::dir_guard::ensure_dir_secure;
use crate::enrolment_record::{EnrolledLink, FleetLink, read_trusted_file};

pub(crate) const SERVER_PINS_FILE: &str = "server-tls-pins.json";

/// The pins of the newest verified reply from `server_url`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PublishedPins {
    server_url: String,
    pins: Vec<String>,
}

/// What the daemon knows about server certificate pins between the uplink and check-ins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerPinState {
    /// The server the running uplink talks to.
    pub server_url: Option<String>,
    /// The pins the running uplink enforces; each check-in reports them.
    pub enforced: Vec<String>,
    /// Pins from a verified reply that are not yet written for the next uplink start.
    pub published: Option<Vec<String>>,
}

/// Adds the pins the link's server published to a link that pins already.
pub(crate) fn with_published_pins(state_dir: &Path, link: FleetLink) -> FleetLink {
    let FleetLink::Enrolled(mut fleet) = link else {
        return link;
    };
    if fleet.trust.spki_pins.is_empty() {
        return FleetLink::Enrolled(fleet);
    }
    match read_published(state_dir) {
        Ok(Some(published)) if published.server_url == fleet.server_url => {
            extend_pins(&mut fleet, published.pins);
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(error = %err, "ignoring the stored server certificate pins"),
    }
    FleetLink::Enrolled(fleet)
}

/// Writes the pins a verified reply from `server_url` published. Returns whether they changed.
pub(crate) fn store_published_pins(
    state_dir: &Path,
    server_url: &str,
    pins: Vec<String>,
) -> Result<bool, String> {
    let next = PublishedPins {
        server_url: server_url.to_owned(),
        pins,
    };
    if read_published(state_dir).ok().flatten().as_ref() == Some(&next) {
        return Ok(false);
    }
    reject_traversal(state_dir)?;
    ensure_dir_secure(state_dir, false)?;
    let bytes = serde_json::to_vec(&next).map_err(|e| format!("encode server pins: {e}"))?;
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &state_dir.join(SERVER_PINS_FILE),
        &bytes,
    )?;
    Ok(true)
}

fn read_published(state_dir: &Path) -> Result<Option<PublishedPins>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let Some(raw) = read_trusted_file(&state_dir.join(SERVER_PINS_FILE), max_bytes)? else {
        return Ok(None);
    };
    let mut published: PublishedPins =
        serde_json::from_str(&raw).map_err(|e| format!("server pins file is invalid: {e}"))?;
    published.pins = grdr_model::proto_conv::proto_to_spki_pins(published.pins)?;
    Ok(Some(published))
}

fn extend_pins(fleet: &mut EnrolledLink, pins: Vec<String>) {
    for pin in pins {
        if !fleet
            .trust
            .spki_pins
            .iter()
            .any(|held| held.eq_ignore_ascii_case(&pin))
        {
            fleet.trust.spki_pins.push(pin);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::private_ephemeral_base_dir;
    use grdr_model::enrolment::FleetTrust;

    const SERVER: &str = "https://fleet.guardrails.test";

    fn state_dir(label: &str) -> std::path::PathBuf {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-server-pins-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        ensure_dir_secure(&dir, false).expect("state dir");
        dir
    }

    fn link(pins: &[&str]) -> FleetLink {
        FleetLink::Enrolled(EnrolledLink {
            server_url: SERVER.to_owned(),
            trust: FleetTrust {
                spki_pins: pins.iter().map(|p| (*p).to_owned()).collect(),
                ..FleetTrust::default()
            },
        })
    }

    fn pins_of(link: &FleetLink) -> Vec<String> {
        match link {
            FleetLink::Enrolled(fleet) => fleet.trust.spki_pins.clone(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn published_pins_extend_a_pinning_link_of_the_same_server_only() {
        let dir = state_dir("extend");
        let (current, next) = ("a".repeat(64), "b".repeat(64));
        assert!(
            store_published_pins(&dir, SERVER, vec![current.clone(), next.clone()]).expect("store")
        );
        assert!(
            !store_published_pins(&dir, SERVER, vec![current.clone(), next.clone()])
                .expect("store again"),
            "unchanged pins are not rewritten"
        );

        let extended = with_published_pins(&dir, link(&[&current]));
        assert_eq!(pins_of(&extended), vec![current.clone(), next.clone()]);

        let unpinned = with_published_pins(&dir, link(&[]));
        assert!(
            pins_of(&unpinned).is_empty(),
            "a reply never turns pinning on"
        );

        store_published_pins(&dir, "https://other.guardrails.test", vec![next.clone()])
            .expect("store other server");
        assert_eq!(
            pins_of(&with_published_pins(&dir, link(&[&current]))),
            vec![current],
            "pins of another server are not applied"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_tampered_pins_file_is_ignored() {
        let dir = state_dir("tampered");
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &dir.join(SERVER_PINS_FILE),
            format!(r#"{{"server_url":"{SERVER}","pins":["not-a-pin"]}}"#).as_bytes(),
        )
        .expect("write");
        let current = "a".repeat(64);
        assert_eq!(
            pins_of(&with_published_pins(&dir, link(&[&current]))),
            vec![current]
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
