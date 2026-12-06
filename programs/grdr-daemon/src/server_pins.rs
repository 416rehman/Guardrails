// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Server certificate pins the fleet server published in verified check-in replies: its serving
//! key and, while one is staged, the next one. They only apply to a device that already pins its
//! server and never turn pinning on, so a server behind a TLS-terminating proxy cannot lock its
//! devices out with the pins of its own certificate.
//!
//! A pin of the enrolment record that the server once published is the server's own key. Once a
//! signed reply no longer publishes it, the server has switched away from it, and the device stops
//! accepting it, so a key withdrawn after a compromise is refused. Record pins the server never
//! published, such as a proxy's, are kept. The stored state is bound to the enrolment, so a device
//! enrolled again starts from its new record.

use std::path::Path;

use serde::{Deserialize, Serialize};

use grdr_model::ServerTlsReport;
use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE, canonical_spki_pin};
use grdr_store_local::fs_hardening::reject_traversal;
use grdr_wire::limits::embedded_limits;

use crate::dir_guard::{DirTrust, ensure_dir_secure};
use crate::enrolment_record::{EnrolledLink, FleetLink, read_trusted_file};

pub(crate) const SERVER_PINS_FILE: &str = "server-tls-pins.json";

/// What the device learned from its server's verified replies, for one enrolment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PublishedPins {
    binding: String,
    serving: String,
    next: Option<String>,
    /// Record pins the server has published: its own keys.
    own: Vec<String>,
}

/// The enrolment the published pins apply to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinBasis {
    binding: String,
    record_pins: Vec<String>,
}

/// What the daemon knows about server certificate pins between the uplink and check-ins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerPinState {
    /// Set while the device pins its server.
    pub basis: Option<PinBasis>,
    /// What the next check-in reports.
    pub report: Option<ServerTlsReport>,
    /// Pins from a verified reply that are not yet written for the next uplink start.
    pub published: Option<Vec<String>>,
}

/// The pins the uplink enforces for `link`, and what check-ins report about them. `keep` lists
/// local pin overrides, which a reply never withdraws.
pub(crate) fn with_published_pins(
    state_dir: &Path,
    link: FleetLink,
    keep: &[String],
) -> (FleetLink, ServerPinState) {
    let FleetLink::Enrolled(mut fleet) = link else {
        return (link, ServerPinState::default());
    };
    if fleet.trust.spki_pins.is_empty() {
        let report = ServerTlsReport::default();
        return (
            FleetLink::Enrolled(fleet),
            ServerPinState {
                report: Some(report),
                ..ServerPinState::default()
            },
        );
    }
    let keep: Vec<String> = keep
        .iter()
        .filter_map(|pin| canonical_spki_pin(pin))
        .collect();
    let basis = PinBasis::of(state_dir, &fleet, &keep);
    let published = match read_published(state_dir) {
        Ok(Some(published)) if published.binding == basis.binding => Some(published),
        Ok(Some(_)) => {
            discard_published(state_dir);
            None
        }
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(error = %err, "ignoring the stored server certificate pins");
            None
        }
    };
    let accepted = published.as_ref().map_or_else(Vec::new, |published| {
        apply(&mut fleet, published, &keep);
        published.publishes()
    });
    let report = ServerTlsReport {
        pinning: true,
        accepted_pins: accepted,
    };
    (
        FleetLink::Enrolled(fleet),
        ServerPinState {
            basis: Some(basis),
            report: Some(report),
            published: None,
        },
    )
}

/// Merges the pins a verified reply published into what the device knows. Returns whether the
/// stored state changed. A reply that publishes no pins changes nothing.
pub(crate) fn store_published_pins(
    state_dir: &Path,
    dir_trust: DirTrust,
    basis: &PinBasis,
    pins: &[String],
) -> Result<bool, String> {
    let Some(serving) = pins.first().cloned() else {
        return Ok(false);
    };
    let previous = read_published(state_dir)
        .ok()
        .flatten()
        .filter(|previous| previous.binding == basis.binding);
    let next = match pins.get(1) {
        Some(next) => Some(next.clone()),
        None => previous
            .as_ref()
            .filter(|previous| previous.serving == serving)
            .and_then(|previous| previous.next.clone()),
    };
    let mut own = previous
        .as_ref()
        .map_or_else(Vec::new, |previous| previous.own.clone());
    for pin in &basis.record_pins {
        if pins.contains(pin) && !own.contains(pin) {
            own.push(pin.clone());
        }
    }
    let updated = PublishedPins {
        binding: basis.binding.clone(),
        serving,
        next,
        own,
    };
    if previous.as_ref() == Some(&updated) {
        return Ok(false);
    }
    reject_traversal(state_dir)?;
    ensure_dir_secure(state_dir, false, dir_trust)?;
    let bytes = serde_json::to_vec(&updated).map_err(|e| format!("encode server pins: {e}"))?;
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &state_dir.join(SERVER_PINS_FILE),
        &bytes,
    )?;
    Ok(true)
}

impl PinBasis {
    /// Binds the state to the server, the enrolment time and the record's pins, so enrolling
    /// again, or a record with other pins, starts afresh. Local overrides do not count.
    fn of(state_dir: &Path, fleet: &EnrolledLink, keep: &[String]) -> Self {
        let mut record_pins: Vec<String> = fleet
            .trust
            .spki_pins
            .iter()
            .filter_map(|pin| canonical_spki_pin(pin))
            .filter(|pin| !keep.contains(pin))
            .collect();
        record_pins.sort();
        record_pins.dedup();
        let enrolled_at = enrolled_at(state_dir).unwrap_or_default();
        let binding = grdr_crypto::sha256_hex(
            format!(
                "{}\n{enrolled_at}\n{}",
                fleet.server_url,
                record_pins.join(",")
            )
            .as_bytes(),
        );
        Self {
            binding,
            record_pins,
        }
    }
}

impl PublishedPins {
    fn publishes(&self) -> Vec<String> {
        std::iter::once(self.serving.clone())
            .chain(self.next.clone())
            .collect()
    }
}

/// Enforces the record's pins without the server keys it withdrew, plus the published ones.
fn apply(fleet: &mut EnrolledLink, published: &PublishedPins, keep: &[String]) {
    let current = published.publishes();
    let withdrawn = |pin: &String| {
        canonical_spki_pin(pin).is_some_and(|pin| {
            published.own.contains(&pin) && !current.contains(&pin) && !keep.contains(&pin)
        })
    };
    fleet.trust.spki_pins.retain(|pin| !withdrawn(pin));
    for pin in current {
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

fn enrolled_at(state_dir: &Path) -> Option<String> {
    let max_bytes = embedded_limits().ok()?.enrolment_record_max_bytes;
    let raw = read_trusted_file(&state_dir.join(ENROLMENT_RECORD_FILE), max_bytes).ok()??;
    match serde_json::from_str::<DeviceLifecycleState>(&raw).ok()? {
        DeviceLifecycleState::Enrolled { joined_at, .. } => Some(joined_at.to_string()),
        DeviceLifecycleState::Standalone { .. } | DeviceLifecycleState::Enrolling { .. } => None,
    }
}

fn read_published(state_dir: &Path) -> Result<Option<PublishedPins>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let Some(raw) = read_trusted_file(&state_dir.join(SERVER_PINS_FILE), max_bytes)? else {
        return Ok(None);
    };
    let published: PublishedPins =
        serde_json::from_str(&raw).map_err(|e| format!("server pins file is invalid: {e}"))?;
    let valid = |pin: &String| canonical_spki_pin(pin).as_ref() == Some(pin);
    if !valid(&published.serving)
        || !published.next.iter().all(valid)
        || !published.own.iter().all(valid)
    {
        return Err("server pins file holds an invalid pin".to_owned());
    }
    Ok(Some(published))
}

fn discard_published(state_dir: &Path) {
    match std::fs::remove_file(state_dir.join(SERVER_PINS_FILE)) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(error = %err, "could not remove stale server certificate pins"),
    }
}

#[cfg(test)]
#[path = "server_pins_tests.rs"]
mod tests;
