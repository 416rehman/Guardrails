// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use crate::dir_guard::{ensure_dir_secure, private_ephemeral_base_dir};
use crate::enrolment_record::fixtures::{enrolled, record_json};
use grdr_model::enrolment::FleetTrust;
use jiff::Timestamp;

const SERVER: &str = "https://fleet.guardrails.test";

struct Device {
    dir: std::path::PathBuf,
}

impl Device {
    fn new(label: &str) -> Self {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-server-pins-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        ensure_dir_secure(&dir, false, DirTrust::UserOwned).expect("state dir");
        Self { dir }
    }

    fn enrol(&self, pins: &[&str], joined_at: Timestamp) {
        let mut record = enrolled(SERVER, trust(pins));
        if let DeviceLifecycleState::Enrolled { joined_at: at, .. } = &mut record {
            *at = joined_at;
        }
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &self.dir.join(ENROLMENT_RECORD_FILE),
            record_json(&record).as_bytes(),
        )
        .expect("record");
    }

    /// The pins the next uplink enforces and the check-in report.
    fn launch(&self, pins: &[&str], keep: &[&str]) -> (Vec<String>, ServerPinState) {
        let keep: Vec<String> = keep.iter().map(|p| (*p).to_owned()).collect();
        let (link, state) = with_published_pins(&self.dir, link(pins), &keep);
        (pins_of(&link), state)
    }

    /// Takes a verified reply that published `published`.
    fn reply(&self, pins: &[&str], keep: &[&str], published: &[&str]) {
        let (_, state) = self.launch(pins, keep);
        let basis = state.basis.expect("a pinning device");
        let published: Vec<String> = published.iter().map(|p| (*p).to_owned()).collect();
        store_published_pins(&self.dir, DirTrust::UserOwned, &basis, &published).expect("store");
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn trust(pins: &[&str]) -> FleetTrust {
    FleetTrust {
        spki_pins: pins.iter().map(|p| (*p).to_owned()).collect(),
        ..FleetTrust::default()
    }
}

fn link(pins: &[&str]) -> FleetLink {
    FleetLink::Enrolled(EnrolledLink {
        server_url: SERVER.to_owned(),
        server_org_id: None,
        trust: trust(pins),
    })
}

fn pins_of(link: &FleetLink) -> Vec<String> {
    match link {
        FleetLink::Enrolled(fleet) => fleet.trust.spki_pins.clone(),
        _ => Vec::new(),
    }
}

fn pin(c: char) -> String {
    c.to_string().repeat(64)
}

#[test]
fn published_pins_extend_a_pinning_link_and_never_turn_pinning_on() {
    let device = Device::new("extend");
    let (a, b) = (pin('a'), pin('b'));
    device.enrol(&[&a], Timestamp::UNIX_EPOCH);
    let (before, state) = device.launch(&[&a], &[]);
    assert_eq!(before, std::slice::from_ref(&a));
    let report = state.report.expect("report");
    assert!(report.pinning && report.accepted_pins.is_empty());

    device.reply(&[&a], &[], &[&a, &b]);
    let (enforced, state) = device.launch(&[&a], &[]);
    assert_eq!(enforced, [a.clone(), b.clone()]);
    assert_eq!(
        state.report.expect("report").accepted_pins,
        [a.clone(), b.clone()]
    );

    let (unpinned, state) = with_published_pins(&device.dir, link(&[]), &[]);
    assert!(
        pins_of(&unpinned).is_empty(),
        "a reply never turns pinning on"
    );
    assert_eq!(state.report, Some(ServerTlsReport::default()));
    assert_eq!(state.basis, None);
}

#[test]
fn a_switched_server_key_from_the_record_is_refused_after_the_reply_withdraws_it() {
    let device = Device::new("withdraw");
    let (a, b) = (pin('a'), pin('b'));
    device.enrol(&[&a], Timestamp::UNIX_EPOCH);
    device.reply(&[&a], &[], &[&a]);
    device.reply(&[&a], &[], &[&a, &b]);
    device.reply(&[&a], &[], &[&b]);
    let (enforced, state) = device.launch(&[&a], &[]);
    assert_eq!(
        enforced,
        std::slice::from_ref(&b),
        "the compromised record key is no longer accepted"
    );
    assert_eq!(state.report.expect("report").accepted_pins, [b]);
}

#[test]
fn a_record_pin_the_server_never_published_is_kept_like_a_proxy_pin() {
    let device = Device::new("proxy");
    let (proxy, a, b) = (pin('e'), pin('a'), pin('b'));
    device.enrol(&[&proxy], Timestamp::UNIX_EPOCH);
    device.reply(&[&proxy], &[], &[&a]);
    device.reply(&[&proxy], &[], &[&b]);
    let (enforced, _) = device.launch(&[&proxy], &[]);
    assert_eq!(enforced, [proxy, b]);
}

#[test]
fn a_staged_key_is_kept_while_replicas_disagree_until_the_serving_key_changes() {
    let device = Device::new("flap");
    let (a, b) = (pin('a'), pin('b'));
    device.enrol(&[&a], Timestamp::UNIX_EPOCH);
    device.reply(&[&a], &[], &[&a, &b]);
    device.reply(&[&a], &[], &[&a]);
    let (enforced, _) = device.launch(&[&a], &[]);
    assert_eq!(
        enforced,
        [a.clone(), b.clone()],
        "no flapping between replicas"
    );
}

#[test]
fn enrolling_again_discards_what_the_old_enrolment_learned() {
    let device = Device::new("reenrol");
    let (a, b) = (pin('a'), pin('b'));
    device.enrol(&[&a], Timestamp::UNIX_EPOCH);
    device.reply(&[&a], &[], &[&a]);
    device.reply(&[&a], &[], &[&a, &b]);

    device.enrol(&[&b], Timestamp::now());
    let (enforced, state) = device.launch(&[&b], &[]);
    assert_eq!(
        enforced,
        std::slice::from_ref(&b),
        "the stale published pins do not apply"
    );
    assert!(state.report.expect("report").accepted_pins.is_empty());
    assert!(!device.dir.join(SERVER_PINS_FILE).exists());

    device.enrol(&[&a], Timestamp::now());
    let (enforced, _) = device.launch(&[&a], &[]);
    assert_eq!(enforced, [a], "the same pins enrolled again start afresh");
}

#[test]
fn local_overrides_are_never_withdrawn_and_the_report_lists_published_pins_only() {
    let device = Device::new("overrides");
    let (a, b, c, d, e) = (pin('a'), pin('b'), pin('c'), pin('d'), pin('e'));
    device.enrol(&[&a, &b], Timestamp::UNIX_EPOCH);
    let enforced_by = [a.as_str(), b.as_str(), c.as_str()];
    device.reply(&enforced_by, &[&c], &[&c, &d]);
    device.reply(&enforced_by, &[&c], &[&d, &e]);
    let (enforced, state) = device.launch(&enforced_by, &[&c]);
    assert_eq!(enforced, [a, b, c, d.clone(), e.clone()]);
    let report = state.report.expect("report");
    assert_eq!(
        report.accepted_pins,
        [d, e],
        "five enforced pins report only the two published ones, within server_tls_pins"
    );
}

#[test]
fn a_tampered_pins_file_is_ignored() {
    let device = Device::new("tampered");
    let a = pin('a');
    device.enrol(&[&a], Timestamp::UNIX_EPOCH);
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &device.dir.join(SERVER_PINS_FILE),
        br#"{"binding":"x","serving":"not-a-pin","next":null,"own":[]}"#,
    )
    .expect("write");
    assert_eq!(device.launch(&[&a], &[]).0, [a]);
}
