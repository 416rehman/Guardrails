// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_model::{KeyPurpose, SigningKeypairExt as _};
use grdr_wire::enrolment_file::ServerIdentity;
use url::Url;
use zeroize::Zeroizing;

use super::*;
use crate::enrol_credential::tests::{SERVER, identity};

fn fleet_key(fleet: &SigningKeypair) -> TrustedKeyInfo {
    fleet.public_info_for(&KeyPurpose::fleet_delegable())
}

fn offer(fleet: &SigningKeypair, org: &str) -> EnrolmentOffer {
    EnrolmentOffer {
        deployment_id: "dep-fleet-1".into(),
        org_id: org.into(),
        fleet_keys: vec![fleet_key(fleet)],
        capture_level: CaptureLevel::Metadata,
        readers: vec!["security@example.test".into()],
        locked_rules: vec!["secrets.block".into()],
        requires_approval: true,
    }
}

fn material(identity: Option<ServerIdentity>, spki_pins: Vec<String>) -> JoinMaterial {
    JoinMaterial {
        origin: Url::parse(SERVER).expect("url"),
        token: Zeroizing::new("enrolment-key-1".into()),
        identity,
        spki_pins,
        key_from_file: false,
    }
}

#[test]
fn the_enrolment_file_key_is_the_root_and_a_foreign_signature_is_refused() {
    let fleet = SigningKeypair::generate().expect("key");
    let attacker = SigningKeypair::generate().expect("key");
    let material = material(Some(identity(&fleet, SERVER)), Vec::new());

    let genuine = offer(&fleet, "org_a").sign(&fleet).expect("sign");
    let root = offer_root(&material, &genuine, &Prompt::unattended()).expect("root");
    assert_eq!(root.public_key_b64, fleet.public_key_b64());
    assert_eq!(
        verified_offer(&material, &genuine, &root)
            .expect("offer")
            .org_id,
        "org_a"
    );

    // An offer signed by another key that lists itself is still checked against the file's key.
    let forged = offer(&attacker, "org_evil").sign(&attacker).expect("sign");
    let root = offer_root(&material, &forged, &Prompt::unattended()).expect("root");
    assert!(verified_offer(&material, &forged, &root).is_err());

    // Extra keys smuggled into a genuine offer break its signature.
    let mut padded = offer(&fleet, "org_a").sign(&fleet).expect("sign");
    padded.offer.fleet_keys.push(fleet_key(&attacker));
    assert!(verified_offer(&material, &padded, &fleet_key(&fleet)).is_err());
}

#[test]
fn an_offer_for_another_deployment_is_refused() {
    let fleet = SigningKeypair::generate().expect("key");
    let material = material(Some(identity(&fleet, SERVER)), Vec::new());
    let mut other = offer(&fleet, "org_a");
    other.deployment_id = "dep-other".into();
    let signed = other.sign(&fleet).expect("sign");
    assert!(verified_offer(&material, &signed, &fleet_key(&fleet)).is_err());
}

#[test]
fn without_a_file_only_a_pinned_channel_trusts_the_presented_key() {
    let fleet = SigningKeypair::generate().expect("key");
    let signed = offer(&fleet, "org_a").sign(&fleet).expect("sign");

    let pinned = material(None, vec!["ab".repeat(32)]);
    let root = offer_root(&pinned, &signed, &Prompt::unattended()).expect("pinned channel");
    assert!(verified_offer(&pinned, &signed, &root).is_ok());

    let unpinned = material(None, Vec::new());
    assert!(matches!(
        offer_root(&unpinned, &signed, &Prompt::unattended()),
        Err(EnrolCliError::Invalid(m)) if m.contains("GRDR-ENROL-0002")
    ));
}

#[test]
fn the_service_gets_the_offer_keys_and_the_handed_over_pins() {
    let fleet = SigningKeypair::generate().expect("key");
    let pin = "cd".repeat(32);
    let material = material(Some(identity(&fleet, SERVER)), vec![pin.clone()]);
    let offered = offer(&fleet, "org_a");
    let request = join_request(&material, &offered, true);
    assert_eq!(request.server_url, SERVER);
    assert_eq!(request.enrol_token, "enrolment-key-1");
    assert!(request.backfill_audit);
    assert_eq!(request.fleet_trust.pinned_keys, offered.fleet_keys);
    assert_eq!(request.fleet_trust.spki_pins, vec![pin]);
    assert_eq!(
        request.fleet_trust.deployment_id.as_deref(),
        Some("dep-fleet-1")
    );
    assert_eq!(
        request.fleet_trust.server_tls_anchors.as_deref(),
        Some("-----BEGIN CERTIFICATE-----")
    );
}

#[test]
fn the_terms_name_the_readers_rules_and_approval() {
    let fleet = SigningKeypair::generate().expect("key");
    let terms = describe_terms(&material(None, Vec::new()), &offer(&fleet, "org_a"));
    for expected in [
        "org_a",
        "security@example.test",
        "secrets.block",
        "metadata only",
        "administrator approves",
    ] {
        assert!(terms.contains(expected), "{expected} missing from {terms}");
    }
}

#[test]
fn a_join_the_server_already_enrolled_names_who_can_clear_it() {
    let plain = failure_message("GRDR-ENROL-0007", "timed out", false);
    assert_eq!(plain, "GRDR-ENROL-0007: timed out");
    let enrolled = failure_message("GRDR-ENROL-0007", "timed out", true);
    assert!(enrolled.starts_with("GRDR-ENROL-0007: timed out."));
    assert!(enrolled.contains("administrator releases it"));
    assert!(!enrolled.contains("  "), "{enrolled}");
}

#[test]
fn wait_and_send_waits_for_startup_and_stops_immediately_on_daemon_refusal() {
    let mut calls = 0u32;
    let ok = wait_and_send(Duration::from_millis(200), Duration::from_millis(5), || {
        calls = calls.saturating_add(1);
        if calls < 3 {
            Err("daemon offline: still starting".into())
        } else {
            Ok(LocalResponseFrame {
                request_id: "r1".into(),
                ok: true,
                ..LocalResponseFrame::default()
            })
        }
    })
    .expect("succeeds once daemon starts");
    assert!(ok.ok);
    assert_eq!(calls, 3);

    let mut refused_calls = 0u32;
    let refused = wait_and_send(Duration::from_millis(200), Duration::from_millis(5), || {
        refused_calls = refused_calls.saturating_add(1);
        Ok(LocalResponseFrame {
            request_id: "r2".into(),
            ok: false,
            error_code: "GRDR-DAEM-0004".into(),
            message: "refused".into(),
            ..LocalResponseFrame::default()
        })
    })
    .unwrap_err();
    assert_eq!(refused_calls, 1);
    assert!(refused.to_string().contains("GRDR-DAEM-0004"));

    let timed_out = wait_and_send(Duration::from_millis(15), Duration::from_millis(5), || {
        Err("inspect Unix endpoint before connect: missing".into())
    })
    .unwrap_err();
    assert!(timed_out.to_string().contains("not reachable"));
}

#[test]
fn fleet_key_prompt_names_the_signing_key_distinctly_from_tls() {
    let prompt = fleet_key_prompt("sha256:abcd");
    assert!(prompt.contains("fleet signing key fingerprint is sha256:abcd"));
    assert!(prompt.contains("Fleet signing key fingerprint"));
    assert!(prompt.contains("--server-fingerprint"));
}
