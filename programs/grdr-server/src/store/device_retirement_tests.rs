// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::http::StatusCode;
use grdr_model::enrolment::DeviceAdmission;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use super::super::device_admission::tests::{Fleet, admission};
use super::super::device_credentials::CODE_DEVICE_RETIRED;
use crate::auth::DEFAULT_TENANT;
use crate::device_auth_tests::{TestEndpoint, post};
use grdr_wire::device_request::CHECKIN_PATH;

const DAY: i64 = 86_400;

async fn enrol(fleet: &Fleet, name: &str) -> (TestEndpoint, String) {
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, name);
    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);
    (device, token)
}

async fn lifecycle_of(fleet: &Fleet, device: &TestEndpoint) -> String {
    let (status, body) = fleet.console("ListDevices", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|d| d["id"] == device.id.as_str())
        .map(|d| {
            d["lifecycle"]
                .as_str()
                .unwrap_or_default()
                .trim_start_matches("DEVICE_LIFECYCLE_")
                .to_lowercase()
        })
        .unwrap_or_default()
}

async fn checkin_refusal(fleet: &Fleet, device: &TestEndpoint) -> (StatusCode, Value) {
    let report = device.report("laptop-7");
    post(&fleet.app, device.request(CHECKIN_PATH, &report, None)).await
}

async fn age(fleet: &Fleet, device: &TestEndpoint, days: i64) {
    let mut guard = fleet.state.inner.write().await;
    let seen = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(days * DAY))
        .expect("past");
    guard
        .devices
        .iter_mut()
        .find(|d| d.id == device.id)
        .expect("device")
        .last_seen = seen;
}

#[tokio::test]
async fn a_retired_device_is_refused_with_the_reenrol_code_and_listed_as_retired() {
    let fleet = Fleet::new();
    let (device, token) = enrol(&fleet, "retire-me").await;
    assert_eq!(lifecycle_of(&fleet, &device).await, "active");

    let (status, body) = fleet
        .console("RetireDevice", json!({ "deviceIds": [device.id] }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["retiredDeviceIds"], json!([device.id]));

    let (status, refused) = checkin_refusal(&fleet, &device).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert!(refused.to_string().contains(CODE_DEVICE_RETIRED));
    assert_eq!(lifecycle_of(&fleet, &device).await, "retired");

    let guard = fleet.state.inner.read().await;
    let entry = guard
        .audit
        .iter()
        .find(|e| e.kind == "device.retired" && e.target == device.id)
        .expect("a retirement is audited");
    assert_eq!(entry.org_id.as_deref(), Some(DEFAULT_TENANT));
    assert!(!entry.actor.is_empty());
    drop(guard);

    let (status, back) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK, "enrolling again brings it back");
    assert_eq!(admission(&back.expect("reply")), DeviceAdmission::Admitted);
    assert_eq!(lifecycle_of(&fleet, &device).await, "active");
}

#[tokio::test]
async fn retiring_several_devices_is_all_or_none() {
    let fleet = Fleet::new();
    let (first, _) = enrol(&fleet, "bulk-one").await;
    let (second, _) = enrol(&fleet, "bulk-two").await;

    let (status, _) = fleet
        .console(
            "RetireDevice",
            json!({ "deviceIds": [first.id, "dev-unknown"] }),
        )
        .await;
    assert_ne!(status, StatusCode::OK, "an unknown device fails the call");
    assert_eq!(lifecycle_of(&fleet, &first).await, "active");

    let (status, body) = fleet
        .console(
            "RetireDevice",
            json!({ "deviceIds": [first.id, second.id] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(lifecycle_of(&fleet, &first).await, "retired");
    assert_eq!(lifecycle_of(&fleet, &second).await, "retired");

    let (_, again) = fleet
        .console("RetireDevice", json!({ "deviceIds": [first.id] }))
        .await;
    assert_eq!(
        again["retiredDeviceIds"]
            .as_array()
            .map(Vec::len)
            .unwrap_or_default(),
        0,
        "a device already retired is not retired twice"
    );
}

#[tokio::test]
async fn another_organisations_console_cannot_retire_a_device() {
    let fleet = Fleet::new();
    let token = fleet.key_in("org-other", false).await;
    let device = TestEndpoint::named(&fleet.state, "other-org-laptop");
    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = fleet
        .console("RetireDevice", json!({ "deviceIds": [device.id] }))
        .await;
    assert_ne!(status, StatusCode::OK);
    let (status, _) = checkin_refusal(&fleet, &device).await;
    assert_eq!(status, StatusCode::OK, "the device still checks in");
}

#[tokio::test]
async fn a_silent_device_turns_stale_and_leaves_the_active_totals() {
    let fleet = Fleet::new();
    let (quiet, _) = enrol(&fleet, "gone-quiet").await;
    let (busy, _) = enrol(&fleet, "still-here").await;
    assert_eq!(
        fleet
            .state
            .overview(DEFAULT_TENANT)
            .await
            .expect("overview")
            .total_devices,
        2
    );

    age(&fleet, &quiet, 30).await;
    assert_eq!(lifecycle_of(&fleet, &quiet).await, "stale");
    assert_eq!(lifecycle_of(&fleet, &busy).await, "active");
    assert_eq!(
        fleet
            .state
            .overview(DEFAULT_TENANT)
            .await
            .expect("overview")
            .total_devices,
        1
    );

    let (status, body) = fleet
        .console("ListDevices", json!({ "filter": "lifecycle = stale" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Vec<&str> = body["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert_eq!(listed, vec![quiet.id.as_str()]);
}

#[tokio::test]
async fn devices_stale_past_the_retire_threshold_are_retired_by_the_sweep() {
    let fleet = Fleet::new();
    let (quiet, _) = enrol(&fleet, "sweep-quiet").await;
    let (recent, _) = enrol(&fleet, "sweep-recent").await;
    {
        let mut guard = fleet.state.inner.write().await;
        let mut defaults = (*guard.defaults).clone();
        defaults.config.fleet.stale_after_days = 14;
        defaults.config.fleet.retire_after_stale_days = 7;
        guard.defaults = Arc::new(defaults);
    }
    age(&fleet, &quiet, 30).await;
    age(&fleet, &recent, 18).await;

    let retired = fleet
        .state
        .retire_silent_devices(Timestamp::now())
        .await
        .expect("sweep");
    assert_eq!(retired, 1);
    assert_eq!(lifecycle_of(&fleet, &quiet).await, "retired");
    assert_eq!(lifecycle_of(&fleet, &recent).await, "stale");
    let (status, _) = checkin_refusal(&fleet, &quiet).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_sweep_retires_nothing_while_no_retire_threshold_is_set() {
    let fleet = Fleet::new();
    let (quiet, _) = enrol(&fleet, "never-retired").await;
    age(&fleet, &quiet, 400).await;
    let retired = fleet
        .state
        .retire_silent_devices(Timestamp::now())
        .await
        .expect("sweep");
    assert_eq!(retired, 0);
    assert_eq!(lifecycle_of(&fleet, &quiet).await, "stale");
}

#[tokio::test]
async fn leaving_retires_the_device_and_the_server_refuses_it_afterwards() {
    let fleet = Fleet::new();
    let (device, token) = enrol(&fleet, "leaves-for-good").await;

    let (status, reply) = fleet.device_call(&device, None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        admission(&reply.expect("reply")),
        DeviceAdmission::Released,
        "the reply still returns it to standalone"
    );
    assert_eq!(lifecycle_of(&fleet, &device).await, "retired");
    let (status, _) = checkin_refusal(&fleet, &device).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK, "a deployment key brings it back");
}

#[test]
fn silence_bounds_come_from_the_limits_file() {
    let limits = grdr_schema::limits::load_embedded_limits().expect("limits");
    let bounds = &limits.server.enrolment;
    let fleet = |stale: u32, retire: u32| grdr_schema::defaults::FleetDefaults {
        stale_after_days: stale,
        retire_after_stale_days: retire,
    };
    assert!(super::SilencePolicy::from_defaults(&fleet(14, 0), bounds).is_ok());
    assert!(
        super::SilencePolicy::from_defaults(&fleet(bounds.stale_after_days_max + 1, 0), bounds)
            .is_err()
    );
    assert!(
        super::SilencePolicy::from_defaults(
            &fleet(14, bounds.retire_after_stale_days_max + 1),
            bounds
        )
        .is_err()
    );
}

#[tokio::test]
async fn revoked_and_reenrolling_devices_cannot_be_retired_or_counted_or_reenrolled_with_old_key() {
    use super::super::device_credentials::{CredentialStatus, RetiredPriorStatus};

    let fleet = Fleet::new();
    let (revoked, token) = enrol(&fleet, "revoked-dev").await;
    let (reenrol, _) = enrol(&fleet, "reenrol-dev").await;
    let replacement = grdr_crypto::SigningKeypair::generate().expect("replacement");
    let replacement_info = grdr_model::TrustedKeyInfo::device_key(
        replacement.key_id().to_owned(),
        replacement.public_key_b64(),
    );
    fleet
        .state
        .revoke_endpoint(DEFAULT_TENANT, &revoked.id)
        .await
        .expect("revoke");
    fleet
        .state
        .revoke_endpoint(DEFAULT_TENANT, &reenrol.id)
        .await
        .expect("revoke second");
    fleet
        .state
        .allow_endpoint_reenrolment(DEFAULT_TENANT, &reenrol.id, &replacement_info)
        .await
        .expect("allow reenrol");

    assert_eq!(
        fleet
            .state
            .overview(DEFAULT_TENANT)
            .await
            .expect("overview")
            .total_devices,
        0
    );
    age(&fleet, &revoked, 400).await;
    age(&fleet, &reenrol, 400).await;
    {
        let mut guard = fleet.state.inner.write().await;
        let mut defaults = (*guard.defaults).clone();
        defaults.config.fleet.stale_after_days = 14;
        defaults.config.fleet.retire_after_stale_days = 7;
        guard.defaults = Arc::new(defaults);
    }
    assert_eq!(
        fleet
            .state
            .retire_silent_devices(Timestamp::now())
            .await
            .expect("sweep"),
        0
    );
    for dev in [&revoked, &reenrol] {
        let (status, body) = fleet
            .console("RetireDevice", json!({ "deviceIds": [dev.id] }))
            .await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(body.to_string().contains("GRDR-ENROL-0010"), "{body}");
        let (enrol_status, _) = fleet.device_call(dev, Some(&token), false).await;
        assert_eq!(enrol_status, StatusCode::FORBIDDEN);
    }
    let creds = fleet.state.credentials().expect("creds");
    assert!(matches!(
        creds.devices[&revoked.id].status,
        CredentialStatus::Revoked
    ));
    assert!(matches!(
        creds.devices[&reenrol.id].status,
        CredentialStatus::ReenrolmentAllowed(_)
    ));
    drop(creds);

    // Even a Retired record whose prior_status is Other refuses same-key re-enrolment.
    let (legacy_ret, legacy_token) = enrol(&fleet, "legacy-retired").await;
    fleet
        .state
        .update_credentials(|creds| {
            creds.devices.get_mut(&legacy_ret.id).expect("dev").status =
                CredentialStatus::Retired {
                    at: Timestamp::now(),
                    by: "admin".into(),
                    prior_status: RetiredPriorStatus::Other,
                };
            Ok(())
        })
        .expect("update");
    let (status, _) = fleet
        .device_call(&legacy_ret, Some(&legacy_token), false)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn retired_checkin_refusal_is_fleet_signed_with_reenrol_required() {
    use tower::ServiceExt as _;

    let fleet = Fleet::new();
    let (device, _) = enrol(&fleet, "signed-refusal").await;
    let (status, _) = fleet
        .console("RetireDevice", json!({ "deviceIds": [device.id] }))
        .await;
    assert_eq!(status, StatusCode::OK);

    let report = device.report("laptop-sig");
    let response = fleet
        .app
        .clone()
        .oneshot(device.request(CHECKIN_PATH, &report, None))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    for header in [
        grdr_wire::fleet_response::HEADER_CONTENT_DIGEST,
        grdr_wire::fleet_response::HEADER_SIGNATURE_INPUT,
        grdr_wire::fleet_response::HEADER_SIGNATURE,
    ] {
        assert!(
            response.headers().contains_key(header),
            "missing fleet signature header {header}"
        );
    }
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains(CODE_DEVICE_RETIRED), "{text}");
    assert!(text.contains("REENROL_REQUIRED"), "{text}");
}

#[tokio::test]
async fn cross_org_same_key_reenrol_and_invalid_instance_bindings_are_refused() {
    let fleet = Fleet::new();
    let (active, _) = enrol(&fleet, "bind-active").await;
    let (retired, _) = enrol(&fleet, "bind-retired").await;
    let (revoked, _) = enrol(&fleet, "bind-revoked").await;
    let (released, _) = enrol(&fleet, "bind-released").await;
    let pending_key = fleet.key(DEFAULT_TENANT, true, 1).await;
    let pending = TestEndpoint::named(&fleet.state, "bind-pending");
    let (st, _) = fleet.device_call(&pending, Some(&pending_key), false).await;
    assert_eq!(st, StatusCode::OK);

    fleet
        .state
        .retire_devices(
            DEFAULT_TENANT,
            std::slice::from_ref(&retired.id),
            &super::Retirer::SilenceSweep,
        )
        .await
        .expect("retire");
    fleet
        .state
        .revoke_endpoint(DEFAULT_TENANT, &revoked.id)
        .await
        .expect("revoke");
    fleet
        .state
        .release_device(DEFAULT_TENANT, &released.id, "admin")
        .await
        .expect("release");

    // respond.device_orgs-only entry without a credential must never pass enrolment or assurance.
    {
        let mut guard = fleet.state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-fallback-only".into(), DEFAULT_TENANT.into());
        let mut fake = guard
            .devices
            .iter()
            .find(|d| d.id == active.id)
            .expect("active")
            .clone();
        fake.id = "dev-fallback-only".into();
        fake.install_profile = grdr_model::InstallProfile::Protected;
        fake.hook_effective = true;
        guard.devices.push(fake);
    }

    assert!(
        fleet
            .state
            .is_device_enrolled_in(DEFAULT_TENANT, &active.id)
            .expect("check")
    );
    for dev_id in [
        retired.id.as_str(),
        revoked.id.as_str(),
        released.id.as_str(),
        pending.id.as_str(),
        "dev-fallback-only",
    ] {
        assert!(
            !fleet
                .state
                .is_device_enrolled_in(DEFAULT_TENANT, dev_id)
                .expect("check"),
            "{dev_id} must not be bindable"
        );
    }
    let guard = fleet.state.inner.read().await;
    let assurance = fleet
        .state
        .measured_device_assurance(&guard, DEFAULT_TENANT)
        .expect("assurance");
    assert!(!assurance.contains_key("dev-fallback-only"));
    drop(guard);

    // Cross-org same-key re-enrolment of Retired or Released device must fail.
    let other_token = fleet.key_in("org-other", false).await;
    for dev in [&retired, &released] {
        let (st, _) = fleet.device_call(dev, Some(&other_token), false).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn restore_helpers_do_not_clobber_concurrent_changes() {
    use super::super::device_credentials::{CredentialStatus, RetiredPriorStatus};

    let fleet = Fleet::new();
    let (dev, _) = enrol(&fleet, "race-restore").await;
    let written = CredentialStatus::Retired {
        at: Timestamp::now(),
        by: "replica-a".into(),
        prior_status: RetiredPriorStatus::Active,
    };
    fleet
        .state
        .update_credentials(|creds| {
            creds.devices.get_mut(&dev.id).expect("dev").status = CredentialStatus::Revoked;
            Ok(())
        })
        .expect("concurrent revoke");
    fleet
        .state
        .restore_statuses(std::collections::BTreeMap::from([(
            dev.id.clone(),
            super::StatusTransition {
                before: CredentialStatus::Active,
                after: written,
            },
        )]))
        .expect("restore");
    assert!(matches!(
        fleet.state.credentials().expect("creds").devices[&dev.id].status,
        CredentialStatus::Revoked
    ));
}

#[test]
fn retire_device_ids_are_trimmed_deduped_and_bounded() {
    use crate::confirm::ConfirmRequestTarget as _;
    use grdr_proto::api::inventory::RetireDeviceRequest;
    use grdr_proto::common::find_method;

    let limits = grdr_schema::limits::load_embedded_limits().expect("limits");
    let ids = vec![" dev-1 ".to_owned(), "dev-1".to_owned(), "dev-2".to_owned()];
    assert_eq!(
        super::normalize_retire_device_ids(&ids, 2).expect("valid"),
        vec!["dev-1", "dev-2"]
    );
    assert!(super::normalize_retire_device_ids(&[" ".to_owned()], 2).is_err());
    assert!(
        super::normalize_retire_device_ids(&["a".to_owned(), "b".to_owned(), "c".to_owned()], 2)
            .is_err()
    );

    let req = RetireDeviceRequest {
        device_ids: vec![" dev-1 ".to_owned(), "dev-1".to_owned()],
        ..Default::default()
    };
    assert!(req.validate_target(&limits).is_ok());
    let desc = find_method("/grdr.api.inventory.v1alpha1.InventoryService/RetireDevice")
        .expect("descriptor");
    assert_eq!(req.preview_summary(desc), "Retire enrolled device dev-1");
    assert_eq!(req.expected_typed_name().as_deref(), Some("dev-1"));

    let blank = RetireDeviceRequest {
        device_ids: vec!["   ".to_owned()],
        ..Default::default()
    };
    assert!(blank.validate_target(&limits).is_err());
}

#[tokio::test]
async fn require_device_admin_for_prefers_credentials_over_device_orgs() {
    let fleet = Fleet::new();
    let other_token = fleet.key_in("org-other", false).await;
    let dev = TestEndpoint::named(&fleet.state, "cred-wins");
    let (st, _) = fleet.device_call(&dev, Some(&other_token), false).await;
    assert_eq!(st, StatusCode::OK);
    fleet
        .state
        .inner
        .write()
        .await
        .respond
        .device_orgs
        .insert(dev.id.clone(), DEFAULT_TENANT.into());

    let auth = crate::auth::AuthContext {
        principal_id: "usr-admin".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    assert!(
        crate::device_auth::require_device_admin_for(&fleet.state, &auth, &dev.id)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn inactive_reenrolment_respects_org_cap_and_released_devices_have_no_assurance() {
    use grdr_model::SigningKeypairExt as _;

    use super::super::device_credentials::{
        CredentialStatus, RetiredPriorStatus, check_enrol_slot,
    };

    let fleet = Fleet::new();
    let (retired, _) = enrol(&fleet, "cap-retired").await;
    let (released, _) = enrol(&fleet, "cap-released").await;
    let (reenrol, _) = enrol(&fleet, "cap-reenrol").await;
    let (_active, _) = enrol(&fleet, "cap-active").await;
    let replacement = grdr_crypto::SigningKeypair::generate()
        .expect("replacement")
        .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
    let mut creds = fleet.state.credentials().expect("creds");
    creds.devices.get_mut(&retired.id).expect("retired").status = CredentialStatus::Retired {
        at: Timestamp::now(),
        by: "admin".into(),
        prior_status: RetiredPriorStatus::Active,
    };
    creds
        .devices
        .get_mut(&released.id)
        .expect("released")
        .admission = DeviceAdmission::Released;
    creds.devices.get_mut(&reenrol.id).expect("reenrol").status =
        CredentialStatus::ReenrolmentAllowed(replacement.clone());
    fleet
        .state
        .update_credentials(|current| {
            *current =
                serde_json::from_value(serde_json::to_value(&creds).expect("ser")).expect("de");
            Ok(())
        })
        .expect("persist");

    let retired_key = creds.devices[&retired.id].key.clone();
    let released_key = creds.devices[&released.id].key.clone();
    assert!(check_enrol_slot(&creds, DEFAULT_TENANT, &retired.id, &retired_key, true, 1).is_err());
    assert!(
        check_enrol_slot(&creds, DEFAULT_TENANT, &released.id, &released_key, true, 1).is_err()
    );
    assert!(check_enrol_slot(&creds, DEFAULT_TENANT, &reenrol.id, &replacement, true, 1).is_err());
    assert!(check_enrol_slot(&creds, DEFAULT_TENANT, &retired.id, &retired_key, true, 2).is_ok());

    let guard = fleet.state.inner.read().await;
    let assurance = fleet
        .state
        .measured_device_assurance(&guard, DEFAULT_TENANT)
        .expect("assurance");
    assert!(!assurance.contains_key(&released.id));
    drop(guard);

    let other_org_auth = crate::auth::AuthContext {
        principal_id: "usr-other".into(),
        tenant_id: "org-other".into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    let existing =
        crate::device_auth::require_device_admin_for(&fleet.state, &other_org_auth, &released.id)
            .await
            .expect_err("other org existing");
    let missing = crate::device_auth::require_device_admin_for(
        &fleet.state,
        &other_org_auth,
        "dev-nonexistent-id",
    )
    .await
    .expect_err("other org missing");
    assert_eq!(existing.code, grdr_model::error::CODE_NOT_FOUND);
    assert_eq!(existing.code, missing.code);
    assert_eq!(existing.message, missing.message);
    assert!(!existing.message.contains(&released.id));
}
