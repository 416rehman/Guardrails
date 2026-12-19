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
    assert_eq!(fleet.state.overview(DEFAULT_TENANT).await.total_devices, 2);

    age(&fleet, &quiet, 30).await;
    assert_eq!(lifecycle_of(&fleet, &quiet).await, "stale");
    assert_eq!(lifecycle_of(&fleet, &busy).await, "active");
    assert_eq!(fleet.state.overview(DEFAULT_TENANT).await.total_devices, 1);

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
