// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::http::StatusCode;
use grdr_crypto::SigningKeypair;
use grdr_model::{CreateDeploymentKeyRequest, InstallProfile};

use super::FederationState;
use super::runtime::test_limits;
use super::tests::{send_json, test_security_config};
use crate::routes;
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

const ADMIT_PATH: &str = "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey";
const CONSOLE_TOKEN: &str = "console-secret";

#[tokio::test]
async fn a_key_of_each_install_profile_admits_a_device_with_that_profile() {
    let state = AppState::init(StorageBackend::Memory, false)
        .expect("state")
        .with_placed_fleet_key();
    let federation = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        federation,
    );

    for profile in InstallProfile::ALL {
        let key = state
            .create_deployment_key(
                DEFAULT_TENANT,
                CreateDeploymentKeyRequest {
                    label: format!("{profile} wave"),
                    wave: String::new(),
                    install_profile: Some(profile),
                    max_uses: 1,
                    ttl_days: 1,
                    requires_approval: false,
                    readers: Vec::new(),
                },
            )
            .await
            .expect("key");
        let device_id = format!("dev-profile-{profile}");
        let device_key = SigningKeypair::generate().expect("device key");
        let (status, body) = send_json(
            &app,
            "POST",
            ADMIT_PATH,
            Some(CONSOLE_TOKEN),
            &[],
            Some(serde_json::json!({
                "deployment_key_id": key.key.id,
                "device_id": device_id,
                "hostname": "host",
                "boot_id": "boot",
                "public_key_b64": device_key.public_key_b64(),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{profile}: {body}");
        assert_eq!(body["device"]["profile"], profile.as_str());
        let admitted = state
            .inner
            .read()
            .await
            .devices
            .iter()
            .find(|device| device.id == device_id)
            .map(|device| device.install_profile);
        assert_eq!(admitted, Some(profile));
    }
}
