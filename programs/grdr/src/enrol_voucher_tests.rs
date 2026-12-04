// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;

use crate::egress::NetworkMode;
use grdr_model::enrolment::DeviceLifecycleState;

use crate::enrol::{JoinOptions, execute_join};

#[test]
fn join_keeps_the_person_a_voucher_was_issued_for() {
    let dir = crate::fs_safe::private_test_base_dir()
        .join(format!("grdr-enrol-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).unwrap();
    let voucher = dir.join("voucher.json");
    fs::write(
        &voucher,
        br#"{"token":"voucher-token-123","enrolled_user":" dana@acme.example "}"#,
    )
    .unwrap();
    let joined = execute_join(&JoinOptions {
        server: "https://server.example.test".into(),
        enrol_file: Some(voucher),
        readers: vec![],
        packs_dir: None,
        backfill: false,
        network_mode: NetworkMode::Standard,
        allow_patterns: vec![],
        state_dir: Some(dir.clone()),
    })
    .unwrap();
    match joined {
        DeviceLifecycleState::Enrolled { enrolled_user, .. } => {
            assert_eq!(enrolled_user.as_deref(), Some("dana@acme.example"));
        }
        other => panic!("expected an enrolled device, found {other:?}"),
    }
    let token_only = dir.join("token.txt");
    fs::write(&token_only, b"plain-enrol-token-1").unwrap();
    let again = execute_join(&JoinOptions {
        server: "https://server.example.test".into(),
        enrol_file: Some(token_only),
        readers: vec![],
        packs_dir: None,
        backfill: false,
        network_mode: NetworkMode::Standard,
        allow_patterns: vec![],
        state_dir: Some(dir),
    })
    .unwrap();
    assert!(matches!(
        again,
        DeviceLifecycleState::Enrolled {
            enrolled_user: None,
            ..
        }
    ));
}
