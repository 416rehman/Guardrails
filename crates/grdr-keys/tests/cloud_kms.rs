// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use grdr_keys::{
    AwsKms, CloudFault, GcpKms, KeyBackendConfig, KeyMode, KeyRing, OrgKeyState, open_key_port,
};
use grdr_ports::{KeyFailure, KeyPort, OrgId, SingleCtx};
use grdr_ports_testkit::assert_key_port_contract;
use grdr_schema::limits::{RetryPolicy, load_embedded_limits};

use support::cloud::{AWS_KEY_ARN, AwsKmsService, CloudKmsService, GCP_KEY_NAME, service};
use support::{TestClock, temp_dir};

const DAY_SECS: i64 = 86_400;

fn aws(service: &AwsKmsService) -> AwsKms<AwsKmsService> {
    AwsKms::new(service.clone(), AWS_KEY_ARN).unwrap()
}

fn gcp(service: &CloudKmsService) -> GcpKms<CloudKmsService> {
    GcpKms::new(service.clone(), GCP_KEY_NAME).unwrap()
}

#[test]
fn aws_kms_passes_port_kit() {
    let port = aws(&AwsKmsService::new());
    assert_eq!(port.key_ref(), format!("aws-kms:{AWS_KEY_ARN}"));
    port.verify().unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn gcp_kms_passes_port_kit() {
    let port = gcp(&CloudKmsService::new());
    assert_eq!(port.key_ref(), format!("gcp-kms:{GCP_KEY_NAME}"));
    port.verify().unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn aws_kms_refuses_a_key_that_could_drop_the_binding_or_is_not_the_named_key() {
    for (field, value) in [
        ("arn", "arn:aws:kms:eu-west-1:111122223333:key/other"),
        ("key_spec", "RSA_2048"),
        ("key_usage", "GENERATE_VERIFY_MAC"),
    ] {
        let svc = AwsKmsService::new();
        {
            let mut info = svc.0.info.lock().unwrap();
            match field {
                "arn" => info.arn = value.into(),
                "key_spec" => info.key_spec = value.into(),
                _ => info.key_usage = value.into(),
            }
        }
        assert_eq!(
            aws(&svc).verify().unwrap_err().failure,
            KeyFailure::Invalid,
            "{field}"
        );
    }
    let ignoring = aws(&AwsKmsService::ignoring_context());
    assert_eq!(ignoring.verify().unwrap_err().failure, KeyFailure::Invalid);

    let wrong = AwsKms::new(
        AwsKmsService::new(),
        "arn:aws:kms:eu-west-1:111122223333:key/absent",
    )
    .unwrap();
    assert_eq!(wrong.verify().unwrap_err().failure, KeyFailure::Invalid);

    let disabled = AwsKmsService::new();
    disabled.set_state("PendingDeletion");
    assert_eq!(
        aws(&disabled).verify().unwrap_err().failure,
        KeyFailure::Denied
    );
}

#[test]
fn gcp_kms_refuses_a_key_that_could_drop_the_binding() {
    let svc = CloudKmsService::new();
    *svc.0.purpose.lock().unwrap() = "ASYMMETRIC_DECRYPT".into();
    assert_eq!(gcp(&svc).verify().unwrap_err().failure, KeyFailure::Invalid);

    let svc = CloudKmsService::new();
    *svc.0.algorithm.lock().unwrap() = "RSA_DECRYPT_OAEP_2048_SHA256".into();
    assert_eq!(gcp(&svc).verify().unwrap_err().failure, KeyFailure::Invalid);

    let ignoring = gcp(&CloudKmsService::ignoring_aad());
    assert_eq!(ignoring.verify().unwrap_err().failure, KeyFailure::Invalid);

    let wrong = GcpKms::new(
        CloudKmsService::new(),
        "projects/grdr-test/locations/global/keyRings/grdr/cryptoKeys/absent",
    )
    .unwrap();
    assert_eq!(wrong.verify().unwrap_err().failure, KeyFailure::Invalid);

    let disabled = CloudKmsService::new();
    disabled.set_state("DISABLED");
    assert_eq!(
        gcp(&disabled).verify().unwrap_err().failure,
        KeyFailure::Denied
    );
}

#[test]
fn only_answers_about_the_key_itself_are_denied() {
    let svc = AwsKmsService::new();
    let port = aws(&svc);
    let wrapped = port.root_wrap(b"aad", b"secret").unwrap();
    for (fault, want) in [
        (service("ExpiredTokenException"), KeyFailure::Unavailable),
        (service("AccessDeniedException"), KeyFailure::Unavailable),
        (service("ThrottlingException"), KeyFailure::Unavailable),
        (
            CloudFault::Transport("connection refused".into()),
            KeyFailure::Unavailable,
        ),
    ] {
        svc.answer_all(Some(fault.clone()));
        let err = port.root_unwrap(b"aad", &wrapped).unwrap_err();
        assert_eq!(err.failure, want, "{fault:?}");
    }
    svc.answer_all(None);
    for state in ["Disabled", "PendingDeletion"] {
        svc.set_state(state);
        let err = port.root_unwrap(b"aad", &wrapped).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Denied, "{state}");
    }

    let svc = CloudKmsService::new();
    let port = gcp(&svc);
    let wrapped = port.root_wrap(b"aad", b"secret").unwrap();
    for code in ["UNAUTHENTICATED", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED"] {
        svc.answer_all(Some(service(code)));
        let err = port.root_unwrap(b"aad", &wrapped).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Unavailable, "{code}");
    }
    svc.answer_all(None);
    svc.set_state("DESTROYED");
    let err = port.root_unwrap(b"aad", &wrapped).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Denied);
}

#[test]
fn a_disabled_aws_key_takes_a_customer_managed_organisation_to_key_unavailable() {
    let svc = AwsKmsService::new();
    customer_key_drill(
        Arc::new(aws(&svc)),
        || svc.set_state("Disabled"),
        || {
            svc.set_state("Enabled");
        },
    );
}

#[test]
fn a_disabled_gcp_key_takes_a_customer_managed_organisation_to_key_unavailable() {
    let svc = CloudKmsService::new();
    customer_key_drill(
        Arc::new(gcp(&svc)),
        || svc.set_state("DISABLED"),
        || {
            svc.set_state("ENABLED");
        },
    );
}

#[test]
fn an_expired_credential_never_counts_toward_deletion() {
    let aws_svc = AwsKmsService::new();
    let gcp_svc = CloudKmsService::new();
    for (port, expire) in [
        (
            Arc::new(aws(&aws_svc)) as Arc<dyn KeyPort>,
            Box::new(|| aws_svc.answer_all(Some(service("ExpiredTokenException"))))
                as Box<dyn Fn()>,
        ),
        (
            Arc::new(gcp(&gcp_svc)),
            Box::new(|| gcp_svc.answer_all(Some(service("UNAUTHENTICATED")))),
        ),
    ] {
        let (ring, clock, org) = customer_ring(port);
        let ctx = SingleCtx::new(org.clone());
        let rec = ring
            .create_kek_version(&ctx, 1, KeyMode::CustomerManaged)
            .unwrap();
        expire();
        assert_eq!(
            ring.load_kek(&ctx, &rec).unwrap_err().failure,
            KeyFailure::Unavailable
        );
        let OrgKeyState::KeyUnavailable { since, failure, .. } = ring.state(&org).unwrap() else {
            panic!("expected key-unavailable");
        };
        assert_eq!(failure, KeyFailure::Unavailable);
        clock.advance_secs(i64::from(limits().revoked_to_deleting_days + 1) * DAY_SECS);
        assert!(ring.load_kek(&ctx, &rec).is_err());
        assert!(!ring.revocation_expired(&org, since).unwrap());
    }
}

/// Revokes the customer key: the organisation enters `key-unavailable` with `Denied`, the
/// deletion window runs from then, and restoring the key brings it back.
fn customer_key_drill(port: Arc<dyn KeyPort>, revoke: impl Fn(), restore: impl Fn()) {
    let (ring, clock, org) = customer_ring(port);
    let ctx = SingleCtx::new(org.clone());
    let rec = ring
        .create_kek_version(&ctx, 1, KeyMode::CustomerManaged)
        .unwrap();
    ring.load_kek(&ctx, &rec).unwrap();
    ring.evict(&org).unwrap();

    revoke();
    assert_eq!(
        ring.load_kek(&ctx, &rec).unwrap_err().failure,
        KeyFailure::Denied
    );
    let OrgKeyState::KeyUnavailable {
        since,
        failure,
        mode,
    } = ring.state(&org).unwrap()
    else {
        panic!("expected key-unavailable");
    };
    assert_eq!(
        (failure, mode),
        (KeyFailure::Denied, KeyMode::CustomerManaged)
    );
    clock.advance_secs(i64::from(limits().revoked_to_deleting_days) * DAY_SECS);
    assert!(ring.load_kek(&ctx, &rec).is_err());
    assert!(ring.revocation_expired(&org, since).unwrap());

    restore();
    ring.load_kek(&ctx, &rec).unwrap();
    assert_eq!(ring.state(&org).unwrap(), OrgKeyState::Available);
}

fn customer_ring(port: Arc<dyn KeyPort>) -> (KeyRing, Arc<TestClock>, OrgId) {
    let clock = Arc::new(TestClock::new());
    let retry = RetryPolicy {
        max_attempts: 2,
        initial_backoff_ms: 1,
        max_backoff_ms: 2,
        multiplier: 2.0,
        jitter: 0.0,
    };
    let ring = KeyRing::new(port.clone(), limits(), retry, clock.clone());
    let org = OrgId::new("org-cmk").unwrap();
    ring.set_customer_key(org.clone(), port).unwrap();
    (ring, clock, org)
}

fn limits() -> grdr_schema::limits::ServerKeysLimits {
    load_embedded_limits().unwrap().server.keys
}

#[test]
fn settings_name_the_key_and_refuse_aliases_and_partial_names_before_any_call() {
    let cfg: KeyBackendConfig = serde_json::from_str(&format!(
        r#"{{"backend":"aws_kms","key_arn":"{AWS_KEY_ARN}"}}"#
    ))
    .unwrap();
    assert_eq!(
        cfg,
        KeyBackendConfig::AwsKms {
            key_arn: AWS_KEY_ARN.into()
        }
    );
    let cfg: KeyBackendConfig = serde_json::from_str(&format!(
        r#"{{"backend":"gcp_kms","key_name":"{GCP_KEY_NAME}"}}"#
    ))
    .unwrap();
    assert_eq!(
        cfg,
        KeyBackendConfig::GcpKms {
            key_name: GCP_KEY_NAME.into()
        }
    );
    assert!(
        serde_json::from_str::<KeyBackendConfig>(r#"{"backend":"aws_kms","key_id":"x"}"#).is_err()
    );

    let dir = temp_dir();
    for cfg in [
        KeyBackendConfig::AwsKms {
            key_arn: "arn:aws:kms:eu-west-1:111122223333:alias/grdr-root".into(),
        },
        KeyBackendConfig::GcpKms {
            key_name: format!("{GCP_KEY_NAME}/cryptoKeyVersions/1"),
        },
    ] {
        let err = open_key_port(&cfg, &dir, &limits()).err().unwrap();
        assert_eq!(err.failure, KeyFailure::Invalid, "{cfg:?}");
    }
}

/// Runs the port kit against a real AWS KMS key: create a symmetric key, give the test's
/// credentials `kms:DescribeKey`, `Encrypt`, `Decrypt`, `RotateKeyOnDemand` and
/// `ListKeyRotations` on it, then set `GRDR_TEST_AWS_KMS_KEY_ARN`. Each run spends two of the
/// key's on-demand rotations.
#[test]
#[ignore = "needs an AWS KMS key and credentials"]
fn aws_kms_account_passes_port_kit() {
    let key_arn = std::env::var("GRDR_TEST_AWS_KMS_KEY_ARN").unwrap();
    let port = open_key_port(
        &KeyBackendConfig::AwsKms { key_arn },
        &temp_dir(),
        &limits(),
    )
    .unwrap();
    assert_key_port_contract(port.as_ref()).unwrap();
}

/// Runs the port kit against a real Cloud KMS key: create a symmetric key, grant the
/// Application Default Credentials `roles/cloudkms.cryptoKeyEncrypterDecrypter` and
/// `roles/cloudkms.admin` on it, then set `GRDR_TEST_GCP_KMS_KEY_NAME`.
#[test]
#[ignore = "needs a Cloud KMS key and credentials"]
fn gcp_kms_account_passes_port_kit() {
    let key_name = std::env::var("GRDR_TEST_GCP_KMS_KEY_NAME").unwrap();
    let port = open_key_port(
        &KeyBackendConfig::GcpKms { key_name },
        &temp_dir(),
        &limits(),
    )
    .unwrap();
    assert_key_port_contract(port.as_ref()).unwrap();
}
