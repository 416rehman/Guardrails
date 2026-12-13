// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The `aws_kms` and `gcp_kms` back ends, run end to end through the shipped AWS SDK and
//! Cloud KMS REST adapters against loopback stand-ins that answer in each service's wire
//! format.

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_credential_types::provider::error::CredentialsError as AwsCredentialsError;
use aws_credential_types::provider::{ProvideCredentials, future};
use aws_sdk_kms::config::SharedCredentialsProvider;
use google_cloud_auth::credentials::{
    CacheableResource, Credentials, CredentialsProvider, EntityTag,
};
use google_cloud_auth::errors::CredentialsError;
use http::{Extensions, HeaderMap};

use grdr_keys::{KeyBackendConfig, KeyMode, KeyRing, OrgKeyState, open_key_port};
use grdr_ports::{KeyFailure, KeyPort, OrgId, RootBinding, SingleCtx};
use grdr_ports_testkit::assert_key_port_contract;
use grdr_schema::limits::{RetryPolicy, load_embedded_limits};

use support::aws::{AWS_KEY_ARN, AwsKmsService};
use support::cloud::Fault;
use support::gcp::{CloudKmsService, GCP_KEY_NAME};
use support::{BINDING, TestClock, temp_dir};

const DAY_SECS: i64 = 86_400;

#[test]
fn aws_kms_passes_port_kit() {
    let svc = AwsKmsService::new();
    let port = svc.port();
    assert_eq!(port.key_ref(), format!("aws-kms:{AWS_KEY_ARN}"));
    port.verify().unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn gcp_kms_passes_port_kit() {
    let svc = CloudKmsService::new();
    svc.with(|s| s.generation_polls = 2);
    let port = svc.port();
    assert_eq!(port.key_ref(), format!("gcp-kms:{GCP_KEY_NAME}"));
    port.verify().unwrap();
    assert_key_port_contract(&port).unwrap();
}

#[test]
fn aws_kms_sends_the_organisation_and_version_as_readable_context() {
    let svc = AwsKmsService::new();
    let binding = RootBinding {
        organisation: "org-acme",
        kek_version: 3,
    };
    svc.port().root_wrap(&binding, b"secret").unwrap();
    let seen = svc.state.lock().unwrap().contexts.last().cloned().unwrap();
    assert_eq!(seen.get("grdr:org").map(String::as_str), Some("org-acme"));
    assert_eq!(seen.get("grdr:kek_version").map(String::as_str), Some("3"));
}

#[test]
fn aws_rotations_finish_before_their_version_is_returned() {
    let svc = AwsKmsService::new();
    let port = svc.port();
    let first = port.rotate_root().unwrap();
    let second = port.rotate_root().unwrap();
    assert_eq!((first, second), (2, 3));
    let after = port.root_wrap(&BINDING, b"secret").unwrap();
    assert_eq!(
        port.root_unwrap(&BINDING, &after).unwrap().expose(),
        b"secret"
    );

    svc.with(|s| s.stall_rotation = true);
    let err = port.rotate_root().unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert!(err.error.message.contains("did not finish"), "{err}");
    let err = port.rotate_root().unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable, "ConflictException");
    svc.with(|s| s.stall_rotation = false);
    assert_eq!(port.rotate_root().unwrap(), 5);
}

#[test]
fn aws_rotation_cap_is_a_configuration_error() {
    let svc = AwsKmsService::new();
    let port = svc.port();
    let wrapped = port.root_wrap(&BINDING, b"secret").unwrap();
    svc.with(|s| s.answer_crypto = Some(Fault::Error("LimitExceededException")));
    let err = port.rotate_root().unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
    assert!(err.error.next_step.contains("automatic rotation"), "{err}");
    let err = port.root_unwrap(&BINDING, &wrapped).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
}

#[test]
fn gcp_rotation_waits_for_the_new_version_to_be_enabled() {
    let svc = CloudKmsService::new();
    let port = svc.port();
    svc.with(|s| s.generation_polls = 3);
    assert_eq!(port.rotate_root().unwrap(), 2);
    assert_eq!(svc.state.lock().unwrap().primary, 1);

    svc.with(|s| s.generation_polls = u32::MAX);
    let err = port.rotate_root().unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert_eq!(svc.state.lock().unwrap().primary, 1);
}

#[test]
fn aws_kms_refuses_a_key_that_could_drop_the_binding_or_is_not_the_named_key() {
    for change in [
        |s: &mut support::aws::AwsKeyState| {
            s.info.arn = "arn:aws:kms:eu-west-1:111122223333:key/other".into();
        },
        |s: &mut support::aws::AwsKeyState| s.info.key_spec = "RSA_2048".into(),
        |s: &mut support::aws::AwsKeyState| s.info.key_usage = "GENERATE_VERIFY_MAC".into(),
        |s: &mut support::aws::AwsKeyState| s.ignore_context = true,
    ] {
        let svc = AwsKmsService::new();
        svc.with(change);
        assert_eq!(
            svc.port().verify().unwrap_err().failure,
            KeyFailure::Invalid
        );
    }
    let svc = AwsKmsService::new();
    let wrong = svc.port_for("arn:aws:kms:eu-west-1:111122223333:key/absent");
    assert_eq!(wrong.verify().unwrap_err().failure, KeyFailure::Invalid);

    for (state, want) in [
        ("PendingDeletion", KeyFailure::Denied),
        ("Disabled", KeyFailure::Denied),
        ("Updating", KeyFailure::Unavailable),
        ("Unavailable", KeyFailure::Unavailable),
    ] {
        svc.set_state(state);
        assert_eq!(svc.port().verify().unwrap_err().failure, want, "{state}");
    }
}

#[test]
fn gcp_kms_refuses_a_key_that_could_drop_the_binding() {
    for change in [
        |s: &mut support::gcp::GcpKeyState| s.purpose = "ASYMMETRIC_DECRYPT".into(),
        |s: &mut support::gcp::GcpKeyState| s.algorithm = "RSA_DECRYPT_OAEP_2048_SHA256".into(),
        |s: &mut support::gcp::GcpKeyState| s.ignore_aad = true,
    ] {
        let svc = CloudKmsService::new();
        svc.with(change);
        assert_eq!(
            svc.port().verify().unwrap_err().failure,
            KeyFailure::Invalid
        );
    }
    let svc = CloudKmsService::new();
    let wrong = svc.port_for(
        "projects/grdr-test/locations/global/keyRings/grdr/cryptoKeys/absent",
        anonymous(),
    );
    assert_eq!(wrong.verify().unwrap_err().failure, KeyFailure::Invalid);

    for (state, want) in [
        ("DISABLED", KeyFailure::Denied),
        ("DESTROY_SCHEDULED", KeyFailure::Denied),
        ("PENDING_GENERATION", KeyFailure::Unavailable),
    ] {
        svc.set_state(state);
        assert_eq!(svc.port().verify().unwrap_err().failure, want, "{state}");
    }
}

#[test]
fn only_answers_about_the_aws_key_itself_are_denied() {
    let svc = AwsKmsService::new();
    let port = svc.port();
    let wrapped = port.root_wrap(&BINDING, b"secret").unwrap();
    let unwrap = || port.root_unwrap(&BINDING, &wrapped).unwrap_err();
    for fault in [
        Fault::Error("ExpiredTokenException"),
        Fault::Error("AccessDeniedException"),
        Fault::Error("ThrottlingException"),
        Fault::Drop,
    ] {
        svc.with(|s| s.answer_all = Some(fault));
        assert_eq!(unwrap().failure, KeyFailure::Unavailable, "{fault:?}");
    }
    svc.with(|s| s.answer_all = Some(Fault::Error("AccessDeniedException")));
    assert!(unwrap().error.next_step.contains("schedules its deletion"));
    svc.with(|s| s.answer_all = None);

    // A custom key store fault on an enabled key, and passing key states, answer
    // KMSInvalidStateException too; only the owner's states are a revocation.
    svc.with(|s| s.answer_crypto = Some(Fault::Error("KMSInvalidStateException")));
    assert_eq!(unwrap().failure, KeyFailure::Unavailable, "enabled key");
    svc.with(|s| s.answer_crypto = None);
    for (state, want) in [
        ("Unavailable", KeyFailure::Unavailable),
        ("Updating", KeyFailure::Unavailable),
        ("Creating", KeyFailure::Unavailable),
        ("Disabled", KeyFailure::Denied),
        ("PendingDeletion", KeyFailure::Denied),
        ("PendingReplicaDeletion", KeyFailure::Denied),
        ("PendingImport", KeyFailure::Denied),
    ] {
        svc.set_state(state);
        assert_eq!(unwrap().failure, want, "{state}");
    }
}

#[test]
fn only_answers_about_the_gcp_key_itself_are_denied() {
    let svc = CloudKmsService::new();
    let port = svc.port();
    let wrapped = port.root_wrap(&BINDING, b"secret").unwrap();
    let unwrap = || port.root_unwrap(&BINDING, &wrapped).unwrap_err();
    for fault in [
        Fault::Error("UNAUTHENTICATED"),
        Fault::Error("PERMISSION_DENIED"),
        Fault::Error("RESOURCE_EXHAUSTED"),
        Fault::Drop,
    ] {
        svc.with(|s| s.answer_all = Some(fault));
        assert_eq!(unwrap().failure, KeyFailure::Unavailable, "{fault:?}");
    }
    svc.with(|s| s.answer_all = Some(Fault::Error("PERMISSION_DENIED")));
    assert!(
        unwrap()
            .error
            .next_step
            .contains("destroys the key's versions")
    );
    svc.with(|s| s.answer_all = None);

    // An external key manager or justification policy refuses with FAILED_PRECONDITION
    // while the primary version stays enabled.
    svc.with(|s| s.answer_crypto = Some(Fault::Error("FAILED_PRECONDITION")));
    assert_eq!(unwrap().failure, KeyFailure::Unavailable, "enabled version");
    svc.with(|s| s.answer_crypto = None);
    for (state, want) in [
        ("DESTROYED", KeyFailure::Denied),
        ("DESTROY_SCHEDULED", KeyFailure::Denied),
        ("DISABLED", KeyFailure::Denied),
        ("PENDING_EXTERNAL_DESTRUCTION", KeyFailure::Unavailable),
    ] {
        svc.set_state(state);
        assert_eq!(unwrap().failure, want, "{state}");
    }
}

#[test]
fn gcp_replies_that_fail_their_checksum_or_name_another_key_are_unavailable() {
    let svc = CloudKmsService::new();
    let port = svc.port();
    let wrapped = port.root_wrap(&BINDING, b"secret").unwrap();
    svc.with(|s| s.corrupt_reply_crc = true);
    assert_eq!(
        port.root_wrap(&BINDING, b"secret").unwrap_err().failure,
        KeyFailure::Unavailable
    );
    assert_eq!(
        port.root_unwrap(&BINDING, &wrapped).unwrap_err().failure,
        KeyFailure::Unavailable
    );
    svc.with(|s| {
        s.corrupt_reply_crc = false;
        s.foreign_version_name = true;
    });
    assert_eq!(
        port.root_wrap(&BINDING, b"secret").unwrap_err().failure,
        KeyFailure::Unavailable
    );
}

#[test]
fn transport_faults_keep_only_their_category() {
    let aws = AwsKmsService::new();
    let aws_port = aws.port();
    let gcp = CloudKmsService::new();
    let gcp_port = gcp.port();
    aws.with(|s| s.answer_all = Some(Fault::Drop));
    gcp.with(|s| s.answer_all = Some(Fault::Drop));
    for err in [
        aws_port.root_wrap(&BINDING, b"s").unwrap_err(),
        gcp_port.root_wrap(&BINDING, b"s").unwrap_err(),
    ] {
        assert_eq!(err.failure, KeyFailure::Unavailable);
        assert!(
            err.error.message.ends_with("could not be reached."),
            "{}",
            err.error.message
        );
    }
    aws.with(|s| s.answer_all = Some(Fault::Hang));
    gcp.with(|s| s.answer_all = Some(Fault::Hang));
    for err in [
        aws_port.root_wrap(&BINDING, b"s").unwrap_err(),
        gcp_port.root_wrap(&BINDING, b"s").unwrap_err(),
    ] {
        assert_eq!(err.failure, KeyFailure::Unavailable);
        assert!(
            err.error.message.ends_with("did not answer in time."),
            "{}",
            err.error.message
        );
    }
}

/// A token source that never answers, like a metadata server that hangs.
#[derive(Debug)]
struct HangingTokenSource;

impl CredentialsProvider for HangingTokenSource {
    async fn headers(
        &self,
        _: Extensions,
    ) -> Result<CacheableResource<HeaderMap>, CredentialsError> {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok(CacheableResource::New {
            entity_tag: EntityTag::new(),
            data: HeaderMap::new(),
        })
    }

    async fn universe_domain(&self) -> Option<String> {
        None
    }
}

#[test]
fn a_hanging_token_source_cannot_hold_a_call_past_its_deadline() {
    let svc = CloudKmsService::new();
    let port = svc.port_with(Credentials::from(HangingTokenSource));
    let started = Instant::now();
    let err = port.root_wrap(&BINDING, b"secret").unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_disabled_aws_key_takes_a_customer_managed_organisation_to_key_unavailable() {
    let svc = AwsKmsService::new();
    customer_key_drill(
        Arc::new(svc.port()),
        || svc.set_state("Disabled"),
        || svc.set_state("Enabled"),
    );
}

#[test]
fn a_disabled_gcp_key_takes_a_customer_managed_organisation_to_key_unavailable() {
    let svc = CloudKmsService::new();
    customer_key_drill(
        Arc::new(svc.port()),
        || svc.set_state("DISABLED"),
        || svc.set_state("ENABLED"),
    );
}

#[test]
fn an_expired_credential_or_a_key_store_fault_never_counts_toward_deletion() {
    let aws_faults: [fn(&AwsKmsService); 3] = [
        |svc| svc.with(|s| s.answer_all = Some(Fault::Error("ExpiredTokenException"))),
        |svc| svc.with(|s| s.answer_crypto = Some(Fault::Error("KMSInvalidStateException"))),
        |svc| svc.set_state("Unavailable"),
    ];
    for fail in aws_faults {
        let svc = AwsKmsService::new();
        never_counts_toward_deletion(Arc::new(svc.port()), || fail(&svc));
    }
    let gcp_faults: [fn(&CloudKmsService); 2] = [
        |svc| svc.with(|s| s.answer_all = Some(Fault::Error("UNAUTHENTICATED"))),
        |svc| svc.with(|s| s.answer_crypto = Some(Fault::Error("FAILED_PRECONDITION"))),
    ];
    for fail in gcp_faults {
        let svc = CloudKmsService::new();
        never_counts_toward_deletion(Arc::new(svc.port()), || fail(&svc));
    }
}

/// The organisation goes key-unavailable as `Unavailable`, and the deletion window never
/// closes however long the fault lasts.
fn never_counts_toward_deletion(port: Arc<dyn KeyPort>, fail: impl Fn()) {
    let (ring, clock, org) = customer_ring(port);
    let ctx = SingleCtx::new(org.clone());
    let rec = ring
        .create_kek_version(&ctx, 1, KeyMode::CustomerManaged)
        .unwrap();
    fail();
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

/// AWS credentials that do not load, as when an instance profile is missing.
#[derive(Debug)]
struct NoAwsCredentials;

impl ProvideCredentials for NoAwsCredentials {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        future::ProvideCredentials::ready(Err(AwsCredentialsError::not_loaded(
            "profile /home/someone/.aws/credentials has no keys",
        )))
    }
}

#[test]
fn credentials_that_do_not_load_are_reported_without_their_detail() {
    let svc = AwsKmsService::new();
    let port = svc.port_with(SharedCredentialsProvider::new(NoAwsCredentials));
    let err = port.root_wrap(&BINDING, b"secret").unwrap_err();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert_eq!(
        err.error.message,
        "AWS KMS could not be called: the server's credentials did not load."
    );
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

fn anonymous() -> Credentials {
    google_cloud_auth::credentials::anonymous::Builder::new().build()
}

#[test]
fn settings_name_the_key_and_refuse_aliases_partial_names_and_plain_http_before_any_call() {
    let cfg: KeyBackendConfig = serde_json::from_str(&format!(
        r#"{{"backend":"aws_kms","key_arn":"{AWS_KEY_ARN}"}}"#
    ))
    .unwrap();
    assert_eq!(
        cfg,
        KeyBackendConfig::AwsKms {
            key_arn: AWS_KEY_ARN.into(),
            endpoint: None,
        }
    );
    let cfg: KeyBackendConfig = serde_json::from_str(&format!(
        r#"{{"backend":"gcp_kms","key_name":"{GCP_KEY_NAME}","endpoint":"https://kms.p.googleapis.com/"}}"#
    ))
    .unwrap();
    let KeyBackendConfig::GcpKms { endpoint, .. } = &cfg else {
        panic!("wrong variant");
    };
    assert_eq!(
        endpoint.as_ref().map(url::Url::as_str),
        Some("https://kms.p.googleapis.com/")
    );
    assert!(
        serde_json::from_str::<KeyBackendConfig>(r#"{"backend":"aws_kms","key_id":"x"}"#).is_err()
    );

    let dir = temp_dir();
    let plain = url::Url::parse("http://kms.example/").unwrap();
    for cfg in [
        KeyBackendConfig::AwsKms {
            key_arn: "arn:aws:kms:eu-west-1:111122223333:alias/grdr-root".into(),
            endpoint: None,
        },
        KeyBackendConfig::AwsKms {
            key_arn: AWS_KEY_ARN.into(),
            endpoint: Some(plain.clone()),
        },
        KeyBackendConfig::GcpKms {
            key_name: format!("{GCP_KEY_NAME}/cryptoKeyVersions/1"),
            endpoint: None,
        },
        KeyBackendConfig::GcpKms {
            key_name: GCP_KEY_NAME.into(),
            endpoint: Some(plain.clone()),
        },
    ] {
        let err = open_key_port(&cfg, &dir.join("root.key"), &limits())
            .err()
            .unwrap();
        assert_eq!(err.failure, KeyFailure::Invalid, "{cfg:?}");
    }
}

/// Runs the port kit against a real AWS KMS key: create a symmetric key, give the test's
/// credentials `kms:DescribeKey`, `kms:Encrypt`, `kms:Decrypt`, `kms:RotateKeyOnDemand`,
/// `kms:GetKeyRotationStatus` and `kms:ListKeyRotations` on it, then set
/// `GRDR_TEST_AWS_KMS_KEY_ARN`. Each run spends two of the key's on-demand rotations and
/// waits for both to finish.
#[test]
#[ignore = "needs an AWS KMS key and credentials"]
fn aws_kms_account_passes_port_kit() {
    let key_arn = std::env::var("GRDR_TEST_AWS_KMS_KEY_ARN").unwrap();
    let port = open_key_port(
        &KeyBackendConfig::AwsKms {
            key_arn,
            endpoint: None,
        },
        &temp_dir().join("root.key"),
        &limits(),
    )
    .unwrap();
    assert_key_port_contract(port.as_ref()).unwrap();
}

/// Runs the port kit against a real Cloud KMS key: create a symmetric key, then grant the
/// Application Default Credentials `roles/cloudkms.cryptoKeyEncrypterDecrypter` and a custom
/// role with only `cloudkms.cryptoKeys.get`, `cloudkms.cryptoKeys.update`,
/// `cloudkms.cryptoKeyVersions.create` and `cloudkms.cryptoKeyVersions.get` on it, and set
/// `GRDR_TEST_GCP_KMS_KEY_NAME`. Each run adds two key versions.
#[test]
#[ignore = "needs a Cloud KMS key and credentials"]
fn gcp_kms_account_passes_port_kit() {
    let key_name = std::env::var("GRDR_TEST_GCP_KMS_KEY_NAME").unwrap();
    let port = open_key_port(
        &KeyBackendConfig::GcpKms {
            key_name,
            endpoint: None,
        },
        &temp_dir().join("root.key"),
        &limits(),
    )
    .unwrap();
    assert_key_port_contract(port.as_ref()).unwrap();
}
