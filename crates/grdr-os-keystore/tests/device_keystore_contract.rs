// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Test-derived contract validation binding `contracts/support.toml` `[device_keys]` to live adapters.

use std::fs;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_compat::{DeviceKeySupportStatus, load_embedded_support_contract};
use grdr_crypto::KeyFileScope;
use grdr_os_keystore::device_keystore::{
    DeviceKeyBackendKind, DeviceKeyError, HardwareProbeResult, KeyCustodyTier,
    device_key_backend_catalog, open_platform_device_key_store, probe_host_hardware_backend,
};

fn status_for_key(
    support: &grdr_compat::DeviceKeysSupport,
    key: &str,
) -> Option<DeviceKeySupportStatus> {
    match key {
        "windows_tpm" => Some(support.windows_tpm),
        "macos_secure_enclave" => Some(support.macos_secure_enclave),
        "linux_tpm" => Some(support.linux_tpm),
        "container_ephemeral" => Some(support.container_ephemeral),
        "ci_oidc" => Some(support.ci_oidc),
        _ => None,
    }
}

#[test]
fn support_toml_device_keys_match_implemented_backends_and_host_probe() {
    let support = load_embedded_support_contract().expect("parse embedded support.toml");
    let catalog = device_key_backend_catalog();
    assert_eq!(catalog.len(), 5);

    for spec in catalog {
        let declared_opt = status_for_key(&support.device_keys, spec.contract_key);
        assert!(
            declared_opt.is_some(),
            "missing [device_keys] entry `{}`",
            spec.contract_key
        );
        let Some(declared) = declared_opt else {
            continue;
        };
        if !spec.implemented {
            assert_eq!(
                declared,
                DeviceKeySupportStatus::SoftwareFallback,
                "unimplemented backend `{}` must be software-fallback",
                spec.contract_key
            );
        }
        let expected = if spec.hardware_backed {
            DeviceKeySupportStatus::PreconditionGated
        } else {
            DeviceKeySupportStatus::Supported
        };
        assert_eq!(
            declared, expected,
            "[device_keys].{} status mismatch (expected {expected:?}, got {declared:?})",
            spec.contract_key
        );
        if spec.hardware_backed && spec.precondition.is_some() {
            assert_ne!(
                declared,
                DeviceKeySupportStatus::Supported,
                "hardware backend `{}` with host preconditions cannot claim unconditional supported without hardware integration gates",
                spec.contract_key
            );
        }
    }

    let nonce = grdr_crypto::random_bytes_16().unwrap_or([7u8; 16]);
    let dir = std::env::temp_dir().join(format!(
        "grdr-support-devkeys-{}",
        grdr_crypto::encode_lower_hex(&nonce)
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");

    let probe = probe_host_hardware_backend(&dir);
    let current_key = if cfg!(windows) {
        Some("windows_tpm")
    } else if cfg!(target_os = "linux") {
        Some("linux_tpm")
    } else if cfg!(target_os = "macos") {
        Some("macos_secure_enclave")
    } else {
        None
    };

    if let Some(key_name) = current_key
        && status_for_key(&support.device_keys, key_name) == Some(DeviceKeySupportStatus::Supported)
    {
        assert!(
            matches!(probe, HardwareProbeResult::Available { .. }),
            "`{key_name}` claims supported in support.toml, yet live hardware probe failed: {probe:?}"
        );
    }

    let resolved = open_platform_device_key_store(&dir, "contract-test", KeyFileScope::User)
        .expect("open platform device key store");
    let report = resolved.report();

    match probe {
        HardwareProbeResult::Available {
            backend,
            custody_tier,
        } => {
            assert_eq!(report.backend, backend);
            assert_eq!(report.custody_tier, custody_tier);
            assert_eq!(report.key_protection, "hardware");
            assert_eq!(report.device_key_protection, "hardware");
        }
        HardwareProbeResult::Unavailable { .. } | HardwareProbeResult::PreconditionUnmet { .. } => {
            assert_eq!(report.custody_tier, KeyCustodyTier::SoftwareFallback);
            assert_eq!(report.backend, DeviceKeyBackendKind::SoftwareFile);
            assert_eq!(report.key_protection, "software_file");
            assert_eq!(report.device_key_protection, "file");
            assert!(
                report.fallback_reason.is_some(),
                "fallback_reason must explain why hardware custody fell back"
            );
        }
    }

    let sig = resolved
        .sign("grdr.contract.v1", b"verification-payload")
        .expect("sign with active device key");
    let pk = B64
        .decode(&resolved.descriptor().public_key_b64)
        .expect("decode public key");
    assert!(
        resolved
            .verify_raw(&pk, "grdr.contract.v1", b"verification-payload", &sig)
            .expect("verify signature")
    );

    let _ = resolved.delete_persisted_key();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn only_a_failure_that_proves_no_key_was_made_says_the_store_holds_none() {
    use grdr_os_keystore::device_keystore::PRECONDITION_KEYCHAIN_ENTITLEMENT;

    let unmet = |backend, precondition: &str| DeviceKeyError::PreconditionUnmet {
        backend,
        precondition: precondition.into(),
        detail: String::new(),
    };
    let unavailable = |backend| DeviceKeyError::Unavailable {
        backend,
        detail: String::new(),
    };
    let cases = [
        (unavailable(DeviceKeyBackendKind::LinuxTpm2), false),
        (unmet(DeviceKeyBackendKind::LinuxTpm2, "any"), false),
        (unavailable(DeviceKeyBackendKind::WindowsCngTpm), true),
        (
            unmet(DeviceKeyBackendKind::WindowsCngTpm, "tpm_2_0_device"),
            true,
        ),
        (unavailable(DeviceKeyBackendKind::MacOsSecureEnclave), true),
        (
            unmet(
                DeviceKeyBackendKind::MacOsSecureEnclave,
                PRECONDITION_KEYCHAIN_ENTITLEMENT,
            ),
            false,
        ),
        (
            unmet(
                DeviceKeyBackendKind::MacOsSecureEnclave,
                "secure_enclave_keychain_access",
            ),
            true,
        ),
        (
            DeviceKeyError::StoreFailed {
                detail: String::new(),
            },
            true,
        ),
    ];
    for (error, may_hold) in cases {
        assert_eq!(error.store_may_hold_key(), may_hold, "{error}");
    }
}
