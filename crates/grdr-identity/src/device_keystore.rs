// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Endpoint device signing key custody abstraction and hardware/software selection.

use std::path::Path;
use std::sync::LazyLock;

use grdr_crypto::{
    EcdsaCurve, KeyFileScope, encode_lower_hex, sha256_digest, verify_ecdsa_jws, verify_ed25519_raw,
};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::device_key_linux::LinuxTpm2Store;
#[cfg(target_os = "macos")]
use crate::device_key_macos::MacOsSecureEnclaveStore;
use crate::device_key_software::SoftwareDeviceKeyStore;
#[cfg(windows)]
use crate::device_key_windows::WindowsCngTpmStore;

pub const CODE_ID_DEVICE_KEY_UNAVAILABLE: &str = "GRDR-ID-0021";
pub const CODE_ID_DEVICE_KEY_FAILED: &str = "GRDR-ID-0022";
pub const DEVICE_KEY_SIG_DOMAIN_PREFIX: &[u8] = b"grdr.device-key.v1\0";
const MAX_KEY_LABEL_LEN: usize = 64;

static SENSITIVE_PATH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?:[A-Za-z]:[\\/](?:[^\s'",;()\r\n]| [^\s'",;()\r\n]*[\\/][^\s'",;()\r\n]*)+|\\\\(?:[^\s'",;()\r\n]| [^\s'",;()\r\n]*[\\/][^\s'",;()\r\n]*)+|/(?:Users|home|tmp|var|private|etc)/(?:[^\s'";(),]+| [^\s'";(),]*/[^\s'";(),]*)+)"#,
    )
    .ok()
});

const DEVICE_KEY_CATALOG: &[DeviceKeyBackendSpec] = &[
    DeviceKeyBackendSpec {
        contract_key: "windows_tpm",
        os_family: "windows",
        hardware_backed: true,
        precondition: Some("TPM 2.0 and CNG Microsoft Platform Crypto Provider"),
        implemented: true,
    },
    DeviceKeyBackendSpec {
        contract_key: "macos_secure_enclave",
        os_family: "macos",
        hardware_backed: true,
        precondition: Some("Apple code-signing identity and Data Protection Keychain entitlement"),
        implemented: true,
    },
    DeviceKeyBackendSpec {
        contract_key: "linux_tpm",
        os_family: "linux",
        hardware_backed: true,
        precondition: Some("/dev/tpmrm0 character device accessible to daemon process"),
        implemented: true,
    },
    DeviceKeyBackendSpec {
        contract_key: "container_ephemeral",
        os_family: "container",
        hardware_backed: false,
        precondition: None,
        implemented: true,
    },
    DeviceKeyBackendSpec {
        contract_key: "ci_oidc",
        os_family: "ci",
        hardware_backed: false,
        precondition: None,
        implemented: true,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyCustodyTier {
    HardwareTpm,
    SecureEnclave,
    SoftwareFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKeyBackendKind {
    WindowsCngTpm,
    LinuxTpm2,
    MacOsSecureEnclave,
    SoftwareFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceKeyAlgorithm {
    EcdsaP256,
    Ed25519,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExportPolicy {
    NonExportableHardware,
    OwnerOnlyFileBacked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "kebab-case")]
pub enum HardwareProbeResult {
    Available {
        backend: DeviceKeyBackendKind,
        custody_tier: KeyCustodyTier,
    },
    Unavailable {
        backend: DeviceKeyBackendKind,
        detail: String,
    },
    PreconditionUnmet {
        backend: DeviceKeyBackendKind,
        precondition: String,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyDescriptor {
    pub key_id: String,
    pub custody_tier: KeyCustodyTier,
    pub backend: DeviceKeyBackendKind,
    pub algorithm: DeviceKeyAlgorithm,
    pub key_protection: String,
    pub public_key_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyReport {
    pub custody_tier: KeyCustodyTier,
    pub key_protection: String,
    pub device_key_protection: String,
    pub backend: DeviceKeyBackendKind,
    pub algorithm: DeviceKeyAlgorithm,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceKeyError {
    #[error("{CODE_ID_DEVICE_KEY_UNAVAILABLE}: backend {backend:?} unavailable: {detail}")]
    Unavailable {
        backend: DeviceKeyBackendKind,
        detail: String,
    },
    #[error(
        "{CODE_ID_DEVICE_KEY_UNAVAILABLE}: backend {backend:?} precondition unmet ({precondition}): {detail}"
    )]
    PreconditionUnmet {
        backend: DeviceKeyBackendKind,
        precondition: String,
        detail: String,
    },
    #[error("{CODE_ID_DEVICE_KEY_FAILED}: device key operation failed: {detail}")]
    StoreFailed { detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKeyBackendSpec {
    pub contract_key: &'static str,
    pub os_family: &'static str,
    pub hardware_backed: bool,
    pub precondition: Option<&'static str>,
    pub implemented: bool,
}

pub trait DeviceKeyStore: Send + Sync {
    fn backend_kind(&self) -> DeviceKeyBackendKind;

    fn custody_tier(&self) -> KeyCustodyTier;

    fn export_policy(&self) -> KeyExportPolicy;

    fn probe_availability(&self) -> Result<(), DeviceKeyError>;

    fn load_or_create_key(
        &self,
        label: &str,
        scope: KeyFileScope,
    ) -> Result<DeviceKeyDescriptor, DeviceKeyError>;

    fn sign(
        &self,
        label: &str,
        scope: KeyFileScope,
        domain: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, DeviceKeyError>;

    fn verify(
        &self,
        public_key: &[u8],
        algorithm: DeviceKeyAlgorithm,
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DeviceKeyError>;

    fn delete_key(&self, _label: &str, _scope: KeyFileScope) -> Result<(), DeviceKeyError> {
        Ok(())
    }
}

pub struct ResolvedDeviceKeyStore {
    store: Box<dyn DeviceKeyStore>,
    descriptor: DeviceKeyDescriptor,
    fallback_reason: Option<String>,
    scope: KeyFileScope,
    label: String,
}

impl KeyCustodyTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareTpm => "hardware-tpm",
            Self::SecureEnclave => "secure-enclave",
            Self::SoftwareFallback => "software-fallback",
        }
    }

    /// Distinguishes hardware (`hardware`) vs file (`file`) custody of this device key backend.
    #[must_use]
    pub const fn device_key_protection(self) -> &'static str {
        match self {
            Self::HardwareTpm | Self::SecureEnclave => "hardware",
            Self::SoftwareFallback => "file",
        }
    }

    #[must_use]
    pub const fn status_protection_label(self) -> &'static str {
        match self {
            Self::HardwareTpm | Self::SecureEnclave => "hardware",
            Self::SoftwareFallback => "software_file",
        }
    }
}

impl From<grdr_crypto::CryptoError> for DeviceKeyError {
    fn from(value: grdr_crypto::CryptoError) -> Self {
        Self::StoreFailed {
            detail: value.to_string(),
        }
    }
}

impl ResolvedDeviceKeyStore {
    #[must_use]
    pub fn descriptor(&self) -> &DeviceKeyDescriptor {
        &self.descriptor
    }

    #[must_use]
    pub fn custody_tier(&self) -> KeyCustodyTier {
        self.descriptor.custody_tier
    }

    #[must_use]
    pub fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }

    #[must_use]
    pub fn report(&self) -> DeviceKeyReport {
        DeviceKeyReport {
            custody_tier: self.descriptor.custody_tier,
            key_protection: self.descriptor.key_protection.clone(),
            device_key_protection: self
                .descriptor
                .custody_tier
                .device_key_protection()
                .to_string(),
            backend: self.descriptor.backend,
            algorithm: self.descriptor.algorithm,
            key_id: self.descriptor.key_id.clone(),
            fallback_reason: self.fallback_reason.clone(),
        }
    }

    pub fn sign(&self, domain: &str, message: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        self.store.sign(&self.label, self.scope, domain, message)
    }

    pub fn verify_raw(
        &self,
        public_key: &[u8],
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, DeviceKeyError> {
        self.store.verify(
            public_key,
            self.descriptor.algorithm,
            domain,
            message,
            signature,
        )
    }

    pub fn delete_persisted_key(&self) -> Result<(), DeviceKeyError> {
        self.store.delete_key(&self.label, self.scope)
    }
}

pub fn open_platform_device_key_store(
    state_dir: &Path,
    label: &str,
    scope: KeyFileScope,
) -> Result<ResolvedDeviceKeyStore, DeviceKeyError> {
    let primary = platform_hardware_store(state_dir);
    open_device_key_store_with_primary(primary, state_dir, label, scope)
}

pub fn open_device_key_store_with_primary(
    primary: Option<Box<dyn DeviceKeyStore>>,
    software_dir: &Path,
    label: &str,
    scope: KeyFileScope,
) -> Result<ResolvedDeviceKeyStore, DeviceKeyError> {
    validate_key_label(label)?;
    let mut fallback_reason = None;

    if let Some(hw) = primary {
        match hw.load_or_create_key(label, scope) {
            Ok(descriptor) => {
                if hw.export_policy() != KeyExportPolicy::NonExportableHardware {
                    return Err(DeviceKeyError::StoreFailed {
                        detail: "hardware backend must keep private keys non-exportable".into(),
                    });
                }
                return Ok(ResolvedDeviceKeyStore {
                    store: hw,
                    descriptor,
                    fallback_reason: None,
                    scope,
                    label: label.to_owned(),
                });
            }
            Err(
                ref err @ (DeviceKeyError::Unavailable { .. }
                | DeviceKeyError::PreconditionUnmet { .. }),
            ) => {
                fallback_reason = Some(sanitize_device_key_detail(&err.to_string()));
            }
            Err(err @ DeviceKeyError::StoreFailed { .. }) => {
                return Err(err);
            }
        }
    }

    let sw = Box::new(SoftwareDeviceKeyStore::new(software_dir));
    let descriptor = sw.load_or_create_key(label, scope)?;
    Ok(ResolvedDeviceKeyStore {
        store: sw,
        descriptor,
        fallback_reason,
        scope,
        label: label.to_owned(),
    })
}

#[must_use]
pub fn probe_host_hardware_backend(state_dir: &Path) -> HardwareProbeResult {
    let Some(hw) = platform_hardware_store(state_dir) else {
        return HardwareProbeResult::Unavailable {
            backend: DeviceKeyBackendKind::SoftwareFile,
            detail: "no hardware device key backend exists for this OS".into(),
        };
    };
    let backend = hw.backend_kind();
    let custody_tier = hw.custody_tier();
    match hw.probe_availability() {
        Ok(()) => HardwareProbeResult::Available {
            backend,
            custody_tier,
        },
        Err(DeviceKeyError::Unavailable { detail, .. }) => HardwareProbeResult::Unavailable {
            backend,
            detail: sanitize_device_key_detail(&detail),
        },
        Err(DeviceKeyError::PreconditionUnmet {
            precondition,
            detail,
            ..
        }) => HardwareProbeResult::PreconditionUnmet {
            backend,
            precondition,
            detail: sanitize_device_key_detail(&detail),
        },
        Err(DeviceKeyError::StoreFailed { detail }) => HardwareProbeResult::Unavailable {
            backend,
            detail: sanitize_device_key_detail(&detail),
        },
    }
}

#[must_use]
pub const fn device_key_backend_catalog() -> &'static [DeviceKeyBackendSpec] {
    DEVICE_KEY_CATALOG
}

pub(crate) fn platform_hardware_store(state_dir: &Path) -> Option<Box<dyn DeviceKeyStore>> {
    #[cfg(windows)]
    {
        let _ = state_dir;
        Some(Box::new(WindowsCngTpmStore::new()))
    }
    #[cfg(target_os = "linux")]
    {
        Some(Box::new(LinuxTpm2Store::system(state_dir)))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = state_dir;
        Some(Box::new(MacOsSecureEnclaveStore::new()))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = state_dir;
        None
    }
}

pub fn validate_key_label(label: &str) -> Result<&str, DeviceKeyError> {
    if label.is_empty() || label.len() > MAX_KEY_LABEL_LEN {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!("device key label length must be 1..={MAX_KEY_LABEL_LEN}"),
        });
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || label.contains("..")
    {
        return Err(DeviceKeyError::StoreFailed {
            detail: "device key label contains invalid characters".into(),
        });
    }
    Ok(label)
}

#[must_use]
pub fn domain_separated_device_message(domain: &str, message: &[u8]) -> Vec<u8> {
    let domain_len = u64::try_from(domain.len())
        .unwrap_or(u64::MAX)
        .to_le_bytes();
    let cap = DEVICE_KEY_SIG_DOMAIN_PREFIX
        .len()
        .saturating_add(domain_len.len())
        .saturating_add(domain.len())
        .saturating_add(1)
        .saturating_add(message.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(DEVICE_KEY_SIG_DOMAIN_PREFIX);
    out.extend_from_slice(&domain_len);
    out.extend_from_slice(domain.as_bytes());
    out.push(0);
    out.extend_from_slice(message);
    out
}

fn redact_user_token(input: &str, token: &str) -> String {
    let is_id = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let (mut out, mut last, bytes) = (String::with_capacity(input.len()), 0, input.as_bytes());
    for (idx, _) in input.match_indices(token) {
        let prev_ok = idx
            .checked_sub(1)
            .and_then(|i| bytes.get(i))
            .is_none_or(|b| !is_id(b));
        let end = idx.saturating_add(token.len());
        if prev_ok
            && bytes.get(end).is_none_or(|b| !is_id(b))
            && idx >= last
            && let Some(prefix) = input.get(last..idx)
        {
            out.push_str(prefix);
            out.push_str("<user>");
            last = end;
        }
    }
    out.push_str(input.get(last..).unwrap_or(""));
    out
}

#[must_use]
pub(crate) fn sanitize_device_key_detail(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect();
    for env_key in ["USERNAME", "USER"] {
        if let Ok(user) = std::env::var(env_key)
            && user.len() >= 2
        {
            out = redact_user_token(&out, &user);
        }
    }
    if let Some(re) = SENSITIVE_PATH_RE.as_ref() {
        out = re.replace_all(&out, "<path>").into_owned();
    }
    out.chars().take(240).collect()
}

#[must_use]
pub fn compute_device_key_id(public_key_bytes: &[u8]) -> String {
    let digest = sha256_digest(public_key_bytes);
    let prefix = digest.get(..8).unwrap_or(&digest);
    format!("kid_{}", encode_lower_hex(prefix))
}

#[cfg(any(windows, target_os = "macos"))]
#[must_use]
pub(crate) fn scope_tag(scope: KeyFileScope) -> &'static str {
    match scope {
        KeyFileScope::User => "user",
        KeyFileScope::Protected => "protected",
    }
}

#[cfg(any(windows, target_os = "macos"))]
#[must_use]
pub(crate) fn short_label_digest(label: &str) -> String {
    let hex = grdr_crypto::sha256_hex(label.as_bytes());
    hex.chars().take(16).collect()
}

pub fn verify_device_signature(
    public_key: &[u8],
    algorithm: DeviceKeyAlgorithm,
    domain: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, DeviceKeyError> {
    let payload = domain_separated_device_message(domain, message);
    let res = match algorithm {
        DeviceKeyAlgorithm::EcdsaP256 => {
            verify_ecdsa_jws(EcdsaCurve::P256, public_key, &payload, signature)
        }
        DeviceKeyAlgorithm::Ed25519 => {
            let Ok(pk): Result<&[u8; 32], _> = public_key.try_into() else {
                return Ok(false);
            };
            let Ok(sig): Result<&[u8; 64], _> = signature.try_into() else {
                return Ok(false);
            };
            verify_ed25519_raw(pk, &payload, sig)
        }
    };
    Ok(res.is_ok())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    use super::*;

    struct StubHardwareStore {
        fail_with: Option<DeviceKeyError>,
        tier: KeyCustodyTier,
    }

    impl DeviceKeyStore for StubHardwareStore {
        fn backend_kind(&self) -> DeviceKeyBackendKind {
            match self.tier {
                KeyCustodyTier::SecureEnclave => DeviceKeyBackendKind::MacOsSecureEnclave,
                _ => DeviceKeyBackendKind::WindowsCngTpm,
            }
        }

        fn custody_tier(&self) -> KeyCustodyTier {
            self.tier
        }

        fn export_policy(&self) -> KeyExportPolicy {
            KeyExportPolicy::NonExportableHardware
        }

        fn probe_availability(&self) -> Result<(), DeviceKeyError> {
            match &self.fail_with {
                Some(err) => Err(err.clone()),
                None => Ok(()),
            }
        }

        fn load_or_create_key(
            &self,
            label: &str,
            _scope: KeyFileScope,
        ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            let kp = grdr_crypto::SigningKeypair::from_seed([11u8; 32]);
            let pub_bytes = kp.public_key_bytes();
            let _ = label;
            Ok(DeviceKeyDescriptor {
                key_id: compute_device_key_id(&pub_bytes),
                custody_tier: self.tier,
                backend: self.backend_kind(),
                algorithm: DeviceKeyAlgorithm::Ed25519,
                key_protection: self.tier.status_protection_label().to_string(),
                public_key_b64: B64.encode(pub_bytes),
            })
        }

        fn sign(
            &self,
            _label: &str,
            _scope: KeyFileScope,
            domain: &str,
            message: &[u8],
        ) -> Result<Vec<u8>, DeviceKeyError> {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            let kp = grdr_crypto::SigningKeypair::from_seed([11u8; 32]);
            let msg = domain_separated_device_message(domain, message);
            Ok(kp.sign_ed25519_raw(&msg).to_vec())
        }

        fn verify(
            &self,
            public_key: &[u8],
            algorithm: DeviceKeyAlgorithm,
            domain: &str,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, DeviceKeyError> {
            verify_device_signature(public_key, algorithm, domain, message, signature)
        }
    }

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let nonce = grdr_crypto::random_bytes_16().unwrap_or([3u8; 16]);
        std::env::temp_dir().join(format!(
            "grdr-keystore-{tag}-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ))
    }

    #[test]
    fn falls_back_on_unavailable_or_precondition_unmet_and_fails_closed_on_store_error() {
        let dir = temp_test_dir("fallback");
        fs::create_dir_all(&dir).unwrap();

        let hw_ok = open_device_key_store_with_primary(
            Some(Box::new(StubHardwareStore {
                fail_with: None,
                tier: KeyCustodyTier::HardwareTpm,
            })),
            &dir,
            "daemon-device",
            KeyFileScope::User,
        )
        .unwrap();
        assert_eq!(hw_ok.custody_tier(), KeyCustodyTier::HardwareTpm);
        assert_eq!(hw_ok.report().device_key_protection, "hardware");
        assert!(hw_ok.fallback_reason().is_none());

        let sig = hw_ok.sign("grdr.checkin.v1", b"nonce-1").unwrap();
        let pk = B64.decode(&hw_ok.descriptor().public_key_b64).unwrap();
        assert!(
            hw_ok
                .verify_raw(&pk, "grdr.checkin.v1", b"nonce-1", &sig)
                .unwrap()
        );
        assert!(
            !hw_ok
                .verify_raw(&pk, "grdr.other.v1", b"nonce-1", &sig)
                .unwrap()
        );

        let enclave_ok = open_device_key_store_with_primary(
            Some(Box::new(StubHardwareStore {
                fail_with: None,
                tier: KeyCustodyTier::SecureEnclave,
            })),
            &dir,
            "daemon-device",
            KeyFileScope::User,
        )
        .unwrap();
        assert_eq!(enclave_ok.custody_tier(), KeyCustodyTier::SecureEnclave);

        let sw = open_device_key_store_with_primary(
            Some(Box::new(StubHardwareStore {
                fail_with: Some(DeviceKeyError::PreconditionUnmet {
                    backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                    precondition: "entitlement".into(),
                    detail: "missing keychain entitlement for /Users/John Doe/Library/Keychains/login.keychain-db key=C:\\Users\\alice\\AppData\\Local\\Temp\\tpm.log"
                        .into(),
                }),
                tier: KeyCustodyTier::SecureEnclave,
            })),
            &dir,
            "daemon-device",
            KeyFileScope::User,
        )
        .unwrap();
        assert_eq!(sw.custody_tier(), KeyCustodyTier::SoftwareFallback);
        assert_eq!(sw.report().key_protection, "software_file");
        assert_eq!(sw.report().device_key_protection, "file");
        assert!(sw.fallback_reason().is_some_and(|r| {
            r.contains("missing keychain entitlement")
                && r.contains("key=<path>")
                && !r.contains("John Doe")
                && !r.contains("Keychains")
                && !r.contains("alice")
                && !r.contains("AppData")
        }));

        let sw_sig = sw.sign("grdr.checkin.v1", b"challenge").unwrap();
        let sw_pk = B64.decode(&sw.descriptor().public_key_b64).unwrap();
        assert!(
            sw.verify_raw(&sw_pk, "grdr.checkin.v1", b"challenge", &sw_sig)
                .unwrap()
        );

        let fatal = open_device_key_store_with_primary(
            Some(Box::new(StubHardwareStore {
                fail_with: Some(DeviceKeyError::StoreFailed {
                    detail: "corrupted key handle".into(),
                }),
                tier: KeyCustodyTier::HardwareTpm,
            })),
            &dir,
            "daemon-device",
            KeyFileScope::User,
        )
        .err()
        .expect("StoreFailed must never silently fall back");
        assert!(matches!(fatal, DeviceKeyError::StoreFailed { .. }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_labels() {
        for bad in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "bad label",
            "x".repeat(65).as_str(),
        ] {
            assert!(validate_key_label(bad).is_err(), "label `{bad}` must fail");
        }
    }

    #[test]
    fn verify_device_signature_rejects_bad_lengths_and_invalid_keys() {
        let kp = grdr_crypto::SigningKeypair::from_seed([19u8; 32]);
        let pk = kp.public_key_bytes();
        let msg = domain_separated_device_message("grdr.test.v1", b"payload");
        let sig = kp.sign_ed25519_raw(&msg);

        assert!(
            verify_device_signature(
                &pk,
                DeviceKeyAlgorithm::Ed25519,
                "grdr.test.v1",
                b"payload",
                &sig
            )
            .unwrap()
        );
        // Wrong Ed25519 key and signature lengths fail verification with Ok(false).
        assert!(
            !verify_device_signature(
                &[0u8; 31],
                DeviceKeyAlgorithm::Ed25519,
                "grdr.test.v1",
                b"payload",
                &sig,
            )
            .unwrap()
        );
        assert!(
            !verify_device_signature(
                &pk,
                DeviceKeyAlgorithm::Ed25519,
                "grdr.test.v1",
                b"payload",
                &[0u8; 63],
            )
            .unwrap()
        );
        // All-zero / invalid P-256 public key and bad signature fail verification with Ok(false).
        assert!(
            !verify_device_signature(
                &[0u8; 65],
                DeviceKeyAlgorithm::EcdsaP256,
                "grdr.test.v1",
                b"payload",
                &[0u8; 64],
            )
            .unwrap()
        );
        // Malformed low-order Ed25519 identity point fails verification.
        let mut identity_ed25519 = [0u8; 32];
        identity_ed25519[0] = 1;
        assert!(
            !verify_device_signature(
                &identity_ed25519,
                DeviceKeyAlgorithm::Ed25519,
                "grdr.test.v1",
                b"payload",
                &sig,
            )
            .unwrap()
        );
    }

    #[test]
    fn sanitize_device_key_detail_redacts_spaced_windows_and_unc_paths() {
        assert_eq!(
            sanitize_device_key_detail(
                "open failed C:\\Users\\Jane Smith\\AppData\\Local\\Temp\\tpm.log (HRESULT 0x80090009)"
            ),
            "open failed <path> (HRESULT 0x80090009)"
        );
        assert_eq!(
            sanitize_device_key_detail(
                "failed opening \\\\filesrv01\\Team Share\\keys\\device.key; denied"
            ),
            "failed opening <path>; denied"
        );
        assert_eq!(
            redact_user_token(
                "failed precondition for user John Doe at C:\\Users\\John Doe\\key",
                "John Doe"
            ),
            "failed precondition for user <user> at C:\\Users\\<user>\\key"
        );
        assert_eq!(
            redact_user_token("failed precondition for user ed", "ed"),
            "failed precondition for user <user>"
        );
    }
}
