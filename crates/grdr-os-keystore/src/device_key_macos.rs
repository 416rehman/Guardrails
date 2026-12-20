// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! macOS Secure Enclave (P-256 non-exportable) device signing key backend.

#[cfg(any(target_os = "macos", test))]
use grdr_crypto::{EcdsaCurve, validate_ecdsa_public_key};

#[cfg(any(target_os = "macos", test))]
use crate::device_keystore::{
    DeviceKeyBackendKind, DeviceKeyError, PRECONDITION_KEYCHAIN_ENTITLEMENT,
};

#[cfg(any(target_os = "macos", test))]
const ERR_SEC_UNIMPLEMENTED: i32 = -4;
#[cfg(any(target_os = "macos", test))]
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
#[cfg(test)]
const ERR_SEC_AUTH_FAILED: i32 = -25293;
#[cfg(target_os = "macos")]
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
#[cfg(test)]
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
#[cfg(any(target_os = "macos", test))]
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
#[cfg(any(target_os = "macos", test))]
const ECDSA_P256_SEC1_LEN: usize = 65;

#[cfg(any(target_os = "macos", test))]
pub(crate) fn validate_sec1_p256_bytes(
    bytes: &[u8],
) -> Result<[u8; ECDSA_P256_SEC1_LEN], DeviceKeyError> {
    if bytes.len() != ECDSA_P256_SEC1_LEN || bytes.first().copied() != Some(0x04) {
        return Err(DeviceKeyError::StoreFailed {
            detail: format!(
                "unexpected Secure Enclave P-256 public key length {}",
                bytes.len()
            ),
        });
    }
    let arr: [u8; ECDSA_P256_SEC1_LEN] =
        bytes.try_into().map_err(|_| DeviceKeyError::StoreFailed {
            detail: "Secure Enclave public key copy failed".into(),
        })?;
    validate_ecdsa_public_key(EcdsaCurve::P256, &arr).map_err(|err| {
        DeviceKeyError::StoreFailed {
            detail: format!("Secure Enclave public key failed P-256 curve validation: {err}"),
        }
    })?;
    Ok(arr)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_token_id_match(
    found_token: Option<&str>,
    expected_token: &str,
    is_exportable: bool,
) -> Result<(), DeviceKeyError> {
    if is_exportable {
        return Err(DeviceKeyError::StoreFailed {
            detail: "Keychain private key is exportable; refusing Secure Enclave classification"
                .into(),
        });
    }
    if found_token != Some(expected_token) {
        return Err(DeviceKeyError::StoreFailed {
            detail: "Keychain key is missing Secure Enclave token residency".into(),
        });
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_duplicate_lookup_result<T>(found: Option<T>) -> Result<T, DeviceKeyError> {
    found.ok_or_else(|| DeviceKeyError::StoreFailed {
        detail: "Secure Enclave reported duplicate key item that cannot be opened".into(),
    })
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_sec_code(code: i32, op: &str) -> DeviceKeyError {
    match code {
        ERR_SEC_MISSING_ENTITLEMENT => DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::MacOsSecureEnclave,
            precondition: PRECONDITION_KEYCHAIN_ENTITLEMENT.into(),
            detail: format!("{op} unavailable without the keychain entitlement (OSStatus {code})"),
        },
        ERR_SEC_NOT_AVAILABLE | ERR_SEC_UNIMPLEMENTED => DeviceKeyError::PreconditionUnmet {
            backend: DeviceKeyBackendKind::MacOsSecureEnclave,
            precondition: "secure_enclave_keychain_access".into(),
            detail: format!("{op} unavailable without the enclave (OSStatus {code})"),
        },
        // Locked keychain or transient auth failure (-25293) is retried: the enclave is still there.
        _ => DeviceKeyError::Unavailable {
            backend: DeviceKeyBackendKind::MacOsSecureEnclave,
            detail: format!("{op} failed (OSStatus {code})"),
        },
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_cf_sec_code(code: isize, op: &str) -> DeviceKeyError {
    let status = i32::try_from(code).unwrap_or(-1);
    classify_sec_code(status, op)
}

#[cfg(target_os = "macos")]
mod darwin {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use core_foundation::base::{CFGetTypeID, TCFType as _, ToVoid as _};
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use grdr_crypto::{KeyFileScope, der_ecdsa_sig_to_fixed_rs};
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::item::{
        ItemClass, ItemSearchOptions, KeyClass, Location, Reference, SearchResult,
    };
    use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
    use security_framework_sys::access_control::kSecAccessControlPrivateKeyUsage;
    use security_framework_sys::item::{kSecAttrTokenID, kSecAttrTokenIDSecureEnclave};

    use super::{
        ECDSA_P256_SEC1_LEN, ERR_SEC_DUPLICATE_ITEM, ERR_SEC_ITEM_NOT_FOUND,
        classify_cf_sec_code, classify_duplicate_lookup_result, classify_sec_code,
        classify_token_id_match, validate_sec1_p256_bytes,
    };
    use crate::device_key_macos_access::{
        missing_access_group, own_keychain_access_group, with_access_group,
    };
    use crate::device_keystore::{
        DeviceKeyAlgorithm, DeviceKeyBackendKind, DeviceKeyDescriptor, DeviceKeyError,
        DeviceKeyStore, KeyCustodyTier, KeyExportPolicy, compute_device_key_id,
        domain_separated_device_message, scope_tag, short_label_digest, validate_key_label,
        verify_device_signature,
    };

    /// Secure Enclave keys in the program's own keychain access group.
    pub struct MacOsSecureEnclaveStore {
        access_group: Option<String>,
    }

    const MAX_DELETE_PASSES: usize = 16;

    struct ProbeKeyGuard(Option<SecKey>);

    impl Drop for ProbeKeyGuard {
        fn drop(&mut self) {
            if let Some(key) = self.0.take()
                && let Err(err) = key.delete()
            {
                eprintln!(
                    "grdr-os-keystore: failed to delete Secure Enclave probe key (OSStatus {})",
                    err.code()
                );
            }
        }
    }

    impl Default for MacOsSecureEnclaveStore {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsSecureEnclaveStore {
        #[must_use]
        pub fn new() -> Self {
            Self {
                access_group: own_keychain_access_group(),
            }
        }

        fn access_group(&self) -> Result<&str, DeviceKeyError> {
            self.access_group
                .as_deref()
                .ok_or_else(missing_access_group)
        }
    }

    impl DeviceKeyStore for MacOsSecureEnclaveStore {
        fn backend_kind(&self) -> DeviceKeyBackendKind {
            DeviceKeyBackendKind::MacOsSecureEnclave
        }

        fn custody_tier(&self) -> KeyCustodyTier {
            KeyCustodyTier::SecureEnclave
        }

        fn export_policy(&self) -> KeyExportPolicy {
            KeyExportPolicy::NonExportableHardware
        }

        fn probe_availability(&self) -> Result<(), DeviceKeyError> {
            let bundle_id = macos_bundle_id()?;
            let nonce = grdr_crypto::random_bytes_16()?;
            let hex = grdr_crypto::encode_lower_hex(&nonce);
            let probe_label = format!(
                "{bundle_id}.device-key.probe.v1.{}.{hex}",
                std::process::id()
            );
            let created = open_or_create_se_key(&probe_label, self.access_group()?)?;
            let _guard = ProbeKeyGuard(Some(created));
            Ok(())
        }

        fn load_or_create_key(
            &self,
            label: &str,
            scope: KeyFileScope,
        ) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
            let key_tag = keychain_label(label, scope)?;
            let priv_key = open_or_create_se_key(&key_tag, self.access_group()?)?;
            describe_se_key(&priv_key)
        }

        fn load_existing_key(
            &self,
            label: &str,
            scope: KeyFileScope,
        ) -> Result<Option<DeviceKeyDescriptor>, DeviceKeyError> {
            let key_tag = keychain_label(label, scope)?;
            let Some(found) = find_private_key(&key_tag, self.access_group()?)? else {
                return Ok(None);
            };
            validate_enclave_seckey(&found)?;
            describe_se_key(&found).map(Some)
        }

        fn sign(
            &self,
            label: &str,
            scope: KeyFileScope,
            domain: &str,
            message: &[u8],
        ) -> Result<Vec<u8>, DeviceKeyError> {
            let key_tag = keychain_label(label, scope)?;
            let priv_key = open_existing_se_key(&key_tag, self.access_group()?)?;
            let payload = domain_separated_device_message(domain, message);
            let der_sig = priv_key
                .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, &payload)
                .map_err(|err| classify_cf_sec_code(err.code(), "SecKeyCreateSignature"))?;
            let fixed = der_ecdsa_sig_to_fixed_rs(&der_sig)?;
            Ok(fixed.to_vec())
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

        fn delete_key(&self, label: &str, scope: KeyFileScope) -> Result<(), DeviceKeyError> {
            let key_tag = keychain_label(label, scope)?;
            let group = self.access_group()?;
            for _ in 0..MAX_DELETE_PASSES {
                let Some(key) = find_private_key(&key_tag, group)? else {
                    return Ok(());
                };
                match key.delete() {
                    Ok(()) => {}
                    Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => {}
                    Err(err) => return Err(classify_sec_code(err.code(), "SecItemDelete")),
                }
            }
            if find_private_key(&key_tag, group)?.is_some() {
                return Err(DeviceKeyError::StoreFailed {
                    detail: "Secure Enclave key item remained after repeated deletions".into(),
                });
            }
            Ok(())
        }
    }

    fn describe_se_key(priv_key: &SecKey) -> Result<DeviceKeyDescriptor, DeviceKeyError> {
        let pub_bytes = extract_sec1_public_key(priv_key)?;
        Ok(DeviceKeyDescriptor {
            key_id: compute_device_key_id(&pub_bytes),
            custody_tier: KeyCustodyTier::SecureEnclave,
            backend: DeviceKeyBackendKind::MacOsSecureEnclave,
            algorithm: DeviceKeyAlgorithm::EcdsaP256,
            key_protection: KeyCustodyTier::SecureEnclave
                .status_protection_label()
                .to_string(),
            public_key_b64: B64.encode(pub_bytes),
        })
    }

    fn keychain_label(label: &str, scope: KeyFileScope) -> Result<String, DeviceKeyError> {
        let bundle_id = macos_bundle_id()?;
        let valid = validate_key_label(label)?;
        Ok(format!(
            "{bundle_id}.device-key.v1.{}.{}",
            scope_tag(scope),
            short_label_digest(valid)
        ))
    }

    fn macos_bundle_id() -> Result<&'static str, DeviceKeyError> {
        grdr_schema::brand::embedded()
            .map(|brand| brand.os_identity.macos_bundle_id.as_str())
            .map_err(|err| DeviceKeyError::StoreFailed {
                detail: format!("read brand manifest: {err}"),
            })
    }

    fn validate_enclave_seckey(key: &SecKey) -> Result<(), DeviceKeyError> {
        let is_exportable = key.external_representation().is_some();
        let attrs = key.attributes();
        let (found_token, expected_token) = read_seckey_token_id(&attrs);
        classify_token_id_match(found_token.as_deref(), &expected_token, is_exportable)
    }

    fn read_seckey_token_id(attrs: &CFDictionary) -> (Option<String>, String) {
        let expected;
        let found;
        #[allow(
            unsafe_code,
            reason = "Inspect Apple kSecAttrTokenID attribute on returned SecKey."
        )]
        // SAFETY: kSecAttrTokenID and kSecAttrTokenIDSecureEnclave are Apple constants; returned CFTypeRef is checked with CFGetTypeID before CFString::wrap_under_get_rule.
        unsafe {
            expected = CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).to_string();
            found = attrs.find(kSecAttrTokenID.to_void()).and_then(|val| {
                let raw = *val;
                if !raw.is_null() && CFGetTypeID(raw) == CFString::type_id() {
                    Some(CFString::wrap_under_get_rule(raw.cast()).to_string())
                } else {
                    None
                }
            });
        }
        (found, expected)
    }

    fn open_existing_se_key(key_tag: &str, group: &str) -> Result<SecKey, DeviceKeyError> {
        let found =
            find_private_key(key_tag, group)?.ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "Secure Enclave key missing for signing; initialize custody first".into(),
            })?;
        validate_enclave_seckey(&found)?;
        Ok(found)
    }

    fn open_or_create_se_key(key_tag: &str, group: &str) -> Result<SecKey, DeviceKeyError> {
        if let Some(found) = find_private_key(key_tag, group)? {
            validate_enclave_seckey(&found)?;
            return Ok(found);
        }
        let acl = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
            kSecAccessControlPrivateKeyUsage,
        )
        .map_err(|err| classify_sec_code(err.code(), "SecAccessControlCreateWithFlags"))?;

        let mut opts = GenerateKeyOptions::default();
        opts.set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_label(key_tag)
            .set_token(Token::SecureEnclave)
            .set_location(Location::DataProtectionKeychain)
            .set_access_control(acl);

        #[allow(
            deprecated,
            reason = "GenerateKeyOptions cannot set kSecAttrAccessGroup, so the dictionary is passed"
        )]
        let generated = SecKey::generate(with_access_group(
            &opts.to_dictionary(),
            &CFString::new(group),
        ));
        match generated {
            Ok(key) => {
                validate_enclave_seckey(&key)?;
                Ok(key)
            }
            Err(err) => {
                let code = i32::try_from(err.code()).unwrap_or(-1);
                if code == ERR_SEC_DUPLICATE_ITEM {
                    let found =
                        classify_duplicate_lookup_result(find_private_key(key_tag, group)?)?;
                    validate_enclave_seckey(&found)?;
                    return Ok(found);
                }
                Err(classify_sec_code(code, "SecKeyCreateRandomKey"))
            }
        }
    }

    fn find_private_key(key_tag: &str, group: &str) -> Result<Option<SecKey>, DeviceKeyError> {
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::key())
            .access_group(group)
            .key_class(KeyClass::private())
            .ignore_legacy_keychains()
            .label(key_tag)
            .load_refs(true);
        match search.search() {
            Ok(results) => {
                for item in results {
                    if let SearchResult::Ref(Reference::Key(key)) = item {
                        return Ok(Some(key));
                    }
                }
                Ok(None)
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(classify_sec_code(err.code(), "SecItemCopyMatching")),
        }
    }

    fn extract_sec1_public_key(
        priv_key: &SecKey,
    ) -> Result<[u8; ECDSA_P256_SEC1_LEN], DeviceKeyError> {
        let pub_key = priv_key
            .public_key()
            .ok_or_else(|| DeviceKeyError::StoreFailed {
                detail: "Secure Enclave key returned no public key".into(),
            })?;
        let data =
            pub_key
                .external_representation()
                .ok_or_else(|| DeviceKeyError::StoreFailed {
                    detail: "failed exporting Secure Enclave public key representation".into(),
                })?;
        validate_sec1_p256_bytes(data.bytes())
    }
}

#[cfg(target_os = "macos")]
pub use darwin::MacOsSecureEnclaveStore;

#[cfg(test)]
mod tests {
    use grdr_crypto::approver_test_keys::TestApproverKey;

    use super::*;

    #[test]
    fn macos_status_duplicate_lookup_and_token_validation_fail_closed() {
        assert!(matches!(
            classify_sec_code(ERR_SEC_MISSING_ENTITLEMENT, "SecKeyCreateRandomKey"),
            DeviceKeyError::PreconditionUnmet { .. }
        ));
        assert!(matches!(
            classify_sec_code(ERR_SEC_NOT_AVAILABLE, "SecKeyCreateRandomKey"),
            DeviceKeyError::PreconditionUnmet { .. }
        ));
        assert!(matches!(
            classify_sec_code(ERR_SEC_UNIMPLEMENTED, "SecKeyCreateRandomKey"),
            DeviceKeyError::PreconditionUnmet { .. }
        ));
        assert!(matches!(
            classify_sec_code(ERR_SEC_AUTH_FAILED, "SecKeyCreateRandomKey"),
            DeviceKeyError::Unavailable { .. }
        ));
        assert!(matches!(
            classify_sec_code(ERR_SEC_INTERACTION_NOT_ALLOWED, "SecKeyCreateRandomKey"),
            DeviceKeyError::Unavailable { .. }
        ));
        assert!(matches!(
            classify_sec_code(-50, "SecItemCopyMatching"),
            DeviceKeyError::Unavailable { .. }
        ));

        // Duplicate item (-25299) without resolvable key fails closed rather than falling back.
        let dup_miss: Result<(), DeviceKeyError> = classify_duplicate_lookup_result(None);
        assert!(matches!(dup_miss, Err(DeviceKeyError::StoreFailed { .. })));
        assert_eq!(classify_duplicate_lookup_result(Some(42)).unwrap(), 42);

        assert!(
            classify_token_id_match(Some("com.apple.setoken"), "com.apple.setoken", false).is_ok()
        );
        assert!(matches!(
            classify_token_id_match(Some("com.apple.setoken"), "com.apple.setoken", true),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        assert!(matches!(
            classify_token_id_match(Some("software-keychain"), "com.apple.setoken", false),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        assert!(matches!(
            classify_token_id_match(None, "com.apple.setoken", false),
            Err(DeviceKeyError::StoreFailed { .. })
        ));

        // Off-curve/infinity SEC1 public key points fail validation; real P-256 key passes.
        assert!(matches!(
            validate_sec1_p256_bytes(&[0u8; 65]),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        assert!(matches!(
            validate_sec1_p256_bytes(&[0x04; 65]),
            Err(DeviceKeyError::StoreFailed { .. })
        ));
        let valid = TestApproverKey::generate_ecdsa().unwrap();
        assert!(validate_sec1_p256_bytes(&valid.public_key()).is_ok());
    }

    #[test]
    fn macos_sign_preserves_sec_error_classification() {
        assert_eq!(ERR_SEC_INTERACTION_NOT_ALLOWED, -25308);
        let locked = classify_cf_sec_code(
            isize::try_from(ERR_SEC_INTERACTION_NOT_ALLOWED).unwrap(),
            "SecKeyCreateSignature",
        );
        assert!(matches!(
            locked,
            DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                ref detail,
            } if detail.contains("SecKeyCreateSignature") && detail.contains("-25308")
        ));

        assert!(matches!(
            classify_cf_sec_code(-50, "SecKeyCreateSignature"),
            DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                ..
            }
        ));
        assert!(matches!(
            classify_cf_sec_code(isize::MAX, "SecKeyCreateSignature"),
            DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                ..
            }
        ));
        for code in [
            ERR_SEC_MISSING_ENTITLEMENT,
            ERR_SEC_NOT_AVAILABLE,
            ERR_SEC_UNIMPLEMENTED,
        ] {
            assert!(matches!(
                classify_cf_sec_code(isize::try_from(code).unwrap(), "SecKeyCreateSignature"),
                DeviceKeyError::PreconditionUnmet {
                    backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                    ..
                }
            ));
        }
        assert!(matches!(
            classify_cf_sec_code(
                isize::try_from(ERR_SEC_AUTH_FAILED).unwrap(),
                "SecKeyCreateSignature"
            ),
            DeviceKeyError::Unavailable {
                backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                ..
            }
        ));
    }

    #[test]
    fn only_a_missing_entitlement_proves_the_keychain_holds_no_key() {
        for (code, may_hold) in [
            (ERR_SEC_MISSING_ENTITLEMENT, false),
            (ERR_SEC_NOT_AVAILABLE, true),
            (ERR_SEC_UNIMPLEMENTED, true),
            (ERR_SEC_AUTH_FAILED, true),
            (ERR_SEC_INTERACTION_NOT_ALLOWED, true),
        ] {
            let error = classify_sec_code(code, "SecKeyCreateRandomKey");
            assert_eq!(error.store_may_hold_key(), may_hold, "OSStatus {code}");
        }
    }
}
