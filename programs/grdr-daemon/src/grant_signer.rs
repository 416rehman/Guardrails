// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{Grant, TrustedKeyInfo};

const SIGNER_UNAVAILABLE: &str = "GRDR-DAEM-0002: local grant signer unavailable";

#[derive(Default)]
pub(crate) struct LocalGrantSigner {
    #[cfg(windows)]
    key: Option<windows::ProtectedKey>,
    #[cfg(all(test, not(windows)))]
    key: Option<(grdr_crypto::SigningKeypair, TrustedKeyInfo)>,
}

impl LocalGrantSigner {
    pub(crate) fn open() -> Result<Self, String> {
        #[cfg(windows)]
        {
            Ok(Self {
                key: Some(windows::ProtectedKey::generate()?),
            })
        }
        #[cfg(all(test, not(windows)))]
        {
            use grdr_model::SigningKeypairExt as _;
            let key = grdr_crypto::SigningKeypair::generate()
                .map_err(|_| SIGNER_UNAVAILABLE.to_owned())?;
            let public = key.public_info_for(&[grdr_model::KeyPurpose::Grant]);
            Ok(Self {
                key: Some((key, public)),
            })
        }
        #[cfg(not(any(windows, test)))]
        Err(SIGNER_UNAVAILABLE.to_owned())
    }

    pub(crate) fn verifier(&self) -> Option<&TrustedKeyInfo> {
        #[cfg(windows)]
        return self.key.as_ref().map(|key| &key.verifier);
        #[cfg(all(test, not(windows)))]
        return self.key.as_ref().map(|(_, public)| public);
        #[cfg(not(any(windows, test)))]
        None
    }

    pub(crate) fn sign(&self, grant: &mut Grant) -> Result<(), String> {
        #[cfg(windows)]
        {
            use grdr_model::SigningKeypairExt as _;
            let key = self
                .key
                .as_ref()
                .ok_or_else(|| SIGNER_UNAVAILABLE.to_owned())?;
            key.unseal()?
                .sign_grant(grant)
                .map_err(|_| SIGNER_UNAVAILABLE.to_owned())
        }
        #[cfg(all(test, not(windows)))]
        {
            use grdr_model::SigningKeypairExt as _;
            let (key, _) = self
                .key
                .as_ref()
                .ok_or_else(|| SIGNER_UNAVAILABLE.to_owned())?;
            key.sign_grant(grant)
                .map_err(|_| SIGNER_UNAVAILABLE.to_owned())
        }
        #[cfg(not(any(windows, test)))]
        {
            let _ = grant;
            Err(SIGNER_UNAVAILABLE.to_owned())
        }
    }
}

#[cfg(windows)]
mod windows {
    use grdr_crypto::{SigningKeypair, fill_random};
    use grdr_model::{KeyPurpose, SigningKeypairExt as _};
    use grdr_os_service::win_credentials::ProcessCredential;
    use zeroize::Zeroizing;

    use super::{SIGNER_UNAVAILABLE, TrustedKeyInfo};

    pub(super) struct ProtectedKey {
        pub(super) verifier: TrustedKeyInfo,
        credential: ProcessCredential,
    }

    impl ProtectedKey {
        pub(super) fn generate() -> Result<Self, String> {
            let mut seed = Zeroizing::new([0_u8; 32]);
            fill_random(seed.as_mut()).map_err(|_| SIGNER_UNAVAILABLE.to_owned())?;
            let verifier = SigningKeypair::from_seed(*seed).public_info_for(&[KeyPurpose::Grant]);
            let brand = crate::brand::brand_identity()?;
            let name = format!("{}/daemon/grant/{}", brand.short_name, verifier.key_id);
            let credential = ProcessCredential::store(&name, &mut seed)
                .map_err(|_| SIGNER_UNAVAILABLE.to_owned())?;
            Ok(Self {
                verifier,
                credential,
            })
        }

        pub(super) fn unseal(&self) -> Result<SigningKeypair, String> {
            let mut seed = Zeroizing::new([0_u8; 32]);
            self.credential
                .load(&mut seed)
                .map_err(|_| SIGNER_UNAVAILABLE.to_owned())?;
            let key = SigningKeypair::from_seed(*seed);
            if key.key_id() != self.verifier.key_id {
                return Err(SIGNER_UNAVAILABLE.to_owned());
            }
            Ok(key)
        }
    }
}
