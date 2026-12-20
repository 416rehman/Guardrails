// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A root ceremony custodian's signing key held through a Keys back end. The Ed25519 seed is
//! wrapped under the back end's root key (an HSM, a KMS or OpenBao) and only the wrapped form
//! is stored, so the host holds nothing that signs without the back end. Signing unwraps the
//! seed into memory for the one command that needs it; the Keys port has no sign call.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_crypto::SigningKeypair;
use grdr_ports::{KeyBackendKind, KeyError, KeyPort, RootBinding, WrappedRootSecret};
use grdr_schema::is_valid_rfc9421_token;

const BINDING_PREFIX: &str = "grdr:custodian:";
const CUSTODIAN_KEK_VERSION: u32 = 1;
const SEED_LEN: usize = 32;
const RESTORE: &str = "Restore the custody file this custodian created.";

/// One custodian key as stored at rest: the public half in the clear, the seed wrapped by the
/// Keys back end and bound to the role and key id, so a record moved to another role fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianKeyRecord {
    pub role: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub seed: WrappedRootSecret,
}

impl CustodianKeyRecord {
    /// Generates a key for `role` and wraps its seed with `port`. The key is returned beside the
    /// record so the caller does not unwrap what it just wrapped.
    pub fn place(port: &dyn KeyPort, role: &str) -> Result<(Self, SigningKeypair), KeyError> {
        check_role(role)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        grdr_crypto::fill_random(seed.as_mut_slice()).map_err(|_| entropy())?;
        let keypair = SigningKeypair::from_seed(*seed);
        let binding_org = binding_org(role, keypair.key_id());
        let wrapped = port.root_wrap(&binding(&binding_org), seed.as_slice())?;
        let record = Self {
            role: role.to_owned(),
            key_id: keypair.key_id().to_owned(),
            public_key_b64: keypair.public_key_b64(),
            seed: wrapped,
        };
        Ok((record, keypair))
    }

    /// Unwraps the seed with `port` and checks it against the public key recorded beside it.
    pub fn open(&self, port: &dyn KeyPort) -> Result<SigningKeypair, KeyError> {
        check_role(&self.role)?;
        if self.seed.backend != port.backend() || self.seed.key_ref != port.key_ref() {
            return Err(crate::foreign_key_error());
        }
        let binding_org = binding_org(&self.role, &self.key_id);
        let secret = port.root_unwrap(&binding(&binding_org), &self.seed)?;
        let seed: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(secret.expose().try_into().map_err(|_| {
                KeyError::integrity(
                    format!("The `{}` custody key has the wrong length.", self.role),
                    RESTORE,
                )
            })?);
        let keypair = SigningKeypair::from_seed(*seed);
        if keypair.key_id() != self.key_id || keypair.public_key_b64() != self.public_key_b64 {
            return Err(KeyError::integrity(
                format!(
                    "The `{}` custody key does not match its public key.",
                    self.role
                ),
                RESTORE,
            ));
        }
        Ok(keypair)
    }

    /// The Keys back end that wrapped the seed.
    #[must_use]
    pub const fn backend(&self) -> KeyBackendKind {
        self.seed.backend
    }
}

fn binding(organisation: &str) -> RootBinding<'_> {
    RootBinding {
        organisation,
        kek_version: CUSTODIAN_KEK_VERSION,
    }
}

fn binding_org(role: &str, key_id: &str) -> String {
    format!("{BINDING_PREFIX}{role}:{key_id}")
}

fn check_role(value: &str) -> Result<(), KeyError> {
    if !is_valid_rfc9421_token(value) {
        return Err(KeyError::invalid(
            format!("Role `{value}` is empty or has invalid characters."),
            "Pass a plain ASCII role name without spaces, quotes, or backslashes.",
        ));
    }
    Ok(())
}

fn entropy() -> KeyError {
    KeyError::unavailable("No entropy for a key.", "Retry the ceremony.")
}
