// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reserved `SealKeyBroker` port for endpoint-sealed fields. Sensors seal `sealable` fields with HPKE (RFC 9180) to an organisation
//! recipient key whose private half stays in a customer-run broker; the server only stores
//! the envelope and keyed blind-index tokens. No server path opens a sealed field.

use serde::{Deserialize, Serialize};

use grdr_model::CodedError;

use crate::tenant::SingleCtx;

/// HPKE suite a recipient key is published for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HpkeSuite {
    /// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.
    X25519Sha256ChaCha20Poly1305,
}

/// Envelope stored for a sealed field, matching the reserved `Sealed` proto message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedField {
    pub recipient_key_id: String,
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub inner_class: String,
}

/// Public half of an organisation's seal recipient key, published to sensors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealRecipient {
    pub key_id: String,
    pub suite: HpkeSuite,
    pub public_key: Vec<u8>,
}

pub trait SealKeyBroker: Send + Sync {
    /// Current recipient for the organisation, or `None` when sealing is not configured.
    fn recipient(&self, ctx: &SingleCtx) -> Result<Option<SealRecipient>, CodedError>;
}
