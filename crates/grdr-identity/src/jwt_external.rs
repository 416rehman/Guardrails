// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::{
    EcdsaCurve, RsaPadding, verify_ecdsa_jws, verify_ed25519_raw, verify_rsa_sha256,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::IdentityError;
use crate::jwt_keys::split_jws;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExternalJwkSet {
    keys: Vec<ExternalJwk>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ExternalJwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<String>,
    key_ops: Option<Vec<String>>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JwsAlgorithm {
    Rs256,
    Ps256,
    Es256,
    Es384,
    EdDsa,
}

#[derive(Deserialize)]
struct ExternalJwsHeader {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    #[serde(default)]
    crit: Vec<String>,
    b64: Option<bool>,
}

enum PublicKey {
    Rsa {
        padding: RsaPadding,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        curve: EcdsaCurve,
        point: Vec<u8>,
    },
    Ed25519([u8; 32]),
}

impl JwsAlgorithm {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "RS256" => Some(Self::Rs256),
            "PS256" => Some(Self::Ps256),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }
}

impl ExternalJwkSet {
    pub fn validate(&self) -> Result<(), IdentityError> {
        let mut seen = BTreeSet::new();
        for key in &self.keys {
            if let Some(algorithm) = key.algorithm() {
                key.public_key(algorithm).ok_or_else(invalid_keys)?;
                if !seen.insert(key.kid.as_deref()) {
                    return Err(invalid_keys());
                }
            }
        }
        if seen.is_empty() {
            return Err(invalid_keys());
        }
        Ok(())
    }

    pub fn key_ids(&self) -> Vec<String> {
        self.keys
            .iter()
            .filter(|key| key.algorithm().is_some())
            .filter_map(|key| key.kid.clone())
            .collect()
    }

    pub fn verify_oidc_token<T: DeserializeOwned>(&self, token: &str) -> Result<T, IdentityError> {
        let parts = split_jws(token)?;
        let header: ExternalJwsHeader =
            serde_json::from_slice(&parts.header).map_err(|_| invalid_signature())?;
        if !header.crit.is_empty()
            || header.b64 == Some(false)
            || header.typ.as_deref().is_some_and(|typ| {
                !typ.eq_ignore_ascii_case("JWT") && !typ.eq_ignore_ascii_case("application/jwt")
            })
        {
            return Err(invalid_signature());
        }
        let algorithm = JwsAlgorithm::parse(&header.alg).ok_or_else(invalid_signature)?;
        let mut candidates = self.keys.iter().filter(|key| {
            (header.kid.is_none() || header.kid == key.kid) && key.algorithm() == Some(algorithm)
        });
        let key = candidates
            .next()
            .filter(|_| candidates.next().is_none())
            .and_then(|key| key.public_key(algorithm))
            .ok_or_else(invalid_signature)?;
        key.verify(parts.signing_input.as_bytes(), &parts.signature)?;
        serde_json::from_slice(&parts.payload)
            .map_err(|_| IdentityError::IssuerError("invalid external JWT claims".into()))
    }
}

impl ExternalJwk {
    fn algorithm(&self) -> Option<JwsAlgorithm> {
        if self.key_use.as_deref().is_some_and(|value| value != "sig")
            || self
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() != 1 || !ops.iter().any(|op| op == "verify"))
            || self.kid.as_deref().is_some_and(|kid| kid.trim().is_empty())
        {
            return None;
        }
        match (self.kty.as_str(), self.crv.as_deref(), self.alg.as_deref()) {
            ("RSA", None, Some("PS256")) => Some(JwsAlgorithm::Ps256),
            ("RSA", None, None | Some("RS256")) => Some(JwsAlgorithm::Rs256),
            ("EC", Some("P-256"), None | Some("ES256")) => Some(JwsAlgorithm::Es256),
            ("EC", Some("P-384"), None | Some("ES384")) => Some(JwsAlgorithm::Es384),
            ("OKP", Some("Ed25519"), None | Some("EdDSA")) => Some(JwsAlgorithm::EdDsa),
            _ => None,
        }
    }

    fn public_key(&self, algorithm: JwsAlgorithm) -> Option<PublicKey> {
        let decode = |value: Option<&str>| B64_URL.decode(value?).ok();
        match algorithm {
            JwsAlgorithm::Rs256 | JwsAlgorithm::Ps256 => {
                let n = decode(self.n.as_deref())?;
                let e = decode(self.e.as_deref())?;
                if !(256..=1024).contains(&n.len())
                    || n.first()
                        .is_none_or(|byte| *byte == 0 || (n.len() == 256 && *byte < 128))
                    || !(1..=5).contains(&e.len())
                    || e.first() == Some(&0)
                {
                    return None;
                }
                let padding = if algorithm == JwsAlgorithm::Rs256 {
                    RsaPadding::Pkcs1
                } else {
                    RsaPadding::Pss
                };
                Some(PublicKey::Rsa { padding, n, e })
            }
            JwsAlgorithm::Es256 | JwsAlgorithm::Es384 => {
                let (width, curve) = if algorithm == JwsAlgorithm::Es256 {
                    (32, EcdsaCurve::P256)
                } else {
                    (48, EcdsaCurve::P384)
                };
                let x = decode(self.x.as_deref())?;
                let y = decode(self.y.as_deref())?;
                if x.len() != width || y.len() != width {
                    return None;
                }
                let mut point = vec![4];
                point.extend(x);
                point.extend(y);
                Some(PublicKey::Ec { curve, point })
            }
            JwsAlgorithm::EdDsa => Some(PublicKey::Ed25519(
                decode(self.x.as_deref())?.try_into().ok()?,
            )),
        }
    }
}

impl PublicKey {
    fn verify(self, message: &[u8], signature: &[u8]) -> Result<(), IdentityError> {
        match self {
            Self::Rsa { padding, n, e } => verify_rsa_sha256(padding, &n, &e, message, signature),
            Self::Ec { curve, point } => verify_ecdsa_jws(curve, &point, message, signature),
            Self::Ed25519(key) => {
                let signature = signature.try_into().map_err(|_| invalid_signature())?;
                verify_ed25519_raw(&key, message, signature)
            }
        }
        .map_err(|_| invalid_signature())
    }
}

fn invalid_keys() -> IdentityError {
    IdentityError::IssuerError(
        "JWKS must contain supported public signing keys with unique key IDs".into(),
    )
}

fn invalid_signature() -> IdentityError {
    IdentityError::IssuerError("external JWT signature verification failed".into())
}
