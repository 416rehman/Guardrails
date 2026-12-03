// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::{
    EcdsaCurve, RsaPadding, validate_ecdsa_public_key, validate_ed25519_public_key,
    validate_rsa_public_key, verify_ecdsa_jws, verify_ed25519_raw, verify_rsa_sha256,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::IdentityError;
use crate::jwt_keys::{
    ED25519_X_B64_LEN, MAX_JWK_METADATA_BYTES, MAX_KEY_OPS_LEN, split_jws, validate_jwk_kid,
};

const PRIVATE_JWK_FIELDS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
const MAX_JWKS_KEYS: usize = 64;
const MAX_KEY_OP_LEN: usize = 32;
const MAX_META_SHORT_LEN: usize = 32;
const MAX_RSA_N_B64_LEN: usize = 1368;
const MAX_RSA_E_B64_LEN: usize = 16;
const MAX_EC_COORD_B64_LEN: usize = 64;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(try_from = "RawExternalJwkSet")]
pub struct ExternalJwkSet {
    keys: Vec<ExternalJwk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExternalJwkSet {
    keys: Vec<ExternalJwk>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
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

impl TryFrom<RawExternalJwkSet> for ExternalJwkSet {
    type Error = IdentityError;

    fn try_from(raw: RawExternalJwkSet) -> Result<Self, Self::Error> {
        let set = Self { keys: raw.keys };
        set.validate()?;
        Ok(set)
    }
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
    pub fn from_public_json(jwks: &Value) -> Result<Self, IdentityError> {
        if !jwks.is_object() {
            return Err(invalid_keys());
        }
        let raw_keys = jwks
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(invalid_keys)?;
        if raw_keys.is_empty() || raw_keys.len() > MAX_JWKS_KEYS {
            return Err(invalid_keys());
        }
        let keys = raw_keys
            .iter()
            .map(ExternalJwk::from_public_json)
            .collect::<Result<_, _>>()?;
        let set = Self { keys };
        set.validate()?;
        Ok(set)
    }

    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.keys.is_empty() || self.keys.len() > MAX_JWKS_KEYS {
            return Err(invalid_keys());
        }
        let mut seen = BTreeSet::new();
        for key in &self.keys {
            key.validate_structure()?;
            if key.is_encryption_only() {
                continue;
            }
            let algorithm = key.algorithm().ok_or_else(invalid_keys)?;
            key.public_key(algorithm).ok_or_else(invalid_keys)?;
            if !seen.insert(key.kid.as_deref()) {
                return Err(invalid_keys());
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
            .filter(|key| !key.is_encryption_only() && key.algorithm().is_some())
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
            !key.is_encryption_only()
                && (header.kid.is_none() || header.kid == key.kid)
                && key.algorithm() == Some(algorithm)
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
    fn from_public_json(key: &Value) -> Result<Self, IdentityError> {
        let fields = public_jwk_fields(key)?;
        let key_ops = match fields.get("key_ops") {
            None | Some(Value::Null) => None,
            Some(Value::Array(ops)) => {
                if ops.is_empty() || ops.len() > MAX_KEY_OPS_LEN {
                    return Err(invalid_keys());
                }
                let mut parsed = Vec::with_capacity(ops.len());
                for op in ops {
                    let s = op.as_str().ok_or_else(invalid_keys)?;
                    if s.len() > MAX_KEY_OP_LEN {
                        return Err(invalid_keys());
                    }
                    parsed.push(s.to_owned());
                }
                Some(parsed)
            }
            Some(_) => return Err(invalid_keys()),
        };
        let parsed = Self {
            kid: optional_bounded_string(fields, "kid", MAX_JWK_METADATA_BYTES)?,
            kty: optional_bounded_string(fields, "kty", MAX_META_SHORT_LEN)?
                .ok_or_else(invalid_keys)?,
            alg: optional_bounded_string(fields, "alg", MAX_META_SHORT_LEN)?,
            key_use: optional_bounded_string(fields, "use", MAX_META_SHORT_LEN)?,
            key_ops,
            crv: optional_bounded_string(fields, "crv", MAX_META_SHORT_LEN)?,
            x: optional_bounded_string(fields, "x", MAX_EC_COORD_B64_LEN)?,
            y: optional_bounded_string(fields, "y", MAX_EC_COORD_B64_LEN)?,
            n: optional_bounded_string(fields, "n", MAX_RSA_N_B64_LEN)?,
            e: optional_bounded_string(fields, "e", MAX_RSA_E_B64_LEN)?,
        };
        parsed.validate_structure()?;
        Ok(parsed)
    }

    fn is_encryption_only(&self) -> bool {
        self.key_use.as_deref() == Some("enc")
            && !self
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.iter().any(|op| op == "verify" || op == "sign"))
    }

    fn validate_structure(&self) -> Result<(), IdentityError> {
        if self.kty.is_empty() || self.kty.len() > MAX_META_SHORT_LEN {
            return Err(invalid_keys());
        }
        for field in [&self.alg, &self.key_use, &self.crv].into_iter().flatten() {
            if field.is_empty()
                || field.len() > MAX_META_SHORT_LEN
                || field != field.trim()
                || field.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(invalid_keys());
            }
        }
        if let Some(kid) = self.kid.as_deref() {
            validate_jwk_kid(kid)?;
        }
        if let Some(ops) = &self.key_ops {
            if ops.is_empty()
                || ops.len() > MAX_KEY_OPS_LEN
                || ops.iter().any(|op| op.len() > MAX_KEY_OP_LEN)
            {
                return Err(invalid_keys());
            }
            if !self.is_encryption_only() && (ops.len() != 1 || ops.iter().any(|op| op != "verify"))
            {
                return Err(invalid_keys());
            }
        }
        match self.kty.as_str() {
            "RSA" => {
                if self.crv.is_some() || self.x.is_some() || self.y.is_some() {
                    return Err(invalid_keys());
                }
                if self
                    .n
                    .as_deref()
                    .is_some_and(|n| !valid_b64_param(n, MAX_RSA_N_B64_LEN))
                    || self
                        .e
                        .as_deref()
                        .is_some_and(|e| !valid_b64_param(e, MAX_RSA_E_B64_LEN))
                {
                    return Err(invalid_keys());
                }
            }
            "EC" => {
                if self.n.is_some() || self.e.is_some() {
                    return Err(invalid_keys());
                }
                if self
                    .x
                    .as_deref()
                    .is_some_and(|x| !valid_b64_param(x, MAX_EC_COORD_B64_LEN))
                    || self
                        .y
                        .as_deref()
                        .is_some_and(|y| !valid_b64_param(y, MAX_EC_COORD_B64_LEN))
                {
                    return Err(invalid_keys());
                }
            }
            "OKP" => {
                if self.n.is_some() || self.e.is_some() || self.y.is_some() {
                    return Err(invalid_keys());
                }
                if self.x.as_deref().is_some_and(|x| {
                    x.len() != ED25519_X_B64_LEN || !valid_b64_param(x, ED25519_X_B64_LEN)
                }) {
                    return Err(invalid_keys());
                }
            }
            _ => {
                if !self.is_encryption_only() {
                    return Err(invalid_keys());
                }
            }
        }
        Ok(())
    }

    fn algorithm(&self) -> Option<JwsAlgorithm> {
        if self.key_use.as_deref().is_some_and(|value| value != "sig")
            || self
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() != 1 || ops.iter().any(|op| op != "verify"))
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
        let decode = |value: Option<&str>, max_len: usize| {
            let raw = value?;
            if !valid_b64_param(raw, max_len) {
                return None;
            }
            B64_URL.decode(raw).ok()
        };
        match algorithm {
            JwsAlgorithm::Rs256 | JwsAlgorithm::Ps256 => {
                let n = decode(self.n.as_deref(), MAX_RSA_N_B64_LEN)?;
                let e = decode(self.e.as_deref(), MAX_RSA_E_B64_LEN)?;
                validate_rsa_public_key(&n, &e).ok()?;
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
                let x = decode(self.x.as_deref(), MAX_EC_COORD_B64_LEN)?;
                let y = decode(self.y.as_deref(), MAX_EC_COORD_B64_LEN)?;
                if x.len() != width || y.len() != width {
                    return None;
                }
                let mut point = Vec::with_capacity(1_usize.saturating_add(width.saturating_mul(2)));
                point.push(4);
                point.extend(x);
                point.extend(y);
                validate_ecdsa_public_key(curve, &point).ok()?;
                Some(PublicKey::Ec { curve, point })
            }
            JwsAlgorithm::EdDsa => {
                let x_raw = self.x.as_deref()?;
                if x_raw.len() != ED25519_X_B64_LEN {
                    return None;
                }
                let arr: [u8; 32] = decode(Some(x_raw), ED25519_X_B64_LEN)?.try_into().ok()?;
                validate_ed25519_public_key(&arr).ok()?;
                Some(PublicKey::Ed25519(arr))
            }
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

pub(crate) fn public_jwk_fields(key: &Value) -> Result<&Map<String, Value>, IdentityError> {
    let fields = key.as_object().ok_or_else(invalid_keys)?;
    if PRIVATE_JWK_FIELDS
        .iter()
        .any(|name| fields.contains_key(*name))
    {
        return Err(invalid_keys());
    }
    Ok(fields)
}

fn optional_bounded_string(
    fields: &Map<String, Value>,
    name: &str,
    max_len: usize,
) -> Result<Option<String>, IdentityError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.len() <= max_len => Ok(Some(value.clone())),
        Some(_) => Err(invalid_keys()),
    }
}

fn valid_b64_param(raw: &str, max_len: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_len
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn invalid_keys() -> IdentityError {
    IdentityError::IssuerError(
        "JWKS must contain supported public signing keys with unique key IDs".into(),
    )
}

fn invalid_signature() -> IdentityError {
    IdentityError::IssuerError("external JWT signature verification failed".into())
}

#[cfg(test)]
#[path = "jwt_external_tests.rs"]
mod tests;
