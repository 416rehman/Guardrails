// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 9421 request signing and `ResponseKeyCertificate` verification (`D-22`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_wire::fleet_response::{
    REQUIRED_RESPONSE_COVERED, RESPONSE_CERT_DOMAIN, RESPONSE_SIGNATURE_TAG,
    compute_rfc9530_sha256_digest, max_response_cert_lifetime_s, max_response_signature_ttl_s,
    response_signature_base, sign_response,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::deployment_root::DeploymentRootPin;
use crate::error::UplinkError;
use crate::rfc9421::{int_param, parse_rfc9421_params, quoted_param, validate_rfc9421_token};

pub use crate::auth_certs::{
    KeyUse, MAX_TRANSPORT_CERT_LIFETIME_S, OutboundAuth, RequestKind, TransportKeyCertificate,
};
pub use crate::auth_signer::EphemeralTransportSigner;
pub use crate::rfc9421::{Rfc9421RequestHeaders, VerifiedResponseMeta};
pub use grdr_wire::fleet_response::ResponseKeyCertificate;

/// Maximum cached `ResponseKeyCertificate` entries to bound unprivileged daemon memory.
pub const MAX_RESPONSE_CERT_CACHE_ENTRIES: usize = 64;
/// Maximum tolerable clock difference before flagging skew (5 minutes).
pub const MAX_CLOCK_SKEW_S: i64 = 300;
const MAX_CLOCK_SKEW_U64: u64 = 300;

/// Pinned fleet trust anchor keyed per `deployment_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetTrustAnchor {
    pub deployment_id: String,
    pub fleet_public_keys: BTreeMap<String, String>,
    pub deployment_root: DeploymentRootPin,
}

/// Server response headers + body verified against a cached or attached `ResponseKeyCertificate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedResponse<'a> {
    pub content_digest: &'a str,
    pub signature_input: &'a str,
    pub signature: &'a str,
    pub response_cert: Option<&'a ResponseKeyCertificate>,
    pub server_time_unix_s: i64,
    pub body: &'a [u8],
}

/// Stateful verifier enforcing `deployment_id` scoping, monotonic server clock tracking,
/// `ResponseKeyCertificate` caching, and `req` signature binding.
#[derive(Clone, Debug)]
pub struct ResponseVerifier {
    anchor: FleetTrustAnchor,
    cached_certs: BTreeMap<String, ResponseKeyCertificate>,
    server_time_anchor_s: i64,
    server_anchor_mono_ms: u64,
}

impl FleetTrustAnchor {
    /// Builds the anchor from `--pinned-key` values, `<purpose>[,<purpose>]:<key_id>=<base64>`.
    /// Each key must be pinned for check-in replies: a key for another purpose is no anchor.
    pub fn from_pinned_specs(deployment_id: String, specs: &[String]) -> Result<Self, UplinkError> {
        let mut fleet_public_keys = BTreeMap::new();
        for spec in specs {
            let key = TrustedKeyInfo::parse_pinned(spec).map_err(|err| {
                UplinkError::PinnedKeyRefused {
                    detail: err.to_string(),
                }
            })?;
            if !key.allows(KeyPurpose::CheckinReply) {
                return Err(UplinkError::PinnedKeyRefused {
                    detail: format!("`{}` is not pinned for checkin-reply", key.key_id),
                });
            }
            fleet_public_keys.insert(key.key_id, key.public_key_b64);
        }
        let anchor = Self {
            deployment_id,
            fleet_public_keys,
            deployment_root: DeploymentRootPin::Unpinned,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Validate non-empty deployment id and pinned 32-byte Ed25519 fleet keys.
    pub fn validate(&self) -> Result<(), UplinkError> {
        if !grdr_model::enrolment::is_valid_deployment_id(&self.deployment_id)
            || self.fleet_public_keys.is_empty()
        {
            return Err(UplinkError::AckUnverified {
                reason: "fleet trust anchor requires non-empty deployment_id without whitespace and pinned keys"
                    .to_string(),
            });
        }
        for (key_id, pub_b64) in &self.fleet_public_keys {
            validate_rfc9421_token("fleet_key_id", key_id)?;
            let raw = STANDARD
                .decode(pub_b64)
                .map_err(|_| UplinkError::AckUnverified {
                    reason: format!("invalid base64 pinned fleet key '{key_id}'"),
                })?;
            if raw.len() != 32 {
                return Err(UplinkError::AckUnverified {
                    reason: format!("pinned fleet key '{key_id}' must be 32 bytes"),
                });
            }
        }
        Ok(())
    }
}

impl ResponseVerifier {
    /// Initialize verifier with pinned `FleetTrustAnchor` and trusted initial server time.
    #[must_use]
    pub fn new(anchor: FleetTrustAnchor, initial_server_time_s: i64, initial_mono_ms: u64) -> Self {
        Self {
            anchor,
            cached_certs: BTreeMap::new(),
            server_time_anchor_s: initial_server_time_s,
            server_anchor_mono_ms: initial_mono_ms,
        }
    }

    /// Checks that any pinned deployment root is present, valid, and delegates at least one pinned
    /// fleet key before sending outbound requests.
    pub fn ensure_deployment_root_ready(
        &self,
        now_mono_ms: u64,
        client_wall_unix_s: i64,
    ) -> Result<(), UplinkError> {
        if self.anchor.deployment_root.is_unpinned() {
            return Ok(());
        }
        let now = unix_timestamp(
            self.estimated_server_time_s(now_mono_ms)
                .max(client_wall_unix_s),
        )?;
        self.anchor
            .deployment_root
            .verify_anchor_ready(&self.anchor, now)
    }

    fn verify_cert_fleet_key_under_root(
        &self,
        cert: &ResponseKeyCertificate,
        effective_now_s: i64,
    ) -> Result<(), UplinkError> {
        if self.anchor.deployment_root.is_unpinned() {
            return Ok(());
        }
        let now = unix_timestamp(effective_now_s)?;
        match self.anchor.fleet_public_keys.get(&cert.fleet_key_id) {
            Some(fleet_pub) => {
                self.anchor
                    .deployment_root
                    .verify_fleet_key(&cert.fleet_key_id, fleet_pub, now)
            }
            None => self.anchor.deployment_root.verify_root_only(now),
        }
    }

    /// Estimate trusted current server UNIX time from last anchored timestamp + monotonic elapsed.
    #[must_use]
    pub fn estimated_server_time_s(&self, now_mono_ms: u64) -> i64 {
        let elapsed_s = i64::try_from(
            now_mono_ms
                .saturating_sub(self.server_anchor_mono_ms)
                .checked_div(1_000)
                .unwrap_or(0),
        )
        .unwrap_or(i64::MAX);
        self.server_time_anchor_s.saturating_add(elapsed_s)
    }

    /// Verify response RFC 9421 covered list, `alg`, `tag`, `req`, `content-digest`, and cert.
    ///
    /// Mutates cert cache or monotonic server time anchor strictly after Ed25519 signature verification passes.
    pub fn verify_response(
        &mut self,
        request: &Rfc9421RequestHeaders,
        response: &SignedResponse<'_>,
        client_wall_unix_s: i64,
        now_mono_ms: u64,
    ) -> Result<VerifiedResponseMeta, UplinkError> {
        let expected_digest = compute_rfc9530_sha256_digest(response.body);
        if response.content_digest != expected_digest {
            return Err(UplinkError::AckUnverified {
                reason: "response content-digest mismatch".to_string(),
            });
        }

        let params = response
            .signature_input
            .strip_prefix("sig1=")
            .ok_or_else(|| UplinkError::AckUnverified {
                reason: "missing sig1= prefix on response Signature-Input".to_string(),
            })?;

        let parsed = parse_rfc9421_params(params)?;
        if parsed.covered != REQUIRED_RESPONSE_COVERED {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "unexpected response covered components '{}'",
                    parsed.covered
                ),
            });
        }

        let alg = quoted_param(&parsed.params, "alg")?;
        if alg != "ed25519" {
            return Err(UplinkError::AckUnverified {
                reason: format!("unsupported RFC 9421 signature algorithm '{alg}'"),
            });
        }
        let keyid = quoted_param(&parsed.params, "keyid")?;
        let tag = quoted_param(&parsed.params, "tag")?;
        let req_binding = quoted_param(&parsed.params, "req")?;
        let created_s = int_param(&parsed.params, "created")?;
        let expires_s = int_param(&parsed.params, "expires")?;

        if tag != RESPONSE_SIGNATURE_TAG {
            return Err(UplinkError::AckUnverified {
                reason: format!("unexpected response signature tag '{tag}'"),
            });
        }
        if req_binding != request.request_sig_digest_b64 {
            return Err(UplinkError::AckUnverified {
                reason: "response req binding does not match request signature".to_string(),
            });
        }
        if response.server_time_unix_s != created_s {
            return Err(UplinkError::AckUnverified {
                reason: "response server_time_unix_s does not match signed created timestamp"
                    .to_string(),
            });
        }

        let max_signature_ttl_s = max_response_signature_ttl_s().map_err(limits_unavailable)?;
        let monotonic_now_s = self.estimated_server_time_s(now_mono_ms);
        if created_s > expires_s
            || expires_s.saturating_sub(created_s) > max_signature_ttl_s
            || monotonic_now_s > expires_s.saturating_add(MAX_CLOCK_SKEW_S)
            || created_s < monotonic_now_s.saturating_sub(MAX_CLOCK_SKEW_S)
            || created_s > monotonic_now_s.saturating_add(MAX_CLOCK_SKEW_S)
        {
            return Err(UplinkError::AckUnverified {
                reason: "response signature outside valid created/expires bounds".to_string(),
            });
        }

        let pre_sig_root_now_s = monotonic_now_s.max(client_wall_unix_s);
        let validated_new_cert = match response.response_cert {
            Some(cert) => {
                let checked = self.validate_cert_without_mutating(cert, pre_sig_root_now_s)?;
                let effective_now_s = monotonic_now_s.max(created_s);
                if effective_now_s < checked.not_before_unix_s
                    || effective_now_s > checked.not_after_unix_s
                {
                    return Err(UplinkError::AckUnverified {
                        reason: format!(
                            "ResponseKeyCertificate '{}' is outside validity window",
                            checked.response_key_id
                        ),
                    });
                }
                if checked.response_key_id != keyid {
                    return Err(UplinkError::AckUnverified {
                        reason: format!(
                            "ResponseKeyCertificate keyid '{}' does not match signer '{keyid}'",
                            checked.response_key_id
                        ),
                    });
                }
                Some(checked)
            }
            None => None,
        };

        let signing_cert = match validated_new_cert.as_ref() {
            Some(cert) => cert,
            None => {
                let cached =
                    self.cached_certs
                        .get(&keyid)
                        .ok_or_else(|| UplinkError::AckUnverified {
                            reason: format!("unknown response signing key_id '{keyid}'"),
                        })?;
                self.verify_cert_fleet_key_under_root(cached, pre_sig_root_now_s)?;
                cached
            }
        };

        if monotonic_now_s
            > signing_cert
                .not_after_unix_s
                .saturating_add(MAX_CLOCK_SKEW_S)
            || created_s < signing_cert.not_before_unix_s
            || created_s > signing_cert.not_after_unix_s
        {
            return Err(UplinkError::AckUnverified {
                reason: format!("ResponseKeyCertificate '{keyid}' outside valid lifetime"),
            });
        }

        let sig_b64 = response
            .signature
            .strip_prefix("sig1=:")
            .and_then(|s| s.strip_suffix(':'))
            .ok_or_else(|| UplinkError::AckUnverified {
                reason: "malformed RFC 9421 Signature header".to_string(),
            })?;

        let signature_base = response_signature_base(response.content_digest, params);
        verify_bytes(
            &signing_cert.response_public_key_b64,
            RESPONSE_SIGNATURE_TAG,
            signature_base.as_bytes(),
            sig_b64,
        )
        .map_err(|_| UplinkError::AckUnverified {
            reason: "response Ed25519 signature verification failed".to_string(),
        })?;

        let authenticated_now_s = monotonic_now_s.max(created_s);
        let cert_not_before = signing_cert.not_before_unix_s;
        let cert_not_after = signing_cert.not_after_unix_s;
        let root_check = self.verify_cert_fleet_key_under_root(
            signing_cert,
            authenticated_now_s.max(client_wall_unix_s),
        );
        if let Err(err) = root_check {
            if validated_new_cert.is_none() {
                self.cached_certs.remove(&keyid);
            }
            return Err(err);
        }
        if authenticated_now_s < cert_not_before || authenticated_now_s > cert_not_after {
            if validated_new_cert.is_none() {
                self.cached_certs.remove(&keyid);
            }
            return Err(UplinkError::AckUnverified {
                reason: format!("ResponseKeyCertificate '{keyid}' is expired"),
            });
        }

        if let Some(new_cert) = validated_new_cert {
            self.commit_cert_to_cache(new_cert);
        }
        if created_s > monotonic_now_s {
            self.server_time_anchor_s = created_s;
            self.server_anchor_mono_ms = now_mono_ms;
        }
        let clock_skew_detected = client_wall_unix_s.abs_diff(created_s) > MAX_CLOCK_SKEW_U64;

        Ok(VerifiedResponseMeta {
            server_time_unix_s: created_s,
            clock_skew_detected,
        })
    }

    fn validate_cert_without_mutating(
        &self,
        cert: &ResponseKeyCertificate,
        effective_now_s: i64,
    ) -> Result<ResponseKeyCertificate, UplinkError> {
        if cert.cert_version != 1 {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "unsupported ResponseKeyCertificate version {}",
                    cert.cert_version
                ),
            });
        }
        if cert.deployment_id != self.anchor.deployment_id {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "cross-deployment ResponseKeyCertificate rejected (got {}, expected {})",
                    cert.deployment_id, self.anchor.deployment_id
                ),
            });
        }
        validate_rfc9421_token("response_key_id", &cert.response_key_id)?;
        let raw_pub = STANDARD
            .decode(&cert.response_public_key_b64)
            .map_err(|_| UplinkError::AckUnverified {
                reason: "invalid base64 response public key".to_string(),
            })?;
        if raw_pub.len() != 32 {
            return Err(UplinkError::AckUnverified {
                reason: "response Ed25519 public key must be 32 bytes".to_string(),
            });
        }
        if let Some(existing) = self.cached_certs.get(&cert.response_key_id)
            && existing.response_public_key_b64 != cert.response_public_key_b64
        {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "conflicting public key for response_key_id '{}'",
                    cert.response_key_id
                ),
            });
        }

        self.verify_cert_fleet_key_under_root(cert, effective_now_s)?;
        let fleet_pub = self
            .anchor
            .fleet_public_keys
            .get(&cert.fleet_key_id)
            .ok_or_else(|| UplinkError::AckUnverified {
                reason: format!("unpinned fleet_key_id '{}'", cert.fleet_key_id),
            })?;

        let canonical = cert
            .canonical_payload()
            .map_err(|e| UplinkError::AckUnverified {
                reason: e.to_string(),
            })?;
        verify_bytes(
            fleet_pub,
            RESPONSE_CERT_DOMAIN,
            &canonical,
            &cert.fleet_signature_b64,
        )
        .map_err(|_| UplinkError::AckUnverified {
            reason: "ResponseKeyCertificate fleet signature invalid".to_string(),
        })?;

        let max_lifetime_s = max_response_cert_lifetime_s().map_err(limits_unavailable)?;
        if cert.not_after_unix_s <= cert.not_before_unix_s
            || cert.not_after_unix_s.saturating_sub(cert.not_before_unix_s) > max_lifetime_s
        {
            return Err(UplinkError::AckUnverified {
                reason: format!(
                    "ResponseKeyCertificate lifetime invalid or exceeds {max_lifetime_s}s maximum"
                ),
            });
        }
        Ok(cert.clone())
    }

    fn commit_cert_to_cache(&mut self, cert: ResponseKeyCertificate) {
        if !self.cached_certs.contains_key(&cert.response_key_id)
            && self.cached_certs.len() >= MAX_RESPONSE_CERT_CACHE_ENTRIES
            && let Some(evict_key) = self
                .cached_certs
                .iter()
                .min_by_key(|(_, entry)| entry.not_after_unix_s)
                .map(|(k, _)| k.clone())
        {
            self.cached_certs.remove(&evict_key);
        }
        self.cached_certs.insert(cert.response_key_id.clone(), cert);
    }
}

fn unix_timestamp(unix_s: i64) -> Result<Timestamp, UplinkError> {
    Timestamp::from_second(unix_s).map_err(|err| UplinkError::DeploymentRootUnverified {
        reason: format!("invalid server timestamp for deployment root check: {err}"),
    })
}

fn limits_unavailable(err: grdr_wire::WireError) -> UplinkError {
    UplinkError::AckUnverified {
        reason: err.to_string(),
    }
}

/// Sign a fleet server response matching `ResponseVerifier::verify_response`.
pub fn sign_fleet_response(
    response_signer: &SigningKeypair,
    cert: Option<&ResponseKeyCertificate>,
    request_sig_digest_b64: &str,
    body: &[u8],
    server_time_unix_s: i64,
) -> Result<(String, String, String), UplinkError> {
    let keyid = cert.map_or_else(|| response_signer.key_id(), |c| c.response_key_id.as_str());
    let proof = sign_response(
        response_signer,
        keyid,
        request_sig_digest_b64,
        body,
        server_time_unix_s,
    )
    .map_err(|e| UplinkError::SignatureCreationFailed {
        detail: e.to_string(),
    })?;
    Ok((proof.content_digest, proof.signature_input, proof.signature))
}

#[cfg(test)]
mod pinned_spec_tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn anchor(specs: &[&str]) -> Result<FleetTrustAnchor, UplinkError> {
        let specs: Vec<String> = specs.iter().map(|spec| (*spec).to_owned()).collect();
        FleetTrustAnchor::from_pinned_specs("dep-1".into(), &specs)
    }

    #[test]
    fn a_key_pinned_for_check_in_replies_is_an_anchor() {
        let built = anchor(&[&format!("checkin-reply:fleet-1={KEY}")]).expect("anchor");
        assert_eq!(
            built.fleet_public_keys.get("fleet-1").map(String::as_str),
            Some(KEY)
        );
        built.validate().expect("a 32 byte key validates");
        assert!(anchor(&[&format!("grant,checkin-reply:fleet-1={KEY}")]).is_ok());
    }

    #[test]
    fn a_key_pinned_for_another_purpose_or_in_the_old_form_is_no_anchor() {
        for spec in [
            format!("kernel-object:fleet-1={KEY}"),
            format!("grant:fleet-1={KEY}"),
            format!("fleet-1={KEY}"),
            format!("teleport:fleet-1={KEY}"),
        ] {
            let refused = anchor(&[&spec]).expect_err(&spec);
            assert_eq!(refused.code(), "GRDR-UPLINK-0015", "{spec}");
        }
    }

    #[test]
    fn anchor_rejects_empty_or_whitespace_deployment_id() {
        for bad in ["", "   ", " dep-1", "dep-1 ", "dep 1", "dep\t1"] {
            let err = FleetTrustAnchor::from_pinned_specs(
                bad.to_owned(),
                &[format!("checkin-reply:fleet-1={KEY}")],
            )
            .expect_err("invalid deployment_id must fail closed");
            assert!(
                matches!(err, UplinkError::AckUnverified { .. }),
                "{bad:?}: {err}"
            );
        }
    }
}
