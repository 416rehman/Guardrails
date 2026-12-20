// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pinned deployment root trust anchor and fleet-key delegation verification (`D-22`, `D-35`).

use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_update::{
    RootMetadata, SignedMetadata, verify_deployment_fleet_key, verify_deployment_root,
};
use grdr_wire::enrolment_file::is_root_fingerprint;
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::FleetTrustAnchor;
use crate::error::UplinkError;

/// Whether the machine anchors its pinned fleet key to a deployment TUF root.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeploymentRootPin {
    #[default]
    Unpinned,
    Pinned {
        expected_fingerprint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<Box<SignedMetadata<RootMetadata>>>,
    },
    Invalid {
        reason: String,
    },
}

impl DeploymentRootPin {
    #[must_use]
    pub const fn is_unpinned(&self) -> bool {
        matches!(self, Self::Unpinned)
    }

    pub(crate) fn verify_root_only(&self, now: Timestamp) -> Result<(), UplinkError> {
        match self {
            Self::Unpinned => Ok(()),
            Self::Invalid { reason } => Err(refused(reason.clone())),
            Self::Pinned { root: None, .. } => Err(refused(
                "deployment root fingerprint is pinned, but signed deployment root metadata is missing",
            )),
            Self::Pinned {
                expected_fingerprint,
                root: Some(root),
            } => verify_deployment_root(root, expected_fingerprint, now)
                .map_err(|err| refused(err.to_string())),
        }
    }

    pub(crate) fn verify_fleet_key(
        &self,
        key_id: &str,
        public_key_b64: &str,
        now: Timestamp,
    ) -> Result<(), UplinkError> {
        match self {
            Self::Unpinned => Ok(()),
            Self::Invalid { reason } => Err(refused(reason.clone())),
            Self::Pinned { root: None, .. } => Err(refused(
                "deployment root fingerprint is pinned, but signed deployment root metadata is missing",
            )),
            Self::Pinned {
                expected_fingerprint,
                root: Some(root),
            } => {
                verify_deployment_fleet_key(root, expected_fingerprint, key_id, public_key_b64, now)
                    .map_err(|err| refused(err.to_string()))
            }
        }
    }

    pub(crate) fn verify_anchor_ready(
        &self,
        anchor: &FleetTrustAnchor,
        now: Timestamp,
    ) -> Result<(), UplinkError> {
        if self.is_unpinned() {
            return Ok(());
        }
        self.verify_root_only(now)?;
        let delegated = anchor
            .fleet_public_keys
            .iter()
            .any(|(key_id, pub_b64)| self.verify_fleet_key(key_id, pub_b64, now).is_ok());
        if !delegated {
            return Err(refused(
                "no pinned fleet key is delegated by the pinned deployment root",
            ));
        }
        Ok(())
    }
}

/// Loads the optional deployment root pin from CLI arguments. Supplying root metadata without a
/// pinned fingerprint is refused immediately; a missing root file with a pinned fingerprint keeps
/// `root: None` so every check-in fails closed with `GRDR-UPLINK-0018` and reports `last_refusal`.
pub fn load_deployment_root_pin(
    expected_fingerprint: Option<String>,
    root_path: Option<&Path>,
    protected: bool,
) -> Result<DeploymentRootPin, UplinkError> {
    let Some(expected_fingerprint) = expected_fingerprint else {
        if root_path.is_some() {
            return Err(refused(
                "--deployment-root-json requires --deployment-root-fingerprint",
            ));
        }
        return Ok(DeploymentRootPin::Unpinned);
    };
    if !is_root_fingerprint(&expected_fingerprint) {
        return Ok(DeploymentRootPin::Invalid {
            reason: "deployment root fingerprint must be canonical fp_<64 lowercase hex>"
                .to_owned(),
        });
    }
    let Some(path) = root_path else {
        return Ok(DeploymentRootPin::Pinned {
            expected_fingerprint,
            root: None,
        });
    };
    match read_deployment_root_metadata(path, protected) {
        Ok(Some(root)) => Ok(DeploymentRootPin::Pinned {
            expected_fingerprint,
            root: Some(Box::new(root)),
        }),
        Ok(None) => Ok(DeploymentRootPin::Pinned {
            expected_fingerprint,
            root: None,
        }),
        Err(reason) => Ok(DeploymentRootPin::Invalid { reason }),
    }
}

fn read_deployment_root_metadata(
    path: &Path,
    protected: bool,
) -> Result<Option<SignedMetadata<RootMetadata>>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .max_root_metadata_bytes;
    check_no_ancestor_symlinks(path)
        .map_err(|e| format!("unsafe deployment root metadata path: {e}"))?;
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat deployment root metadata: {err}")),
        Ok(meta) => {
            if crate::staging_fs::is_symlink_or_reparse(&meta)
                || !meta.is_file()
                || meta.len() > max_bytes
            {
                return Err(
                    "deployment root metadata must be a regular file within the size limit"
                        .to_owned(),
                );
            }
        }
    }
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open deployment root metadata: {e}"))?;
    verify_open_file_trust(&file, protected)
        .map_err(|e| format!("untrusted deployment root metadata: {e}"))?;
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read deployment root metadata: {e}"))?;
    if u64::try_from(raw.len()).map_or(true, |len| len > max_bytes) {
        return Err("deployment root metadata exceeds the size limit".to_owned());
    }
    let root = serde_json::from_slice::<SignedMetadata<RootMetadata>>(&raw)
        .map_err(|e| format!("malformed deployment root metadata JSON: {e}"))?;
    Ok(Some(root))
}

fn refused(reason: impl Into<String>) -> UplinkError {
    UplinkError::DeploymentRootUnverified {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_crypto::SigningKeypair;
    use grdr_model::TrustedKeyInfo;
    use grdr_update::{RootKeyRole, TufRole, TufRootKind, root_fingerprint, sign_metadata};
    use jiff::SignedDuration;

    use super::*;
    use crate::auth::{
        EphemeralTransportSigner, RequestKind, ResponseKeyCertificate, ResponseVerifier,
        SignedResponse, TransportKeyCertificate, sign_fleet_response,
    };

    const DEPLOYMENT: &str = "dep-root-verify";

    struct Fixture {
        root_key: SigningKeypair,
        fleet_key: SigningKeypair,
        other_fleet_key: SigningKeypair,
        response_key: SigningKeypair,
        device_key: SigningKeypair,
        now_s: i64,
        cert: ResponseKeyCertificate,
    }

    impl Fixture {
        fn new() -> Self {
            let root_key = SigningKeypair::generate().expect("root key");
            let fleet_key = SigningKeypair::generate().expect("fleet key");
            let other_fleet_key = SigningKeypair::generate().expect("other fleet key");
            let response_key = SigningKeypair::generate().expect("response key");
            let device_key = SigningKeypair::generate().expect("device key");
            let now_s: i64 = 1_760_000_000;
            let cert = ResponseKeyCertificate::issue(
                &fleet_key,
                DEPLOYMENT,
                "cell-1",
                &response_key,
                now_s.saturating_sub(60),
                now_s.saturating_add(3_600),
            )
            .expect("cert");
            Self {
                root_key,
                fleet_key,
                other_fleet_key,
                response_key,
                device_key,
                now_s,
                cert,
            }
        }

        fn signed_root(
            &self,
            kind: TufRootKind,
            fleet_role_key: Option<&SigningKeypair>,
            expires_offset_s: i64,
            extra_role: Option<TufRole>,
        ) -> SignedMetadata<RootMetadata> {
            let mut keys = BTreeMap::from([(
                self.root_key.key_id().to_owned(),
                TrustedKeyInfo::new(self.root_key.key_id(), self.root_key.public_key_b64(), &[]),
            )]);
            let mut roles = BTreeMap::from([(
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![self.root_key.key_id().to_owned()],
                    threshold: 1,
                },
            )]);
            if let Some(fk) = fleet_role_key {
                keys.insert(
                    fk.key_id().to_owned(),
                    TrustedKeyInfo::new(fk.key_id(), fk.public_key_b64(), &[]),
                );
                let role = extra_role.unwrap_or(TufRole::Fleet);
                roles.insert(
                    role,
                    RootKeyRole {
                        key_ids: vec![fk.key_id().to_owned()],
                        threshold: 1,
                    },
                );
            }
            let expires = Timestamp::from_second(self.now_s)
                .expect("now")
                .checked_add(SignedDuration::from_secs(expires_offset_s))
                .expect("expires");
            sign_metadata(
                RootMetadata {
                    root_kind: kind,
                    version: 1,
                    expires,
                    keys,
                    roles,
                    consistent_snapshot: None,
                },
                &[&self.root_key],
            )
            .expect("sign root")
        }

        fn anchor(&self, pin: DeploymentRootPin) -> FleetTrustAnchor {
            FleetTrustAnchor {
                deployment_id: DEPLOYMENT.to_owned(),
                fleet_public_keys: BTreeMap::from([(
                    self.fleet_key.key_id().to_owned(),
                    self.fleet_key.public_key_b64(),
                )]),
                deployment_root: pin,
            }
        }

        fn verify(
            &self,
            verifier: &mut ResponseVerifier,
            attach_cert: bool,
            mono_ms: u64,
            wall_s: i64,
        ) -> Result<(), UplinkError> {
            let transport = SigningKeypair::generate().expect("transport key");
            let tcert = TransportKeyCertificate::issue(
                &self.device_key,
                "dev-1",
                DEPLOYMENT,
                &transport,
                wall_s.saturating_sub(60),
                3_600,
            )
            .expect("transport cert");
            let signer = EphemeralTransportSigner::new_verified_against_device(
                transport,
                tcert,
                &self.device_key.public_key_b64(),
                wall_s,
            )
            .expect("signer");
            let body = br#"{"ok":true}"#;
            let req = signer
                .sign_request(
                    "POST",
                    "https://fleet.example/v1/check-in",
                    body,
                    RequestKind::CheckIn,
                    wall_s,
                    Some("nonce-1"),
                )
                .expect("sign request");
            let (content_digest, signature_input, signature) = sign_fleet_response(
                &self.response_key,
                Some(&self.cert),
                &req.request_sig_digest_b64,
                body,
                wall_s,
            )
            .expect("sign response");
            verifier
                .verify_response(
                    &req,
                    &SignedResponse {
                        content_digest: &content_digest,
                        signature_input: &signature_input,
                        signature: &signature,
                        response_cert: attach_cert.then_some(&self.cert),
                        server_time_unix_s: wall_s,
                        body,
                    },
                    wall_s,
                    mono_ms,
                )
                .map(|_| ())
        }
    }

    #[test]
    fn valid_root_delegation_accepts_response_cert_and_rejects_after_expiry() {
        let f = Fixture::new();
        let root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 100, None);
        let fp = root_fingerprint(&root.signed).expect("fp");
        let pin = DeploymentRootPin::Pinned {
            expected_fingerprint: fp,
            root: Some(Box::new(root)),
        };
        let mut verifier = ResponseVerifier::new(f.anchor(pin), f.now_s, 0);
        f.verify(&mut verifier, true, 0, f.now_s)
            .expect("valid delegation passes");
        let expired = f
            .verify(&mut verifier, false, 150_000, f.now_s.saturating_add(150))
            .expect_err("cached cert must fail once deployment root expires");
        assert_eq!(expired.code(), "GRDR-UPLINK-0018");
    }

    #[test]
    fn missing_wrong_tampered_wrong_role_and_expired_roots_are_refused() {
        let f = Fixture::new();
        let valid_root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 3_600, None);
        let valid_fp = root_fingerprint(&valid_root.signed).expect("fp");

        let other_dep_root = f.signed_root(
            TufRootKind::Deployment,
            Some(&f.other_fleet_key),
            3_600,
            None,
        );
        let other_fp = root_fingerprint(&other_dep_root.signed).expect("other fp");

        let project_root = f.signed_root(TufRootKind::Project, Some(&f.fleet_key), 3_600, None);
        let project_fp = root_fingerprint(&project_root.signed).expect("project fp");

        let expired_root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), -10, None);
        let expired_fp = root_fingerprint(&expired_root.signed).expect("expired fp");

        let wrong_role_root = f.signed_root(
            TufRootKind::Deployment,
            Some(&f.fleet_key),
            3_600,
            Some(TufRole::Targets),
        );
        let wrong_role_fp = root_fingerprint(&wrong_role_root.signed).expect("wrong role fp");

        let revoked_root = f.signed_root(TufRootKind::Deployment, None, 3_600, None);
        let revoked_fp = root_fingerprint(&revoked_root.signed).expect("revoked fp");

        let mut tampered_root = valid_root.clone();
        tampered_root.signed.version = 2;
        let tampered_fp = root_fingerprint(&tampered_root.signed).expect("tampered fp");

        let mut root_key_as_fleet = valid_root.clone();
        root_key_as_fleet.signed.roles.insert(
            TufRole::Fleet,
            RootKeyRole {
                key_ids: vec![f.root_key.key_id().to_owned()],
                threshold: 1,
            },
        );
        let root_key_as_fleet =
            sign_metadata(root_key_as_fleet.signed, &[&f.root_key]).expect("re-sign");
        let root_key_as_fleet_fp = root_fingerprint(&root_key_as_fleet.signed).expect("fp");

        let mut key_reused_as_root =
            f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 3_600, None);
        key_reused_as_root
            .signed
            .roles
            .get_mut(&TufRole::Root)
            .expect("root role")
            .key_ids
            .push(f.fleet_key.key_id().to_owned());
        let key_reused_as_root =
            sign_metadata(key_reused_as_root.signed, &[&f.root_key, &f.fleet_key])
                .expect("re-sign");
        let key_reused_fp = root_fingerprint(&key_reused_as_root.signed).expect("fp");

        for (label, pin) in [
            (
                "missing root metadata",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: valid_fp.clone(),
                    root: None,
                },
            ),
            (
                "wrong root fingerprint",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: other_fp.clone(),
                    root: Some(Box::new(valid_root.clone())),
                },
            ),
            (
                "tampered root metadata with recomputed fingerprint",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: tampered_fp,
                    root: Some(Box::new(tampered_root)),
                },
            ),
            (
                "valid root delegating different fleet key",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: other_fp,
                    root: Some(Box::new(other_dep_root)),
                },
            ),
            (
                "revoked fleet key absent from Fleet role",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: revoked_fp,
                    root: Some(Box::new(revoked_root)),
                },
            ),
            (
                "fleet key placed under Targets role",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: wrong_role_fp,
                    root: Some(Box::new(wrong_role_root)),
                },
            ),
            (
                "project root substituted for deployment root",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: project_fp,
                    root: Some(Box::new(project_root)),
                },
            ),
            (
                "expired root metadata",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: expired_fp,
                    root: Some(Box::new(expired_root)),
                },
            ),
            (
                "root key delegated as fleet key",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: root_key_as_fleet_fp,
                    root: Some(Box::new(root_key_as_fleet)),
                },
            ),
            (
                "fleet key also listed in Root role",
                DeploymentRootPin::Pinned {
                    expected_fingerprint: key_reused_fp,
                    root: Some(Box::new(key_reused_as_root)),
                },
            ),
            (
                "malformed fingerprint",
                DeploymentRootPin::Invalid {
                    reason: "bad fp".to_owned(),
                },
            ),
        ] {
            let mut verifier = ResponseVerifier::new(f.anchor(pin), f.now_s, 0);
            let err = f.verify(&mut verifier, true, 0, f.now_s).expect_err(label);
            assert_eq!(err.code(), "GRDR-UPLINK-0018", "{label}: {err}");
            assert!(err.is_final(), "{label}");
        }

        // Supplying root metadata without a pinned fingerprint is refused at load time.
        let err = load_deployment_root_pin(None, Some(Path::new("deployment-root.json")), false)
            .expect_err("root metadata without pin must be refused");
        assert_eq!(err.code(), "GRDR-UPLINK-0018");
        assert!(
            matches!(
                load_deployment_root_pin(Some("not-a-fp".to_owned()), None, false).expect("loaded"),
                DeploymentRootPin::Invalid { .. }
            ),
            "malformed fingerprint must fail closed"
        );
        for bad_fp in [
            String::new(),
            "   ".to_owned(),
            format!(" {valid_fp}"),
            format!("{valid_fp} "),
            format!(" {valid_fp} "),
        ] {
            assert!(
                matches!(
                    load_deployment_root_pin(Some(bad_fp.clone()), None, false).expect("loaded"),
                    DeploymentRootPin::Invalid { .. }
                ),
                "blank or padded fingerprint must fail closed instead of downgrading: {bad_fp:?}"
            );
        }
    }

    #[test]
    fn forged_future_created_s_does_not_evict_valid_cached_cert() {
        let f = Fixture::new();
        let root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 100, None);
        let fp = root_fingerprint(&root.signed).expect("fp");
        let pin = DeploymentRootPin::Pinned {
            expected_fingerprint: fp,
            root: Some(Box::new(root)),
        };
        let mut verifier = ResponseVerifier::new(f.anchor(pin), f.now_s, 0);
        f.verify(&mut verifier, true, 0, f.now_s)
            .expect("initial cert cached");

        let transport = SigningKeypair::generate().expect("transport key");
        let tcert = TransportKeyCertificate::issue(
            &f.device_key,
            "dev-1",
            DEPLOYMENT,
            &transport,
            f.now_s.saturating_sub(60),
            3_600,
        )
        .expect("transport cert");
        let signer = EphemeralTransportSigner::new_verified_against_device(
            transport,
            tcert,
            &f.device_key.public_key_b64(),
            f.now_s,
        )
        .expect("signer");
        let body = br#"{"ok":true}"#;
        let req = signer
            .sign_request(
                "POST",
                "https://fleet.example/v1/check-in",
                body,
                RequestKind::CheckIn,
                f.now_s,
                Some("nonce-forged"),
            )
            .expect("sign request");
        let forged_s = f.now_s.saturating_add(300);
        let (digest, sig_input, mut sig) = sign_fleet_response(
            &f.response_key,
            Some(&f.cert),
            &req.request_sig_digest_b64,
            body,
            forged_s,
        )
        .expect("sign response");
        let flipped = if sig.starts_with("sig1=:A") {
            "sig1=:B"
        } else {
            "sig1=:A"
        };
        sig.replace_range(..7, flipped);
        let err = verifier
            .verify_response(
                &req,
                &SignedResponse {
                    content_digest: &digest,
                    signature_input: &sig_input,
                    signature: &sig,
                    response_cert: None,
                    server_time_unix_s: forged_s,
                    body,
                },
                f.now_s,
                0,
            )
            .expect_err("forged future response must fail");
        assert_eq!(err.code(), "GRDR-UPLINK-0006", "{err}");

        f.verify(&mut verifier, false, 1_000, f.now_s.saturating_add(1))
            .expect("cached cert must remain intact after forged response");

        let expired_server_s = f.now_s.saturating_add(150);
        let (digest, sig_input, sig) = sign_fleet_response(
            &f.response_key,
            Some(&f.cert),
            &req.request_sig_digest_b64,
            body,
            expired_server_s,
        )
        .expect("sign response");
        let expired = verifier
            .verify_response(
                &req,
                &SignedResponse {
                    content_digest: &digest,
                    signature_input: &sig_input,
                    signature: &sig,
                    response_cert: None,
                    server_time_unix_s: expired_server_s,
                    body,
                },
                f.now_s.saturating_add(50),
                50_000,
            )
            .expect_err("verified response past root expiry must fail");
        assert_eq!(expired.code(), "GRDR-UPLINK-0018", "{expired}");
        let evicted = f
            .verify(&mut verifier, false, 50_000, f.now_s.saturating_add(50))
            .expect_err("cached cert should be evicted after post-signature root expiry");
        assert_eq!(evicted.code(), "GRDR-UPLINK-0006", "{evicted}");
    }

    #[test]
    fn duplicate_keyids_aliases_thresholds_weak_keys_and_unknown_fields_are_refused() {
        let f = Fixture::new();
        let valid_root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 3_600, None);
        let now = Timestamp::from_second(f.now_s).expect("now");

        let mut dup_kids = valid_root.signed.clone();
        dup_kids
            .roles
            .get_mut(&TufRole::Fleet)
            .expect("fleet role")
            .key_ids
            .push(f.fleet_key.key_id().to_owned());
        let dup_kids = sign_metadata(dup_kids, &[&f.root_key]).expect("sign");
        let dup_fp = root_fingerprint(&dup_kids.signed).expect("fp");
        assert!(
            verify_deployment_fleet_key(
                &dup_kids,
                &dup_fp,
                f.fleet_key.key_id(),
                &f.fleet_key.public_key_b64(),
                now
            )
            .is_err(),
            "duplicate keyids must be rejected"
        );

        let mut aliased = valid_root.signed.clone();
        let alias_id = "fleet-alias";
        aliased.keys.insert(
            alias_id.to_owned(),
            TrustedKeyInfo::new(alias_id, f.fleet_key.public_key_b64(), &[]),
        );
        aliased
            .roles
            .get_mut(&TufRole::Fleet)
            .expect("fleet role")
            .key_ids
            .push(alias_id.to_owned());
        let aliased = sign_metadata(aliased, &[&f.root_key]).expect("sign");
        let alias_fp = root_fingerprint(&aliased.signed).expect("fp");
        assert!(
            verify_deployment_fleet_key(
                &aliased,
                &alias_fp,
                f.fleet_key.key_id(),
                &f.fleet_key.public_key_b64(),
                now
            )
            .is_err(),
            "aliased public keys must be rejected"
        );

        let root_key_2 = SigningKeypair::generate().expect("root key 2");
        let mut root_t2 = valid_root.signed.clone();
        root_t2.keys.insert(
            root_key_2.key_id().to_owned(),
            TrustedKeyInfo::new(root_key_2.key_id(), root_key_2.public_key_b64(), &[]),
        );
        root_t2.roles.insert(
            TufRole::Root,
            RootKeyRole {
                key_ids: vec![
                    f.root_key.key_id().to_owned(),
                    root_key_2.key_id().to_owned(),
                ],
                threshold: 2,
            },
        );
        let root_t2_one_sig = sign_metadata(root_t2, &[&f.root_key]).expect("sign");
        let root_t2_fp = root_fingerprint(&root_t2_one_sig.signed).expect("fp");
        assert!(
            verify_deployment_root(&root_t2_one_sig, &root_t2_fp, now).is_err(),
            "Root threshold 2 with 1 signature must be rejected"
        );

        let mut fleet_t2 = valid_root.signed.clone();
        fleet_t2.keys.insert(
            f.other_fleet_key.key_id().to_owned(),
            TrustedKeyInfo::new(
                f.other_fleet_key.key_id(),
                f.other_fleet_key.public_key_b64(),
                &[],
            ),
        );
        fleet_t2.roles.insert(
            TufRole::Fleet,
            RootKeyRole {
                key_ids: vec![
                    f.fleet_key.key_id().to_owned(),
                    f.other_fleet_key.key_id().to_owned(),
                ],
                threshold: 2,
            },
        );
        let fleet_t2 = sign_metadata(fleet_t2, &[&f.root_key]).expect("sign");
        let fleet_t2_fp = root_fingerprint(&fleet_t2.signed).expect("fp");
        assert!(
            verify_deployment_fleet_key(
                &fleet_t2,
                &fleet_t2_fp,
                f.fleet_key.key_id(),
                &f.fleet_key.public_key_b64(),
                now
            )
            .is_err(),
            "Fleet threshold > 1 must be rejected"
        );

        let weak_b64 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let mut weak_root = valid_root.signed.clone();
        weak_root.keys.insert(
            "weak-fleet".to_owned(),
            TrustedKeyInfo::new("weak-fleet", weak_b64, &[]),
        );
        weak_root.roles.insert(
            TufRole::Fleet,
            RootKeyRole {
                key_ids: vec!["weak-fleet".to_owned()],
                threshold: 1,
            },
        );
        let weak_root = sign_metadata(weak_root, &[&f.root_key]).expect("sign");
        let weak_fp = root_fingerprint(&weak_root.signed).expect("fp");
        assert!(
            verify_deployment_fleet_key(&weak_root, &weak_fp, "weak-fleet", weak_b64, now).is_err(),
            "weak small-order Ed25519 key must be rejected"
        );

        let mut root_val = serde_json::to_value(&valid_root).expect("value");
        root_val["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedMetadata<RootMetadata>>(root_val).is_err());

        let mut inner_val = serde_json::to_value(&valid_root).expect("value");
        inner_val["signed"]["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedMetadata<RootMetadata>>(inner_val).is_err());

        let mut sig_val = serde_json::to_value(&valid_root).expect("value");
        sig_val["signatures"][0]["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedMetadata<RootMetadata>>(sig_val).is_err());

        let mut role_val = serde_json::to_value(&valid_root).expect("value");
        role_val["signed"]["roles"]["root"]["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedMetadata<RootMetadata>>(role_val).is_err());
    }

    #[test]
    fn disk_root_loader_refuses_malformed_oversized_symlink_and_open_mode() {
        let f = Fixture::new();
        let valid_root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 3_600, None);
        let fp = root_fingerprint(&valid_root.signed).expect("fp");
        let dir =
            std::env::temp_dir().join(format!("grdr-root-disk-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }

        let bad_json = dir.join("bad.json");
        std::fs::write(&bad_json, b"{not json").expect("write bad json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&bad_json, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        assert!(matches!(
            load_deployment_root_pin(Some(fp.clone()), Some(&bad_json), false).expect("loaded"),
            DeploymentRootPin::Invalid { .. }
        ));

        let max_bytes = embedded_limits().expect("limits").max_root_metadata_bytes;
        let big = dir.join("big.json");
        let oversize = usize::try_from(max_bytes.saturating_add(1)).expect("usize");
        std::fs::write(&big, vec![b' '; oversize]).expect("write oversize");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert!(matches!(
            load_deployment_root_pin(Some(fp.clone()), Some(&big), false).expect("loaded"),
            DeploymentRootPin::Invalid { .. }
        ));

        let target = dir.join("valid.json");
        std::fs::write(&target, serde_json::to_vec(&valid_root).expect("encode")).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666))
                .expect("chmod open");
            assert!(
                matches!(
                    load_deployment_root_pin(Some(fp.clone()), Some(&target), false)
                        .expect("loaded"),
                    DeploymentRootPin::Invalid { .. }
                ),
                "world-writable root metadata must be rejected"
            );
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
        }

        let link = dir.join("link.json");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        if linked {
            assert!(
                matches!(
                    load_deployment_root_pin(Some(fp), Some(&link), false).expect("loaded"),
                    DeploymentRootPin::Invalid { .. }
                ),
                "symlinked root metadata must be rejected"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_checkin_blocks_without_connecting_or_sending_enroll_token() {
        let f = Fixture::new();
        let valid_root = f.signed_root(TufRootKind::Deployment, Some(&f.fleet_key), 3_600, None);
        let fp = root_fingerprint(&valid_root.signed).expect("fp");
        let pin = DeploymentRootPin::Pinned {
            expected_fingerprint: fp,
            root: None,
        };
        let anchor = f.anchor(pin);
        let mut verifier = ResponseVerifier::new(anchor.clone(), f.now_s, 0);
        let mut pool = crate::worker_pool::WorkerHttpPool::new().expect("pool");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let mut auth = crate::auth::OutboundAuth::default();
        auth.enroll_token = Some("grdr_wk_must_not_leave".to_owned());
        let mode = crate::dialer::NetworkMode::Standard;
        let proxy = crate::dialer::ProxySelection::Direct;
        let tls_pins = crate::tls_pin::TlsPinPolicy::default();
        let tls_opts = crate::tls_pin::TlsTransportOptions::default();
        let env = crate::worker_http::LiveEnv {
            network_mode: &mode,
            proxy: &proxy,
            tls_pins: &tls_pins,
            tls_options: &tls_opts,
            pinned_anchor: Some(&anchor),
            signer: None,
            outbound_auth: &auth,
            device_id: "dev-1",
            now_wall_s: f.now_s,
            now_mono_ms: 0,
            protected: false,
        };
        let directive = crate::worker_verify::CheckInDirective {
            server_url: format!("https://127.0.0.1:{}", addr.port()),
            resolved_ips: vec![addr.ip()],
            allow_enrol: true,
            ..crate::worker_verify::CheckInDirective::default()
        };
        let mut seen = std::collections::VecDeque::new();
        let err = crate::worker_http::execute_live_checkin(
            &mut pool,
            env,
            Some(&mut verifier),
            &mut seen,
            &directive,
            None,
        )
        .err()
        .expect("missing root metadata must block egress before dial");
        assert_eq!(err.code(), "GRDR-UPLINK-0018", "{err}");
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "no TCP connection or enroll_token may leave when deployment root is unverified"
        );
    }
}
