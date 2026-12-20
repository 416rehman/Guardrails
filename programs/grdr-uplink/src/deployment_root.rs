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
    let expected = expected_fingerprint
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let Some(expected_fingerprint) = expected else {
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
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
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
    }
}
