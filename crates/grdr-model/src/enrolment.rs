// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared enrolment record and validation for `grdr join` and `grdr-daemon`.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{InstallProfile, TrustedKeyInfo};

pub const ENROLMENT_RECORD_FILE: &str = "enrolment-state.json";
pub const INSTALL_MODE_RECORD_FILE: &str = "install-mode.json";
pub const INSTALL_MODE_SCHEMA_VERSION: &str = "grdr.install-mode.v1alpha1";

const HTTPS_SCHEME: &str = "https://";
const SPKI_PIN_HEX_LEN: usize = 64;
const MIN_PUBLIC_KEY_B64_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLevel {
    Metadata,
    Structural,
}

/// Trust material enrolled for the device's fleet server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetTrust {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_tls_anchors: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spki_pins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_keys: Vec<TrustedKeyInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallModeRecord {
    pub schema_version: String,
    pub install_profile: InstallProfile,
    pub device_id: String,
    pub daemon_version: String,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceLifecycleState {
    Standalone {
        capture_level: CaptureLevel,
        local_org_id: String,
        history_preserved_entries: usize,
        updated_at: Timestamp,
    },
    Enrolled {
        server_url: String,
        capture_level: CaptureLevel,
        local_org_alias: String,
        server_org_id: String,
        readers: Vec<String>,
        locked_rules: Vec<String>,
        backfill_audit: bool,
        /// The person named by the enrolment voucher.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enrolled_user: Option<String>,
        history_preserved_entries: usize,
        joined_at: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_root_fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deployment_root_fingerprint: Option<String>,
        #[serde(flatten)]
        fleet_trust: Box<FleetTrust>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolmentRecordError {
    #[error("server_url must be a plain https://host[:port][/path] origin")]
    ServerUrl,
    #[error("deployment_id must be non-empty text without surrounding blanks")]
    DeploymentId,
    #[error("spki_pins entries must be {SPKI_PIN_HEX_LEN} hex characters")]
    SpkiPin,
    #[error("pinned_keys entries need a key_id and an encoded public key")]
    PinnedKey,
    #[error("pinned_keys require a deployment_id")]
    PinnedKeysWithoutDeployment,
    #[error("server_tls_anchors must be non-empty UTF-8 PEM within size limits")]
    InvalidTlsAnchors,
}

impl InstallModeRecord {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != INSTALL_MODE_SCHEMA_VERSION {
            return Err("unknown install-mode schema_version");
        }
        if self.device_id.trim().is_empty() || self.daemon_version.trim().is_empty() {
            return Err("install-mode record missing device_id or daemon_version");
        }
        Ok(())
    }
}

impl DeviceLifecycleState {
    pub fn validate(&self) -> Result<(), EnrolmentRecordError> {
        match self {
            Self::Standalone { .. } => Ok(()),
            Self::Enrolled {
                server_url,
                fleet_trust,
                ..
            } => {
                validate_server_url(server_url)?;
                fleet_trust.validate()
            }
        }
    }
}

impl FleetTrust {
    pub fn validate(&self) -> Result<(), EnrolmentRecordError> {
        if let Some(id) = &self.deployment_id
            && !is_valid_deployment_id(id)
        {
            return Err(EnrolmentRecordError::DeploymentId);
        }
        if self.spki_pins.iter().any(|pin| !is_spki_pin(pin)) {
            return Err(EnrolmentRecordError::SpkiPin);
        }
        if self.pinned_keys.iter().any(|key| !is_pinned_key(key)) {
            return Err(EnrolmentRecordError::PinnedKey);
        }
        if !self.pinned_keys.is_empty() && self.deployment_id.is_none() {
            return Err(EnrolmentRecordError::PinnedKeysWithoutDeployment);
        }
        if let Some(anchors) = &self.server_tls_anchors
            && (anchors.trim().is_empty() || anchors.contains('\0') || anchors.len() > 64 * 1024)
        {
            return Err(EnrolmentRecordError::InvalidTlsAnchors);
        }
        Ok(())
    }
}

/// Validates a deployment identifier so blank, whitespace, or control-character values fail closed.
pub fn is_valid_deployment_id(id: &str) -> bool {
    !id.is_empty() && !id.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn validate_server_url(url: &str) -> Result<(), EnrolmentRecordError> {
    let Some(rest) = url.strip_prefix(HTTPS_SCHEME) else {
        return Err(EnrolmentRecordError::ServerUrl);
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let plain_authority = authority
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    let plain_rest = rest.chars().all(|c| c.is_ascii_graphic());
    if authority.is_empty() || !plain_authority || !plain_rest || rest.contains(['?', '#', '@']) {
        return Err(EnrolmentRecordError::ServerUrl);
    }
    Ok(())
}

/// A server certificate pin in its one written form, 64 lowercase hex characters, or `None`.
#[must_use]
pub fn canonical_spki_pin(pin: &str) -> Option<String> {
    let pin = pin.trim();
    is_spki_pin(pin).then(|| pin.to_ascii_lowercase())
}

fn is_spki_pin(pin: &str) -> bool {
    pin.len() == SPKI_PIN_HEX_LEN && pin.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_pinned_key(key: &TrustedKeyInfo) -> bool {
    !key.key_id.is_empty()
        && key.key_id.trim() == key.key_id
        && !key.key_id.chars().any(|c| c.is_control() || c == '=')
        && key.public_key_b64.trim() == key.public_key_b64
        && key.public_key_b64.len() >= MIN_PUBLIC_KEY_B64_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn enrolled(server_url: &str, fleet_trust: FleetTrust) -> DeviceLifecycleState {
        DeviceLifecycleState::Enrolled {
            server_url: server_url.to_owned(),
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local_standalone".to_owned(),
            server_org_id: "org_test".to_owned(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            backfill_audit: false,
            enrolled_user: None,
            history_preserved_entries: 0,
            joined_at: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::new(fleet_trust),
        }
    }

    fn trusted() -> FleetTrust {
        FleetTrust {
            deployment_id: Some("dep-prod-1".to_owned()),
            spki_pins: vec![PIN.to_owned()],
            pinned_keys: vec![TrustedKeyInfo::new(
                "fleet-k1",
                KEY_B64,
                &[crate::KeyPurpose::CheckinReply],
            )],
            ..FleetTrust::default()
        }
    }

    #[test]
    fn trust_fields_sit_beside_the_origin_in_the_file() {
        let doc = serde_json::to_value(enrolled("https://fleet.example.test", trusted()))
            .expect("serialise");
        assert_eq!(doc["state"], "enrolled");
        assert_eq!(doc["server_url"], "https://fleet.example.test");
        assert_eq!(doc["deployment_id"], "dep-prod-1");
        assert_eq!(doc["spki_pins"][0], PIN);
        assert_eq!(doc["pinned_keys"][0]["key_id"], "fleet-k1");
        let bare = serde_json::to_value(enrolled(
            "https://fleet.example.test",
            FleetTrust::default(),
        ))
        .expect("serialise");
        assert!(bare.get("deployment_id").is_none() && bare.get("pinned_keys").is_none());
        let back: DeviceLifecycleState = serde_json::from_value(doc).expect("round trip");
        assert_eq!(back, enrolled("https://fleet.example.test", trusted()));
    }

    #[test]
    fn a_well_formed_record_validates() {
        assert_eq!(
            enrolled("https://fleet.example.test:8443/grdr", trusted()).validate(),
            Ok(())
        );
    }

    #[test]
    fn a_malformed_record_is_rejected() {
        let bad_origin = |url: &str| enrolled(url, FleetTrust::default()).validate();
        for url in [
            "http://fleet.example.test",
            "https://user@fleet.example.test",
            "https://fleet.example.test/a?b=1",
            "https://fleet.example.test/#x",
            "https://",
            "https://fleet.example.test/a b",
            " https://fleet.example.test",
        ] {
            assert_eq!(
                bad_origin(url),
                Err(EnrolmentRecordError::ServerUrl),
                "{url}"
            );
        }
        let with = |trust: FleetTrust| enrolled("https://fleet.example.test", trust).validate();
        for bad_dep in ["", " ", " dep", "dep ", "dep 1", "dep\t1", "dep\n1"] {
            assert_eq!(
                with(FleetTrust {
                    deployment_id: Some(bad_dep.to_owned()),
                    ..FleetTrust::default()
                }),
                Err(EnrolmentRecordError::DeploymentId),
                "{bad_dep:?}"
            );
        }
        assert_eq!(
            with(FleetTrust {
                spki_pins: vec!["xyz".to_owned()],
                ..FleetTrust::default()
            }),
            Err(EnrolmentRecordError::SpkiPin)
        );
        assert_eq!(
            with(FleetTrust {
                pinned_keys: trusted().pinned_keys,
                ..FleetTrust::default()
            }),
            Err(EnrolmentRecordError::PinnedKeysWithoutDeployment)
        );
        assert_eq!(
            with(FleetTrust {
                deployment_id: Some("d".to_owned()),
                pinned_keys: vec![TrustedKeyInfo::new(
                    "a=b",
                    KEY_B64,
                    &[crate::KeyPurpose::CheckinReply],
                )],
                ..FleetTrust::default()
            }),
            Err(EnrolmentRecordError::PinnedKey)
        );
        for bad in ["", "   \n", "bad\0anchor", &"x".repeat(64 * 1024 + 1)] {
            assert_eq!(
                with(FleetTrust {
                    server_tls_anchors: Some(bad.to_owned()),
                    ..FleetTrust::default()
                }),
                Err(EnrolmentRecordError::InvalidTlsAnchors)
            );
        }
    }

    #[test]
    fn install_mode_record_validates_schema_and_non_empty_fields() {
        let valid = InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev_1".to_owned(),
            daemon_version: "0.1.0".to_owned(),
            updated_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(valid.validate(), Ok(()));
        let roundtrip: InstallModeRecord =
            serde_json::from_value(serde_json::to_value(&valid).expect("json")).expect("parse");
        assert_eq!(roundtrip, valid);

        let wrong_schema = InstallModeRecord {
            schema_version: "wrong".to_owned(),
            ..valid.clone()
        };
        assert!(wrong_schema.validate().is_err());

        let empty_device = InstallModeRecord {
            device_id: "   ".to_owned(),
            ..valid
        };
        assert!(empty_device.validate().is_err());
    }
}
