// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Shared enrolment record and validation for `grdr join` and `grdr-daemon`. The service is the
//! only writer of the record; the command line only reads it.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{InstallProfile, TrustedKeyInfo};

pub const ENROLMENT_RECORD_FILE: &str = "enrolment-state.json";
pub const INSTALL_MODE_RECORD_FILE: &str = "install-mode.json";
pub const INSTALL_MODE_SCHEMA_VERSION: &str = "grdr.install-mode.v1alpha1";
/// The organisation a machine belongs to before it joins a server.
pub const LOCAL_ORG_ID: &str = "org_local_standalone";
/// Prefix of a TUF root metadata fingerprint, the SHA-256 of its canonical root JSON.
pub const ROOT_FINGERPRINT_PREFIX: &str = "fp_";

const HTTPS_SCHEME: &str = "https://";
const SPKI_PIN_HEX_LEN: usize = 64;
const ROOT_FINGERPRINT_HEX_LEN: usize = 64;
const MIN_PUBLIC_KEY_B64_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLevel {
    Metadata,
    Structural,
}

/// Where the server stands on one machine, as its signed check-in reply says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAdmission {
    /// Enrolled; organisation packs wait until an administrator approves the machine.
    Pending,
    /// Enrolled and approved.
    Admitted,
    /// The server recorded that the machine left; it may return to standalone.
    Released,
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
    /// A join the service started and the server has not answered yet. It keeps the record it
    /// replaces and its deadline, so a restart resumes or rolls back the same join.
    Enrolling {
        server_url: String,
        capture_level: CaptureLevel,
        local_org_alias: String,
        backfill_audit: bool,
        history_preserved_entries: usize,
        started_at: Timestamp,
        deadline: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_root_fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deployment_root_fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<Box<DeviceLifecycleState>>,
        #[serde(flatten)]
        fleet_trust: Box<FleetTrust>,
    },
    Enrolled {
        server_url: String,
        capture_level: CaptureLevel,
        local_org_alias: String,
        /// The organisation, readers, locked rules and admission come from the server's signed
        /// reply, never from the person or file that started the join.
        server_org_id: String,
        readers: Vec<String>,
        locked_rules: Vec<String>,
        admission: DeviceAdmission,
        backfill_audit: bool,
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
    #[error(
        "deployment_id must be a bounded printable ASCII identifier without spaces, quotes, or backslashes"
    )]
    DeploymentId,
    #[error("spki_pins entries must be {SPKI_PIN_HEX_LEN} hex characters")]
    SpkiPin,
    #[error(
        "deployment_root_fingerprint must be {ROOT_FINGERPRINT_PREFIX} followed by {ROOT_FINGERPRINT_HEX_LEN} lowercase hex characters"
    )]
    DeploymentRootFingerprint,
    #[error("pinned_keys entries need a key_id and an encoded public key")]
    PinnedKey,
    #[error("pinned_keys require a deployment_id")]
    PinnedKeysWithoutDeployment,
    #[error("server_tls_anchors must be non-empty UTF-8 PEM within size limits")]
    InvalidTlsAnchors,
    #[error(
        "{0} must be non-empty text without control characters or surrounding blanks and fit configured limits"
    )]
    ServerText(&'static str),
    #[error("enrolment limits from contracts/limits.toml are unavailable")]
    LimitsUnavailable,
    #[error("an enrolled record cannot hold a released admission")]
    Admission,
    #[error("a joining record must replace a standalone or enrolled record")]
    Previous,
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
            Self::Standalone { local_org_id, .. } => {
                let bounds = enrolment_bounds()?;
                validate_text("local_org_id", local_org_id, bounds.server_text_max_chars)
            }
            Self::Enrolling {
                server_url,
                local_org_alias,
                deployment_root_fingerprint,
                previous,
                fleet_trust,
                ..
            } => {
                let bounds = enrolment_bounds()?;
                validate_server_url(server_url)?;
                validate_text(
                    "local_org_alias",
                    local_org_alias,
                    bounds.server_text_max_chars,
                )?;
                validate_deployment_root_fingerprint(deployment_root_fingerprint.as_deref())?;
                if let Some(previous) = previous {
                    if matches!(**previous, Self::Enrolling { .. }) {
                        return Err(EnrolmentRecordError::Previous);
                    }
                    previous.validate()?;
                }
                fleet_trust.validate()
            }
            Self::Enrolled {
                server_url,
                local_org_alias,
                server_org_id,
                readers,
                locked_rules,
                admission,
                deployment_root_fingerprint,
                fleet_trust,
                ..
            } => {
                let bounds = enrolment_bounds()?;
                validate_server_url(server_url)?;
                validate_text(
                    "local_org_alias",
                    local_org_alias,
                    bounds.server_text_max_chars,
                )?;
                validate_deployment_root_fingerprint(deployment_root_fingerprint.as_deref())?;
                validate_server_fields(server_org_id, readers, locked_rules)?;
                if *admission == DeviceAdmission::Released {
                    return Err(EnrolmentRecordError::Admission);
                }
                fleet_trust.validate()
            }
        }
    }

    /// The server this record connects to, while joining or joined.
    #[must_use]
    pub fn server_link(&self) -> Option<(&str, &FleetTrust)> {
        match self {
            Self::Standalone { .. } => None,
            Self::Enrolling {
                server_url,
                fleet_trust,
                ..
            }
            | Self::Enrolled {
                server_url,
                fleet_trust,
                ..
            } => Some((server_url, fleet_trust)),
        }
    }

    /// The local organisation the machine had before it joined, kept as an alias.
    #[must_use]
    pub fn local_org(&self) -> &str {
        match self {
            Self::Standalone { local_org_id, .. } => local_org_id,
            Self::Enrolling {
                local_org_alias, ..
            }
            | Self::Enrolled {
                local_org_alias, ..
            } => local_org_alias,
        }
    }
}

/// Enrolment limits configured in `contracts/limits.toml`.
pub fn max_enrolment_list_items() -> Result<usize, EnrolmentRecordError> {
    enrolment_bounds().map(|limits| limits.server_list_max_items)
}

/// Longest enrolment text identifier configured in `contracts/limits.toml`.
pub fn max_enrolment_text_chars() -> Result<usize, EnrolmentRecordError> {
    enrolment_bounds().map(|limits| limits.server_text_max_chars)
}

fn enrolment_bounds()
-> Result<&'static grdr_schema::limits::EndpointEnrolmentLimits, EnrolmentRecordError> {
    grdr_schema::limits::embedded_limits()
        .map(|cfg| &cfg.endpoint.enrolment)
        .map_err(|_| EnrolmentRecordError::LimitsUnavailable)
}

/// Checks the organisation, readers and locked rules a server names for a machine.
pub fn validate_server_fields(
    org_id: &str,
    readers: &[String],
    locked_rules: &[String],
) -> Result<(), EnrolmentRecordError> {
    let bounds = enrolment_bounds()?;
    validate_text("server_org_id", org_id, bounds.server_text_max_chars)?;
    for (label, list) in [("readers", readers), ("locked_rules", locked_rules)] {
        if list.len() > bounds.server_list_max_items {
            return Err(EnrolmentRecordError::ServerText(label));
        }
        for item in list {
            validate_text(label, item, bounds.server_text_max_chars)?;
        }
    }
    Ok(())
}

fn validate_text(
    label: &'static str,
    value: &str,
    max_chars: usize,
) -> Result<(), EnrolmentRecordError> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.chars().count() > max_chars
        || value.chars().any(char::is_control)
    {
        return Err(EnrolmentRecordError::ServerText(label));
    }
    Ok(())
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

/// Validates a deployment identifier against the RFC 9421 token rules and contract length bound.
pub use grdr_schema::is_valid_deployment_id;

/// Whether `pin` is the hex SHA-256 of a certificate's public key (SPKI).
pub fn is_spki_pin(pin: &str) -> bool {
    pin.len() == SPKI_PIN_HEX_LEN && pin.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `value` is `fp_` followed by 64 lowercase hexadecimal digits.
#[must_use]
pub fn is_root_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(ROOT_FINGERPRINT_PREFIX)
        .is_some_and(|hex| {
            hex.len() == ROOT_FINGERPRINT_HEX_LEN
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}

fn validate_deployment_root_fingerprint(fp: Option<&str>) -> Result<(), EnrolmentRecordError> {
    if fp.is_some_and(|value| !is_root_fingerprint(value)) {
        return Err(EnrolmentRecordError::DeploymentRootFingerprint);
    }
    Ok(())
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
            local_org_alias: LOCAL_ORG_ID.to_owned(),
            server_org_id: "org_test".to_owned(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            backfill_audit: false,
            admission: DeviceAdmission::Admitted,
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

    #[test]
    fn server_named_fields_are_bounded_and_plain() {
        let base = || enrolled("https://fleet.example.test", trusted());
        let with_fields = |org: &str, readers: Vec<String>, rules: Vec<String>| {
            let mut record = base();
            if let DeviceLifecycleState::Enrolled {
                server_org_id,
                readers: r,
                locked_rules: l,
                ..
            } = &mut record
            {
                *server_org_id = org.to_owned();
                *r = readers;
                *l = rules;
            }
            record.validate()
        };
        let max_text = max_enrolment_text_chars().expect("embedded enrolment limits");
        let max_items = max_enrolment_list_items().expect("embedded enrolment limits");
        assert_eq!(with_fields("org_a", vec!["ops".into()], Vec::new()), Ok(()));
        for org in ["", " org", "org\n", &"o".repeat(max_text + 1)] {
            assert_eq!(
                with_fields(org, Vec::new(), Vec::new()),
                Err(EnrolmentRecordError::ServerText("server_org_id")),
                "{org:?}"
            );
        }
        assert_eq!(
            with_fields("org_a", vec!["bad\u{7}".into()], Vec::new()),
            Err(EnrolmentRecordError::ServerText("readers"))
        );
        assert_eq!(
            with_fields("org_a", Vec::new(), vec!["r".to_owned(); max_items + 1]),
            Err(EnrolmentRecordError::ServerText("locked_rules"))
        );
    }

    #[test]
    fn a_joining_record_keeps_the_record_it_replaces_and_round_trips() {
        let standalone = DeviceLifecycleState::Standalone {
            capture_level: CaptureLevel::Metadata,
            local_org_id: LOCAL_ORG_ID.to_owned(),
            history_preserved_entries: 3,
            updated_at: Timestamp::UNIX_EPOCH,
        };
        let joining = |previous: Option<DeviceLifecycleState>| DeviceLifecycleState::Enrolling {
            server_url: "https://fleet.example.test".to_owned(),
            capture_level: CaptureLevel::Metadata,
            local_org_alias: LOCAL_ORG_ID.to_owned(),
            backfill_audit: false,
            history_preserved_entries: 3,
            started_at: Timestamp::UNIX_EPOCH,
            deadline: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            previous: previous.map(Box::new),
            fleet_trust: Box::new(trusted()),
        };
        let record = joining(Some(standalone.clone()));
        assert_eq!(record.validate(), Ok(()));
        let json = serde_json::to_string(&record).expect("serialise");
        let back: DeviceLifecycleState = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, record);
        assert_eq!(back.local_org(), LOCAL_ORG_ID);
        assert!(back.server_link().is_some() && standalone.server_link().is_none());
        assert_eq!(
            joining(Some(joining(None))).validate(),
            Err(EnrolmentRecordError::Previous)
        );
        let mut released = base_enrolled();
        if let DeviceLifecycleState::Enrolled { admission, .. } = &mut released {
            *admission = DeviceAdmission::Released;
        }
        assert_eq!(released.validate(), Err(EnrolmentRecordError::Admission));
    }

    #[test]
    fn enrolling_and_enrolled_reject_malformed_deployment_root_fingerprints() {
        let valid_fp = format!("{ROOT_FINGERPRINT_PREFIX}{}", "0a".repeat(32));
        for bad in [
            "",
            "   ",
            "fp_",
            &format!(" {valid_fp}"),
            &format!("{valid_fp} "),
            &format!(" {valid_fp} "),
            &format!("{ROOT_FINGERPRINT_PREFIX}{}", "0A".repeat(32)),
            &format!("{ROOT_FINGERPRINT_PREFIX}{}", "0a".repeat(31)),
            "sha256:00",
        ] {
            let mut record = base_enrolled();
            if let DeviceLifecycleState::Enrolled {
                deployment_root_fingerprint,
                ..
            } = &mut record
            {
                *deployment_root_fingerprint = Some(bad.to_owned());
            }
            assert_eq!(
                record.validate(),
                Err(EnrolmentRecordError::DeploymentRootFingerprint),
                "enrolled {bad:?}"
            );
            let enrolling = DeviceLifecycleState::Enrolling {
                server_url: "https://fleet.example.test".to_owned(),
                capture_level: CaptureLevel::Metadata,
                local_org_alias: LOCAL_ORG_ID.to_owned(),
                backfill_audit: false,
                history_preserved_entries: 0,
                started_at: Timestamp::UNIX_EPOCH,
                deadline: Timestamp::UNIX_EPOCH,
                project_root_fingerprint: None,
                deployment_root_fingerprint: Some(bad.to_owned()),
                previous: None,
                fleet_trust: Box::new(trusted()),
            };
            assert_eq!(
                enrolling.validate(),
                Err(EnrolmentRecordError::DeploymentRootFingerprint),
                "enrolling {bad:?}"
            );
        }
        let mut valid = base_enrolled();
        if let DeviceLifecycleState::Enrolled {
            deployment_root_fingerprint,
            ..
        } = &mut valid
        {
            *deployment_root_fingerprint = Some(valid_fp);
        }
        assert_eq!(valid.validate(), Ok(()));
    }

    fn base_enrolled() -> DeviceLifecycleState {
        enrolled("https://fleet.example.test", trusted())
    }
}
