// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment-wide privacy ceiling the operator plane's applied runtime revision sets
//! (`D-11`: privacy settings can only be narrowed by the provider and operator layers). Tenant
//! reads resolve their effective setting as the narrower of their own and this ceiling; the
//! operator never writes a tenant row to impose it.

use std::sync::{Arc, Mutex, RwLock, Weak};

use grdr_comply::{CaptureLevel, PrivacyCeilingProfile, RetentionPreset};
use grdr_model::{IdentityMode, OrgPrivacyConfig};
use grdr_proto::common::CollectionKind;

use crate::aip::revision::RevisionTable;

use super::surfaces_comply::ops::{capture_level_str, parse_capture_level};
use super::surfaces_operator_helpers::parse_op_preset;
use super::surfaces_types::{ComplianceGovernanceState, OperatorConfigSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorCeiling {
    works_council: bool,
    max_capture: CaptureLevel,
    telemetry_export: bool,
    default_preset: RetentionPreset,
}

impl Default for OperatorCeiling {
    fn default() -> Self {
        Self {
            works_council: false,
            max_capture: CaptureLevel::ContentGrantOnly,
            telemetry_export: true,
            default_preset: RetentionPreset::Default,
        }
    }
}

impl OperatorCeiling {
    /// Reads the applied operator revision. A value that does not parse narrows to the most
    /// private choice rather than leaving tenants unbounded.
    pub(crate) fn from_snapshot(cfg: &OperatorConfigSnapshot) -> Self {
        Self {
            works_council: cfg.privacy_profile != "standard",
            max_capture: parse_capture_level(&cfg.capture_level)
                .unwrap_or(CaptureLevel::MetadataOnly),
            telemetry_export: cfg.otlp_enabled,
            default_preset: parse_op_preset(&cfg.retention_preset)
                .unwrap_or(RetentionPreset::Default),
        }
    }

    fn most_private() -> Self {
        Self {
            works_council: true,
            max_capture: CaptureLevel::MetadataOnly,
            telemetry_export: false,
            default_preset: RetentionPreset::Default,
        }
    }

    pub(crate) fn privacy_profile(self, tenant: PrivacyCeilingProfile) -> PrivacyCeilingProfile {
        if self.works_council {
            PrivacyCeilingProfile::WorksCouncil
        } else {
            tenant
        }
    }

    pub(crate) fn privacy(self, tenant: &OrgPrivacyConfig) -> OrgPrivacyConfig {
        if self.works_council {
            OrgPrivacyConfig {
                identity_mode: IdentityMode::Pseudonymous,
                user_risk_scoring: false,
            }
        } else {
            tenant.clone()
        }
    }

    pub(crate) fn capture_level(self, tenant: &str) -> String {
        match parse_capture_level(tenant) {
            Ok(level) => capture_level_str(level.min(self.max_capture)).to_owned(),
            Err(_) => capture_level_str(CaptureLevel::MetadataOnly).to_owned(),
        }
    }

    pub(crate) fn telemetry_export(self, tenant_enabled: bool) -> bool {
        tenant_enabled && self.telemetry_export
    }

    /// The tenant's compliance settings as enforced: profile and capture narrowed, and the
    /// operator's default retention preset (with its catalogue legal basis) when the tenant has
    /// chosen none. A read-only projection; the tenant record is never changed.
    pub(crate) fn compliance(
        self,
        tenant: &ComplianceGovernanceState,
    ) -> ComplianceGovernanceState {
        let mut effective = tenant.clone();
        effective.privacy_profile = self.privacy_profile(tenant.privacy_profile);
        effective.capture_level = self.capture_level(&tenant.capture_level);
        if tenant.presets.is_empty() {
            effective.presets = vec![self.default_preset];
            if let Ok(spec) = grdr_comply::preset_spec(self.default_preset) {
                effective
                    .recorded_legal_bases
                    .entry(self.default_preset)
                    .or_insert(spec.legal_basis);
            }
        }
        effective
    }
}

/// Tenant collections whose effective value the ceiling narrows.
const NARROWED_COLLECTIONS: [CollectionKind; 4] = [
    CollectionKind::PrivacyConfig,
    CollectionKind::ComplianceWorkspace,
    CollectionKind::Users,
    CollectionKind::ConnectConfig,
];

/// The applied ceiling, shared by the operator plane that sets it and every organisation that
/// reads it, so a newly applied revision narrows every tenant read at once.
#[derive(Debug, Clone, Default)]
pub struct CeilingCell {
    ceiling: Arc<RwLock<OperatorCeiling>>,
    /// Each organisation's revision counters, bumped when the ceiling changes so cached ETags
    /// of a narrowed collection go stale. Counters only: no tenant content is reachable.
    readers: Arc<Mutex<Vec<Weak<RevisionTable>>>>,
}

impl CeilingCell {
    pub(crate) fn new(ceiling: OperatorCeiling) -> Self {
        Self {
            ceiling: Arc::new(RwLock::new(ceiling)),
            readers: Arc::default(),
        }
    }

    /// The applied ceiling. A poisoned lock reads as the most private ceiling.
    pub(crate) fn get(&self) -> OperatorCeiling {
        self.ceiling
            .read()
            .map_or(OperatorCeiling::most_private(), |c| *c)
    }

    pub(crate) fn add_reader(&self, revisions: &Arc<RevisionTable>) {
        if let Ok(mut readers) = self.readers.lock() {
            readers.retain(|reader| reader.strong_count() > 0);
            readers.push(Arc::downgrade(revisions));
        }
    }

    /// Replaces the ceiling and, when it changed, tells every organisation's readers.
    pub(crate) fn set(&self, ceiling: OperatorCeiling) {
        let changed = match self.ceiling.write() {
            Ok(mut current) => {
                let changed = *current != ceiling;
                *current = ceiling;
                changed
            }
            Err(_) => false,
        };
        if !changed {
            return;
        }
        if let Ok(mut readers) = self.readers.lock() {
            readers.retain(|reader| match reader.upgrade() {
                Some(revisions) => {
                    for kind in NARROWED_COLLECTIONS {
                        revisions.bump(kind);
                    }
                    true
                }
                None => false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(profile: &str, capture: &str, otlp: bool) -> OperatorConfigSnapshot {
        OperatorConfigSnapshot {
            revision_id: "cfg-rev-2".into(),
            version: 2,
            capture_level: capture.into(),
            privacy_profile: profile.into(),
            retention_preset: "hipaa".into(),
            hot_days: 30,
            activity_days: 90,
            decision_days: 365,
            audit_days: 365,
            otlp_enabled: otlp,
            release_channel: "stable".into(),
            summary: String::new(),
        }
    }

    #[test]
    fn operator_narrowing_wins_and_never_widens_a_tenant() {
        let ceiling =
            OperatorCeiling::from_snapshot(&snapshot("works-council", "metadata-only", false));
        let named = OrgPrivacyConfig {
            identity_mode: IdentityMode::Named,
            user_risk_scoring: true,
        };
        assert_eq!(
            ceiling.privacy(&named).identity_mode,
            IdentityMode::Pseudonymous
        );
        assert!(!ceiling.privacy(&named).user_risk_scoring);
        assert_eq!(
            ceiling.privacy_profile(PrivacyCeilingProfile::Standard),
            PrivacyCeilingProfile::WorksCouncil
        );
        assert_eq!(ceiling.capture_level("content-grant-only"), "metadata-only");
        assert!(!ceiling.telemetry_export(true));

        let open = OperatorCeiling::default();
        assert_eq!(open.privacy(&named), named);
        assert_eq!(
            open.capture_level("metadata-and-signals"),
            "metadata-and-signals"
        );
        assert!(!open.telemetry_export(false));
    }

    #[test]
    fn unparseable_values_narrow_to_the_most_private_choice() {
        let ceiling = OperatorCeiling::from_snapshot(&snapshot("unknown", "garbage", true));
        assert_eq!(
            ceiling.privacy_profile(PrivacyCeilingProfile::Standard),
            PrivacyCeilingProfile::WorksCouncil
        );
        assert_eq!(ceiling.capture_level("content-grant-only"), "metadata-only");
    }
}
