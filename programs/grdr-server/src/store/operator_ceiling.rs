// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment-wide privacy ceiling the operator plane's applied runtime revision sets
//! (`D-11`: privacy settings can only be narrowed by the provider and operator layers). Tenant
//! reads resolve their effective setting as the narrower of their own and this ceiling; the
//! operator never writes a tenant row to impose it.

use grdr_comply::{CaptureLevel, PrivacyCeilingProfile, RetentionPreset};
use grdr_model::{CodedError, IdentityMode, OrgPrivacyConfig};
use grdr_proto::common::CollectionKind;

use super::surfaces_comply::ops::{capture_level_str, parse_capture_level};
use super::surfaces_operator_helpers::parse_op_preset;
use super::surfaces_types::{ComplianceGovernanceState, OperatorConfigSnapshot};
use super::{AppState, CODE_STORE_IO};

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

impl AppState {
    /// Loads the applied operator revision as the tenant-plane ceiling. Tenant collections whose
    /// effective view it narrows or widens get a new revision so cached reads refresh; nothing is
    /// written to tenant rows or the tenant audit log.
    pub(crate) async fn refresh_operator_ceiling(&self, current: &OperatorConfigSnapshot) {
        let ceiling = OperatorCeiling::from_snapshot(current);
        let changed = {
            let mut guard = self.inner.write().await;
            let changed = guard.operator_ceiling != ceiling;
            guard.operator_ceiling = ceiling;
            changed
        };
        if changed {
            for kind in [
                CollectionKind::PrivacyConfig,
                CollectionKind::ComplianceWorkspace,
                CollectionKind::Users,
                CollectionKind::ConnectConfig,
            ] {
                self.bump_revision(kind);
            }
        }
    }

    /// Re-reads the applied operator revision from the shared operator store and enforces its
    /// ceiling here, so an apply or rollback on any replica reaches this one.
    pub(crate) async fn sync_operator_ceiling(&self) -> Result<(), CodedError> {
        let realm = self.clone();
        let (_, governance) = tokio::task::spawn_blocking(move || {
            realm.operator_realm.snapshot_governance(&realm.operator_kv)
        })
        .await
        .map_err(|err| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Operator ceiling read did not finish: {err}"),
                "Retry.",
            )
        })??;
        self.refresh_operator_ceiling(&governance.current).await;
        Ok(())
    }
}

/// Keeps every replica on the applied operator ceiling (`D-11`). The interval bounds
/// how long a replica that did not serve the apply keeps its previous ceiling.
pub(crate) async fn run_operator_ceiling_sync(state: AppState) {
    let interval_ms = state.limits.server.operator.ceiling_refresh_interval_ms;
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if let Err(err) = state.sync_operator_ceiling().await {
            tracing::warn!(code = %err.code, message = %err.message, "Operator ceiling refresh failed");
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

    /// A second replica: its own in-memory tenant state, the same shared operator store.
    fn second_replica(a: &AppState) -> AppState {
        let mut b = a.clone();
        b.inner = std::sync::Arc::new(tokio::sync::RwLock::new(super::super::StoreData::default()));
        b.revisions = std::sync::Arc::new(crate::aip::revision::RevisionTable::new());
        b
    }

    #[tokio::test]
    async fn an_apply_on_one_replica_narrows_reads_on_another() {
        use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
        use grdr_proto::api::operator::StageConfigRevisionRequest;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let b = second_replica(&a);
        b.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        b.inner.write().await.otlp_config.enabled = true;
        let before = b.revisions.current(CollectionKind::PrivacyConfig);
        let operator = AuthContext {
            principal_id: "op-admin".into(),
            tenant_id: "operator-realm".into(),
            plane: AuthPlane::Operator,
            scopes: vec!["operator:write".into()],
            confirmation: ConfirmAssertion::StepUpVerified,
        };
        let (staged, _) = a
            .stage_config_revision(
                StageConfigRevisionRequest {
                    capture_level: "metadata-only".into(),
                    privacy_profile: "works-council".into(),
                    retention_preset: "default".into(),
                    otlp_enabled: false,
                    release_channel: "stable".into(),
                    summary: "Works council ceiling".into(),
                },
                &operator,
                None,
            )
            .await
            .unwrap();
        let (_, _, applied) = a
            .apply_config_revision(&staged.revision_id, &operator, None)
            .await
            .unwrap();
        let (_, current) = a
            .get_operator_state(
                super::super::OperatorView::Configuration,
                &operator.tenant_id,
            )
            .await
            .unwrap();
        assert_eq!(applied, current, "a mutation returns the new ETag");
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous,
            "the replica that served the apply enforces it at once"
        );
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named,
            "before its next refresh the other replica still holds its old ceiling"
        );

        b.sync_operator_ceiling().await.unwrap();
        let guard = b.inner.read().await;
        assert_eq!(
            guard.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );
        assert!(
            !guard
                .operator_ceiling
                .telemetry_export(guard.otlp_config.enabled),
            "telemetry export is off on the other replica too"
        );
        assert_eq!(
            guard.operator_ceiling.capture_level("content-grant-only"),
            "metadata-only"
        );
        drop(guard);
        assert_ne!(
            b.revisions.current(CollectionKind::PrivacyConfig),
            before,
            "cached reads on the other replica refresh"
        );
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
