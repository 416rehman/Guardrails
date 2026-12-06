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

/// The ceiling this replica enforces and the governance version it was read at. Until a read
/// succeeds, once reads have failed for `ceiling_stale_after_ms`, and after a read found the
/// stored version or content diverged from what this replica holds, the most private ceiling
/// applies: a replica never holds on to a wider ceiling it cannot confirm. `Stale` keeps the
/// version the next read must reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum HeldCeiling {
    #[default]
    Unread,
    Current {
        version: u64,
        ceiling: OperatorCeiling,
        digest: [u8; 32],
    },
    Stale {
        version: u64,
    },
}

impl HeldCeiling {
    pub(crate) fn current(version: u64, snapshot: &OperatorConfigSnapshot) -> Self {
        Self::Current {
            version,
            ceiling: OperatorCeiling::from_snapshot(snapshot),
            digest: snapshot_digest(snapshot),
        }
    }

    pub(crate) fn effective(self) -> OperatorCeiling {
        match self {
            Self::Current { ceiling, .. } => ceiling,
            Self::Unread | Self::Stale { .. } => OperatorCeiling::MOST_PRIVATE,
        }
    }

    /// Next ceiling state after reading `(version, ceiling, digest)` from governance. A newer
    /// version replaces the held one; a different ceiling or snapshot digest at the same version
    /// is treated as store divergence (after a restore of `operator_kv`) and drops to `Stale`.
    fn on_refresh(self, version: u64, ceiling: OperatorCeiling, digest: [u8; 32]) -> Option<Self> {
        match self {
            Self::Unread => Some(Self::Current {
                version,
                ceiling,
                digest,
            }),
            Self::Current {
                version: held,
                ceiling: held_ceiling,
                digest: held_digest,
            } => {
                if version > held {
                    Some(Self::Current {
                        version,
                        ceiling,
                        digest,
                    })
                } else if version == held && (ceiling != held_ceiling || digest != held_digest) {
                    Some(Self::Stale { version })
                } else {
                    None
                }
            }
            Self::Stale { version: held } => (version >= held).then_some(Self::Current {
                version,
                ceiling,
                digest,
            }),
        }
    }

    /// Whether a read of the shared store at `(version, ceiling, digest)` shows the store
    /// diverged from this ceiling, as after `operator_kv` is restored from an older backup.
    fn diverged(self, version: u64, ceiling: OperatorCeiling, digest: [u8; 32]) -> bool {
        match self {
            Self::Unread => false,
            Self::Current {
                version: held,
                ceiling: held_ceiling,
                digest: held_digest,
            } => {
                version < held
                    || (version == held && (ceiling != held_ceiling || digest != held_digest))
            }
            Self::Stale { version: held } => version < held,
        }
    }

    fn stale(self) -> Self {
        match self {
            Self::Current { version, .. } => Self::Stale { version },
            other => other,
        }
    }
}

fn snapshot_digest(snapshot: &OperatorConfigSnapshot) -> [u8; 32] {
    let encoded = serde_json::to_vec(snapshot).unwrap_or_default();
    grdr_crypto::sha256_digest(&encoded)
}

impl OperatorCeiling {
    /// What a replica enforces when it cannot confirm the applied configuration.
    pub(crate) const MOST_PRIVATE: Self = Self {
        works_council: true,
        max_capture: CaptureLevel::MetadataOnly,
        telemetry_export: false,
        default_preset: RetentionPreset::Default,
    };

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
    /// Enforces the ceiling of the operator configuration stored at governance `version`, unless
    /// this replica already holds a newer one. Tenant collections whose effective view changes get
    /// a new revision so cached reads refresh; nothing is written to tenant rows or the tenant
    /// audit log. The tenant lock is taken for writing only when the held ceiling changes.
    pub(crate) async fn refresh_operator_ceiling(
        &self,
        version: u64,
        current: &OperatorConfigSnapshot,
    ) {
        let ceiling = OperatorCeiling::from_snapshot(current);
        let digest = snapshot_digest(current);
        if self
            .inner
            .read()
            .await
            .held_ceiling
            .on_refresh(version, ceiling, digest)
            .is_none()
        {
            return;
        }
        self.replace_held_ceiling(|held| held.on_refresh(version, ceiling, digest))
            .await;
    }

    /// Falls back to the most private ceiling after reads of the operator store kept failing.
    pub(crate) async fn mark_operator_ceiling_stale(&self) {
        if !matches!(
            self.inner.read().await.held_ceiling,
            HeldCeiling::Current { .. }
        ) {
            return;
        }
        self.replace_held_ceiling(|held| Some(held.stale())).await;
    }

    async fn replace_held_ceiling(&self, next: impl FnOnce(HeldCeiling) -> Option<HeldCeiling>) {
        let changed = {
            let mut guard = self.inner.write().await;
            let held = guard.held_ceiling;
            let Some(next) = next(held) else {
                return;
            };
            guard.held_ceiling = next;
            held.effective() != next.effective()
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
        let (version, governance) = tokio::task::spawn_blocking(move || {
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
        let ceiling = OperatorCeiling::from_snapshot(&governance.current);
        let digest = snapshot_digest(&governance.current);
        let held = self.inner.read().await.held_ceiling;
        if held.diverged(version, ceiling, digest) {
            tracing::warn!(
                read = version,
                "Operator governance state diverged; enforcing the most private ceiling until the next read"
            );
            self.replace_held_ceiling(|held| {
                held.diverged(version, ceiling, digest)
                    .then_some(HeldCeiling::Stale { version })
            })
            .await;
            return Ok(());
        }
        self.refresh_operator_ceiling(version, &governance.current)
            .await;
        Ok(())
    }
}

/// Keeps every replica on the applied operator ceiling (`D-11`). The interval bounds how long a
/// replica that did not serve the apply keeps its previous ceiling; after `ceiling_stale_after_ms`
/// without a successful read it enforces the most private ceiling until a read succeeds.
pub(crate) async fn run_operator_ceiling_sync(state: AppState) {
    let reader = state.clone();
    keep_ceiling_current(&state, move || {
        let reader = reader.clone();
        async move { reader.sync_operator_ceiling().await }
    })
    .await;
}

/// Each read is bounded by the remaining budget in `ceiling_stale_after_ms` (and by
/// `ceiling_stale_after_ms` once already stale), so a read that hangs (a pool checkout, a slow
/// statement, a saturated blocking pool) counts as failed and never postpones the fallback past
/// `ceiling_stale_after_ms`. A read that timed out keeps running, holding a pool connection and
/// a blocking thread, so no new read starts until it ends: a database brownout costs one
/// connection, not one per tick.
async fn keep_ceiling_current<F, R>(state: &AppState, read: F)
where
    F: Fn() -> R,
    R: Future<Output = Result<(), CodedError>> + Send + 'static,
{
    let limits = &state.limits.server.operator;
    let stale_after = std::time::Duration::from_millis(limits.ceiling_stale_after_ms);
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(
        limits.ceiling_refresh_interval_ms,
    ));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_read = tokio::time::Instant::now();
    let mut timed_out: Option<tokio::task::JoinHandle<Result<(), CodedError>>> = None;
    loop {
        interval.tick().await;
        let remaining = stale_after.saturating_sub(last_read.elapsed());
        if remaining.is_zero() {
            state.mark_operator_ceiling_stale().await;
        }
        if timed_out.as_ref().is_some_and(|task| !task.is_finished()) {
            tracing::warn!("Operator ceiling refresh skipped: the previous read is still running");
        } else {
            timed_out = None;
            let budget = if remaining.is_zero() {
                stale_after
            } else {
                remaining
            };
            let mut task = tokio::spawn(read());
            match tokio::time::timeout(budget, &mut task).await {
                Ok(Ok(Ok(()))) => last_read = tokio::time::Instant::now(),
                Ok(Ok(Err(err))) => {
                    tracing::warn!(code = %err.code, message = %err.message, "Operator ceiling refresh failed");
                }
                Ok(Err(err)) => tracing::warn!(error = %err, "Operator ceiling refresh stopped"),
                Err(_) => {
                    tracing::warn!("Operator ceiling refresh did not finish in time");
                    timed_out = Some(task);
                }
            }
        }
        if last_read.elapsed() >= stale_after {
            state.mark_operator_ceiling_stale().await;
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

        let open =
            OperatorCeiling::from_snapshot(&snapshot("standard", "content-grant-only", true));
        assert_eq!(open.privacy(&named), named);
        assert_eq!(
            open.capture_level("metadata-and-signals"),
            "metadata-and-signals"
        );
        assert!(!open.telemetry_export(false));
    }

    /// A second replica: its own in-memory tenant state booted from the same shared operator
    /// store.
    async fn second_replica(a: &AppState) -> AppState {
        let mut b = a.clone();
        let data = super::super::StoreData {
            held_ceiling: a.inner.read().await.held_ceiling,
            ..super::super::StoreData::default()
        };
        b.inner = std::sync::Arc::new(tokio::sync::RwLock::new(data));
        b.revisions = std::sync::Arc::new(crate::aip::revision::RevisionTable::new());
        b
    }

    fn operator() -> crate::auth::AuthContext {
        use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
        AuthContext {
            principal_id: "op-admin".into(),
            tenant_id: "operator-realm".into(),
            plane: AuthPlane::Operator,
            scopes: vec!["operator:write".into()],
            confirmation: ConfirmAssertion::StepUpVerified,
        }
    }

    async fn apply_works_council(state: &AppState) -> grdr_proto::common::RevisionMeta {
        use grdr_proto::api::operator::StageConfigRevisionRequest;
        let (staged, _) = state
            .stage_config_revision(
                StageConfigRevisionRequest {
                    capture_level: "metadata-only".into(),
                    privacy_profile: "works-council".into(),
                    retention_preset: "default".into(),
                    otlp_enabled: false,
                    release_channel: "stable".into(),
                    summary: "Works council ceiling".into(),
                },
                &operator(),
                None,
            )
            .await
            .unwrap();
        state
            .apply_config_revision(&staged.revision_id, &operator(), None)
            .await
            .unwrap()
            .2
    }

    #[tokio::test]
    async fn a_read_that_finishes_after_an_apply_never_widens_the_ceiling() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        let (old_version, old) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        apply_works_council(&a).await;
        let narrowed = a.revisions.current(CollectionKind::PrivacyConfig);

        a.refresh_operator_ceiling(old_version, &old.current).await;
        let guard = a.inner.read().await;
        assert_eq!(
            guard.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous,
            "the older read does not put back the wider ceiling"
        );
        assert!(!guard.operator_ceiling().telemetry_export(true));
        drop(guard);
        assert_eq!(
            a.revisions.current(CollectionKind::PrivacyConfig),
            narrowed,
            "an ignored read does not bump revisions"
        );
    }

    #[tokio::test]
    async fn a_replica_that_cannot_read_the_operator_store_falls_back_to_the_most_private() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        a.inner.write().await.otlp_config.enabled = true;
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named
        );

        a.mark_operator_ceiling_stale().await;
        let guard = a.inner.read().await;
        assert_eq!(
            guard.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );
        assert!(!guard.operator_ceiling().telemetry_export(true));
        assert_eq!(
            guard.operator_ceiling().capture_level("content-grant-only"),
            "metadata-only"
        );
        drop(guard);

        a.sync_operator_ceiling().await.unwrap();
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named,
            "a successful read of the same version restores the applied ceiling"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_hangs_falls_back_to_the_most_private_after_the_stale_window() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        let stale_after =
            std::time::Duration::from_millis(a.limits.server.operator.ceiling_stale_after_ms);
        let one_ms = std::time::Duration::from_millis(1);
        let state = a.clone();
        let sync = tokio::spawn(async move {
            keep_ceiling_current(&state, std::future::pending::<Result<(), CodedError>>).await;
        });

        tokio::time::sleep(stale_after.saturating_sub(one_ms)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named,
            "inside the window the held ceiling stays"
        );
        tokio::time::sleep(one_ms).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous,
            "the fallback takes effect right at ceiling_stale_after_ms"
        );
        sync.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_hangs_after_a_prior_success_still_falls_back_at_the_stale_window() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        let stale_after =
            std::time::Duration::from_millis(a.limits.server.operator.ceiling_stale_after_ms);
        let one_ms = std::time::Duration::from_millis(1);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_ref = std::sync::Arc::clone(&calls);
        let state = a.clone();
        let sync = tokio::spawn(async move {
            keep_ceiling_current(&state, move || {
                let n = calls_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(())
                    } else {
                        std::future::pending::<Result<(), CodedError>>().await
                    }
                }
            })
            .await;
        });

        tokio::time::sleep(stale_after.saturating_sub(one_ms)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named,
            "inside the window after the last success the held ceiling stays"
        );
        tokio::time::sleep(one_ms).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous,
            "a read hanging one tick after success still falls back at ceiling_stale_after_ms"
        );
        sync.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_that_hangs_is_not_started_again_until_it_ends() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let limits = &a.limits.server.operator;
        let stale_after = std::time::Duration::from_millis(limits.ceiling_stale_after_ms);
        let started = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&started);
        let state = a.clone();
        let sync = tokio::spawn(async move {
            keep_ceiling_current(&state, move || {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::pending::<Result<(), CodedError>>()
            })
            .await;
        });

        tokio::time::sleep(stale_after.saturating_mul(4)).await;
        assert_eq!(
            started.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "ticks while a read hangs start no new read"
        );
        sync.abort();
    }

    #[tokio::test]
    async fn a_store_restored_to_an_older_version_is_enforced_after_a_most_private_read() {
        use crate::store::kv::Expect;
        use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let (_, backup) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        apply_works_council(&a).await;
        let b = second_replica(&a).await;
        b.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        b.sync_operator_ceiling().await.unwrap();
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );

        a.operator_kv
            .delete(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
            )
            .unwrap();
        a.operator_kv
            .put(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
                Expect::Absent,
                &backup,
            )
            .unwrap();
        b.sync_operator_ceiling().await.unwrap();
        assert!(
            matches!(
                b.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version: 1 }
            ),
            "a read below the held version is divergence, not a late read to ignore"
        );
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );
        b.sync_operator_ceiling().await.unwrap();
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Named,
            "the next read enforces what the restored store holds"
        );
    }

    #[tokio::test]
    async fn a_store_restored_and_advanced_to_the_same_version_is_enforced_as_divergence() {
        use crate::store::kv::Expect;
        use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;
        use grdr_proto::api::operator::StageConfigRevisionRequest;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let (_, backup) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        let (staged_wide, _) = a
            .stage_config_revision(
                StageConfigRevisionRequest {
                    capture_level: "content-grant-only".into(),
                    privacy_profile: "standard".into(),
                    retention_preset: "default".into(),
                    otlp_enabled: true,
                    release_channel: "stable".into(),
                    summary: "Wide ceiling".into(),
                },
                &operator(),
                None,
            )
            .await
            .unwrap();
        let (_, _, rev_wide) = a
            .apply_config_revision(&staged_wide.revision_id, &operator(), None)
            .await
            .unwrap();
        let wide_version = rev_wide.high_water_mark;
        let b = second_replica(&a).await;
        b.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        b.inner.write().await.otlp_config.enabled = true;
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        a.inner.write().await.otlp_config.enabled = true;

        a.operator_kv
            .delete(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
            )
            .unwrap();
        a.operator_kv
            .put(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
                Expect::Absent,
                &backup,
            )
            .unwrap();

        let third = second_replica(&a).await;
        let rev_narrow = apply_works_council(&third).await;
        assert_eq!(rev_narrow.high_water_mark, wide_version);

        b.sync_operator_ceiling().await.unwrap();
        assert!(
            matches!(
                b.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version } if version == wide_version
            ),
            "different content at the held version is divergence"
        );
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );
        b.sync_operator_ceiling().await.unwrap();
        assert_eq!(
            b.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );

        a.operator_kv
            .delete(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
            )
            .unwrap();
        a.operator_kv
            .put(
                OPERATOR_GOVERNANCE,
                super::super::operator_realm::KEY_OPERATOR_STATE,
                Expect::Absent,
                &backup,
            )
            .unwrap();
        let (_, _, local_narrow) = {
            let (staged, _) = a
                .stage_config_revision(
                    StageConfigRevisionRequest {
                        capture_level: "metadata-only".into(),
                        privacy_profile: "works-council".into(),
                        retention_preset: "default".into(),
                        otlp_enabled: false,
                        release_channel: "stable".into(),
                        summary: "Local narrow ceiling after restore".into(),
                    },
                    &operator(),
                    None,
                )
                .await
                .unwrap();
            a.apply_config_revision(&staged.revision_id, &operator(), None)
                .await
                .unwrap()
        };
        assert_eq!(local_narrow.high_water_mark, wide_version);
        assert_eq!(
            a.inner.read().await.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous,
            "local refresh after apply at the same version never keeps the old wider ceiling"
        );
        assert!(
            !a.inner
                .read()
                .await
                .operator_ceiling()
                .telemetry_export(true)
        );
    }

    #[test]
    fn a_replica_enforces_the_most_private_ceiling_until_its_first_read() {
        let unread = super::super::StoreData::default();
        assert_eq!(unread.operator_ceiling(), OperatorCeiling::MOST_PRIVATE);
        assert_eq!(
            unread.effective_privacy().identity_mode,
            IdentityMode::Pseudonymous
        );
    }

    #[tokio::test]
    async fn an_apply_on_one_replica_narrows_reads_on_another() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let b = second_replica(&a).await;
        b.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        b.inner.write().await.otlp_config.enabled = true;
        let before = b.revisions.current(CollectionKind::PrivacyConfig);
        let operator = operator();
        let applied = apply_works_council(&a).await;
        let current = a
            .get_operator_state(
                super::super::OperatorView::Configuration,
                &operator.tenant_id,
            )
            .await
            .unwrap()
            .1;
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
                .operator_ceiling()
                .telemetry_export(guard.otlp_config.enabled),
            "telemetry export is off on the other replica too"
        );
        assert_eq!(
            guard.operator_ceiling().capture_level("content-grant-only"),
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
