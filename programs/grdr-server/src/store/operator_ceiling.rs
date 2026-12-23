// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment-wide privacy ceiling the operator plane's applied runtime revision sets
//! (`D-11`: privacy settings can only be narrowed by the provider and operator layers). Tenant
//! reads resolve their effective setting as the narrower of their own and this ceiling; the
//! operator never writes a tenant row to impose it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use grdr_comply::{CaptureLevel, PrivacyCeilingProfile, RetentionPreset, parse_retention_preset};
use grdr_model::{CodedError, IdentityMode, OrgPrivacyConfig};
use grdr_proto::common::CollectionKind;

use super::surfaces_comply::ops::{capture_level_str, parse_capture_level};
use super::surfaces_types::{
    ComplianceGovernanceState, OperatorConfigSnapshot, OperatorGovernanceState,
};
use super::{AppState, CODE_STORE_IO, StoreData};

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

#[derive(Debug, Clone, Copy)]
pub(crate) struct CeilingSnapshot {
    held: HeldCeiling,
    epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CeilingTransition {
    NoChange,
    Updated(HeldCeiling),
    Diverged {
        held_version: u64,
        next: HeldCeiling,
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

    fn version(self) -> Option<u64> {
        match self {
            Self::Unread => None,
            Self::Current { version, .. } | Self::Stale { version } => Some(version),
        }
    }

    /// Next ceiling state after reading `(version, ceiling, digest)` from governance. A newer
    /// version replaces the held one; a regression below the held version or a different ceiling
    /// or snapshot digest at the held version (as after restoring `operator_kv`) is treated as
    /// store divergence and drops to `Stale`.
    fn apply_read(
        self,
        version: u64,
        ceiling: OperatorCeiling,
        digest: [u8; 32],
    ) -> CeilingTransition {
        match self {
            Self::Unread => CeilingTransition::Updated(Self::Current {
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
                    CeilingTransition::Updated(Self::Current {
                        version,
                        ceiling,
                        digest,
                    })
                } else if version < held || ceiling != held_ceiling || digest != held_digest {
                    CeilingTransition::Diverged {
                        held_version: held,
                        next: Self::Stale { version: held },
                    }
                } else {
                    CeilingTransition::NoChange
                }
            }
            Self::Stale { version: held } => {
                if version >= held {
                    CeilingTransition::Updated(Self::Current {
                        version,
                        ceiling,
                        digest,
                    })
                } else {
                    CeilingTransition::Diverged {
                        held_version: held,
                        next: Self::Stale { version: held },
                    }
                }
            }
        }
    }

    fn stale(self) -> CeilingTransition {
        match self {
            Self::Current { version, .. } => CeilingTransition::Updated(Self::Stale { version }),
            Self::Unread | Self::Stale { .. } => CeilingTransition::NoChange,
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
            default_preset: parse_retention_preset(&cfg.retention_preset)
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
    pub(crate) async fn ceiling_snapshot(&self) -> CeilingSnapshot {
        let guard = self.inner.read().await;
        CeilingSnapshot {
            held: guard.held_ceiling,
            epoch: guard.ceiling_epoch,
        }
    }

    /// Enforces the ceiling committed by a local governance write while `operator_realm.gate` is
    /// still held. If `sync_operator_ceiling` already advanced `held_ceiling` to a newer store
    /// version after `kv.put`, this commit was overtaken and leaves that newer state intact;
    /// otherwise any regression or same-version mismatch logs divergence and falls back to `Stale`.
    pub(crate) async fn refresh_operator_ceiling_after_commit(
        &self,
        before_put: CeilingSnapshot,
        version: u64,
        current: &OperatorConfigSnapshot,
    ) {
        let ceiling = OperatorCeiling::from_snapshot(current);
        let digest = snapshot_digest(current);
        self.commit_ceiling_transition(version, |guard| {
            if guard.ceiling_epoch != before_put.epoch
                && let HeldCeiling::Current {
                    version: current_ver,
                    ..
                } = guard.held_ceiling
                && current_ver > version
                && before_put.held.version().is_none_or(|v| v <= version)
            {
                return CeilingTransition::NoChange;
            }
            guard.held_ceiling.apply_read(version, ceiling, digest)
        })
        .await;
    }

    /// Falls back to the most private ceiling after reads of the operator store kept failing.
    pub(crate) async fn mark_operator_ceiling_stale(&self) {
        let held = self.inner.read().await.held_ceiling;
        let HeldCeiling::Current { version, .. } = held else {
            return;
        };
        self.commit_ceiling_transition(version, |guard| guard.held_ceiling.stale())
            .await;
    }

    async fn commit_ceiling_transition(
        &self,
        version: u64,
        decide: impl FnOnce(&StoreData) -> CeilingTransition,
    ) {
        let (changed, diverged_from) = {
            let mut guard = self.inner.write().await;
            let (next, diverged_from) = match decide(&guard) {
                CeilingTransition::NoChange => return,
                CeilingTransition::Updated(next) => (next, None),
                CeilingTransition::Diverged { held_version, next } => (next, Some(held_version)),
            };
            let old_effective = guard.held_ceiling.effective();
            guard.held_ceiling = next;
            guard.ceiling_epoch = guard.ceiling_epoch.saturating_add(1);
            (old_effective != next.effective(), diverged_from)
        };
        if let Some(held) = diverged_from {
            tracing::warn!(
                read = version,
                held,
                "Operator governance state diverged; enforcing the most private ceiling until the next read"
            );
        }
        if changed {
            for kind in [
                CollectionKind::PrivacyConfig,
                CollectionKind::ComplianceWorkspace,
                CollectionKind::Users,
                CollectionKind::Sessions,
                CollectionKind::Devices,
                CollectionKind::Artifacts,
                CollectionKind::ConnectConfig,
            ] {
                self.bump_revision(kind);
            }
        }
    }

    /// Re-reads the applied operator revision from the shared operator store and enforces its
    /// ceiling here, so an apply or rollback on any replica reaches this one.
    #[cfg(test)]
    pub(crate) async fn sync_operator_ceiling(&self) -> Result<(), CodedError> {
        self.sync_operator_ceiling_guarded(&AtomicBool::new(false))
            .await
    }

    async fn sync_operator_ceiling_guarded(
        &self,
        cancelled: &AtomicBool,
    ) -> Result<(), CodedError> {
        let realm = self.clone();
        self.sync_operator_ceiling_with(cancelled, || async move {
            tokio::task::spawn_blocking(move || {
                realm.operator_realm.snapshot_governance(&realm.operator_kv)
            })
            .await
            .map_err(|err| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Operator ceiling read did not finish: {err}"),
                    "Retry.",
                )
            })?
        })
        .await
    }

    /// Snapshots `held_ceiling` and its epoch before reading governance so an overtaken read
    /// ignores concurrent local updates, and checks `cancelled` under the write lock so a
    /// timed-out read never overwrites `Stale`.
    async fn sync_operator_ceiling_with<F, R>(
        &self,
        cancelled: &AtomicBool,
        read: F,
    ) -> Result<(), CodedError>
    where
        F: FnOnce() -> R,
        R: Future<Output = Result<(u64, OperatorGovernanceState), CodedError>>,
    {
        if cancelled.load(Ordering::Acquire) {
            return Ok(());
        }
        let start = self.ceiling_snapshot().await;
        let (version, governance) = read().await?;
        if cancelled.load(Ordering::Acquire) {
            return Ok(());
        }
        self.runtime_snapshots.record_async(&governance).await;
        let ceiling = OperatorCeiling::from_snapshot(&governance.current);
        let digest = snapshot_digest(&governance.current);
        if matches!(
            start.held.apply_read(version, ceiling, digest),
            CeilingTransition::NoChange
        ) {
            return Ok(());
        }
        self.commit_ceiling_transition(version, |guard| {
            if cancelled.load(Ordering::Acquire) || guard.ceiling_epoch != start.epoch {
                return CeilingTransition::NoChange;
            }
            guard.held_ceiling.apply_read(version, ceiling, digest)
        })
        .await;
        Ok(())
    }
}

/// Keeps every replica on the applied operator ceiling (`D-11`). The interval bounds how long a
/// replica that did not serve the apply keeps its previous ceiling; after `ceiling_stale_after_ms`
/// without a successful read it enforces the most private ceiling until a read succeeds.
pub(crate) async fn run_operator_ceiling_sync(state: AppState) {
    let reader = state.clone();
    keep_ceiling_current(&state, move |cancelled| {
        let reader = reader.clone();
        async move { reader.sync_operator_ceiling_guarded(&cancelled).await }
    })
    .await;
}

/// Each read is bounded by the remaining budget in `ceiling_stale_after_ms` (and by
/// `ceiling_stale_after_ms` once already stale), so a read that hangs (a pool checkout, a slow
/// statement, a saturated blocking pool) counts as failed and never postpones the fallback past
/// `ceiling_stale_after_ms`. A read that timed out is flagged cancelled and keeps running, holding
/// a pool connection and a blocking thread, so no new read starts until it ends: a database
/// brownout costs one connection, not one per tick, and the slow read can never commit after timeout.
async fn keep_ceiling_current<F, R>(state: &AppState, read: F)
where
    F: Fn(Arc<AtomicBool>) -> R,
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
            let cancelled = Arc::new(AtomicBool::new(false));
            let mut task = tokio::spawn(read(Arc::clone(&cancelled)));
            match tokio::time::timeout(budget, &mut task).await {
                Ok(Ok(Ok(()))) => last_read = tokio::time::Instant::now(),
                Ok(Ok(Err(err))) => {
                    tracing::warn!(code = %err.code, message = %err.message, "Operator ceiling refresh failed");
                }
                Ok(Err(err)) => tracing::warn!(error = %err, "Operator ceiling refresh stopped"),
                Err(_) => {
                    cancelled.store(true, Ordering::Release);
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
        use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
        AuthContext {
            principal_id: "op-admin".into(),
            tenant_id: "operator-realm".into(),
            plane: AuthPlane::Operator,
            kind: PrincipalKind::Person,
            roles: vec![crate::access::PLATFORM_OPERATOR_ROLE.into()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        }
    }

    async fn apply_works_council(state: &AppState) -> grdr_proto::common::RevisionMeta {
        use grdr_proto::operator::StageConfigRevisionRequest;
        let (staged, _) = state
            .stage_config_revision(
                StageConfigRevisionRequest {
                    capture_level: "metadata-only".into(),
                    privacy_profile: "works-council".into(),
                    retention_preset: "default".into(),
                    otlp_enabled: false,
                    release_channel: "stable".into(),
                    summary: "Works council ceiling".into(),
                    ..Default::default()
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

    #[derive(Clone, Default)]
    struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn stage_and_apply(
        state: &AppState,
        profile: &str,
        capture: &str,
        otlp: bool,
        summary: &str,
    ) -> grdr_proto::common::RevisionMeta {
        use grdr_proto::operator::StageConfigRevisionRequest;
        let (staged, _) = state
            .stage_config_revision(
                StageConfigRevisionRequest {
                    capture_level: capture.into(),
                    privacy_profile: profile.into(),
                    retention_preset: "default".into(),
                    otlp_enabled: otlp,
                    release_channel: "stable".into(),
                    summary: summary.into(),
                    ..Default::default()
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
        use tracing::instrument::WithSubscriber as _;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        let (old_version, old) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        let read_started = Arc::new(tokio::sync::Notify::new());
        let allow_finish = Arc::new(tokio::sync::Notify::new());
        let read_started_task = Arc::clone(&read_started);
        let allow_finish_task = Arc::clone(&allow_finish);
        let logs = LogBuf::default();
        let capture = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture.clone())
            .finish();

        let state_sync = a.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let sync_task = tokio::spawn(
            async move {
                state_sync
                    .sync_operator_ceiling_with(&cancelled, || async move {
                        read_started_task.notify_one();
                        allow_finish_task.notified().await;
                        Ok((old_version, old))
                    })
                    .await
                    .unwrap();
            }
            .with_subscriber(subscriber),
        );

        read_started.notified().await;
        apply_works_council(&a).await;
        let narrowed = a.revisions.current(CollectionKind::PrivacyConfig);
        allow_finish.notify_one();
        sync_task.await.unwrap();

        let guard = a.inner.read().await;
        assert!(matches!(
            guard.held_ceiling,
            HeldCeiling::Current { version: 4, .. }
        ));
        assert_eq!(
            guard
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
        let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        assert!(
            !logged.contains("diverged"),
            "an overtaken read must not log false divergence: {logged}"
        );
    }

    #[tokio::test]
    async fn a_concurrent_apply_or_rollback_during_sync_does_not_cause_false_stale_divergence() {
        use tracing::instrument::WithSubscriber as _;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let first_applied = stage_and_apply(
            &a,
            "standard",
            "content-grant-only",
            true,
            "Initial wide baseline",
        )
        .await;
        let (old_version, old_gov) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        assert_eq!(old_version, first_applied.high_water_mark);

        let read_started = Arc::new(tokio::sync::Notify::new());
        let allow_finish = Arc::new(tokio::sync::Notify::new());
        let read_started_task = Arc::clone(&read_started);
        let allow_finish_task = Arc::clone(&allow_finish);
        let logs = LogBuf::default();
        let capture = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture.clone())
            .finish();

        let state_sync = a.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let sync_task = tokio::spawn(
            async move {
                state_sync
                    .sync_operator_ceiling_with(&cancelled, || async move {
                        read_started_task.notify_one();
                        allow_finish_task.notified().await;
                        Ok((old_version, old_gov))
                    })
                    .await
                    .unwrap();
            }
            .with_subscriber(subscriber),
        );

        read_started.notified().await;
        // Apply `metadata-and-signals` (distinct from `MOST_PRIVATE`'s `metadata-only`) while
        // the background sync read is paused mid-flight.
        let second_applied = stage_and_apply(
            &a,
            "standard",
            "metadata-and-signals",
            true,
            "Narrow to metadata-and-signals",
        )
        .await;
        allow_finish.notify_one();
        sync_task.await.unwrap();

        let guard = a.inner.read().await;
        assert!(
            matches!(
                guard.held_ceiling,
                HeldCeiling::Current { version, .. } if version == second_applied.high_water_mark
            ),
            "concurrent apply must not be overwritten with Stale"
        );
        assert_eq!(
            guard.operator_ceiling().capture_level("content-grant-only"),
            "metadata-and-signals"
        );
        drop(guard);

        // Repeat the race with `rollback_config_revision`.
        let (mid_version, mid_gov) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        let rb_started = Arc::new(tokio::sync::Notify::new());
        let rb_finish = Arc::new(tokio::sync::Notify::new());
        let rb_started_task = Arc::clone(&rb_started);
        let rb_finish_task = Arc::clone(&rb_finish);
        let state_sync = a.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        let capture_rb = logs.clone();
        let sub_rb = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture_rb.clone())
            .finish();
        let sync_rb = tokio::spawn(
            async move {
                state_sync
                    .sync_operator_ceiling_with(&cancelled, || async move {
                        rb_started_task.notify_one();
                        rb_finish_task.notified().await;
                        Ok((mid_version, mid_gov))
                    })
                    .await
                    .unwrap();
            }
            .with_subscriber(sub_rb),
        );
        rb_started.notified().await;
        let (_, _, rolled_back) = a
            .rollback_config_revision(None, "Restore wide baseline", &operator(), None)
            .await
            .unwrap();
        rb_finish.notify_one();
        sync_rb.await.unwrap();

        let guard = a.inner.read().await;
        assert!(matches!(
            guard.held_ceiling,
            HeldCeiling::Current { version, .. } if version == rolled_back.high_water_mark
        ));
        assert_eq!(
            guard.operator_ceiling().capture_level("content-grant-only"),
            "content-grant-only"
        );
        drop(guard);
        let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        assert!(
            !logged.contains("diverged"),
            "overtaken sync reads must not log divergence: {logged}"
        );
    }

    #[tokio::test]
    async fn a_replica_that_cannot_read_the_operator_store_falls_back_to_the_most_private() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        a.inner.write().await.otlp_config.enabled = true;
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Named
        );

        a.mark_operator_ceiling_stale().await;
        let guard = a.inner.read().await;
        assert_eq!(
            guard
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
            keep_ceiling_current(&state, |_| std::future::pending::<Result<(), CodedError>>())
                .await;
        });

        tokio::time::sleep(stale_after.saturating_sub(one_ms)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Named,
            "inside the window the held ceiling stays"
        );
        tokio::time::sleep(one_ms).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
            keep_ceiling_current(&state, move |_| {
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
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Named,
            "inside the window after the last success the held ceiling stays"
        );
        tokio::time::sleep(one_ms).await;
        tokio::task::yield_now().await;
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
            keep_ceiling_current(&state, move |_| {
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

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_read_that_finishes_after_stale_never_restores_the_ceiling() {
        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        a.inner.write().await.otlp_config.enabled = true;
        let (initial_version, initial_gov) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        let stale_after =
            std::time::Duration::from_millis(a.limits.server.operator.ceiling_stale_after_ms);
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let slow_finished = Arc::new(tokio::sync::Notify::new());
        let recovered = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let state = a.clone();
        let reader = a.clone();
        let calls_ref = Arc::clone(&calls);
        let release_ref = Arc::clone(&release_slow);
        let finished_ref = Arc::clone(&slow_finished);
        let recovered_ref = Arc::clone(&recovered);
        let gov_for_slow = initial_gov.clone();
        let sync = tokio::spawn(async move {
            keep_ceiling_current(&state, move |cancelled| {
                let n = calls_ref.fetch_add(1, Ordering::SeqCst);
                let state = reader.clone();
                let release = Arc::clone(&release_ref);
                let finished = Arc::clone(&finished_ref);
                let recovered = Arc::clone(&recovered_ref);
                let gov = gov_for_slow.clone();
                async move {
                    if n == 0 {
                        let res = state
                            .sync_operator_ceiling_with(&cancelled, || async move {
                                release.notified().await;
                                Ok((initial_version, gov))
                            })
                            .await;
                        finished.notify_one();
                        res
                    } else {
                        let res = state.sync_operator_ceiling_guarded(&cancelled).await;
                        recovered.notify_one();
                        res
                    }
                }
            })
            .await;
        });

        tokio::time::sleep(stale_after).await;
        tokio::task::yield_now().await;
        assert!(
            matches!(
                a.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version } if version == initial_version
            ),
            "timeout past ceiling_stale_after_ms transitions to Stale"
        );
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );

        // Now let the timed-out read finish with its pre-timeout wide snapshot.
        release_slow.notify_one();
        slow_finished.notified().await;
        tokio::task::yield_now().await;
        assert!(
            matches!(
                a.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version } if version == initial_version
            ),
            "the timed-out read must never overwrite Stale"
        );
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );
        assert!(
            !a.inner
                .read()
                .await
                .operator_ceiling()
                .telemetry_export(true)
        );

        // The next fresh read recovers the applied ceiling.
        let interval =
            std::time::Duration::from_millis(a.limits.server.operator.ceiling_refresh_interval_ms);
        tokio::time::sleep(interval).await;
        recovered.notified().await;
        tokio::task::yield_now().await;
        assert!(matches!(
            a.inner.read().await.held_ceiling,
            HeldCeiling::Current { version, .. } if version == initial_version
        ));
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Named
        );
        sync.abort();
    }

    #[tokio::test]
    async fn a_store_restored_to_an_older_version_keeps_the_held_version_and_most_private_ceiling()
    {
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
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
                HeldCeiling::Stale { version: 4 }
            ),
            "a read below the held version retains held_version in Stale"
        );
        assert_eq!(
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );
        b.sync_operator_ceiling().await.unwrap();
        assert!(
            matches!(
                b.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version: 4 }
            ),
            "repeated reads below held_version must remain Stale"
        );
        assert_eq!(
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );
    }

    #[tokio::test]
    async fn a_store_restored_and_advanced_to_the_same_version_is_enforced_as_divergence() {
        use crate::store::kv::Expect;
        use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;
        use grdr_proto::operator::StageConfigRevisionRequest;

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
                    ..Default::default()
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
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );
        b.sync_operator_ceiling().await.unwrap();
        assert_eq!(
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
                        ..Default::default()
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
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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

    #[tokio::test]
    async fn a_local_apply_or_rollback_after_restore_below_held_version_drops_to_stale_and_logs() {
        use crate::store::kv::Expect;
        use grdr_ports::operator_namespaces::OPERATOR_GOVERNANCE;
        use tracing::instrument::WithSubscriber as _;

        let a = AppState::init(super::super::StorageBackend::Memory, false).unwrap();
        let (_, backup) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        a.inner.write().await.privacy.identity_mode = IdentityMode::Named;
        a.inner.write().await.otlp_config.enabled = true;

        stage_and_apply(
            &a,
            "standard",
            "metadata-and-signals",
            false,
            "First applied revision",
        )
        .await;
        let (_, backup_with_superseded) = a
            .operator_realm
            .snapshot_governance(&a.operator_kv)
            .unwrap();
        let high = stage_and_apply(
            &a,
            "standard",
            "content-grant-only",
            true,
            "Higher version wide ceiling",
        )
        .await;
        assert_eq!(high.high_water_mark, 7);

        // Restore to initial backup (`v = 1` after re-put) and locally stage + apply `v = 4 < 7`,
        // even with a wide ceiling: local refresh must detect `version < held`, log, and drop to Stale.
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
        let logs = LogBuf::default();
        let capture = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture.clone())
            .finish();
        let applied_after_restore = stage_and_apply(
            &a,
            "standard",
            "content-grant-only",
            true,
            "Wide apply after restore",
        )
        .with_subscriber(subscriber)
        .await;
        assert_eq!(applied_after_restore.high_water_mark, 4);
        assert!(
            matches!(
                a.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version: 7 }
            ),
            "regressed store version must keep held_version 7 in Stale across both apply commits"
        );
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous,
            "the most private ceiling stays enforced until the store reaches held_version"
        );
        assert!(
            !a.inner
                .read()
                .await
                .operator_ceiling()
                .telemetry_export(true)
        );
        let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        assert!(
            logged.contains("Operator governance state diverged"),
            "local apply regression must log divergence: {logged}"
        );

        // Advance past `backup_with_superseded`, then restore it and roll back locally below `held`.
        let higher = stage_and_apply(
            &a,
            "standard",
            "content-grant-only",
            true,
            "Advance above rollback backup",
        )
        .await;
        assert_eq!(higher.high_water_mark, 7);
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
                &backup_with_superseded,
            )
            .unwrap();
        let logs_rb = LogBuf::default();
        let capture_rb = logs_rb.clone();
        let sub_rb = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture_rb.clone())
            .finish();
        let (_, _, rolled_back) = a
            .rollback_config_revision(None, "Rollback after restore", &operator(), None)
            .with_subscriber(sub_rb)
            .await
            .unwrap();
        assert_eq!(rolled_back.high_water_mark, 2);
        assert!(
            matches!(
                a.inner.read().await.held_ceiling,
                HeldCeiling::Stale { version: 7 }
            ),
            "version < held local rollback must retain held_version 7 in Stale"
        );
        assert_eq!(
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous
        );
        let logged_rb = String::from_utf8_lossy(&logs_rb.0.lock().unwrap()).into_owned();
        assert!(
            logged_rb.contains("Operator governance state diverged"),
            "local rollback regression must log divergence: {logged_rb}"
        );

        a.sync_operator_ceiling().await.unwrap();
        assert!(matches!(
            a.inner.read().await.held_ceiling,
            HeldCeiling::Stale { version: 7 }
        ));
    }

    #[test]
    fn a_replica_enforces_the_most_private_ceiling_until_its_first_read() {
        let unread = super::super::StoreData::default();
        assert_eq!(unread.operator_ceiling(), OperatorCeiling::MOST_PRIVATE);
        assert_eq!(
            unread
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
        let before_sessions = b.revisions.current(CollectionKind::Sessions);
        let before_devices = b.revisions.current(CollectionKind::Devices);
        let before_artifacts = b.revisions.current(CollectionKind::Artifacts);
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
            a.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Pseudonymous,
            "the replica that served the apply enforces it at once"
        );
        assert_eq!(
            b.inner
                .read()
                .await
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
            IdentityMode::Named,
            "before its next refresh the other replica still holds its old ceiling"
        );

        b.sync_operator_ceiling().await.unwrap();
        let guard = b.inner.read().await;
        assert_eq!(
            guard
                .effective_privacy_for(crate::auth::DEFAULT_TENANT)
                .identity_mode,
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
        assert_ne!(
            b.revisions.current(CollectionKind::Sessions),
            before_sessions,
            "cached session reads on the other replica refresh"
        );
        assert_ne!(
            b.revisions.current(CollectionKind::Devices),
            before_devices,
            "cached device reads on the other replica refresh"
        );
        assert_ne!(
            b.revisions.current(CollectionKind::Artifacts),
            before_artifacts,
            "cached artifact reads on the other replica refresh"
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
