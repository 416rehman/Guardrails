// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};

use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label, reject_traversal};
use grdr_wire::peer_auth::Profile;

use crate::child_loop::{UplinkArgSpec, build_uplink_args};
use crate::dir_guard::{DirTrust, ensure_existing_dir_trusted_or_private};
use crate::engine_bundle::ENGINE_UPDATE_PENDING;
use crate::enrol_files::current_record;
use crate::enrolment_record::{
    CODE_ENROLMENT, EnrolledLink, FleetLink, UplinkOverrides, check_overrides_allowed,
    resolve_fleet_link,
};
use crate::fleet_trust::{
    TrustReconcileOutcome, reconcile_trusted_keys, try_reconcile_trusted_keys_queued,
};
use crate::pinned_keys::pin_at_start;
use crate::server_pins::{ServerPinState, with_published_pins};
use crate::state::{DaemonState, FleetEnrollment, UplinkState, now_wall};
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};
use crate::uplink_transport::UplinkOrigin;

const UPLINK_TLS_ANCHORS_FILE: &str = "uplink-tls-anchors.pem";

struct LaunchPaths {
    state_dir: PathBuf,
    data_dir: PathBuf,
    device_id: String,
    dir_trust: DirTrust,
}

pub(crate) struct UplinkLauncher {
    bin_path: Option<PathBuf>,
    profile: Profile,
    isolated: bool,
    overrides: UplinkOverrides,
    applied: Option<FleetLink>,
    last_pins: Option<ServerPinState>,
    last_degraded_reason: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrustSyncMode {
    Sync,
    QueueAsync,
}

impl UplinkLauncher {
    pub(crate) fn new(
        bin_path: Option<PathBuf>,
        profile: Profile,
        isolated: bool,
        overrides: UplinkOverrides,
    ) -> Result<Self, String> {
        check_overrides_allowed(profile, &overrides)?;
        Ok(Self {
            bin_path,
            profile,
            isolated,
            overrides,
            applied: None,
            last_pins: None,
            last_degraded_reason: None,
        })
    }

    pub(crate) fn effective_deployment_id(&self) -> Result<Option<&str>, String> {
        let raw = match &self.applied {
            Some(FleetLink::Enrolled(fleet)) => fleet.trust.deployment_id.as_deref(),
            _ => self.overrides.deployment_id.as_deref(),
        };
        if let Some(id) = raw
            && !grdr_model::enrolment::is_valid_deployment_id(id)
        {
            return Err(format!(
                "{CODE_ENROLMENT}: deployment_id must be non-empty without whitespace or control characters"
            ));
        }
        Ok(raw)
    }

    pub(crate) fn start(
        &mut self,
        state: &DaemonState,
        cli_pins: &[TrustedKeyInfo],
    ) -> Result<(), String> {
        let paths = launch_paths(state).ok_or("daemon state lock poisoned")?;
        let (link, pins) = with_published_pins(
            &paths.state_dir,
            resolve_fleet_link(self.profile, current_record(state), &self.overrides)?,
            &self.overrides.spki_pins,
        );
        record_server_pins(state, pins.clone());
        self.last_pins = Some(pins);
        let has_cli_anchor = cli_pins
            .iter()
            .any(|key| key.allows(KeyPurpose::CheckinReply));
        if has_cli_anchor
            && (self.profile == Profile::Protected
                || !matches!(&link, FleetLink::Enrolled(fleet) if fleet.trust.deployment_id.is_some())
                    && self
                        .overrides
                        .deployment_id
                        .as_ref()
                        .is_none_or(|id| !grdr_model::enrolment::is_valid_deployment_id(id)))
        {
            return Err(format!(
                "{CODE_ENROLMENT}: --pinned-key for checkin-reply requires a deployment id and is only allowed in the user profile"
            ));
        }
        let needs_cli_anchor = matches!(&link, FleetLink::Enrolled(fleet)
            if !fleet.trust.pinned_keys.iter().any(|key| key.allows(KeyPurpose::CheckinReply)));
        let in_recovery = state
            .inner
            .lock()
            .is_ok_and(|guard| guard.lifecycle.is_recovery());
        if in_recovery {
            if !cli_pins.is_empty() {
                tracing::warn!(
                    "ignoring --pinned-key flags while daemon is running in safe recovery mode"
                );
            }
        } else {
            pin_at_start(state, cli_pins, needs_cli_anchor)?;
        }
        self.apply(state, &paths, link, cli_pins, TrustSyncMode::Sync);
        Ok(())
    }

    pub(crate) fn follow_record(&mut self, state: &DaemonState) {
        let Some(paths) = launch_paths(state) else {
            return;
        };
        match resolve_fleet_link(self.profile, current_record(state), &self.overrides) {
            Ok(link) => {
                self.last_degraded_reason = None;
                let (link, pins) =
                    with_published_pins(&paths.state_dir, link, &self.overrides.spki_pins);
                if self.last_pins.as_ref() != Some(&pins) {
                    record_server_pins(state, pins.clone());
                    self.last_pins = Some(pins);
                }
                if self.applied.as_ref() != Some(&link) {
                    self.apply(state, &paths, link, &[], TrustSyncMode::QueueAsync);
                }
            }
            Err(err) => {
                if self.last_degraded_reason.as_ref() != Some(&err) {
                    self.last_degraded_reason = Some(err.clone());
                    publish_degraded(state, err, None, None);
                }
            }
        }
    }

    fn apply(
        &mut self,
        state: &DaemonState,
        paths: &LaunchPaths,
        link: FleetLink,
        cli_pins: &[TrustedKeyInfo],
        sync_mode: TrustSyncMode,
    ) {
        if let Some(recovery_reason) = state
            .inner
            .lock()
            .ok()
            .and_then(|guard| guard.lifecycle.recovery_reason_string())
        {
            match sync_mode {
                TrustSyncMode::Sync => {
                    let _ = reconcile_trusted_keys(state, None, &[]);
                }
                TrustSyncMode::QueueAsync => {
                    if matches!(
                        try_reconcile_trusted_keys_queued(state, None, &[]),
                        Ok(TrustReconcileOutcome::Deferred)
                    ) {
                        retire_if_leaving_or_settled(state, self.applied.as_ref(), &link);
                        return;
                    }
                }
            }
            retire_uplink(state);
            match &link {
                FleetLink::NotEnrolled => publish(
                    state,
                    FleetEnrollment::Unenrolled,
                    UplinkState::LocalOnly,
                    None,
                    None,
                ),
                FleetLink::Refused(reason) => publish_degraded(state, reason.clone(), None, None),
                FleetLink::Enrolled(fleet) => publish_degraded(
                    state,
                    recovery_reason,
                    fleet.trust.deployment_id.clone(),
                    fleet.server_org_id.clone(),
                ),
            }
            self.applied = Some(link);
            return;
        }
        let fleet = match &link {
            FleetLink::Enrolled(fleet) => Some(fleet),
            FleetLink::NotEnrolled | FleetLink::Refused(_) => None,
        };
        let reconcile_outcome = match sync_mode {
            TrustSyncMode::Sync => match reconcile_trusted_keys(state, fleet, cli_pins) {
                Ok(()) => TrustReconcileOutcome::Applied,
                Err(err) if err.starts_with(ENGINE_UPDATE_PENDING) => {
                    tracing::warn!(error = %err, "trusted keys saved; engine confirmation pending");
                    TrustReconcileOutcome::Applied
                }
                Err(err) => {
                    retire_uplink(state);
                    publish_degraded(state, format!("{CODE_ENROLMENT}: {err}"), None, None);
                    return;
                }
            },
            TrustSyncMode::QueueAsync => {
                match try_reconcile_trusted_keys_queued(state, fleet, cli_pins) {
                    Ok(TrustReconcileOutcome::Deferred) => {
                        retire_if_leaving_or_settled(state, self.applied.as_ref(), &link);
                        return;
                    }
                    Ok(outcome) => outcome,
                    Err(err) => {
                        retire_uplink(state);
                        publish_degraded(state, format!("{CODE_ENROLMENT}: {err}"), None, None);
                        return;
                    }
                }
            }
        };
        retire_uplink(state);
        match &link {
            FleetLink::NotEnrolled => {
                if let Err(err) = remove_stale_tls_anchors(&paths.state_dir) {
                    publish_degraded(state, format!("{CODE_ENROLMENT}: {err}"), None, None);
                    return;
                }
                publish(
                    state,
                    FleetEnrollment::Unenrolled,
                    UplinkState::LocalOnly,
                    None,
                    None,
                )
            }
            FleetLink::Refused(reason) => {
                let _ = remove_stale_tls_anchors(&paths.state_dir);
                publish_degraded(state, reason.clone(), None, None)
            }
            FleetLink::Enrolled(fleet) => self.launch(state, paths, fleet),
        }
        self.applied = Some(link);
        if reconcile_outcome == TrustReconcileOutcome::QueuedEngineSync {
            state.resend_bundle_in_background();
        }
    }

    fn launch(&self, state: &DaemonState, paths: &LaunchPaths, link: &EnrolledLink) {
        let Some(bin) = self.bin_path.as_deref() else {
            publish_degraded(
                state,
                format!("{CODE_ENROLMENT}: enrolled, but no uplink binary sits next to the daemon"),
                link.trust.deployment_id.clone(),
                link.server_org_id.clone(),
            );
            return;
        };
        let tls_ca_file = match stage_uplink_tls_anchors(
            &paths.state_dir,
            paths.dir_trust,
            link.trust.server_tls_anchors.as_deref(),
        ) {
            Ok(path) => path,
            Err(err) => {
                publish_degraded(
                    state,
                    format!("{CODE_ENROLMENT}: failed staging uplink TLS anchors: {err}"),
                    link.trust.deployment_id.clone(),
                    link.server_org_id.clone(),
                );
                return;
            }
        };
        if self.profile == Profile::Protected
            && paths.dir_trust == DirTrust::PrivilegedOwned
            && let Err(err) =
                crate::supervisor::scm_worker::prepare_uplink_staging_dir(&paths.state_dir)
        {
            publish_degraded(
                state,
                format!("{CODE_ENROLMENT}: failed preparing Protected uplink staging dir: {err}"),
                link.trust.deployment_id.clone(),
                link.server_org_id.clone(),
            );
            return;
        }
        let spec = uplink_spec(
            bin,
            paths,
            link,
            &paired_pinned_keys(state, link),
            self.isolated,
            self.profile == Profile::Protected,
            tls_ca_file.as_deref(),
        );
        publish(
            state,
            FleetEnrollment::Enrolled,
            UplinkState::LocalOnly,
            link.trust.deployment_id.clone(),
            link.server_org_id.clone(),
        );
        drain_pending_uplink_restart(state);
        let spawned = SupervisedChild::spawn(&spec, now_wall());
        let start_failure = {
            let Ok(mut slot) = state.uplink_child.lock() else {
                return;
            };
            slot.spec = Some(spec);
            match spawned {
                Ok(child) => {
                    slot.last_ladder_rung = child.ladder.rung();
                    slot.child = Some(child);
                    None
                }
                Err(err) => Some(err),
            }
        };
        if let Some(err) = start_failure {
            publish_degraded(
                state,
                format!("{CODE_ENROLMENT}: uplink start failed, the supervisor retries: {err}"),
                link.trust.deployment_id.clone(),
                link.server_org_id.clone(),
            );
        }
    }
}

fn stage_uplink_tls_anchors(
    state_dir: &Path,
    dir_trust: DirTrust,
    anchors_pem: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    reject_traversal(state_dir)?;
    let path = state_dir.join(UPLINK_TLS_ANCHORS_FILE);
    let Some(pem) = anchors_pem.map(str::trim).filter(|s| !s.is_empty()) else {
        remove_stale_tls_anchors(state_dir)?;
        return Ok(None);
    };
    ensure_existing_dir_trusted_or_private(state_dir, dir_trust)?;
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&path, pem.as_bytes())?;
    if dir_trust == DirTrust::PrivilegedOwned {
        crate::supervisor::scm_worker::grant_uplink_tls_anchors_read(&path)?;
    }
    Ok(Some(path))
}

fn remove_stale_tls_anchors(state_dir: &Path) -> Result<(), String> {
    reject_traversal(state_dir)?;
    let path = state_dir.join(UPLINK_TLS_ANCHORS_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(format!(
                    "refusing non-regular staged TLS anchor at {}",
                    redact_path_label(&path)
                ));
            }
            std::fs::remove_file(&path).map_err(|err| {
                format!(
                    "remove stale TLS anchor {}: {err}",
                    redact_path_label(&path)
                )
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "inspect staged TLS anchor {}: {err}",
            redact_path_label(&path)
        )),
    }
}

fn uplink_spec(
    bin: &Path,
    paths: &LaunchPaths,
    link: &EnrolledLink,
    pinned_keys: &[String],
    isolated: bool,
    protected: bool,
    tls_ca_file: Option<&Path>,
) -> RestartSpec {
    RestartSpec {
        role: ChildRole::Uplink,
        uplink_origin: link.trust.deployment_id.as_ref().map(|id| UplinkOrigin {
            server_url: link.server_url.clone(),
            deployment_id: id.clone(),
        }),
        bin_path: bin.to_path_buf(),
        extra_args: build_uplink_args(UplinkArgSpec {
            state_dir: &paths.state_dir,
            device_id: &paths.device_id,
            server: Some(&link.server_url),
            isolated,
            protected,
            deployment_id: link.trust.deployment_id.as_deref(),
            pinned_keys,
            spki_pins: &link.trust.spki_pins,
            tls_ca_file,
        }),
        work_dir: paths.state_dir.clone(),
        ladder_path: paths.data_dir.join("uplink-ladder.bin"),
        protected_profile: protected,
        helper_bins: Vec::new(),
    }
}

fn launch_paths(state: &DaemonState) -> Option<LaunchPaths> {
    let guard = state.inner.lock().ok()?;
    Some(LaunchPaths {
        state_dir: guard.state_dir.clone(),
        data_dir: guard.data_dir.clone(),
        device_id: guard.device_id.clone(),
        dir_trust: guard.dir_trust,
    })
}

fn publish(
    state: &DaemonState,
    fleet: FleetEnrollment,
    uplink: UplinkState,
    deployment_id: Option<String>,
    org_id: Option<String>,
) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.fleet = fleet;
        guard.uplink = uplink;
        guard.enrolled_deployment_id = deployment_id;
        guard.enrolled_org_id = org_id;
    }
}

fn publish_degraded(
    state: &DaemonState,
    reason: String,
    deployment_id: Option<String>,
    org_id: Option<String>,
) {
    tracing::warn!(%reason, "uplink not running");
    publish(
        state,
        FleetEnrollment::Enrolled,
        UplinkState::Degraded { reason },
        deployment_id,
        org_id,
    );
}

/// Keeps what the next check-in reports about the pins the uplink enforces, and any pins a
/// verified reply published that are not written yet.
fn record_server_pins(state: &DaemonState, pins: ServerPinState) {
    if let Ok(mut guard) = state.inner.lock() {
        let published = guard.server_pins.published.take();
        guard.server_pins = ServerPinState { published, ..pins };
    }
}

fn retire_if_leaving_or_settled(state: &DaemonState, prev: Option<&FleetLink>, next: &FleetLink) {
    let was_joining = matches!(prev, Some(FleetLink::Enrolled(link)) if link.joined_at.is_none());
    let should_retire = match next {
        FleetLink::NotEnrolled | FleetLink::Refused(_) => true,
        FleetLink::Enrolled(link) => was_joining && link.joined_at.is_some(),
    };
    if should_retire {
        retire_uplink(state);
    }
}

fn drain_pending_uplink_restart(state: &DaemonState) {
    let pending = state
        .uplink_child
        .lock()
        .ok()
        .and_then(|mut slot| slot.pending_restart.take());
    if let Some(Ok(mut child)) =
        pending.and_then(crate::child_loop::slot_restart::PendingRestart::join)
    {
        child.kill_and_wait();
    }
}

fn retire_uplink(state: &DaemonState) {
    if let Ok(mut slot) = state.uplink_child.lock() {
        crate::child_loop::slot_restart::stop_worker(&mut slot);
        let pending = slot.pending_restart.take();
        *slot = crate::types::ChildSlot::empty();
        slot.pending_restart = pending;
    }
}

fn paired_pinned_keys(state: &DaemonState, link: &EnrolledLink) -> Vec<String> {
    if link.trust.deployment_id.is_none() {
        return Vec::new();
    }
    let Ok(guard) = state.inner.lock() else {
        return Vec::new();
    };
    guard
        .operator_pinned_keys
        .iter()
        .chain(&guard.fleet_pinned_keys)
        .filter(|key| key.allows(KeyPurpose::CheckinReply))
        .map(|key| {
            TrustedKeyInfo::new(
                &key.key_id,
                &key.public_key_b64,
                &[KeyPurpose::CheckinReply],
            )
            .pinned_spec()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::private_ephemeral_base_dir;
    use crate::enrolment_record::fixtures::{
        KEY_B64, PIN, SERVER, enrolled, record_json, standalone,
    };
    use grdr_model::InstallProfile;
    use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE, FleetTrust};
    use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;

    struct TestDaemon {
        root: PathBuf,
        state: DaemonState,
    }

    impl TestDaemon {
        fn new() -> Self {
            let root = private_ephemeral_base_dir().join(format!(
                "grdr-uplink-launch-{}",
                uuid::Uuid::now_v7().simple()
            ));
            let state = DaemonState::initialize_unprivileged_for_test(
                root.join("data"),
                root.join("data").join("state"),
                InstallProfile::Protected,
            )
            .expect("init DaemonState");
            Self { root, state }
        }

        /// The record file as the service signs it.
        fn signed(&self, record: &DeviceLifecycleState) -> String {
            let key = self
                .state
                .inner
                .lock()
                .expect("state lock")
                .signing_key
                .clone();
            record_json(record, &key)
        }

        fn write_record(&self, record: &DeviceLifecycleState) {
            self.write_text(&self.signed(record));
        }

        fn write_text(&self, text: &str) {
            let path = self
                .root
                .join("data")
                .join("state")
                .join(ENROLMENT_RECORD_FILE);
            atomic_write_private_in_verified_dir(&path, text.as_bytes()).expect("write record");
        }

        fn fleet(&self) -> (FleetEnrollment, UplinkState) {
            let guard = self.state.inner.lock().expect("state lock");
            (guard.fleet, guard.uplink.clone())
        }

        fn uplink_spec(&self) -> Option<RestartSpec> {
            self.state
                .uplink_child
                .lock()
                .expect("slot lock")
                .spec
                .clone()
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn launcher(bin: Option<&str>) -> UplinkLauncher {
        UplinkLauncher::new(
            bin.map(PathBuf::from),
            Profile::Protected,
            false,
            UplinkOverrides::default(),
        )
        .expect("launcher")
    }

    fn trusted() -> FleetTrust {
        FleetTrust {
            deployment_id: Some("dep-prod-1".to_owned()),
            spki_pins: vec![PIN.to_owned()],
            pinned_keys: vec![TrustedKeyInfo::new(
                "fleet-k1",
                KEY_B64,
                &[grdr_model::KeyPurpose::CheckinReply],
            )],
            ..FleetTrust::default()
        }
    }

    #[test]
    fn without_a_record_the_device_stays_local_and_starts_no_uplink() {
        let daemon = TestDaemon::new();
        let mut uplink = launcher(Some("grdr-uplink"));
        uplink.start(&daemon.state, &[]).expect("start");
        assert_eq!(
            daemon.fleet(),
            (FleetEnrollment::Unenrolled, UplinkState::LocalOnly)
        );
        assert!(daemon.uplink_spec().is_none());
    }

    #[test]
    fn a_tampered_record_starts_no_uplink_and_reports_why() {
        let daemon = TestDaemon::new();
        daemon.write_text(
            &daemon
                .signed(&enrolled(SERVER, FleetTrust::default()))
                .replace("https://", "http://"),
        );
        let mut uplink = launcher(Some("grdr-uplink"));
        uplink.start(&daemon.state, &[]).expect("start");
        let (fleet, state) = daemon.fleet();
        assert_eq!(fleet, FleetEnrollment::Enrolled);
        assert!(
            matches!(&state, UplinkState::Degraded { reason } if reason.contains("record refused")),
            "{state:?}"
        );
        assert!(daemon.uplink_spec().is_none());
    }

    #[test]
    fn an_enrolled_device_without_an_uplink_binary_reports_degraded() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, FleetTrust::default()));
        let mut uplink = launcher(None);
        uplink.start(&daemon.state, &[]).expect("start");
        let (fleet, state) = daemon.fleet();
        assert_eq!(fleet, FleetEnrollment::Enrolled);
        assert!(
            matches!(&state, UplinkState::Degraded { reason } if reason.contains("no uplink binary")),
            "{state:?}"
        );
    }

    #[test]
    fn the_uplink_is_launched_with_the_recorded_origin_and_pins() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, trusted()));
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        let spec = daemon.uplink_spec().expect("uplink spec recorded");
        assert!(spec.protected_profile);
        let args = &spec.extra_args;
        let pair = |flag: &str, value: &str| args.windows(2).any(|w| w == [flag, value]);
        assert!(args.iter().any(|a| a == "--protected"), "{args:?}");
        assert!(pair("--server", SERVER), "{args:?}");
        assert!(pair("--deployment-id", "dep-prod-1"), "{args:?}");
        assert_eq!(
            spec.uplink_origin,
            Some(UplinkOrigin {
                server_url: SERVER.to_owned(),
                deployment_id: "dep-prod-1".to_owned(),
            })
        );
        assert!(pair("--spki-pin", PIN), "{args:?}");
        assert!(
            pair("--pinned-key", &format!("checkin-reply:fleet-k1={KEY_B64}")),
            "{args:?}"
        );
        assert_eq!(daemon.fleet().0, FleetEnrollment::Enrolled);
    }

    #[test]
    fn a_hand_edit_keeps_the_last_verified_link_running() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, trusted()));
        let mut uplink = launcher(Some("grdr-uplink"));
        uplink.start(&daemon.state, &[]).expect("start");
        let applied = uplink.applied.clone();
        assert!(matches!(applied, Some(FleetLink::Enrolled(_))));
        let spec = daemon.uplink_spec().expect("uplink started");

        daemon.write_text(
            &daemon
                .signed(&enrolled(SERVER, trusted()))
                .replace("fleet.guardrails.test", "attacker.guardrails.test"),
        );
        uplink.follow_record(&daemon.state);
        assert_eq!(uplink.applied, applied, "the verified link stays applied");
        assert_eq!(
            daemon.uplink_spec().map(|kept| kept.extra_args),
            Some(spec.extra_args),
            "the uplink keeps running"
        );
        let refusal = daemon
            .state
            .inner
            .lock()
            .expect("state lock")
            .record_refusal
            .clone()
            .expect("the refusal is reported");
        assert!(refusal.starts_with(CODE_ENROLMENT), "{refusal}");
    }

    #[test]
    fn a_changed_record_is_followed_without_restarting_the_daemon() {
        let daemon = TestDaemon::new();
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        assert_eq!(daemon.fleet().0, FleetEnrollment::Unenrolled);

        daemon.write_record(&enrolled(SERVER, trusted()));
        uplink.follow_record(&daemon.state);
        assert_eq!(daemon.fleet().0, FleetEnrollment::Enrolled);
        assert!(daemon.uplink_spec().is_some());

        daemon.write_record(&standalone());
        uplink.follow_record(&daemon.state);
        assert_eq!(
            daemon.fleet(),
            (FleetEnrollment::Unenrolled, UplinkState::LocalOnly)
        );
        assert!(daemon.uplink_spec().is_none());
    }

    #[test]
    fn the_protected_profile_refuses_command_line_server_values() {
        let refused = UplinkLauncher::new(
            None,
            Profile::Protected,
            false,
            UplinkOverrides {
                server: Some("https://evil.test".to_owned()),
                ..UplinkOverrides::default()
            },
        );
        assert!(refused.is_err());
    }

    #[test]
    fn enrolled_server_tls_anchors_stage_privately_and_clean_up_on_leave() {
        let daemon = TestDaemon::new();
        let trust = FleetTrust {
            server_tls_anchors: Some(
                "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n".to_owned(),
            ),
            ..trusted()
        };
        daemon.write_record(&enrolled(SERVER, trust));
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        let spec = daemon.uplink_spec().expect("uplink spec");
        let ca_path = daemon
            .state
            .inner
            .lock()
            .expect("lock")
            .state_dir
            .join(UPLINK_TLS_ANCHORS_FILE);
        assert!(ca_path.is_file());
        let expected_ca = ca_path.display().to_string();
        assert!(
            spec.extra_args
                .windows(2)
                .any(|w| w == ["--tls-ca-file", expected_ca.as_str()]),
            "{:?}",
            spec.extra_args
        );

        daemon.write_record(&standalone());
        uplink.follow_record(&daemon.state);
        assert!(!ca_path.exists());
    }

    fn spki_pins_of(spec: &RestartSpec) -> Vec<String> {
        spec.extra_args
            .windows(2)
            .filter(|w| w.first().is_some_and(|flag| flag == "--spki-pin"))
            .filter_map(|w| w.get(1).cloned())
            .collect()
    }

    fn state_dir(daemon: &TestDaemon) -> PathBuf {
        daemon.state.inner.lock().expect("lock").state_dir.clone()
    }

    #[test]
    fn published_server_pins_reach_the_uplink_and_the_next_check_in() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, trusted()));
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        let next = "b".repeat(64);
        let report = |daemon: &TestDaemon| {
            crate::uplink::build_checkin_request(&daemon.state.inner.lock().expect("lock"))
                .server_tls
                .expect("report")
        };
        assert!(report(&daemon).pinning);
        assert!(report(&daemon).accepted_pins.is_empty());
        let basis = daemon
            .state
            .inner
            .lock()
            .expect("lock")
            .server_pins
            .basis
            .clone()
            .expect("the device pins");

        crate::server_pins::store_published_pins(
            &state_dir(&daemon),
            DirTrust::UserOwned,
            &basis,
            &[PIN.to_owned()],
        )
        .expect("store pins");
        uplink.follow_record(&daemon.state);
        assert_eq!(
            report(&daemon).accepted_pins,
            [PIN.to_owned()],
            "the report follows a reply even when the uplink keeps running"
        );

        crate::server_pins::store_published_pins(
            &state_dir(&daemon),
            DirTrust::UserOwned,
            &basis,
            &[PIN.to_owned(), next.clone()],
        )
        .expect("store pins");
        uplink.follow_record(&daemon.state);
        let spec = daemon.uplink_spec().expect("uplink restarted");
        assert_eq!(spki_pins_of(&spec), vec![PIN.to_owned(), next.clone()]);
        assert_eq!(
            report(&daemon).accepted_pins,
            vec![PIN.to_owned(), next],
            "the next check-in confirms the new key"
        );
    }

    #[test]
    fn a_device_that_missed_the_switch_recovers_by_a_local_pin_or_re_enrolment() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, trusted()));
        let switched = "c".repeat(64);
        let mut local = UplinkLauncher::new(
            Some(PathBuf::from("grdr-uplink-missing")),
            Profile::User,
            false,
            UplinkOverrides {
                spki_pins: vec![switched.clone()],
                ..UplinkOverrides::default()
            },
        )
        .expect("user launcher");
        local.start(&daemon.state, &[]).expect("start");
        let spec = daemon.uplink_spec().expect("uplink spec");
        assert_eq!(spki_pins_of(&spec), vec![PIN.to_owned(), switched.clone()]);

        let reenrolled = FleetTrust {
            spki_pins: vec![switched.clone()],
            ..trusted()
        };
        daemon.write_record(&enrolled(SERVER, reenrolled));
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        let spec = daemon.uplink_spec().expect("uplink spec");
        assert_eq!(spki_pins_of(&spec), vec![switched]);
    }

    #[test]
    fn invalid_deployment_id_overrides_fail_closed_at_launch() {
        for bad in ["", "   ", " dep-1 ", "dep 1"] {
            let protected = UplinkLauncher::new(
                None,
                Profile::Protected,
                false,
                UplinkOverrides {
                    deployment_id: Some(bad.to_owned()),
                    ..UplinkOverrides::default()
                },
            );
            assert!(protected.is_err(), "protected must refuse `{bad:?}`");

            let daemon = TestDaemon::new();
            let mut user = UplinkLauncher::new(
                None,
                Profile::User,
                false,
                UplinkOverrides {
                    deployment_id: Some(bad.to_owned()),
                    ..UplinkOverrides::default()
                },
            )
            .expect("user constructs before start");
            assert!(
                user.start(&daemon.state, &[]).is_err(),
                "user start must fail closed for `{bad:?}`"
            );
        }
    }

    #[test]
    fn launch_joins_pending_uplink_restart_before_spawning() {
        let daemon = TestDaemon::new();
        daemon.write_record(&enrolled(SERVER, trusted()));
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_flag = std::sync::Arc::clone(&finished);
        {
            let mut slot = daemon.state.uplink_child.lock().expect("uplink slot");
            slot.pending_restart =
                crate::child_loop::slot_restart::PendingRestart::start(move || {
                    std::thread::sleep(std::time::Duration::from_millis(120));
                    done_flag.store(true, std::sync::atomic::Ordering::Release);
                    None
                });
        }
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state, &[]).expect("start");
        assert!(
            finished.load(std::sync::atomic::Ordering::Acquire),
            "launch must join pending_restart before spawning a new uplink"
        );
        assert!(
            daemon
                .state
                .uplink_child
                .lock()
                .expect("uplink slot")
                .pending_restart
                .is_none()
        );
    }
}
