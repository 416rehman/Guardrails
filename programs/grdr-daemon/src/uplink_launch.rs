// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Starts, restarts and retires the uplink child from the enrolment record, so a packaged install
//! needs no launch flags and a re-enrolment takes effect without restarting the daemon.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_crypto::sha256_hex;
use grdr_model::enrolment::ENROLMENT_RECORD_FILE;
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

use crate::child_loop::build_uplink_args;
use crate::enrolment_record::{
    CODE_ENROLMENT, EnrolledLink, FleetLink, UplinkOverrides, check_overrides_allowed,
    resolve_fleet_link,
};
use crate::fleet_trust::reconcile_trusted_keys;
use crate::state::{DaemonState, FleetEnrollment, UplinkState, now_wall};
use crate::supervisor::{ChildRole, RestartSpec, SupervisedChild};

#[derive(Clone, PartialEq, Eq)]
struct RecordStamp(Option<String>);

struct LaunchPaths {
    state_dir: PathBuf,
    data_dir: PathBuf,
    device_id: String,
}

pub(crate) struct UplinkLauncher {
    bin_path: Option<PathBuf>,
    profile: Profile,
    isolated: bool,
    overrides: UplinkOverrides,
    watched: RecordStamp,
}

impl RecordStamp {
    fn of(state_dir: &Path) -> Self {
        let digest = embedded_limits().ok().and_then(|limits| {
            let file = std::fs::File::open(state_dir.join(ENROLMENT_RECORD_FILE)).ok()?;
            let mut bytes = Vec::new();
            file.take(limits.enrolment_record_max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .ok()?;
            Some(sha256_hex(&bytes))
        });
        Self(digest)
    }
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
            watched: RecordStamp(None),
        })
    }

    pub(crate) fn start(&mut self, state: &DaemonState) -> Result<(), String> {
        self.apply(state)
    }

    pub(crate) fn follow_record(&mut self, state: &DaemonState) {
        let Some(paths) = launch_paths(state) else {
            return;
        };
        if RecordStamp::of(&paths.state_dir) == self.watched {
            return;
        }
        if let Err(err) = self.apply(state) {
            tracing::warn!(error = %err, "enrolment record change not applied");
        }
    }

    fn apply(&mut self, state: &DaemonState) -> Result<(), String> {
        let paths = launch_paths(state).ok_or("daemon state lock poisoned")?;
        self.watched = RecordStamp::of(&paths.state_dir);
        let link = resolve_fleet_link(self.profile, &paths.state_dir, &self.overrides)?;
        retire_uplink(state);
        match link {
            FleetLink::NotEnrolled => match reconcile_trusted_keys(state, None) {
                Ok(()) => publish(state, FleetEnrollment::Unenrolled, UplinkState::LocalOnly),
                Err(err) => publish_degraded(state, format!("{CODE_ENROLMENT}: {err}")),
            },
            FleetLink::Refused(reason) => publish_degraded(state, reason),
            FleetLink::Enrolled(link) => self.launch(state, &paths, &link),
        }
        Ok(())
    }

    fn launch(&self, state: &DaemonState, paths: &LaunchPaths, link: &EnrolledLink) {
        let Some(bin) = self.bin_path.as_deref() else {
            publish_degraded(
                state,
                format!("{CODE_ENROLMENT}: enrolled, but no uplink binary sits next to the daemon"),
            );
            return;
        };
        if let Err(err) = reconcile_trusted_keys(state, Some(link)) {
            publish_degraded(state, format!("{CODE_ENROLMENT}: {err}"));
            return;
        }
        let spec = uplink_spec(
            bin,
            paths,
            link,
            &paired_pinned_keys(state, link),
            self.isolated,
            self.profile == Profile::Protected,
        );
        publish(state, FleetEnrollment::Enrolled, UplinkState::LocalOnly);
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
            );
        }
    }
}

fn uplink_spec(
    bin: &Path,
    paths: &LaunchPaths,
    link: &EnrolledLink,
    pinned_keys: &[String],
    isolated: bool,
    protected: bool,
) -> RestartSpec {
    RestartSpec {
        role: ChildRole::Uplink,
        bin_path: bin.to_path_buf(),
        extra_args: build_uplink_args(
            &paths.state_dir,
            &paths.device_id,
            Some(&link.server_url),
            isolated,
            link.trust.deployment_id.as_deref(),
            pinned_keys,
            &link.trust.spki_pins,
        ),
        work_dir: paths.state_dir.clone(),
        ladder_path: paths.data_dir.join("uplink-ladder.bin"),
        protected_profile: protected,
    }
}

fn launch_paths(state: &DaemonState) -> Option<LaunchPaths> {
    let guard = state.inner.lock().ok()?;
    Some(LaunchPaths {
        state_dir: guard.state_dir.clone(),
        data_dir: guard.data_dir.clone(),
        device_id: guard.device_id.clone(),
    })
}

fn publish(state: &DaemonState, fleet: FleetEnrollment, uplink: UplinkState) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.fleet = fleet;
        guard.uplink = uplink;
    }
}

fn publish_degraded(state: &DaemonState, reason: String) {
    tracing::warn!(%reason, "uplink not running");
    publish(
        state,
        FleetEnrollment::Enrolled,
        UplinkState::Degraded { reason },
    );
}

fn retire_uplink(state: &DaemonState) {
    if let Ok(mut slot) = state.uplink_child.lock() {
        if let Some(mut child) = slot.child.take() {
            child.kill_and_wait();
        }
        *slot = crate::types::ChildSlot::empty();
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
        .trusted_keys
        .iter()
        .map(|key| format!("{}={}", key.key_id, key.public_key_b64))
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
    use grdr_model::TrustedKeyInfo;
    use grdr_model::enrolment::FleetTrust;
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
            let state = DaemonState::initialize(
                root.join("data"),
                root.join("data").join("state"),
                InstallProfile::Protected,
            )
            .expect("init DaemonState");
            Self { root, state }
        }

        fn write_record(&self, json: &str) {
            let path = self
                .root
                .join("data")
                .join("state")
                .join(ENROLMENT_RECORD_FILE);
            atomic_write_private_in_verified_dir(&path, json.as_bytes()).expect("write record");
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
            pinned_keys: vec![TrustedKeyInfo {
                key_id: "fleet-k1".to_owned(),
                public_key_b64: KEY_B64.to_owned(),
            }],
        }
    }

    #[test]
    fn without_a_record_the_device_stays_local_and_starts_no_uplink() {
        let daemon = TestDaemon::new();
        let mut uplink = launcher(Some("grdr-uplink"));
        uplink.start(&daemon.state).expect("start");
        assert_eq!(
            daemon.fleet(),
            (FleetEnrollment::Unenrolled, UplinkState::LocalOnly)
        );
        assert!(daemon.uplink_spec().is_none());
    }

    #[test]
    fn a_tampered_record_starts_no_uplink_and_reports_why() {
        let daemon = TestDaemon::new();
        daemon.write_record(
            &record_json(&enrolled(SERVER, FleetTrust::default())).replace("https://", "http://"),
        );
        let mut uplink = launcher(Some("grdr-uplink"));
        uplink.start(&daemon.state).expect("start");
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
        daemon.write_record(&record_json(&enrolled(SERVER, FleetTrust::default())));
        let mut uplink = launcher(None);
        uplink.start(&daemon.state).expect("start");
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
        daemon.write_record(&record_json(&enrolled(SERVER, trusted())));
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state).expect("start");
        let spec = daemon.uplink_spec().expect("uplink spec recorded");
        assert!(spec.protected_profile);
        let args = &spec.extra_args;
        let pair = |flag: &str, value: &str| args.windows(2).any(|w| w == [flag, value]);
        assert!(pair("--server", SERVER), "{args:?}");
        assert!(pair("--deployment-id", "dep-prod-1"), "{args:?}");
        assert!(pair("--spki-pin", PIN), "{args:?}");
        assert!(
            pair("--pinned-key", &format!("fleet-k1={KEY_B64}")),
            "{args:?}"
        );
        assert_eq!(daemon.fleet().0, FleetEnrollment::Enrolled);
    }

    #[test]
    fn a_changed_record_is_followed_without_restarting_the_daemon() {
        let daemon = TestDaemon::new();
        let mut uplink = launcher(Some("grdr-uplink-missing"));
        uplink.start(&daemon.state).expect("start");
        assert_eq!(daemon.fleet().0, FleetEnrollment::Unenrolled);

        daemon.write_record(&record_json(&enrolled(SERVER, trusted())));
        uplink.follow_record(&daemon.state);
        assert_eq!(daemon.fleet().0, FleetEnrollment::Enrolled);
        assert!(daemon.uplink_spec().is_some());

        daemon.write_record(&record_json(&standalone()));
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
}
