// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keeps the daemon's trusted keys tied to the fleet the enrolment record names. Keys the record
//! pinned, and keys learned from check-ins, belong to one deployment: a different deployment, a
//! different server or leaving the fleet drops them all before the new record's keys are pinned.

use std::path::Path;

use grdr_model::TrustedKeyInfo;
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
use grdr_wire::limits::embedded_limits;
use serde::{Deserialize, Serialize};

use crate::enrolment_record::{EnrolledLink, read_trusted_file};
use crate::state::DaemonState;

const APPLIED_FLEET_FILE: &str = "applied-fleet.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AppliedFleet {
    server_url: String,
    deployment_id: Option<String>,
    pinned_key_ids: Vec<String>,
}

impl AppliedFleet {
    fn of(link: &EnrolledLink) -> Self {
        Self {
            server_url: link.server_url.clone(),
            deployment_id: link.trust.deployment_id.clone(),
            pinned_key_ids: link
                .trust
                .pinned_keys
                .iter()
                .map(|key| key.key_id.clone())
                .collect(),
        }
    }

    fn same_fleet(&self, other: &Self) -> bool {
        self.server_url == other.server_url && self.deployment_id == other.deployment_id
    }
}

/// Makes the trusted keys match `next` (`None` when the device is not enrolled), persists the
/// daemon snapshot and resyncs the engine when they changed.
pub(crate) fn reconcile_trusted_keys(
    state: &DaemonState,
    next: Option<&EnrolledLink>,
) -> Result<(), String> {
    let (data_dir, previous) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        (guard.data_dir.clone(), load_applied(&guard.data_dir)?)
    };
    let marker_path = data_dir.join(APPLIED_FLEET_FILE);
    let applied = next.map(AppliedFleet::of);
    let changed = {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        let before = guard.trusted_keys.clone();
        match (&previous, &applied) {
            (Some(old), Some(new)) if old.same_fleet(new) => guard
                .trusted_keys
                .retain(|key| !old.pinned_key_ids.contains(&key.key_id)),
            _ => guard.trusted_keys.clear(),
        }
        if let Some(link) = next {
            add_keys(&mut guard.trusted_keys, &link.trust.pinned_keys);
        }
        let changed = guard.trusted_keys != before;
        if changed {
            crate::receipt_audit::persist_snapshot(&mut guard)?;
        }
        changed
    };
    match &applied {
        Some(marker) if previous.as_ref() != Some(marker) => {
            let json =
                serde_json::to_vec(marker).map_err(|e| format!("encode fleet marker: {e}"))?;
            atomic_write_private_in_verified_dir(&marker_path, &json)?;
        }
        None if previous.is_some() => {
            std::fs::remove_file(&marker_path).map_err(|e| format!("remove fleet marker: {e}"))?;
        }
        _ => {}
    }
    if changed {
        crate::engine_snapshot::sync_engine_trust_keys(state)?;
    }
    Ok(())
}

fn load_applied(data_dir: &Path) -> Result<Option<AppliedFleet>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let Some(raw) = read_trusted_file(&data_dir.join(APPLIED_FLEET_FILE), max_bytes)? else {
        return Ok(None);
    };
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| format!("fleet marker is not valid: {e}"))
}

fn add_keys(trusted: &mut Vec<TrustedKeyInfo>, keys: &[TrustedKeyInfo]) {
    for key in keys {
        if !trusted.iter().any(|known| known.key_id == key.key_id) {
            trusted.push(key.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::private_ephemeral_base_dir;
    use crate::enrolment_record::fixtures::{KEY_B64, SERVER};
    use grdr_model::InstallProfile;
    use grdr_model::enrolment::FleetTrust;
    use std::path::PathBuf;

    struct TestDaemon {
        root: PathBuf,
        state: DaemonState,
    }

    impl TestDaemon {
        fn new() -> Self {
            let root = private_ephemeral_base_dir().join(format!(
                "grdr-fleet-trust-{}",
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

        fn key_ids(&self) -> Vec<String> {
            let guard = self.state.inner.lock().expect("state lock");
            guard
                .trusted_keys
                .iter()
                .map(|k| k.key_id.clone())
                .collect()
        }

        fn persisted_key_ids(&self) -> Vec<String> {
            let guard = self.state.inner.lock().expect("state lock");
            guard
                .local_store
                .load_snapshot()
                .expect("load snapshot")
                .map(|snap| snap.trusted_keys.into_iter().map(|k| k.key_id).collect())
                .unwrap_or_default()
        }

        fn learn_from_check_in(&self, key_id: &str) {
            let mut guard = self.state.inner.lock().expect("state lock");
            guard.trusted_keys.push(key(key_id));
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn key(key_id: &str) -> TrustedKeyInfo {
        TrustedKeyInfo {
            key_id: key_id.to_owned(),
            public_key_b64: KEY_B64.to_owned(),
        }
    }

    fn link(server: &str, deployment: &str, key_ids: &[&str]) -> EnrolledLink {
        EnrolledLink {
            server_url: server.to_owned(),
            trust: FleetTrust {
                deployment_id: Some(deployment.to_owned()),
                spki_pins: Vec::new(),
                pinned_keys: key_ids.iter().map(|id| key(id)).collect(),
            },
        }
    }

    #[test]
    fn a_new_deployment_drops_the_old_fleets_keys_and_pins_only_its_own() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])))
            .expect("first fleet");
        daemon.learn_from_check_in("a-learned");
        assert_eq!(daemon.key_ids(), ["a-1", "a-learned"]);

        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-b", &["b-1"])))
            .expect("second fleet");
        assert_eq!(daemon.key_ids(), ["b-1"]);
        assert_eq!(daemon.persisted_key_ids(), ["b-1"]);

        reconcile_trusted_keys(
            &daemon.state,
            Some(&link("https://other.guardrails.test", "dep-b", &["b-1"])),
        )
        .expect("moved server");
        assert_eq!(daemon.key_ids(), ["b-1"]);
    }

    #[test]
    fn leaving_the_fleet_drops_every_fleet_key() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])))
            .expect("join");
        daemon.learn_from_check_in("a-learned");

        reconcile_trusted_keys(&daemon.state, None).expect("leave");
        assert!(daemon.key_ids().is_empty());
        assert!(daemon.persisted_key_ids().is_empty());
        assert!(!daemon.root.join("data").join(APPLIED_FLEET_FILE).exists());
    }

    #[test]
    fn the_same_deployment_keeps_learned_keys_but_loses_unlisted_pins() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1", "a-2"])))
            .expect("join");
        daemon.learn_from_check_in("rotated-by-server");

        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-2"])))
            .expect("rejoin");
        assert_eq!(daemon.key_ids(), ["rotated-by-server", "a-2"]);
    }

    #[test]
    fn keys_of_unknown_origin_are_dropped_on_the_first_enrolment() {
        let daemon = TestDaemon::new();
        daemon.learn_from_check_in("stale");
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])))
            .expect("join");
        assert_eq!(daemon.key_ids(), ["a-1"]);
    }
}
