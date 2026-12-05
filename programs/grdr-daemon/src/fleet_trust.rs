// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! A snapshot can contain learned keys. The marker binds them to the fleet that supplied them.

use std::path::Path;

use grdr_model::{KeyPurpose, TrustedKeyInfo};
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
}

impl AppliedFleet {
    fn of(link: &EnrolledLink) -> Self {
        Self {
            server_url: link.server_url.clone(),
            deployment_id: link.trust.deployment_id.clone(),
        }
    }
}

pub(crate) fn reconcile_trusted_keys(
    state: &DaemonState,
    next: Option<&EnrolledLink>,
    cli_pins: &[TrustedKeyInfo],
) -> Result<(), String> {
    let data_dir = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())?
        .data_dir
        .clone();
    let previous = load_applied(&data_dir)?;
    let marker_path = data_dir.join(APPLIED_FLEET_FILE);
    let applied = next.map(AppliedFleet::of);
    {
        let mut guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        if let Some(reason) = guard.lifecycle.recovery_reason_string() {
            guard.trusted_keys.clear();
            guard.operator_pinned_keys.clear();
            guard.fleet_pinned_keys.clear();
            return Err(reason);
        }
        let before = guard.trusted_keys.clone();
        let previous_operator = guard.operator_pinned_keys.clone();
        let previous_fleet = guard.fleet_pinned_keys.clone();
        if previous != applied {
            guard
                .operator_pinned_keys
                .retain(|key| !key.allows(KeyPurpose::CheckinReply) || cli_pins.contains(key));
            guard.trusted_keys = guard.operator_pinned_keys.clone();
        } else {
            guard
                .trusted_keys
                .retain(|key| !previous_fleet.contains(key));
        }
        guard.fleet_pinned_keys = next
            .into_iter()
            .flat_map(|link| &link.trust.pinned_keys)
            .filter(|key| {
                !guard
                    .operator_pinned_keys
                    .iter()
                    .any(|pin| pin.key_id == key.key_id)
            })
            .cloned()
            .collect();
        for key in guard.fleet_pinned_keys.clone() {
            guard
                .trusted_keys
                .retain(|known| known.key_id != key.key_id);
            guard.trusted_keys.push(key);
        }
        if (guard.trusted_keys != before || guard.operator_pinned_keys != previous_operator)
            && let Err(err) = crate::receipt_audit::persist_snapshot(&mut guard)
        {
            guard.trusted_keys = before;
            guard.operator_pinned_keys = previous_operator;
            guard.fleet_pinned_keys = previous_fleet;
            return Err(err);
        }
    }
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
    crate::engine_snapshot::sync_engine_trust_keys(state)
}

fn load_applied(data_dir: &Path) -> Result<Option<AppliedFleet>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let Some(raw) = read_trusted_file(&data_dir.join(APPLIED_FLEET_FILE), max_bytes)? else {
        return Ok(None);
    };
    serde_json::from_str(&raw).map(Some).map_err(|e| {
        format!(
            "fleet marker is not valid at line {}, column {}",
            e.line(),
            e.column()
        )
    })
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
            let state = DaemonState::initialize_unprivileged_for_test(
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
        TrustedKeyInfo::new(key_id, KEY_B64, &[KeyPurpose::CheckinReply])
    }

    fn link(server: &str, deployment: &str, key_ids: &[&str]) -> EnrolledLink {
        EnrolledLink {
            server_url: server.to_owned(),
            trust: FleetTrust {
                deployment_id: Some(deployment.to_owned()),
                pinned_keys: key_ids.iter().map(|id| key(id)).collect(),
                ..FleetTrust::default()
            },
        }
    }

    #[test]
    fn a_new_deployment_drops_the_old_fleets_keys_and_pins_only_its_own() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])), &[])
            .expect("first fleet");
        daemon.learn_from_check_in("a-learned");
        assert_eq!(daemon.key_ids(), ["a-1", "a-learned"]);

        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-b", &["b-1"])), &[])
            .expect("second fleet");
        assert_eq!(daemon.key_ids(), ["b-1"]);
        assert!(daemon.persisted_key_ids().is_empty());

        reconcile_trusted_keys(
            &daemon.state,
            Some(&link("https://other.guardrails.test", "dep-b", &["b-1"])),
            &[],
        )
        .expect("moved server");
        assert_eq!(daemon.key_ids(), ["b-1"]);
    }

    #[test]
    fn leaving_the_fleet_drops_fleet_keys_and_keeps_local_pins() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])), &[])
            .expect("join");
        daemon.learn_from_check_in("a-learned");

        reconcile_trusted_keys(&daemon.state, None, &[]).expect("leave");
        assert!(daemon.key_ids().is_empty());
        assert!(daemon.persisted_key_ids().is_empty());
        assert!(!daemon.root.join("data").join(APPLIED_FLEET_FILE).exists());
    }

    #[test]
    fn the_same_deployment_keeps_learned_keys_but_loses_unlisted_pins() {
        let daemon = TestDaemon::new();
        reconcile_trusted_keys(
            &daemon.state,
            Some(&link(SERVER, "dep-a", &["a-1", "a-2"])),
            &[],
        )
        .expect("join");
        daemon.learn_from_check_in("rotated-by-server");

        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-2"])), &[])
            .expect("rejoin");
        assert_eq!(daemon.key_ids(), ["rotated-by-server", "a-2"]);
    }

    #[test]
    fn keys_of_unknown_origin_are_dropped_on_the_first_enrolment() {
        let daemon = TestDaemon::new();
        daemon.learn_from_check_in("stale");
        reconcile_trusted_keys(&daemon.state, Some(&link(SERVER, "dep-a", &["a-1"])), &[])
            .expect("join");
        assert_eq!(daemon.key_ids(), ["a-1"]);
    }
}
