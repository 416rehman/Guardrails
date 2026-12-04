// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! The keys an operator pins with `--pinned-key <purpose>[,<purpose>]:<key_id>=<base64>`. Every
//! key names what it may verify, so a key pinned for one purpose is trusted for no other. When
//! `--pinned-key` is given it is the complete set of operator pins: a key pinned at an earlier
//! start and not pinned now is removed, whatever it was trusted for, and so is every persisted key
//! trusted for check-in replies or the kernel object. Keys a fleet reply delivered are left alone.
//! The removal is written to the snapshot before the daemon serves anything.

use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_store_local::OperatorPin;

use crate::receipt_audit::persist_snapshot;
use crate::state::DaemonState;
use crate::types::DaemonData;

const CODE_DAEMON_PINNED_KEY: &str = "GRDR-DAEM-0008";
const CODE_DAEMON_PIN_ANCHOR: &str = "GRDR-DAEM-0010";
const CODE_DAEMON_PIN_PERSIST: &str = "GRDR-DAEM-0011";

pub(crate) fn parse_cli_pinned_keys(raw_args: &[String]) -> Result<Vec<TrustedKeyInfo>, String> {
    raw_args
        .iter()
        .map(|entry| {
            TrustedKeyInfo::parse_pinned(entry).map_err(|err| {
                format!(
                    "{CODE_DAEMON_PINNED_KEY}: invalid --pinned-key ({err}); expected <purpose>[,<purpose>]:<key_id>=<base64_ed25519>"
                )
            })
        })
        .collect()
}

fn is_pinned_purpose(key: &TrustedKeyInfo) -> bool {
    key.allows(KeyPurpose::CheckinReply) || key.allows(KeyPurpose::KernelObject)
}

fn pin_ids(pins: &[TrustedKeyInfo]) -> Vec<&str> {
    pins.iter().map(|key| key.key_id.as_str()).collect()
}

/// The keys of `pool` that count as the operator's pins before any `--pinned-key` is read: those
/// recorded as pinned, and those trusted for check-in replies or the kernel object.
pub(crate) fn restored_pins(
    pool: &[TrustedKeyInfo],
    persisted: &[OperatorPin],
) -> Vec<TrustedKeyInfo> {
    pool.iter()
        .filter(|key| {
            is_pinned_purpose(key) || persisted.iter().any(|pin| pin.key_id == key.key_id)
        })
        .cloned()
        .collect()
}

/// Makes `pinned` the keys the operator pins and says whether the pool or the pins changed. Given
/// any, they replace the earlier pins and every key trusted for check-in replies or the kernel
/// object. Given none, the earlier pins stay.
pub(crate) fn apply_pins(data: &mut DaemonData, pinned: Vec<TrustedKeyInfo>) -> bool {
    let before = (data.trusted_keys.clone(), data.operator_pinned_keys.clone());
    if pinned.is_empty() {
        data.operator_pinned_keys = restored_pins(
            &data.trusted_keys,
            &data
                .operator_pinned_keys
                .iter()
                .map(|key| OperatorPin {
                    key_id: key.key_id.clone(),
                })
                .collect::<Vec<_>>(),
        );
    } else {
        let earlier: Vec<String> = pin_ids(&data.operator_pinned_keys)
            .into_iter()
            .map(str::to_owned)
            .collect();
        data.trusted_keys
            .retain(|key| !is_pinned_purpose(key) && !earlier.contains(&key.key_id));
        for key in &pinned {
            data.trusted_keys.retain(|held| held.key_id != key.key_id);
        }
        data.trusted_keys.extend(pinned.iter().cloned());
        data.operator_pinned_keys = pinned;
    }
    before != (data.trusted_keys.clone(), data.operator_pinned_keys.clone())
}

/// Applies the pins of this start. On an enrolled device a set of pins with no check-in key is
/// refused, because it would drop the fleet anchor. A change is written to the snapshot at once,
/// and a start that cannot write it is refused.
pub(crate) fn pin_at_start(
    state: &DaemonState,
    pins: &[TrustedKeyInfo],
    enrolled: bool,
) -> Result<(), String> {
    if enrolled && !pins.is_empty() && !pins.iter().any(|key| key.allows(KeyPurpose::CheckinReply))
    {
        return Err(format!(
            "{CODE_DAEMON_PIN_ANCHOR}: this device is enrolled and none of the --pinned-key values is trusted for checkin-reply, which would drop the fleet key; add the fleet key as --pinned-key <purposes>,checkin-reply:<key_id>=<key>"
        ));
    }
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| format!("{CODE_DAEMON_PIN_PERSIST}: daemon state lock poisoned"))?;
    if guard.lifecycle.is_recovery() {
        if pins.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "{CODE_DAEMON_PIN_PERSIST}: cannot apply --pinned-key while daemon is in safe recovery mode"
        ));
    }
    if apply_pins(&mut guard, pins.to_vec()) {
        persist_snapshot(&mut guard).map_err(|err| {
            format!(
                "{CODE_DAEMON_PIN_PERSIST}: could not write the pinned keys to the snapshot: {err}"
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use grdr_model::InstallProfile;

    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn state_in(base: &std::path::Path) -> DaemonState {
        DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
            .expect("daemon state")
    }

    fn base(label: &str) -> std::path::PathBuf {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-pins-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        base
    }

    fn pin(spec: &str) -> TrustedKeyInfo {
        TrustedKeyInfo::parse_pinned(spec).expect("a pin")
    }

    fn pool_ids(state: &DaemonState) -> Vec<String> {
        let guard = state.inner.lock().expect("lock");
        guard
            .trusted_keys
            .iter()
            .map(|key| key.key_id.clone())
            .collect()
    }

    #[test]
    fn a_refused_key_carries_its_code_and_says_what_to_write_instead() {
        for entry in ["bad_format".to_owned(), format!("fleet-1={KEY}")] {
            let err = parse_cli_pinned_keys(&[entry]).expect_err("refused");
            assert!(
                err.starts_with("GRDR-DAEM-0008: invalid --pinned-key"),
                "{err}"
            );
            assert!(err.contains("<purpose>"), "{err}");
        }
        let keys = parse_cli_pinned_keys(&[format!("grant:fleet-1={KEY}")]).expect("parses");
        assert_eq!(keys[0].purposes, [KeyPurpose::Grant]);
    }

    #[test]
    fn a_key_pinned_over_another_replaces_it_on_disk_and_after_a_restart_without_pins() {
        let base = base("restart");
        let state = state_in(&base);
        pin_at_start(&state, &[pin(&format!("checkin-reply:k-old={KEY}"))], false).expect("pin");
        drop(state);

        let state = state_in(&base);
        assert_eq!(pool_ids(&state), ["k-old"], "the pin survives a restart");
        pin_at_start(&state, &[pin(&format!("checkin-reply:k-new={KEY}"))], false).expect("repin");
        drop(state);

        let reloaded = state_in(&base);
        assert_eq!(
            pool_ids(&reloaded),
            ["k-new"],
            "the revoked key does not come back"
        );
        pin_at_start(&reloaded, &[], false).expect("a start without pins");
        let guard = reloaded.inner.lock().expect("lock");
        assert_eq!(pin_ids(&guard.operator_pinned_keys), ["k-new"]);
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_key_the_operator_stops_pinning_goes_whatever_it_was_trusted_for() {
        let base = base("authority");
        let state = state_in(&base);
        {
            let mut guard = state.inner.lock().expect("lock");
            guard.trusted_keys.push(TrustedKeyInfo::new(
                "from-reply",
                "REPLY",
                &[KeyPurpose::Grant],
            ));
        }
        let both = [
            pin(&format!("checkin-reply:fleet={KEY}")),
            pin(&format!("org-intel:intel={KEY}")),
        ];
        pin_at_start(&state, &both, false).expect("pin both");
        drop(state);

        let state = state_in(&base);
        assert_eq!(pool_ids(&state), ["from-reply", "fleet", "intel"]);
        pin_at_start(&state, &[], false).expect("a start without pins");
        assert_eq!(pool_ids(&state), ["from-reply", "fleet", "intel"]);

        pin_at_start(&state, &both[..1], false).expect("pin the fleet key alone");
        drop(state);
        let state = state_in(&base);
        assert_eq!(
            pool_ids(&state),
            ["from-reply", "fleet"],
            "the org-intel pin is gone and the key a reply delivered stays"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_enrolled_device_refuses_pins_with_no_check_in_key() {
        let base = base("anchor");
        let state = state_in(&base);
        pin_at_start(&state, &[pin(&format!("checkin-reply:fleet={KEY}"))], true).expect("pin");
        let only_intel = [pin(&format!("org-intel:intel={KEY}"))];
        let err = pin_at_start(&state, &only_intel, true).expect_err("no anchor");
        assert!(err.starts_with("GRDR-DAEM-0010:"), "{err}");
        assert!(err.contains("checkin-reply"), "{err}");
        assert_eq!(pool_ids(&state), ["fleet"], "nothing was applied");
        pin_at_start(&state, &only_intel, false).expect("an unenrolled device may");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_start_that_cannot_write_the_pins_is_refused() {
        let base = base("persist");
        let state = state_in(&base);
        let snapshot = base.join("data").join("snapshot-store").join("state.json");
        let _ = std::fs::remove_file(&snapshot);
        std::fs::create_dir_all(&snapshot).expect("a directory where the snapshot file goes");
        let err = pin_at_start(&state, &[pin(&format!("checkin-reply:fleet={KEY}"))], false)
            .expect_err("the write fails");
        assert!(err.starts_with("GRDR-DAEM-0011:"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }
}
