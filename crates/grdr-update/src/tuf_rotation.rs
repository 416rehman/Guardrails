// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which trusted version counters a root rotation drops (TUF 5.3.11 fast-forward recovery).

use std::collections::{BTreeMap, BTreeSet};

use crate::tuf_types::{RootKeyRole, TufRole};

/// Roles whose key ids or threshold differ between two roots, so the version numbers a client
/// remembered for them were signed by keys that no longer count. A change to the timestamp or
/// snapshot role resets both, as the specification requires. Roles whose keys did not change keep
/// their counters, so a rollback signed by a surviving key is still refused.
#[must_use]
pub fn roles_to_reset(
    previous: &BTreeMap<TufRole, RootKeyRole>,
    next: &BTreeMap<TufRole, RootKeyRole>,
) -> BTreeSet<TufRole> {
    let mut reset: BTreeSet<TufRole> = previous
        .keys()
        .chain(next.keys())
        .copied()
        .filter(|role| previous.get(role) != next.get(role))
        .collect();
    if reset.contains(&TufRole::Timestamp) || reset.contains(&TufRole::Snapshot) {
        reset.insert(TufRole::Timestamp);
        reset.insert(TufRole::Snapshot);
    }
    reset
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(ids: &[&str]) -> RootKeyRole {
        RootKeyRole {
            key_ids: ids.iter().map(|s| (*s).to_owned()).collect(),
            threshold: 1,
        }
    }

    #[test]
    fn only_changed_roles_reset_and_timestamp_snapshot_move_together() {
        let previous = BTreeMap::from([
            (TufRole::Timestamp, role(&["a"])),
            (TufRole::Snapshot, role(&["a"])),
            (TufRole::Targets, role(&["b"])),
        ]);
        let mut next = previous.clone();
        assert!(roles_to_reset(&previous, &next).is_empty());
        next.insert(TufRole::Targets, role(&["c"]));
        assert_eq!(
            roles_to_reset(&previous, &next),
            BTreeSet::from([TufRole::Targets])
        );
        next.insert(TufRole::Snapshot, role(&["d"]));
        assert_eq!(
            roles_to_reset(&previous, &next),
            BTreeSet::from([TufRole::Timestamp, TufRole::Snapshot, TufRole::Targets])
        );
    }
}
