// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use crate::win_etw_lineage::LineageMember;
use crate::win_etw_state::MemberMap;
use crate::win_process::WindowsProcessKey;

/// One live process of an OS process snapshot, as the lineage is rebuilt from it.
#[derive(Debug, Clone)]
pub struct SnapshotProcess {
    pub key: WindowsProcessKey,
    pub parent_pid: u32,
    pub image: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageRebuild {
    NotNeeded,
    Rebuilt,
    StillUnaccounted,
}

/// A process whose children the rebuild may adopt: alive, or exited at `exited_at_100ns`.
pub(crate) struct Ancestor {
    pub(crate) pid: u32,
    pub(crate) created_100ns: u64,
    pub(crate) exited_at_100ns: Option<u64>,
}

/// The processes of `snapshot` that belong to the lineage again:
/// - every known live member the snapshot still shows (`known_live`);
/// - every process reachable from `ancestors` by parent pid and a creation time inside the
///   ancestor's lifetime;
/// - when descendants were lost (`lost_since`), every process created at or after the first
///   one lost, since its parent may be an exited process that was never recorded, or a parent
///   the creator named falsely. A creation time of 0 is unreadable and counts as new.
pub(crate) fn closure_in_snapshot(
    snapshot: &[SnapshotProcess],
    known_live: impl Fn(&WindowsProcessKey) -> Option<LineageMember>,
    mut ancestors: Vec<Ancestor>,
    lost_since: Option<u64>,
) -> MemberMap {
    let mut by_parent: BTreeMap<u32, Vec<&SnapshotProcess>> = BTreeMap::new();
    for process in snapshot.iter().filter(|p| p.key.pid != 0) {
        by_parent
            .entry(process.parent_pid)
            .or_default()
            .push(process);
    }
    let mut found = MemberMap::new();
    for process in snapshot {
        if let Some(member) = known_live(&process.key) {
            found.insert(process.key, member);
        }
    }
    while let Some(ancestor) = ancestors.pop() {
        for child in by_parent.get(&ancestor.pid).into_iter().flatten() {
            let created = child.key.creation_time_100ns;
            let inside_lifetime = created >= ancestor.created_100ns
                && ancestor.exited_at_100ns.is_none_or(|exit| created <= exit);
            if inside_lifetime && !found.contains_key(&child.key) {
                found.insert(child.key, member_of(child));
                ancestors.push(Ancestor {
                    pid: child.key.pid,
                    created_100ns: created,
                    exited_at_100ns: None,
                });
            }
        }
    }
    if let Some(since) = lost_since {
        for process in snapshot {
            let created = process.key.creation_time_100ns;
            if process.key.pid != 0 && (created == 0 || created >= since) {
                found
                    .entry(process.key)
                    .or_insert_with(|| member_of(process));
            }
        }
    }
    found
}

fn member_of(process: &SnapshotProcess) -> LineageMember {
    LineageMember {
        parent_pid: process.parent_pid,
        image: process.image.clone(),
    }
}
