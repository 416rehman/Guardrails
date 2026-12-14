// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which trusted version counters a root rotation drops (TUF 5.3.11 fast-forward recovery).

use std::collections::{BTreeMap, BTreeSet};

use crate::tuf::UpdateTrust;
use crate::tuf_types::{RootKeyRole, RootMetadata, TufRole, TufRootKind};

fn merge_watermarks<K: Ord + Copy>(dst: &mut BTreeMap<K, u64>, src: &BTreeMap<K, u64>) {
    for (&key, &ver) in src {
        if ver > 0 {
            dst.entry(key)
                .and_modify(|cur| *cur = (*cur).max(ver))
                .or_insert(ver);
        }
    }
}

impl UpdateTrust {
    /// Restores persisted monotonic version watermarks without ever lowering in-memory counters.
    pub fn restore_watermarks(
        &mut self,
        timestamps: &BTreeMap<TufRootKind, u64>,
        snapshots: &BTreeMap<TufRootKind, u64>,
        targets: &BTreeMap<(TufRootKind, TufRole), u64>,
    ) {
        merge_watermarks(&mut self.trusted_timestamps, timestamps);
        merge_watermarks(&mut self.trusted_snapshots, snapshots);
        merge_watermarks(&mut self.trusted_targets, targets);
    }

    /// TUF 5.3.11: when the keys of the timestamp, snapshot or targets role change, the trusted
    /// version counters of the roles they sign are dropped so a recovered signer can publish
    /// lower version numbers than the compromised key did.
    pub(crate) fn recover_from_rotated_keys(
        &mut self,
        kind: TufRootKind,
        previous: &RootMetadata,
        next: &RootMetadata,
    ) {
        let reset = roles_to_reset(&previous.roles, &next.roles);
        if reset.contains(&TufRole::Timestamp) {
            self.trusted_timestamps.remove(&kind);
        }
        if reset.contains(&TufRole::Snapshot) {
            self.trusted_snapshots.remove(&kind);
        }
        self.trusted_targets
            .retain(|(root_kind, role), _| *root_kind != kind || !reset.contains(role));
    }
}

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

    #[test]
    fn restore_watermarks_is_monotonic_and_blocks_rollback() {
        use crate::tuf_types::{
            PackKind, RootMetadata, SignedMetadata, SignerClass, SnapshotMetadata,
            SnapshotTargetRef, TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRootKind,
            canonical_json, canonical_sha256, sign_metadata,
        };
        use grdr_crypto::SigningKeypair;
        use grdr_model::TrustedKeyInfo;
        use jiff::Timestamp;

        let kp = SigningKeypair::generate().expect("kp");
        let now = Timestamp::from_second(1_760_000_000).expect("now");
        let exp = Timestamp::from_second(now.as_second().saturating_add(86_400)).expect("exp");
        let role = RootKeyRole {
            key_ids: vec![kp.key_id().to_owned()],
            threshold: 1,
        };
        let root = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Project,
                version: 1,
                expires: exp,
                keys: BTreeMap::from([(
                    kp.key_id().to_owned(),
                    TrustedKeyInfo {
                        key_id: kp.key_id().to_owned(),
                        public_key_b64: kp.public_key_b64(),
                        purposes: Vec::new(),
                    },
                )]),
                roles: BTreeMap::from([
                    (TufRole::Root, role.clone()),
                    (TufRole::Timestamp, role.clone()),
                    (TufRole::Snapshot, role.clone()),
                    (TufRole::Targets, role.clone()),
                    (TufRole::Binaries, role),
                ]),
                consistent_snapshot: None,
            },
            &[&kp],
        )
        .expect("sign root");

        let mut trust = UpdateTrust::new(root, now).expect("trust");
        trust.restore_watermarks(
            &BTreeMap::from([(TufRootKind::Project, 9)]),
            &BTreeMap::from([(TufRootKind::Project, 4)]),
            &BTreeMap::from([
                ((TufRootKind::Project, TufRole::Targets), 3),
                ((TufRootKind::Project, TufRole::Binaries), 7),
            ]),
        );
        // Smaller values must never decrease restored watermarks.
        trust.restore_watermarks(
            &BTreeMap::from([(TufRootKind::Project, 2)]),
            &BTreeMap::from([(TufRootKind::Project, 1)]),
            &BTreeMap::from([
                ((TufRootKind::Project, TufRole::Targets), 1),
                ((TufRootKind::Project, TufRole::Binaries), 2),
            ]),
        );
        assert_eq!(
            trust.trusted_timestamps.get(&TufRootKind::Project),
            Some(&9)
        );
        assert_eq!(trust.trusted_snapshots.get(&TufRootKind::Project), Some(&4));
        assert_eq!(
            trust
                .trusted_targets
                .get(&(TufRootKind::Project, TufRole::Targets)),
            Some(&3)
        );
        assert_eq!(
            trust
                .trusted_targets
                .get(&(TufRootKind::Project, TufRole::Binaries)),
            Some(&7)
        );

        let build_chain = |ts_v: u64,
                           snap_v: u64,
                           tgt_v: u64,
                           bin_v: u64|
         -> (
            SignedMetadata<TimestampMetadata>,
            SignedMetadata<SnapshotMetadata>,
            SignedMetadata<TargetsMetadata>,
            SignedMetadata<TargetsMetadata>,
        ) {
            let targets = sign_metadata(
                TargetsMetadata {
                    role: TufRole::Targets,
                    version: tgt_v,
                    expires: exp,
                    targets: BTreeMap::new(),
                },
                &[&kp],
            )
            .expect("targets");
            let desc = TargetDescriptor {
                role: TufRole::Binaries,
                pack_kind: PackKind::Binary,
                signer_class: SignerClass::ProjectBinaries,
                version: "1.0.0".into(),
                generation: 1,
                sha256: canonical_sha256(b"bin"),
                length: 3,
            };
            let binaries = sign_metadata(
                TargetsMetadata {
                    role: TufRole::Binaries,
                    version: bin_v,
                    expires: exp,
                    targets: BTreeMap::from([("bin/grdrd".into(), desc)]),
                },
                &[&kp],
            )
            .expect("binaries");
            let t_raw = canonical_json(&targets.signed).expect("t canon");
            let b_raw = canonical_json(&binaries.signed).expect("b canon");
            let snapshot = sign_metadata(
                SnapshotMetadata {
                    version: snap_v,
                    expires: exp,
                    meta: BTreeMap::from([
                        (
                            TufRole::Targets,
                            SnapshotTargetRef {
                                version: tgt_v,
                                sha256: canonical_sha256(&t_raw),
                                length: u64::try_from(t_raw.len()).unwrap_or(0),
                            },
                        ),
                        (
                            TufRole::Binaries,
                            SnapshotTargetRef {
                                version: bin_v,
                                sha256: canonical_sha256(&b_raw),
                                length: u64::try_from(b_raw.len()).unwrap_or(0),
                            },
                        ),
                    ]),
                    published_unix_s: Some(now.as_second()),
                },
                &[&kp],
            )
            .expect("snap");
            let s_raw = canonical_json(&snapshot.signed).expect("s canon");
            let timestamp = sign_metadata(
                TimestampMetadata {
                    version: ts_v,
                    expires: exp,
                    snapshot: SnapshotTargetRef {
                        version: snap_v,
                        sha256: canonical_sha256(&s_raw),
                        length: u64::try_from(s_raw.len()).unwrap_or(0),
                    },
                },
                &[&kp],
            )
            .expect("ts");
            (timestamp, snapshot, targets, binaries)
        };

        let (rb_ts, rb_snap, rb_tgt, rb_bin) = build_chain(8, 3, 2, 6);
        assert!(matches!(
            trust.verify_project_chain(&rb_ts, &rb_snap, &rb_tgt, Some(&rb_bin), None, now),
            Err(crate::UpdateError::RollbackDetected { .. })
        ));

        let (ok_ts, ok_snap, ok_tgt, ok_bin) = build_chain(9, 4, 3, 7);
        let res = trust
            .verify_project_chain(&ok_ts, &ok_snap, &ok_tgt, Some(&ok_bin), None, now)
            .expect("matching watermarks pass and surface role versions");
        assert_eq!(res.timestamp_version, 9);
        assert_eq!(res.snapshot_version, 4);
        assert_eq!(res.targets_version, 3);
        assert_eq!(res.binaries_version, Some(7));
    }
}
