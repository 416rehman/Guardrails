// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_compat::CompatMatrix;
use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_model::api::TrustedKeyInfo;
use grdr_os_clock::ManualClock;
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    FreshnessStatement, PackKind, RootKeyRole, RootMetadata, SignedMetadata, SignerClass,
    SnapshotMetadata, SnapshotTargetRef, TargetDescriptor, TargetsMetadata, TimestampMetadata,
    TufRole, TufRootKind, canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use jiff::{Span, Timestamp};

use crate::error::UpdaterError;
use crate::fs_safe::private_test_base_dir;
use crate::journal_signer::JournalSigner;
use crate::tuf_freshness::verify_bundle_freshness_window;
use crate::tuf_journal::load_or_init_tuf_state_with_id;
use crate::verify::{DualRootVerifier, StagedUpdateBundle};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = private_test_base_dir().join(format!(
            "grdr-sync-1130-{prefix}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_staged_binary_repo(
    repo_dir: &Path,
    root: &SignedMetadata<RootMetadata>,
    kp: &SigningKeypair,
    expires: Timestamp,
    versions: (u64, u64, u64, u64),
    published_unix_s: Option<i64>,
) {
    let (ts_ver, snap_ver, tgt_ver, bin_ver) = versions;
    let _ = std::fs::remove_dir_all(repo_dir);
    std::fs::create_dir_all(repo_dir.join("bin")).expect("mkdir bin");
    let artifact = b"binary-payload";
    std::fs::write(repo_dir.join("bin/grdrd"), artifact).expect("write bin");
    let dsse_stmt = serde_json::to_vec(&serde_json::json!({
        "target_path": "bin/grdrd",
        "sha256": canonical_sha256(artifact),
        "length": artifact.len(),
        "security_floor": 1
    }))
    .expect("dsse stmt");
    let dsse_env = sign_dsse_envelope(
        "application/vnd.grdr.binary-manifest+json",
        &dsse_stmt,
        &[kp],
    )
    .expect("sign dsse");
    std::fs::write(
        repo_dir.join("bin/grdrd.dsse.json"),
        serde_json::to_vec(&dsse_env).expect("dsse json"),
    )
    .expect("write dsse");

    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: tgt_ver,
            expires,
            targets: BTreeMap::new(),
        },
        &[kp],
    )
    .expect("sign targets");
    let binaries = sign_metadata(
        TargetsMetadata {
            role: TufRole::Binaries,
            version: bin_ver,
            expires,
            targets: BTreeMap::from([(
                "bin/grdrd".to_owned(),
                TargetDescriptor {
                    role: TufRole::Binaries,
                    pack_kind: PackKind::Binary,
                    signer_class: SignerClass::ProjectBinaries,
                    version: "0.2.0".to_owned(),
                    generation: 1,
                    sha256: canonical_sha256(artifact),
                    length: u64::try_from(artifact.len()).unwrap_or(0),
                },
            )]),
        },
        &[kp],
    )
    .expect("sign binaries");
    let t_canon = canonical_json(&targets.signed).expect("targets canon");
    let b_canon = canonical_json(&binaries.signed).expect("binaries canon");
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: snap_ver,
            expires,
            meta: BTreeMap::from([
                (
                    TufRole::Targets,
                    SnapshotTargetRef {
                        version: tgt_ver,
                        sha256: canonical_sha256(&t_canon),
                        length: u64::try_from(t_canon.len()).unwrap_or(0),
                    },
                ),
                (
                    TufRole::Binaries,
                    SnapshotTargetRef {
                        version: bin_ver,
                        sha256: canonical_sha256(&b_canon),
                        length: u64::try_from(b_canon.len()).unwrap_or(0),
                    },
                ),
            ]),
            published_unix_s,
        },
        &[kp],
    )
    .expect("sign snapshot");
    let s_canon = canonical_json(&snapshot.signed).expect("snap canon");
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: ts_ver,
            expires,
            snapshot: SnapshotTargetRef {
                version: snap_ver,
                sha256: canonical_sha256(&s_canon),
                length: u64::try_from(s_canon.len()).unwrap_or(0),
            },
        },
        &[kp],
    )
    .expect("sign timestamp");

    std::fs::write(
        repo_dir.join("root.json"),
        serde_json::to_vec(root).expect("root json"),
    )
    .expect("write root");
    std::fs::write(
        repo_dir.join("targets.json"),
        serde_json::to_vec(&targets).expect("targets json"),
    )
    .expect("write targets");
    std::fs::write(
        repo_dir.join("binaries.json"),
        serde_json::to_vec(&binaries).expect("binaries json"),
    )
    .expect("write binaries");
    std::fs::write(
        repo_dir.join("snapshot.json"),
        serde_json::to_vec(&snapshot).expect("snapshot json"),
    )
    .expect("write snapshot");
    std::fs::write(
        repo_dir.join("timestamp.json"),
        serde_json::to_vec(&timestamp).expect("timestamp json"),
    )
    .expect("write timestamp");
}

#[test]
fn sync_staged_repository_persists_true_role_versions_and_survives_reopen() {
    let tmp = TempDir::new("sync_persist");
    let state_root = tmp.path().join("state");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&state_root).expect("mkdir state");

    let now = Timestamp::from_second(1_760_000_000).expect("now");
    let exp = Timestamp::from_second(now.as_second().saturating_add(86_400)).expect("exp");
    let clock = ManualClock::new(now, Duration::from_secs(10));
    let journal_signer = JournalSigner::from(SigningKeypair::generate().expect("journal signer"));
    let kp = SigningKeypair::generate().expect("tuf kp");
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

    write_staged_binary_repo(
        &repo_dir,
        &root,
        &kp,
        exp,
        (9, 4, 2, 7),
        Some(now.as_second()),
    );
    let mut verifier = DualRootVerifier::open_or_init_bound(
        &state_root,
        &journal_signer,
        Some(root.clone()),
        None,
        None,
        &clock,
    )
    .expect("open verifier");
    verifier
        .sync_staged_repository(&repo_dir, "dev-1", "bin/grdrd", None, false, now)
        .expect("initial sync succeeds");

    let persisted = load_or_init_tuf_state_with_id(&state_root, &journal_signer, None, None, None)
        .expect("reload state");
    assert_eq!(
        persisted.timestamps.get("project"),
        Some(&9),
        "persisted timestamp must reflect timestamp.signed.version, not snapshot_version"
    );
    assert_eq!(persisted.snapshots.get("project"), Some(&4));
    assert_eq!(persisted.targets.get("project::targets"), Some(&2));
    assert_eq!(
        persisted.targets.get("project::binaries"),
        Some(&7),
        "persisted project::binaries must reflect binaries.signed.version, not descriptor.generation"
    );

    drop(verifier);
    let mut reopened = DualRootVerifier::open_or_init_bound(
        &state_root,
        &journal_signer,
        Some(root.clone()),
        None,
        None,
        &clock,
    )
    .expect("reopen bound verifier");

    // Full rollback below persisted watermarks must fail after restart.
    write_staged_binary_repo(
        &repo_dir,
        &root,
        &kp,
        exp,
        (8, 3, 1, 6),
        Some(now.as_second()),
    );
    assert!(
        reopened
            .sync_staged_repository(&repo_dir, "dev-1", "bin/grdrd", None, false, now)
            .is_err(),
        "reopened verifier must reject rollback across restart"
    );

    // Partial rollback where timestamp/snapshot/targets advance (10/5/3) but binaries rolls back (6 < 7)
    // must still fail (would have passed if descriptor.generation=1 had been persisted).
    write_staged_binary_repo(
        &repo_dir,
        &root,
        &kp,
        exp,
        (10, 5, 3, 6),
        Some(now.as_second()),
    );
    assert!(
        reopened
            .sync_staged_repository(&repo_dir, "dev-1", "bin/grdrd", None, false, now)
            .is_err(),
        "reopened verifier must reject binaries version rollback 6 < 7"
    );

    // Advancing all versions succeeds and persists new watermarks.
    write_staged_binary_repo(
        &repo_dir,
        &root,
        &kp,
        exp,
        (10, 5, 3, 8),
        Some(now.as_second()),
    );
    reopened
        .sync_staged_repository(&repo_dir, "dev-1", "bin/grdrd", None, false, now)
        .expect("monotonic advance succeeds after rejected rollback");
}

#[test]
fn freshness_window_fails_closed_without_signed_timestamp_or_statement() {
    let now = Timestamp::from_second(1_760_000_000).expect("now");
    let exp = now.checked_add(Span::new().seconds(86_400)).expect("exp");
    let kp = SigningKeypair::generate().expect("kp");
    let dep_kp = SigningKeypair::generate().expect("dep kp");
    let role = |k: &SigningKeypair| RootKeyRole {
        key_ids: vec![k.key_id().to_owned()],
        threshold: 1,
    };
    let dep_root = RootMetadata {
        root_kind: TufRootKind::Deployment,
        version: 1,
        expires: exp,
        keys: BTreeMap::from([(dep_kp.key_id().to_owned(), dep_kp.public_info())]),
        roles: BTreeMap::from([
            (TufRole::Root, role(&dep_kp)),
            (TufRole::Fleet, role(&dep_kp)),
        ]),
        consistent_snapshot: None,
    };

    let payload = b"binary-bytes";
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires: exp,
            targets: BTreeMap::from([(
                "bin/grdrd".to_owned(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::Binary,
                    signer_class: SignerClass::ProjectBinaries,
                    version: "0.2.0".to_owned(),
                    generation: 1,
                    sha256: canonical_sha256(payload),
                    length: u64::try_from(payload.len()).unwrap_or(0),
                },
            )]),
        },
        &[&kp],
    )
    .expect("targets");
    let t_canon = canonical_json(&targets.signed).expect("t canon");

    let mk_snap_ts = |published_unix_s: Option<i64>| {
        let snapshot = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires: exp,
                meta: BTreeMap::from([(
                    TufRole::Targets,
                    SnapshotTargetRef {
                        version: 1,
                        sha256: canonical_sha256(&t_canon),
                        length: u64::try_from(t_canon.len()).unwrap_or(0),
                    },
                )]),
                published_unix_s,
            },
            &[&kp],
        )
        .expect("snap");
        let s_canon = canonical_json(&snapshot.signed).expect("s canon");
        let timestamp = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires: exp,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&s_canon),
                    length: u64::try_from(s_canon.len()).unwrap_or(0),
                },
            },
            &[&kp],
        )
        .expect("ts");
        (timestamp, snapshot)
    };

    let dsse = sign_dsse_envelope("application/vnd.grdr.binary-manifest+json", payload, &[&kp])
        .expect("dsse");
    let matrix = CompatMatrix::default_v1();

    // Missing published_unix_s and no FreshnessStatement -> fail closed with StaleOrRollback.
    let (ts_none, snap_none) = mk_snap_ts(None);
    let err_missing = verify_bundle_freshness_window(
        &StagedUpdateBundle {
            root_kind: TufRootKind::Project,
            pack_kind: PackKind::Binary,
            channel: "binary",
            target_path: "bin/grdrd",
            component_name: "grdr-daemon",
            artifact_bytes: payload,
            timestamp: &ts_none,
            snapshot: &snap_none,
            targets: &targets,
            binaries_targets: Some(&targets),
            freshness: None,
            dsse_envelope: &dsse,
            compat_matrix: &matrix,
        },
        Some(&dep_root),
        Some("dep-1"),
        1,
        3600,
        now,
    )
    .expect_err("missing published_unix_s without FreshnessStatement must fail closed");
    assert!(matches!(err_missing, UpdaterError::StaleOrRollback { .. }));

    // Signed published_unix_s exceeding max_cdn_lag_s -> fail closed with StaleOrRollback.
    let (ts_stale, snap_stale) = mk_snap_ts(Some(now.as_second().saturating_sub(3660)));
    let err_stale = verify_bundle_freshness_window(
        &StagedUpdateBundle {
            root_kind: TufRootKind::Project,
            pack_kind: PackKind::Binary,
            channel: "binary",
            target_path: "bin/grdrd",
            component_name: "grdr-daemon",
            artifact_bytes: payload,
            timestamp: &ts_stale,
            snapshot: &snap_stale,
            targets: &targets,
            binaries_targets: Some(&targets),
            freshness: None,
            dsse_envelope: &dsse,
            compat_matrix: &matrix,
        },
        Some(&dep_root),
        Some("dep-1"),
        1,
        3600,
        now,
    )
    .expect_err("stale published_unix_s must fail closed");
    assert!(matches!(err_stale, UpdaterError::StaleOrRollback { .. }));

    // FreshnessStatement allows published_unix_s == None using signed issued_at,
    // and rejects snapshot.published_unix_s postdating issued_at + max_skew_s.
    let snap_none_canon = canonical_json(&snap_none.signed).expect("snap canon");
    let stmt_none = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-1".to_owned(),
            issued_at: now,
            expires: exp,
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: canonical_sha256(&snap_none_canon),
            imported_at: now,
        },
        &[&dep_kp],
    )
    .expect("sign freshness");
    verify_bundle_freshness_window(
        &StagedUpdateBundle {
            root_kind: TufRootKind::Project,
            pack_kind: PackKind::Binary,
            channel: "binary",
            target_path: "bin/grdrd",
            component_name: "grdr-daemon",
            artifact_bytes: payload,
            timestamp: &ts_none,
            snapshot: &snap_none,
            targets: &targets,
            binaries_targets: Some(&targets),
            freshness: Some(&stmt_none),
            dsse_envelope: &dsse,
            compat_matrix: &matrix,
        },
        Some(&dep_root),
        Some("dep-1"),
        1,
        3600,
        now,
    )
    .expect("valid FreshnessStatement succeeds when published_unix_s is None");

    let (ts_future_pub, snap_future_pub) = mk_snap_ts(Some(now.as_second().saturating_add(86_400)));
    let snap_fp_canon = canonical_json(&snap_future_pub.signed).expect("snap canon");
    let stmt_future_pub = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-1".to_owned(),
            issued_at: now,
            expires: exp,
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: canonical_sha256(&snap_fp_canon),
            imported_at: now,
        },
        &[&dep_kp],
    )
    .expect("sign freshness");
    let err_skew = verify_bundle_freshness_window(
        &StagedUpdateBundle {
            root_kind: TufRootKind::Project,
            pack_kind: PackKind::Binary,
            channel: "binary",
            target_path: "bin/grdrd",
            component_name: "grdr-daemon",
            artifact_bytes: payload,
            timestamp: &ts_future_pub,
            snapshot: &snap_future_pub,
            targets: &targets,
            binaries_targets: Some(&targets),
            freshness: Some(&stmt_future_pub),
            dsse_envelope: &dsse,
            compat_matrix: &matrix,
        },
        Some(&dep_root),
        Some("dep-1"),
        1,
        3600,
        now,
    )
    .expect_err("published_unix_s postdating FreshnessStatement + skew must fail");
    assert!(matches!(err_skew, UpdaterError::StaleOrRollback { .. }));
}
