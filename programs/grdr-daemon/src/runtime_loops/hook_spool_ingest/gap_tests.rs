// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Write as _;

use grdr_model::{Finding, FindingClass, FindingSeverity};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
use grdr_peer_os::hook_spool_fs::{
    current_spool_principal_key, inspect_protected_bucket_owner, prepare_hook_offline_spool_dir,
    set_offline_spool_file_mode,
};
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, offline_spool_dir,
    parse_protected_bucket_name,
};
use grdr_wire::peer_auth::Profile;

use super::owner::{self, OwnerRead};
use super::progress;
use super::records::{RECORD_TYPE, SUMMARY_TYPE};
use super::tests::{Fixture, new_protected_fixture, shim_line};
use super::*;

fn findings(fx: &Fixture) -> Vec<Finding> {
    let log = crate::engine_snapshot::engine_state_dir(&fx.state_dir).join("findings-spool.jsonl");
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn offline_findings(fx: &Fixture) -> Vec<Finding> {
    findings(fx)
        .into_iter()
        .filter(|f| f.title == "hook-offline")
        .collect()
}

#[test]
fn a_closed_batch_reports_one_coverage_gap_with_its_counts() {
    let fx = Fixture::new();
    let lines = [
        shim_line(10, "block"),
        "not a shim record".to_owned(),
        shim_line(30, "allow"),
    ];
    let raw: String = lines.iter().map(|l| format!("{l}\n")).collect();
    let expected_sha = grdr_crypto::sha256_hex(raw.as_bytes());
    let expected_sha_prefix = expected_sha.get(..12).expect("sha256 hex prefix");
    fx.write_spool(&lines);
    std::fs::write(fx.state_dir.join(HOOK_OFFLINE_DROPS_FILE), "5").expect("write drops");

    ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("ingest");

    let gaps = offline_findings(&fx);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].class, FindingClass::CoverageGap);
    assert_eq!(gaps[0].severity, FindingSeverity::High);
    let batch_seq = fx.of_type(SUMMARY_TYPE)[0]["batch"]
        .as_u64()
        .expect("batch seq");
    assert!(
        gaps[0].id.starts_with("find-hook-offline-")
            && gaps[0]
                .id
                .ends_with(&format!("-{batch_seq}-{expected_sha_prefix}")),
        "finding id must include batch sequence and 12-hex sha prefix: {}",
        gaps[0].id
    );
    assert_eq!(
        gaps[0].summary,
        "sealed=2 malformed=1 dropped_by_shim=5 truncated=false window_start_ms=10 window_end_ms=30"
    );
    let summary = &fx.of_type(SUMMARY_TYPE)[0];
    assert_eq!(summary["dropped_by_shim"], 5);
    assert_eq!(summary["truncated"], false);
    assert_eq!(summary["window_start_ms"], 10);
    assert_eq!(summary["window_end_ms"], 30);

    ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("second pass");
    assert_eq!(
        offline_findings(&fx).len(),
        1,
        "a cleared batch reports nothing more"
    );
}

#[test]
fn a_batch_sealed_over_several_passes_reports_its_gap_once_when_it_closes() {
    let fx = Fixture::new();
    fx.write_spool(&[
        shim_line(1, "block"),
        shim_line(2, "allow"),
        shim_line(3, "allow"),
    ]);
    let small = IngestBudget {
        per_lock: 1,
        per_pass: 2,
        ..default_test_budget()
    };

    let first = ingest_with_budget(&fx.state, &fx.state_dir, small).expect("first pass");
    assert_eq!(first.remaining, 1);
    assert!(offline_findings(&fx).is_empty(), "the batch is still open");

    let second = ingest_with_budget(&fx.state, &fx.state_dir, small).expect("second pass");
    assert_eq!(second.remaining, 0);
    assert_eq!(offline_findings(&fx).len(), 1);
    assert!(
        offline_findings(&fx)[0]
            .summary
            .starts_with("sealed=3 malformed=0 dropped_by_shim=0")
    );
}

#[test]
fn a_protected_batch_is_sealed_to_the_account_that_wrote_it_and_foreign_buckets_are_skipped() {
    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    let own = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &own).expect("prepare bucket");
    let mut file = open_nofollow_file(
        &own.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("create spool");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("spool mode");
    writeln!(file, "{}", shim_line(1, "block")).expect("write own");
    drop(file);

    let foreign_key = if cfg!(unix) {
        "u-999999999"
    } else {
        "s-S-1-5-21-999-888-777-4242"
    };
    let foreign = dropbox.join(foreign_key);
    std::fs::create_dir_all(&foreign).expect("foreign bucket");
    std::fs::write(
        foreign.join(HOOK_OFFLINE_SPOOL_FILE),
        format!("{}\n", shim_line(9, "block")),
    )
    .expect("foreign spool");

    // Elevated Windows processes append `-admin` to the bucket name while the verified OS owner
    // key omits elevation so fairness grouping and account attribution match the owning account.
    let parsed = parse_protected_bucket_name(&principal).expect("parse principal");
    let expected_account =
        inspect_protected_bucket_owner(&own, &parsed.owner).expect("verified owner");
    assert_ne!(expected_account, foreign_key);

    ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, default_test_budget(), 0)
        .expect("sweep");

    let sealed = fx.of_type(RECORD_TYPE);
    assert_eq!(sealed.len(), 1, "{sealed:?}");
    assert_eq!(sealed[0]["account"], expected_account.as_str());
    assert_eq!(
        fx.of_type(SUMMARY_TYPE)[0]["account"],
        expected_account.as_str()
    );
    assert!(foreign.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    let gaps = offline_findings(&fx);
    assert_eq!(gaps.len(), 1);
    assert!(
        gaps[0]
            .summary
            .ends_with(&format!("account={expected_account}"))
    );
    assert!(!own.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn quarantine_clears_owner_and_progress_and_records_account_on_rejection() {
    let fx = new_protected_fixture();
    let principal = current_spool_principal_key().expect("principal");
    let canonical = principal
        .strip_suffix("-admin")
        .unwrap_or(principal.as_str());
    owner::save(&fx.state_dir, true, canonical).expect("save owner");
    progress::save(
        &fx.state_dir,
        &progress::IngestProgress {
            batch_sha: "00".repeat(32),
            account: canonical.to_owned(),
            batch: 1,
            scan_after: 1,
            last_line: 0,
            closed: false,
        },
    )
    .expect("save progress");
    let pending_dir = claim::pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE);
    std::fs::create_dir_all(&pending_dir).expect("plant dir pending spool");

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("quarantine pass");
    assert_eq!(report.rejected, Some(claim::Rejection::NotRegularFile));
    assert_eq!(
        owner::read(&fx.state_dir, true).expect("owner cleared"),
        OwnerRead::Missing
    );
    assert!(progress::load(&fx.state_dir, true).is_none());
    let rejected = fx.of_type(SUMMARY_TYPE);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["rejected"], true);
    assert_eq!(rejected[0]["account"], canonical);
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn resumed_protected_batch_keeps_owner_when_owner_file_is_missing_or_corrupt() {
    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    let own = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &own).expect("prepare bucket");
    let mut file = open_nofollow_file(
        &own.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("create spool");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("spool mode");
    writeln!(file, "{}", shim_line(1, "block")).expect("write 1");
    writeln!(file, "{}", shim_line(2, "allow")).expect("write 2");
    writeln!(file, "{}", shim_line(3, "block")).expect("write 3");
    drop(file);

    let parsed = parse_protected_bucket_name(&principal).expect("parse principal");
    let expected_account =
        inspect_protected_bucket_owner(&own, &parsed.owner).expect("verified owner");
    let small = IngestBudget {
        per_lock: 1,
        per_pass: 1,
        ..default_test_budget()
    };

    let pass1 =
        ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, small, 0).expect("pass 1");
    assert_eq!((pass1.sealed, pass1.remaining), (1, 2));

    owner::clear(&fx.state_dir).expect("delete owner file mid-batch");
    let pass2 =
        ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, small, 0).expect("pass 2");
    assert_eq!((pass2.sealed, pass2.remaining), (1, 1));

    let owner_path = fx.state_dir.join("hook-offline-owner.ingest");
    std::fs::write(&owner_path, "not-a-valid-owner\n").expect("corrupt owner file");
    let pass3 =
        ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, small, 0).expect("pass 3");
    assert_eq!((pass3.sealed, pass3.remaining), (1, 0));

    let sealed = fx.of_type(RECORD_TYPE);
    assert_eq!(sealed.len(), 3);
    assert!(
        sealed
            .iter()
            .all(|rec| rec["account"] == expected_account.as_str())
    );
    assert_eq!(
        fx.of_type(SUMMARY_TYPE)[0]["account"],
        expected_account.as_str()
    );
    assert!(
        offline_findings(&fx)[0]
            .summary
            .ends_with(&format!("account={expected_account}"))
    );
    assert_eq!(
        owner::read(&fx.state_dir, true).expect("owner cleared after close"),
        OwnerRead::Missing
    );
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn first_pass_protected_batch_with_missing_or_corrupt_owner_fails_closed() {
    let fx = new_protected_fixture();
    let pending = claim::pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE);
    std::fs::write(&pending, format!("{}\n", shim_line(1, "block"))).expect("seed pending");
    grdr_peer_os::fs_open::open_nofollow_file(&pending, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .and_then(|f| set_offline_spool_file_mode(&f, true, None))
        .expect("protect pending");

    let missing = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("missing owner");
    #[cfg(unix)]
    {
        assert_eq!(missing.rejected, None);
        assert_eq!(missing.sealed, 1);
        let expected = current_spool_principal_key().expect("principal");
        assert_eq!(fx.of_type(RECORD_TYPE)[0]["account"], expected.as_str());
    }
    #[cfg(windows)]
    {
        assert_eq!(missing.rejected, Some(claim::Rejection::Untrusted));
        assert!(fx.of_type(RECORD_TYPE).is_empty());
    }

    let sealed_before = fx.of_type(RECORD_TYPE).len();
    std::fs::write(&pending, format!("{}\n", shim_line(2, "block"))).expect("seed pending 2");
    grdr_peer_os::fs_open::open_nofollow_file(&pending, OpenNofollowAccess::ReadWriteCreate, 0o600)
        .and_then(|f| set_offline_spool_file_mode(&f, true, None))
        .expect("protect pending 2");
    let owner_path = fx.state_dir.join("hook-offline-owner.ingest");
    std::fs::write(&owner_path, "invalid-owner").expect("corrupt owner");
    grdr_peer_os::fs_open::open_nofollow_file(
        &owner_path,
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )
    .and_then(|f| set_offline_spool_file_mode(&f, true, None))
    .expect("protect corrupt owner");

    let corrupt = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("corrupt owner");
    assert_eq!(corrupt.rejected, Some(claim::Rejection::Untrusted));
    assert_eq!(fx.of_type(RECORD_TYPE).len(), sealed_before);
    assert_eq!(
        owner::read(&fx.state_dir, true).expect("owner cleared"),
        OwnerRead::Missing
    );
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn claim_error_aborts_sweep_when_pending_batch_exists_on_disk() {
    let fx = new_protected_fixture();
    assert!(!claim::should_abort_claim_error(true, &fx.state_dir));
    assert!(claim::should_abort_claim_error(false, &fx.state_dir));
    let pending = claim::pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE);
    std::fs::write(&pending, format!("{}\n", shim_line(1, "block"))).expect("seed pending");
    assert!(claim::should_abort_claim_error(true, &fx.state_dir));
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn truncated_batch_marks_summary_and_raises_high_severity_finding() {
    use grdr_wire::hook_spool::HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES;

    let fx = Fixture::new();
    let small_cap = 1024u64;
    let line = shim_line(1, "block");
    let read_cap = small_cap.saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES);
    let count = usize::try_from(read_cap).expect("cap") / line.len() + 8;
    fx.write_spool(&vec![line; count]);
    let tight = IngestBudget {
        cap_bytes: small_cap,
        per_lock: 256,
        per_pass: 65_536,
        ..default_test_budget()
    };

    ingest_with_budget(&fx.state, &fx.state_dir, tight).expect("truncated pass");

    let summary = &fx.of_type(SUMMARY_TYPE)[0];
    assert_eq!(summary["truncated"], true);
    let gaps = offline_findings(&fx);
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].severity, FindingSeverity::High);
    assert!(
        gaps[0].summary.contains("truncated=true"),
        "{}",
        gaps[0].summary
    );
    assert!(!gaps[0].summary.contains("account="), "{}", gaps[0].summary);
}

#[test]
fn protected_dropbox_root_direct_drop_attributes_to_claim_file_owner() {
    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let mut direct = open_nofollow_file(
        &dropbox.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open direct spool");
    set_offline_spool_file_mode(&direct, true, Some(&dropbox)).expect("acl direct");
    writeln!(direct, "{}", shim_line(21, "block")).expect("write direct");
    drop(direct);

    ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, default_test_budget(), 0)
        .expect("sweep direct");

    let sealed = fx.of_type(RECORD_TYPE);
    assert_eq!(sealed.len(), 1);
    let owner_key = sealed[0]["account"].as_str().expect("owner key string");
    let prefix = if cfg!(unix) { "u-" } else { "s-" };
    assert!(
        owner_key.starts_with(prefix),
        "direct drop must attribute to claim file owner with expected prefix"
    );
    assert_eq!(fx.of_type(SUMMARY_TYPE)[0]["account"], owner_key);
    assert!(
        offline_findings(&fx)[0]
            .summary
            .ends_with(&format!("account={owner_key}"))
    );
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn empty_protected_bucket_and_mismatched_candidate_never_leave_ambient_owner() {
    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    let own = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &own).expect("prepare bucket");

    ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, default_test_budget(), 0)
        .expect("empty sweep");
    assert_eq!(
        owner::read(&fx.state_dir, true).expect("no owner saved on empty bucket"),
        OwnerRead::Missing
    );

    let mut file = open_nofollow_file(
        &own.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("create spool");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("spool mode");
    writeln!(file, "{}", shim_line(55, "block")).expect("write own");
    drop(file);

    let wrong = if cfg!(unix) {
        grdr_wire::hook_spool::SpoolBucketOwner::UnixUid(u32::MAX - 1)
    } else {
        grdr_wire::hook_spool::SpoolBucketOwner::WindowsSid {
            sid: "S-1-5-21-999-888-777-4242".to_owned(),
            elevated_admin: false,
        }
    };
    let candidate = protected_buckets::BucketCandidate {
        path: own.clone(),
        owner_key: "wrong".to_owned(),
        expected_owner: Some(wrong),
        kind: protected_buckets::BucketKind::Canonical,
    };
    assert!(claim::claim_from_candidate(&candidate, &fx.state_dir, true).is_err());
    assert_eq!(
        owner::read(&fx.state_dir, true).expect("no owner saved on failed claim"),
        OwnerRead::Missing
    );
    assert!(own.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    let _ = std::fs::remove_dir_all(&fx.base);
}
