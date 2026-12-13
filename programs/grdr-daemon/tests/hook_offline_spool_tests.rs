// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A hook offline spool written while the daemon is stopped is sealed into the audit spool when
//! the daemon starts, and cleared.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE};

const INGEST_DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn offline_hook_spool_is_sealed_on_daemon_startup_and_cleared() {
    let spine = seal_spool_through_a_daemon_start().expect("daemon run");
    let of_type = |t: &str| -> Vec<&serde_json::Value> {
        spine.iter().filter(|r| r["record_type"] == t).collect()
    };
    let opened = of_type("hook_offline_batch");
    let sealed = of_type("hook_offline_decision");
    let closed = of_type("hook_offline_ingest");
    assert_eq!(opened.len(), 1, "{spine:?}");
    assert_eq!(opened[0]["dropped_by_shim"], 3);
    assert_eq!(sealed.len(), 2, "{spine:?}");
    assert_eq!(sealed[0]["verdict"], "block");
    assert_eq!(sealed[0]["claim"], "unverified");
    assert_eq!(sealed[1]["line"], 3);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0]["sealed"], 2);
    assert_eq!(closed[0]["malformed"], 1);
}

#[test]
fn protected_dropbox_prepares_claims_and_verifies_bucket_end_to_end() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
    use grdr_peer_os::hook_spool_fs::{
        claim_spool_dir_entries, current_spool_principal_key, ensure_protected_spool_dropbox_dir,
        prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
        verify_open_dropbox_claim_file_trust,
    };
    use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPBOX_DIR, offline_spool_dir};
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let id = std::process::id().saturating_add(871_000);
    let root = test_root(id);
    let _ = std::fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let state_dir = data_dir.join("state");
    let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal key");
    let bucket = offline_spool_dir(Profile::Protected, &state_dir, Some(&principal));
    let _ = create_private_dir_all(&data_dir).expect("create data");
    let _ = std::fs::create_dir_all(&state_dir);
    ensure_protected_spool_dropbox_dir(&dropbox).expect("prepare dropbox");
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep bucket");

    let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
    let mut file = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
        .expect("create protected spool");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("set spool acl");
    writeln!(
        file,
        r#"{{"ts_ms":7,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"protected offline"}}"#
    )
    .expect("write spool");
    drop(file);

    let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
    let mut drops_file = open_nofollow_file(&drops, OpenNofollowAccess::AppendCreate, 0o600)
        .expect("create protected drops");
    set_offline_spool_file_mode(&drops_file, true, Some(&dropbox)).expect("set drops acl");
    write!(drops_file, "2").expect("write drops");
    drop(drops_file);

    let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
    let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
    assert!(
        claim_spool_dir_entries(
            &bucket,
            &state_dir,
            POLL,
            &pending_spool,
            &pending_drops,
            true
        )
        .expect("claim protected spool")
    );
    assert!(!spool.exists());
    assert!(!drops.exists());

    let claimed_spool = open_nofollow_file(
        &state_dir.join(&pending_spool),
        OpenNofollowAccess::ReadOnly,
        0o600,
    )
    .expect("open claimed spool");
    verify_open_dropbox_claim_file_trust(&claimed_spool, true).expect("trust claimed spool");
    verify_open_file_trust(&claimed_spool, false).expect("daemon-owned claimed spool");
    drop(claimed_spool);

    let claimed_drops = open_nofollow_file(
        &state_dir.join(&pending_drops),
        OpenNofollowAccess::ReadOnly,
        0o600,
    )
    .expect("open claimed drops");
    verify_open_dropbox_claim_file_trust(&claimed_drops, true).expect("trust claimed drops");
    verify_open_file_trust(&claimed_drops, false).expect("daemon-owned claimed drops");
    drop(claimed_drops);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn protected_dropbox_try_lock_skips_locked_canonical_and_reaps_drained_fallback() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
    use grdr_peer_os::hook_spool_fs::{
        allocate_protected_fallback_bucket_dir, claim_spool_dir_entries_for_bucket,
        current_spool_principal_key, ensure_protected_spool_dropbox_dir,
        prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
        verify_open_dropbox_claim_file_trust,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_LOCK_FILE, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let id = std::process::id().saturating_add(872_000);
    let root = test_root(id);
    let _ = std::fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let state_dir = data_dir.join("state");
    let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    create_private_dir_all(&data_dir).expect("create data");
    std::fs::create_dir_all(&state_dir).expect("create state");
    ensure_protected_spool_dropbox_dir(&dropbox).expect("prepare dropbox");

    let principal = current_spool_principal_key().expect("principal");
    let canonical = offline_spool_dir(Profile::Protected, &state_dir, Some(&principal));
    let _cdir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &canonical).expect("prep");
    let mut c_spool = open_nofollow_file(
        &canonical.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open c spool");
    set_offline_spool_file_mode(&c_spool, true, Some(&dropbox)).expect("acl c spool");
    writeln!(c_spool, "{{\"ts_ms\":1,\"agent\":\"claude-code\",\"session_sha\":\"00aa\",\"target_sha\":\"11bb\",\"verdict\":\"block\",\"reason\":\"locked\"}}").expect("write c");
    drop(c_spool);

    let c_lock = open_nofollow_file(
        &canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )
    .expect("open c lock");
    set_offline_spool_file_mode(&c_lock, true, Some(&dropbox)).expect("acl c lock");
    c_lock.lock().expect("lock canonical");

    let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
    let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
    let probe_start = Instant::now();
    assert!(
        !claim_spool_dir_entries_for_bucket(
            &canonical,
            &state_dir,
            Duration::ZERO,
            &pending_spool,
            &pending_drops,
            true,
            false,
        )
        .expect("non-blocking claim on locked canonical")
    );
    assert!(probe_start.elapsed() < Duration::from_secs(2));

    let (_fb_name, fb_dir, fb_handle) =
        allocate_protected_fallback_bucket_dir(&dropbox, &principal).expect("alloc fallback");
    drop(fb_handle);
    let mut fb_spool = open_nofollow_file(
        &fb_dir.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open fb spool");
    set_offline_spool_file_mode(&fb_spool, true, Some(&dropbox)).expect("acl fb spool");
    writeln!(fb_spool, "{{\"ts_ms\":2,\"agent\":\"cursor\",\"session_sha\":\"22cc\",\"target_sha\":\"33dd\",\"verdict\":\"allow\",\"reason\":\"fallback\"}}").expect("write fb");
    drop(fb_spool);

    assert!(
        claim_spool_dir_entries_for_bucket(
            &fb_dir,
            &state_dir,
            Duration::ZERO,
            &pending_spool,
            &pending_drops,
            true,
            true,
        )
        .expect("claim fallback")
    );
    let claimed = open_nofollow_file(
        &state_dir.join(&pending_spool),
        OpenNofollowAccess::ReadOnly,
        0o600,
    )
    .expect("open claimed");
    verify_open_dropbox_claim_file_trust(&claimed, true).expect("trust claimed");
    verify_open_file_trust(&claimed, false).expect("daemon-owned claimed");
    drop(claimed);
    assert!(
        !fb_dir.exists(),
        "drained empty fallback directory is removed"
    );

    drop(c_lock);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn windows_protected_claim_rejects_dir_junction_and_hardlink_before_relocation() {
    use grdr_peer_os::PeerError;
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        claim_spool_dir_entries, current_spool_principal_key, ensure_protected_spool_dropbox_dir,
        prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPBOX_DIR, offline_spool_dir};
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let id = std::process::id().saturating_add(873_000);
    let root = test_root(id);
    let _ = std::fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let state_dir = data_dir.join("state");
    let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal key");
    let bucket = offline_spool_dir(Profile::Protected, &state_dir, Some(&principal));
    let _ = create_private_dir_all(&data_dir).expect("create data");
    let _ = std::fs::create_dir_all(&state_dir);
    ensure_protected_spool_dropbox_dir(&dropbox).expect("prepare dropbox");
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep bucket");

    let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
    let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
    let sentinel = state_dir.join(&pending_drops);
    std::fs::write(&sentinel, "sentinel").expect("seed pending drops sentinel");

    // Directory at spool entry fails before touching state_dir.
    let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
    std::fs::create_dir(&spool).expect("plant directory at spool");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("directory spool must fail");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(!state_dir.join(&pending_spool).exists());
    assert_eq!(
        std::fs::read_to_string(&sentinel).expect("sentinel"),
        "sentinel"
    );
    std::fs::remove_dir(&spool).expect("remove planted dir");

    // Valid spool + junction at drops fails before relocating spool or clearing sentinel.
    let mut file = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
        .expect("create valid spool");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("set spool acl");
    writeln!(
        file,
        r#"{{"ts_ms":8,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"protected"}}"#
    )
    .expect("write spool");
    drop(file);

    let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
    let j_target = root.join("junction-target");
    std::fs::create_dir_all(&j_target).expect("create junction target");
    let mk = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&drops)
        .arg(&j_target)
        .status()
        .expect("run mklink /J");
    assert!(mk.success(), "mklink /J failed: {mk}");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("junction drops must fail before relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    assert_eq!(
        std::fs::read_to_string(&sentinel).expect("sentinel"),
        "sentinel"
    );
    std::fs::remove_dir(&drops).expect("remove junction drops");
    std::fs::remove_file(&spool).expect("remove valid spool");

    // Hardlinked spool fails trust check before relocation into state_dir.
    let outside = root.join("outside.jsonl");
    std::fs::write(&outside, "{}\n").expect("write outside");
    std::fs::hard_link(&outside, &spool).expect("create hardlink");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("hardlink spool must fail before relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    assert_eq!(
        std::fs::read_to_string(&sentinel).expect("sentinel"),
        "sentinel"
    );
    std::fs::remove_file(&spool).expect("remove hardlinked spool");

    // Hardlinked drops alongside a valid spool fails before clearing sentinel or moving spool.
    let mut valid_spool = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
        .expect("create valid spool for drops hardlink test");
    set_offline_spool_file_mode(&valid_spool, true, Some(&dropbox)).expect("set spool acl");
    writeln!(
        valid_spool,
        r#"{{"ts_ms":9,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"protected"}}"#
    )
    .expect("write spool");
    drop(valid_spool);

    let outside_drops = root.join("outside-drops.count");
    std::fs::write(&outside_drops, "4").expect("write outside drops");
    std::fs::hard_link(&outside_drops, &drops).expect("create hardlink drops");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("hardlink drops must fail before relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(drops.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    assert_eq!(
        std::fs::read_to_string(&sentinel).expect("sentinel"),
        "sentinel"
    );
    std::fs::remove_file(&drops).expect("remove hardlink drops");

    // Obstructed pending_drops in state_dir (directory, junction, locked, read-only) must fail
    // before relocating spool when a valid drops file is also present.
    let mut valid_drops = open_nofollow_file(&drops, OpenNofollowAccess::AppendCreate, 0o600)
        .expect("create valid drops");
    set_offline_spool_file_mode(&valid_drops, true, Some(&dropbox)).expect("set drops acl");
    write!(valid_drops, "5").expect("write drops");
    drop(valid_drops);

    std::fs::remove_file(&sentinel).expect("remove sentinel");
    std::fs::create_dir(&sentinel).expect("plant dir at pending_drops");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("dir at pending_drops must fail before spool relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(drops.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    std::fs::remove_dir(&sentinel).expect("remove dir pending_drops");

    let j_pending = root.join("pending-drops-junction-target");
    std::fs::create_dir_all(&j_pending).expect("create junction target");
    let mk_pending = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&sentinel)
        .arg(&j_pending)
        .status()
        .expect("run mklink /J");
    assert!(mk_pending.success(), "mklink /J failed: {mk_pending}");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("junction at pending_drops must fail before spool relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(drops.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    std::fs::remove_dir(&sentinel).expect("remove junction pending_drops");

    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let locked = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&sentinel)
            .expect("create locked pending_drops");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            POLL,
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("locked pending_drops must fail before spool relocation");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        drop(locked);
        std::fs::remove_file(&sentinel).expect("remove locked pending_drops");
    }

    std::fs::write(&sentinel, "ro-obstruct").expect("write ro pending_drops");
    let mut ro_perms = std::fs::metadata(&sentinel).expect("meta").permissions();
    ro_perms.set_readonly(true);
    std::fs::set_permissions(&sentinel, ro_perms).expect("set readonly");
    let err = claim_spool_dir_entries(
        &bucket,
        &state_dir,
        POLL,
        &pending_spool,
        &pending_drops,
        true,
    )
    .expect_err("read-only pending_drops must fail before spool relocation");
    assert!(matches!(err, PeerError::PathUnsafe(_)));
    assert!(spool.exists());
    assert!(drops.exists());
    assert!(!state_dir.join(&pending_spool).exists());
    let clear_ro = Command::new("attrib")
        .arg("-R")
        .arg(&sentinel)
        .status()
        .expect("clear readonly via attrib");
    assert!(clear_ro.success(), "attrib -R failed: {clear_ro}");

    let _ = std::fs::remove_dir_all(&root);
}

/// Writes a spool while no daemon runs, starts one, waits until the spool is gone, stops it and
/// returns the Spine lane it left behind.
fn seal_spool_through_a_daemon_start() -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let id = std::process::id().saturating_add(870_000);
    let root = test_root(id);
    let _ = std::fs::remove_dir_all(&root);
    let state_dir = root.join("state");
    let _ = create_private_dir_all(&state_dir)?;
    let lines = [
        r#"{"ts_ms":1,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"offline rule"}"#,
        "not a shim record",
        r#"{"ts_ms":2,"agent":"cursor","session_sha":"22cc","target_sha":"33dd","verdict":"allow","reason":"post-action logged offline"}"#,
    ];
    std::fs::write(
        state_dir.join(HOOK_OFFLINE_SPOOL_FILE),
        format!(
            "{}
",
            lines.join(
                "
"
            )
        ),
    )?;
    std::fs::write(state_dir.join(HOOK_OFFLINE_DROPS_FILE), "3")?;

    let daemon = spawn_daemon(&root, &state_dir, id)?;
    let started = Instant::now();
    while has_offline_files(&state_dir) {
        if started.elapsed() > INGEST_DEADLINE {
            return Err("the daemon never sealed the offline hook spool".into());
        }
        std::thread::sleep(POLL);
    }
    drop(daemon);

    let spool = SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())?;
    let spine = spool
        .read_lane_records(SpoolLane::Spine)?
        .into_iter()
        .filter_map(|r| serde_json::from_slice(&r.payload).ok())
        .collect();
    let _ = std::fs::remove_dir_all(&root);
    Ok(spine)
}

fn has_offline_files(state_dir: &Path) -> bool {
    std::fs::read_dir(state_dir).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with(HOOK_OFFLINE_SPOOL_FILE) || name.starts_with(HOOK_OFFLINE_DROPS_FILE)
        })
    })
}

fn spawn_daemon(root: &Path, state_dir: &Path, id: u32) -> Result<ChildGuard, Box<dyn Error>> {
    let (decide, local, ingest) = if cfg!(windows) {
        (
            format!(r"\\.\pipe\grdr-hs-decide-{id}"),
            format!(r"\\.\pipe\grdr-hs-local-{id}"),
            format!(r"\\.\pipe\grdr-hs-ingest-{id}"),
        )
    } else {
        (
            root.join(format!("d-{id}.sock")).display().to_string(),
            root.join(format!("l-{id}.sock")).display().to_string(),
            root.join(format!("s-{id}.sock")).display().to_string(),
        )
    };
    let child = Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
        .args(["--profile", "user", "--data-dir"])
        .arg(root.join("data"))
        .arg("--state-dir")
        .arg(state_dir)
        .args(["--decide-endpoint", &decide])
        .args(["--local-endpoint", &local])
        .args(["--sensor-ingest-endpoint", &ingest])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(ChildGuard(child))
}

/// A private, non-temporary root short enough for Unix socket paths.
fn test_root(id: u32) -> PathBuf {
    let key = if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    };
    let base = std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| {
            if cfg!(unix) {
                std::fs::canonicalize(&p).unwrap_or(p)
            } else {
                p
            }
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join(format!(".grdr-hs-{id}"))
}
