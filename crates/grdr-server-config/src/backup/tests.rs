// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::{KeyFileScope, load_or_create_keypair, read_existing_keypair_with_scope};
use grdr_model::CodedError;
use rusqlite::Connection;

use super::manifest::validate_entry_name;
use super::*;
use crate::state_layout::{
    BACKUP_SCRATCH_DIR, BLOBS_DIR, BUS_FILE, FEDERATION_FILE, LAKE_KEK_FILE, OUTBOX_SECRETS_DIR,
    RELATIONAL_FILE, SERVER_EPOCH_FILE, SIGNING_KEY_FILE,
};

const PASSPHRASE: &str = "correct horse battery staple";
const NOW_MS: i64 = 1_800_000_000_000;
const DAY_MS: i64 = 86_400_000;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        grdr_crypto::fill_random(&mut raw).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "grdr-backup-{label}-{}",
            grdr_crypto::encode_lower_hex(&raw)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn secret() -> BackupSecret {
    BackupSecret::from_passphrase(PASSPHRASE, &backup_limits().unwrap()).unwrap()
}

fn seed_database(path: &Path, marker: &str) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);")
        .unwrap();
    conn.execute("INSERT INTO kv VALUES ('marker', ?1)", [marker])
        .unwrap();
}

fn marker_of(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT v FROM kv WHERE k = 'marker'", [], |row| row.get(0))
        .unwrap()
}

fn seed_data_dir(dir: &Path) {
    seed_database(&dir.join(RELATIONAL_FILE), "relational");
    seed_database(&dir.join(BUS_FILE), "bus");
    load_or_create_keypair(&dir.join(SIGNING_KEY_FILE)).unwrap();
    load_or_create_keypair(&dir.join(LAKE_KEK_FILE)).unwrap();
    fs::write(dir.join(FEDERATION_FILE), br#"{"devices":["a","b"]}"#).unwrap();
    let org = dir.join(BLOBS_DIR).join("org=org-1").join("lake");
    fs::create_dir_all(&org).unwrap();
    fs::write(org.join("segment-1.bin"), vec![7u8; 3_000_000]).unwrap();
    fs::write(org.join("empty.bin"), b"").unwrap();
    let transient = dir.join(BLOBS_DIR).join("org=org-1").join(".tmp");
    fs::create_dir_all(&transient).unwrap();
    fs::write(transient.join("half-written.tmp"), b"partial").unwrap();
}

struct Fixture {
    data: TestDir,
    out: TestDir,
}

impl Fixture {
    fn backed_up() -> (Self, BackupReceipt) {
        let fixture = Self {
            data: TestDir::new("data"),
            out: TestDir::new("out"),
        };
        seed_data_dir(fixture.data.path());
        let receipt = fixture.backup(NOW_MS);
        (fixture, receipt)
    }

    fn backup(&self, now_ms: i64) -> BackupReceipt {
        let out = self.out.join("set");
        let _ = fs::remove_dir_all(&out);
        create_backup(&CreateRequest {
            data_dir: self.data.path(),
            out_dir: &out,
            secret: &secret(),
            now_ms,
        })
        .unwrap()
    }

    fn set(&self) -> PathBuf {
        self.out.join("set")
    }

    fn restore(&self, target: &Path, now_ms: i64) -> Result<RestoreReceipt, CodedError> {
        restore_backup(&RestoreRequest {
            from_dir: &self.set(),
            data_dir: target,
            secret: &secret(),
            now_ms,
            replay: None,
        })
    }
}

fn first_part(set: &Path) -> PathBuf {
    let mut parts: Vec<_> = fs::read_dir(set.join("parts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    parts.sort();
    parts.remove(0)
}

fn code_of<T: std::fmt::Debug>(result: Result<T, CodedError>) -> String {
    result.unwrap_err().code
}

#[test]
fn a_backup_restores_to_the_same_files_and_databases() {
    let (fx, receipt) = Fixture::backed_up();
    assert_eq!(receipt.server_epoch, 0);
    assert!(receipt.excluded.is_empty(), "{:?}", receipt.excluded);

    let target = TestDir::new("restored");
    let restored = fx.restore(&target.join("data"), NOW_MS).unwrap();
    let data = target.join("data");

    assert_eq!(restored.backup_id, receipt.backup_id);
    assert_eq!((restored.previous_epoch, restored.new_epoch), (0, 1));
    assert_eq!(marker_of(&data.join(RELATIONAL_FILE)), "relational");
    assert_eq!(marker_of(&data.join(BUS_FILE)), "bus");
    for name in [SIGNING_KEY_FILE, LAKE_KEK_FILE, FEDERATION_FILE] {
        assert_eq!(
            fs::read(fx.data.join(name)).unwrap(),
            fs::read(data.join(name)).unwrap(),
            "{name}"
        );
    }
    let segment = Path::new(BLOBS_DIR).join("org=org-1/lake/segment-1.bin");
    assert_eq!(
        fs::read(fx.data.join(segment.to_str().unwrap())).unwrap(),
        fs::read(data.join(&segment)).unwrap()
    );
    assert!(
        data.join(BLOBS_DIR)
            .join("org=org-1/lake/empty.bin")
            .is_file()
    );
    assert!(!data.join(BLOBS_DIR).join("org=org-1/.tmp").exists());
    assert!(fs::read_dir(&data).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".restore-")
    }));
}

#[test]
fn a_receipt_signed_before_the_backup_verifies_after_the_restore() {
    let (fx, _) = Fixture::backed_up();
    let original =
        read_existing_keypair_with_scope(&fx.data.join(SIGNING_KEY_FILE), KeyFileScope::User)
            .unwrap()
            .unwrap();
    let signature = original.sign_bytes("grdr.receipt.v1", b"receipt body");

    let target = TestDir::new("restored");
    fx.restore(&target.join("data"), NOW_MS).unwrap();
    let restored = read_existing_keypair_with_scope(
        &target.join("data").join(SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    grdr_crypto::verify_bytes(
        &restored.public_key_b64(),
        "grdr.receipt.v1",
        b"receipt body",
        &signature,
    )
    .unwrap();
}

#[test]
fn each_restore_raises_the_signed_epoch() {
    let (fx, _) = Fixture::backed_up();
    let first = TestDir::new("first");
    let one = fx.restore(&first.join("data"), NOW_MS).unwrap();
    assert_eq!(one.new_epoch, 1);

    let keypair = read_existing_keypair_with_scope(
        &first.join("data").join(SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    assert_eq!(read_epoch(&first.join("data"), &keypair).unwrap(), 1);

    let second = Fixture {
        data: TestDir(first.join("data")),
        out: TestDir::new("second-out"),
    };
    let receipt = second.backup(NOW_MS);
    assert_eq!(receipt.server_epoch, 1);
    let again = TestDir::new("again");
    assert_eq!(
        second
            .restore(&again.join("data"), NOW_MS)
            .unwrap()
            .new_epoch,
        2
    );
}

#[test]
fn an_altered_epoch_file_is_refused() {
    let (fx, _) = Fixture::backed_up();
    let target = TestDir::new("restored");
    fx.restore(&target.join("data"), NOW_MS).unwrap();
    let path = target.join("data").join(SERVER_EPOCH_FILE);
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("\"epoch\": 1", "\"epoch\": 0");
    fs::write(&path, text).unwrap();
    let keypair = read_existing_keypair_with_scope(
        &target.join("data").join(SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        code_of(read_epoch(&target.join("data"), &keypair)),
        CODE_BACKUP_TAMPERED
    );
}

#[test]
fn verify_without_a_passphrase_checks_signature_and_digests() {
    let (fx, receipt) = Fixture::backed_up();
    let report = verify_backup(&fx.set(), VerifyDepth::Structure).unwrap();
    assert_eq!(report.backup_id, receipt.backup_id);
    assert_eq!(report.manifest_digest, receipt.manifest_digest);
    assert!(!report.contents_checked);
    let full = verify_backup(&fx.set(), VerifyDepth::Contents(&secret())).unwrap();
    assert!(full.contents_checked);
    assert_eq!(full.plain_bytes, receipt.plain_bytes);
}

#[test]
fn an_altered_part_fails_verify_and_restore() {
    let (fx, _) = Fixture::backed_up();
    let part = first_part(&fx.set());
    let mut bytes = fs::read(&part).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] = if bytes[mid] == b'A' { b'B' } else { b'A' };
    fs::write(&part, bytes).unwrap();

    assert_eq!(
        code_of(verify_backup(&fx.set(), VerifyDepth::Structure)),
        CODE_BACKUP_TAMPERED
    );
    let target = TestDir::new("restored");
    assert_eq!(
        code_of(fx.restore(&target.join("data"), NOW_MS)),
        CODE_BACKUP_TAMPERED
    );
    assert!(!target.join("data").join(RELATIONAL_FILE).exists());
}

#[test]
fn a_cut_part_whose_digest_is_correct_still_fails_to_open() {
    let (fx, _) = Fixture::backed_up();
    let key_limits = backup_limits().unwrap();
    let keypair =
        read_existing_keypair_with_scope(&fx.data.join(SIGNING_KEY_FILE), KeyFileScope::User)
            .unwrap()
            .unwrap();
    let set = fx.set();
    let big = fs::read_dir(set.join("parts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .max_by_key(|path| fs::metadata(path).unwrap().len())
        .unwrap();
    let text = fs::read_to_string(&big).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.pop();
    let cut = format!("{}\n", lines.join("\n"));
    fs::write(&big, &cut).unwrap();

    let loaded = super::manifest::read_manifest(&set, key_limits.max_manifest_bytes).unwrap();
    let mut manifest = loaded.manifest;
    let part_name = format!("parts/{}", big.file_name().unwrap().to_string_lossy());
    for entry in &mut manifest.entries {
        if entry.part == part_name {
            entry.sealed_sha256 = grdr_crypto::sha256_hex(cut.as_bytes());
            entry.sealed_size = u64::try_from(cut.len()).unwrap();
        }
    }
    let signed = super::manifest::SignedManifest::sign(manifest, &keypair).unwrap();
    super::manifest::write_manifest(&set, &signed).unwrap();

    assert!(verify_backup(&set, VerifyDepth::Structure).is_ok());
    assert_eq!(
        code_of(verify_backup(&set, VerifyDepth::Contents(&secret()))),
        CODE_BACKUP_TAMPERED
    );
}

#[test]
fn an_altered_manifest_fails_its_signature() {
    let (fx, _) = Fixture::backed_up();
    let path = fx.set().join("manifest.json");
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace("\"server_epoch\": 0", "\"server_epoch\": 9");
    fs::write(&path, text).unwrap();
    assert_eq!(
        code_of(verify_backup(&fx.set(), VerifyDepth::Structure)),
        CODE_BACKUP_MANIFEST
    );
}

#[test]
fn a_part_the_manifest_does_not_list_is_refused() {
    let (fx, _) = Fixture::backed_up();
    fs::write(fx.set().join("parts").join("99999999.sealed"), b"planted\n").unwrap();
    assert_eq!(
        code_of(verify_backup(&fx.set(), VerifyDepth::Structure)),
        CODE_BACKUP_TAMPERED
    );
}

#[test]
fn a_missing_part_is_refused() {
    let (fx, _) = Fixture::backed_up();
    fs::remove_file(first_part(&fx.set())).unwrap();
    assert_eq!(
        code_of(verify_backup(&fx.set(), VerifyDepth::Structure)),
        CODE_BACKUP_TAMPERED
    );
}

#[test]
fn the_wrong_passphrase_is_named_as_such_and_restores_nothing() {
    let (fx, _) = Fixture::backed_up();
    let wrong = BackupSecret::from_passphrase("another long passphrase", &backup_limits().unwrap())
        .unwrap();
    assert_eq!(
        code_of(verify_backup(&fx.set(), VerifyDepth::Contents(&wrong))),
        CODE_BACKUP_PASSPHRASE
    );
    let target = TestDir::new("restored");
    let result = restore_backup(&RestoreRequest {
        from_dir: &fx.set(),
        data_dir: &target.join("data"),
        secret: &wrong,
        now_ms: NOW_MS,
        replay: None,
    });
    assert_eq!(code_of(result), CODE_BACKUP_PASSPHRASE);
}

#[test]
fn a_short_passphrase_is_refused() {
    let limits = backup_limits().unwrap();
    assert_eq!(
        BackupSecret::from_passphrase("short", &limits)
            .unwrap_err()
            .code,
        CODE_BACKUP_PASSPHRASE
    );
}

#[test]
fn a_target_that_holds_files_is_refused() {
    let (fx, _) = Fixture::backed_up();
    let target = TestDir::new("restored");
    fs::write(target.join("keep.txt"), b"mine").unwrap();
    assert_eq!(
        code_of(fx.restore(target.path(), NOW_MS)),
        CODE_BACKUP_TARGET
    );
    assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"mine");
}

#[test]
fn a_backup_folder_that_holds_files_is_refused() {
    let fx = Fixture {
        data: TestDir::new("data"),
        out: TestDir::new("out"),
    };
    seed_data_dir(fx.data.path());
    fs::write(fx.out.join("old.txt"), b"x").unwrap();
    let result = create_backup(&CreateRequest {
        data_dir: fx.data.path(),
        out_dir: fx.out.path(),
        secret: &secret(),
        now_ms: NOW_MS,
    });
    assert_eq!(code_of(result), CODE_BACKUP_TARGET);
    assert_eq!(fs::read(fx.out.join("old.txt")).unwrap(), b"x");
}

#[test]
fn a_backup_folder_inside_the_data_directory_is_refused_unless_it_is_the_drill_scratch() {
    let data = TestDir::new("data");
    seed_data_dir(data.path());
    let inside = |name: &str| {
        create_backup(&CreateRequest {
            data_dir: data.path(),
            out_dir: &data.join(name),
            secret: &secret(),
            now_ms: NOW_MS,
        })
    };
    assert_eq!(code_of(inside("backups")), CODE_BACKUP_TARGET);
    assert!(!data.join("backups").exists());
    assert!(inside(&format!("{BACKUP_SCRATCH_DIR}/run-1")).is_ok());
}

#[test]
fn a_directory_without_a_server_is_refused_and_leaves_no_backup() {
    let data = TestDir::new("empty-data");
    let out = TestDir::new("out");
    let result = create_backup(&CreateRequest {
        data_dir: data.path(),
        out_dir: &out.join("set"),
        secret: &secret(),
        now_ms: NOW_MS,
    });
    assert_eq!(code_of(result), CODE_BACKUP_SOURCE);
    assert!(!out.join("set").exists());
}

#[test]
fn files_the_server_does_not_keep_are_reported_not_silently_dropped() {
    let data = TestDir::new("data");
    seed_data_dir(data.path());
    fs::write(data.join("notes.txt"), b"operator notes").unwrap();
    fs::create_dir_all(data.join(OUTBOX_SECRETS_DIR)).unwrap();
    fs::write(
        data.join(OUTBOX_SECRETS_DIR).join("sink"),
        b"sealed to host",
    )
    .unwrap();
    let out = TestDir::new("out");
    let receipt = create_backup(&CreateRequest {
        data_dir: data.path(),
        out_dir: &out.join("set"),
        secret: &secret(),
        now_ms: NOW_MS,
    })
    .unwrap();
    let names: Vec<&str> = receipt.excluded.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["notes.txt", OUTBOX_SECRETS_DIR]);
}

#[test]
fn a_stale_backup_needs_a_newer_state_log() {
    struct Recorder(RefCell<Vec<String>>);
    impl StateLogApplier for Recorder {
        fn apply(&self, _staged: &Path, record: &StateLogRecord) -> Result<(), CodedError> {
            let StateLogRecord::SessionContentKeyDestruction {
                root_session_id, ..
            } = record;
            self.0.borrow_mut().push(root_session_id.clone());
            Ok(())
        }
    }
    let (fx, _) = Fixture::backed_up();
    let later = NOW_MS + 36 * DAY_MS;
    let target = TestDir::new("restored");
    assert_eq!(
        code_of(fx.restore(&target.join("data"), later)),
        CODE_BACKUP_STALE
    );

    let log = TestDir::new("log");
    let dir = log.join("org=org-1/state-log");
    fs::create_dir_all(&dir).unwrap();
    for (id, session, at) in [("erasure-b", "sess-b", 20), ("erasure-a", "sess-a", 10)] {
        fs::write(
            dir.join(format!("{id}.json")),
            format!(
                r#"{{"kind":"session_content_key_destruction","organisation_id":"org-1","root_session_id":"{session}","reason":"subject erasure","erased_at_ms":{at},"destruction_record_id":"{id}"}}"#
            ),
        )
        .unwrap();
    }
    let recorder = Recorder(RefCell::new(Vec::new()));
    let restored = restore_backup(&RestoreRequest {
        from_dir: &fx.set(),
        data_dir: &target.join("data"),
        secret: &secret(),
        now_ms: later,
        replay: Some(StateLogReplay {
            source: log.path(),
            applier: &recorder,
        }),
    })
    .unwrap();
    assert_eq!(restored.replayed_records, 2);
    assert_eq!(
        *recorder.0.borrow(),
        ["sess-a", "sess-b"],
        "oldest erasure first"
    );
}

#[test]
fn a_failed_replay_places_nothing() {
    struct Refuses;
    impl StateLogApplier for Refuses {
        fn apply(&self, _staged: &Path, _record: &StateLogRecord) -> Result<(), CodedError> {
            Err(CodedError::new(CODE_BACKUP_REPLAY, "refused", "retry"))
        }
    }
    let (fx, _) = Fixture::backed_up();
    let log = TestDir::new("log");
    let dir = log.join("org=org-1/state-log");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("erasure-a.json"),
        r#"{"kind":"session_content_key_destruction","organisation_id":"org-1","root_session_id":"s","reason":"r","erased_at_ms":1,"destruction_record_id":"erasure-a"}"#,
    )
    .unwrap();
    let target = TestDir::new("restored");
    let result = restore_backup(&RestoreRequest {
        from_dir: &fx.set(),
        data_dir: &target.join("data"),
        secret: &secret(),
        now_ms: NOW_MS,
        replay: Some(StateLogReplay {
            source: log.path(),
            applier: &Refuses,
        }),
    });
    assert_eq!(code_of(result), CODE_BACKUP_REPLAY);
    assert_eq!(fs::read_dir(target.join("data")).unwrap().count(), 0);
}

#[test]
fn a_state_log_record_under_the_wrong_organisation_is_refused() {
    struct Never;
    impl StateLogApplier for Never {
        fn apply(&self, _staged: &Path, _record: &StateLogRecord) -> Result<(), CodedError> {
            Ok(())
        }
    }
    let (fx, _) = Fixture::backed_up();
    let log = TestDir::new("log");
    let dir = log.join("org=org-2/state-log");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("e.json"),
        r#"{"kind":"session_content_key_destruction","organisation_id":"org-1","root_session_id":"s","reason":"r","erased_at_ms":1,"destruction_record_id":"e"}"#,
    )
    .unwrap();
    let target = TestDir::new("restored");
    let result = restore_backup(&RestoreRequest {
        from_dir: &fx.set(),
        data_dir: &target.join("data"),
        secret: &secret(),
        now_ms: NOW_MS,
        replay: Some(StateLogReplay {
            source: log.path(),
            applier: &Never,
        }),
    });
    assert_eq!(code_of(result), CODE_BACKUP_REPLAY);
}

#[test]
fn entry_names_cannot_leave_the_state_layout() {
    for good in [
        RELATIONAL_FILE,
        "blobs/org=org-1/lake/segment-1.bin",
        SIGNING_KEY_FILE,
    ] {
        assert!(validate_entry_name(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "../escape",
        "blobs/../../escape",
        "blobs/",
        "blobs//x",
        "blobs/a\\b",
        "blobs/C:evil",
        "/etc/passwd",
        "relational.sqlite3/extra",
        "relational.sqlite3-wal",
        "server.lock",
        "outbox-secrets/key",
        "not-a-server-file",
        "backup-drill/x",
    ] {
        assert!(validate_entry_name(bad).is_err(), "{bad:?}");
    }
}
