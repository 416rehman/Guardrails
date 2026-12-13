// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

#[test]
fn the_file_bound_covers_the_largest_version_entry() {
    let mut keys = RootKeys::new();
    for v in (u32::MAX - 9)..=u32::MAX {
        keys.insert(v, generate_key().unwrap());
    }
    let dir = std::env::temp_dir().join(format!("grdr-keys-bound-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bound.key");
    let _ = std::fs::remove_file(&path);
    assert!(write_keys(&path, &keys, true, max_root_key_file_bytes(10)).unwrap());
    assert_eq!(
        read_keys(&path, max_root_key_file_bytes(10))
            .unwrap()
            .unwrap()
            .len(),
        10
    );
}

#[test]
fn root_wrap_reloads_versions_rotated_by_another_handle() {
    let dir = std::env::temp_dir().join(format!("grdr-keys-reload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("root.key");
    let writer = LocalRootKeys::open(LocalRootSource::File(path.clone()), 16).unwrap();
    let reader = LocalRootKeys::open(LocalRootSource::File(path), 16).unwrap();

    let next_version = writer.rotate_root().unwrap();
    assert_eq!(next_version, 2);
    let binding = RootBinding {
        organisation: "org-test",
        kek_version: 1,
    };
    let wrapped = reader
        .root_wrap(&binding, b"secret-kek-32-bytes-placeholder!")
        .unwrap();
    assert!(wrapped.ciphertext.starts_with("v2."), "{wrapped:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_rotate_root_and_reload_never_stick_on_stale_stamp() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-keys-concurrent-reload-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("root.key");
    let writer =
        std::sync::Arc::new(LocalRootKeys::open(LocalRootSource::File(path.clone()), 64).unwrap());
    let reader =
        std::sync::Arc::new(LocalRootKeys::open(LocalRootSource::File(path.clone()), 64).unwrap());
    let shared = std::sync::Arc::clone(&writer);
    let latest_ct: Mutex<Option<WrappedRootSecret>> = Mutex::new(None);
    let binding = RootBinding {
        organisation: "org-test",
        kek_version: 1,
    };
    let barrier = std::sync::Barrier::new(4);
    let rotations = 20u32;

    std::thread::scope(|s| {
        let w = &writer;
        let ct_ref = &latest_ct;
        let b = &barrier;
        s.spawn(move || {
            b.wait();
            for _ in 0..rotations {
                w.rotate_root().unwrap();
                let wrapped = w
                    .root_wrap(&binding, b"latest-secret-32-bytes-000000000")
                    .unwrap();
                *ct_ref.lock().unwrap() = Some(wrapped);
                std::thread::yield_now();
            }
        });

        for _ in 0..2 {
            let r = &reader;
            let ct_ref = &latest_ct;
            let b = &barrier;
            s.spawn(move || {
                b.wait();
                for _ in 0..80 {
                    let wrapped = r
                        .root_wrap(&binding, b"reader-secret-32-bytes-000000000")
                        .unwrap();
                    assert_eq!(
                        r.root_unwrap(&binding, &wrapped).unwrap().expose(),
                        b"reader-secret-32-bytes-000000000"
                    );
                    if let Some(ct) = ct_ref.lock().unwrap().clone() {
                        assert_eq!(
                            r.root_unwrap(&binding, &ct).unwrap().expose(),
                            b"latest-secret-32-bytes-000000000"
                        );
                    }
                }
            });
        }

        let sh = &shared;
        let b = &barrier;
        s.spawn(move || {
            b.wait();
            for _ in 0..80 {
                let wrapped = sh
                    .root_wrap(&binding, b"shared-secret-32-bytes-000000000")
                    .unwrap();
                assert_eq!(
                    sh.root_unwrap(&binding, &wrapped).unwrap().expose(),
                    b"shared-secret-32-bytes-000000000"
                );
            }
        });
    });

    let expected_prefix = format!("v{}.", rotations + 1);
    let final_reader_wrap = reader.root_wrap(&binding, b"final").unwrap();
    assert!(
        final_reader_wrap.ciphertext.starts_with(&expected_prefix),
        "reader stuck on stale version: {final_reader_wrap:?}"
    );
    let final_writer_wrap = writer.root_wrap(&binding, b"final-writer").unwrap();
    assert!(final_writer_wrap.ciphertext.starts_with(&expected_prefix));
    assert_eq!(
        reader
            .root_unwrap(&binding, &final_writer_wrap)
            .unwrap()
            .expose(),
        b"final-writer"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_existing_refuses_missing_file_without_creating_anything() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-keys-existing-only-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let key_path = dir.join("root.key");
    assert_eq!(
        LocalRootKeys::open_existing(LocalRootSource::File(key_path.clone()), 16)
            .err()
            .unwrap()
            .failure,
        grdr_ports::KeyFailure::Invalid
    );
    assert!(!dir.exists());

    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(
        LocalRootKeys::open_existing(LocalRootSource::File(key_path.clone()), 16)
            .err()
            .unwrap()
            .failure,
        grdr_ports::KeyFailure::Invalid
    );
    assert!(!key_path.exists());
    assert!(!lock_file_path(&key_path).exists());

    let created = LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 16).unwrap();
    let opened = LocalRootKeys::open_existing(LocalRootSource::File(key_path), 16).unwrap();
    assert_eq!(opened.key_ref(), created.key_ref());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_existing_and_open_create_lock_file_when_absent_and_sync_with_rotate() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-keys-post-migrate-lock-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let key_path = dir.join("root.key");
    let lock_path = lock_file_path(&key_path);
    let created = LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 64).unwrap();
    let expected_ref = created.key_ref().to_owned();
    drop(created);

    std::fs::remove_file(&lock_path).unwrap();
    assert!(!lock_path.exists());
    let opened_existing =
        LocalRootKeys::open_existing(LocalRootSource::File(key_path.clone()), 64).unwrap();
    assert_eq!(opened_existing.key_ref(), expected_ref);
    assert!(lock_path.is_file());
    drop(opened_existing);

    std::fs::remove_file(&lock_path).unwrap();
    assert!(!lock_path.exists());
    let reopened = LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 64).unwrap();
    assert_eq!(reopened.key_ref(), expected_ref);
    assert!(lock_path.is_file());
    drop(reopened);

    std::fs::remove_file(&lock_path).unwrap();
    let binding = RootBinding {
        organisation: "org-test",
        kek_version: 1,
    };
    let latest_ct: Mutex<Option<WrappedRootSecret>> = Mutex::new(None);
    let key_path_ref = &key_path;
    let expected_ref_str = expected_ref.as_str();
    let binding_ref = &binding;
    let latest_ct_ref = &latest_ct;
    let barrier = std::sync::Barrier::new(3);
    let barrier_ref = &barrier;
    std::thread::scope(|s| {
        s.spawn(move || {
            barrier_ref.wait();
            for _ in 0..16 {
                let port =
                    LocalRootKeys::open_existing(LocalRootSource::File(key_path_ref.clone()), 64)
                        .unwrap();
                port.rotate_root().unwrap();
                let wrapped = port
                    .root_wrap(binding_ref, b"rotated-secret-32-bytes-00000000")
                    .unwrap();
                *latest_ct_ref.lock().unwrap() = Some(wrapped);
            }
        });
        for idx in 0..2 {
            s.spawn(move || {
                barrier_ref.wait();
                for iter in 0..24 {
                    let port = if (idx + iter) % 2 == 0 {
                        LocalRootKeys::open_existing(
                            LocalRootSource::File(key_path_ref.clone()),
                            64,
                        )
                        .unwrap()
                    } else {
                        LocalRootKeys::open(LocalRootSource::File(key_path_ref.clone()), 64)
                            .unwrap()
                    };
                    assert_eq!(port.key_ref(), expected_ref_str);
                    if let Some(ct) = latest_ct_ref.lock().unwrap().clone() {
                        assert_eq!(
                            port.root_unwrap(binding_ref, &ct).unwrap().expose(),
                            b"rotated-secret-32-bytes-00000000"
                        );
                    }
                }
            });
        }
    });

    assert!(lock_path.is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

fn fresh_test_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "grdr-keys-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn non_regular_and_insecure_lock_files_are_refused_without_writing_key() {
    let dir = fresh_test_dir("bad-lock");
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("root.key");
    let lock_path = lock_file_path(&key_path);

    // A directory in place of `<key>.lock` must refuse before `<key>` is written and must not
    // be masked by `open_existing` when `<key>` is missing.
    std::fs::create_dir_all(&lock_path).unwrap();
    assert_eq!(
        LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 16)
            .err()
            .unwrap()
            .failure,
        grdr_ports::KeyFailure::Invalid
    );
    assert!(!key_path.exists());
    let existing_dir_err =
        LocalRootKeys::open_existing(LocalRootSource::File(key_path.clone()), 16)
            .err()
            .unwrap();
    assert!(
        !existing_dir_err.error.message.contains("does not exist"),
        "invalid lock file should not be masked: {existing_dir_err:?}"
    );
    assert!(!key_path.exists());
    std::fs::remove_dir(&lock_path).unwrap();

    // A pre-existing lock file with ambient/inherited permissions must be refused before `<key>`
    // is generated or written.
    std::fs::write(&lock_path, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 16).is_err());
    assert!(!key_path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_local_root_creates_owner_only_parent_dir_and_lock_file() {
    let base = fresh_test_dir("private-create");
    let nested = base.join("state");
    let key_path = nested.join("root.key");
    let lock_path = lock_file_path(&key_path);
    let _port = LocalRootKeys::open(LocalRootSource::File(key_path), 16).unwrap();
    grdr_crypto::verify_private_dir_permissions(&nested, KeyFileScope::User).unwrap();
    grdr_crypto::verify_key_file_permissions(&lock_path, KeyFileScope::User).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn junction_lock_file_and_junction_ancestor_are_refused_without_writing_key() {
    let base = fresh_test_dir("junction-lock");
    let state = base.join("state");
    let target = base.join("target");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&target).unwrap();

    let key_path = state.join("root.key");
    let lock_path = lock_file_path(&key_path);
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&lock_path)
        .arg(&target)
        .status()
        .unwrap();
    if status.success() {
        assert!(LocalRootKeys::open(LocalRootSource::File(key_path.clone()), 16).is_err());
        assert!(!key_path.exists());
        let existing_err =
            LocalRootKeys::open_existing(LocalRootSource::File(key_path.clone()), 16)
                .err()
                .unwrap();
        assert!(
            !existing_err.error.message.contains("does not exist"),
            "junction lock file must not be masked: {existing_err:?}"
        );
        assert!(!key_path.exists());
        let _ = std::fs::remove_dir(&lock_path);
    }

    let junc_dir = base.join("junc-dir");
    let dir_status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc_dir)
        .arg(&target)
        .status()
        .unwrap();
    if dir_status.success() {
        let junc_key = junc_dir.join("root.key");
        assert!(LocalRootKeys::open(LocalRootSource::File(junc_key.clone()), 16).is_err());
        assert!(!target.join("root.key").exists());
        assert!(LocalRootKeys::open_existing(LocalRootSource::File(junc_key), 16).is_err());
        let _ = std::fs::remove_dir(&junc_dir);
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn symlink_and_fifo_lock_files_are_refused_without_writing_key() {
    let base = fresh_test_dir("unix-bad-lock");
    std::fs::create_dir_all(&base).unwrap();
    let target = base.join("outside.lock");
    std::fs::write(&target, b"").unwrap();

    // Symlinked `<key>.lock` (both live and dangling) must refuse before writing `<key>`.
    let sym_dir = base.join("sym");
    std::fs::create_dir_all(&sym_dir).unwrap();
    let sym_key = sym_dir.join("root.key");
    let sym_lock = lock_file_path(&sym_key);
    std::os::unix::fs::symlink(&target, &sym_lock).unwrap();
    assert!(LocalRootKeys::open(LocalRootSource::File(sym_key.clone()), 16).is_err());
    assert!(!sym_key.exists());
    let existing_sym_err = LocalRootKeys::open_existing(LocalRootSource::File(sym_key.clone()), 16)
        .err()
        .unwrap();
    assert!(
        !existing_sym_err.error.message.contains("does not exist"),
        "symlink lock file must not be masked: {existing_sym_err:?}"
    );
    assert!(!sym_key.exists());

    let dangling_dir = base.join("dangling");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    let dangling_key = dangling_dir.join("root.key");
    let dangling_lock = lock_file_path(&dangling_key);
    std::os::unix::fs::symlink(base.join("nonexistent"), &dangling_lock).unwrap();
    assert!(LocalRootKeys::open(LocalRootSource::File(dangling_key.clone()), 16).is_err());
    assert!(!dangling_key.exists());
    assert!(LocalRootKeys::open_existing(LocalRootSource::File(dangling_key), 16).is_err());

    // Symlinked `<key>` must return `None` from `file_stamp` and be refused on reload.
    let real_dir = base.join("real");
    let real_key = real_dir.join("root.key");
    let real_port = LocalRootKeys::open(LocalRootSource::File(real_key.clone()), 16).unwrap();
    assert!(file_stamp(&real_key).is_some());
    let moved_key = base.join("moved.key");
    std::fs::rename(&real_key, &moved_key).unwrap();
    std::os::unix::fs::symlink(&moved_key, &real_key).unwrap();
    assert!(file_stamp(&real_key).is_none());
    let binding = RootBinding {
        organisation: "org-test",
        kek_version: 1,
    };
    assert!(real_port.root_wrap(&binding, b"secret").is_err());

    // FIFO `<key>.lock` must fail closed without blocking and never create `<key>`.
    let fifo_dir = base.join("fifo");
    std::fs::create_dir_all(&fifo_dir).unwrap();
    let fifo_key = fifo_dir.join("root.key");
    let fifo_lock = lock_file_path(&fifo_key);
    if std::process::Command::new("mkfifo")
        .arg(&fifo_lock)
        .status()
        .is_ok_and(|s| s.success())
    {
        assert!(LocalRootKeys::open(LocalRootSource::File(fifo_key.clone()), 16).is_err());
        assert!(!fifo_key.exists());
        assert!(LocalRootKeys::open_existing(LocalRootSource::File(fifo_key), 16).is_err());
    }
    let _ = std::fs::remove_dir_all(&base);
}
