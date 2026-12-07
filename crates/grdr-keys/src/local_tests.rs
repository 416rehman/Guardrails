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
