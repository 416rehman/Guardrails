// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

const DEVICE_ID: &str = "dev-engine-snapshot";

struct Dirs {
    root: PathBuf,
    data: PathBuf,
    state: PathBuf,
}

impl Dirs {
    fn create() -> Self {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-engine-snapshot-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data = root.join("data");
        let state = root.join("state");
        ensure_dir_secure(&data, false, crate::dir_guard::DirTrust::UserOwned).unwrap();
        ensure_dir_secure(&state, true, crate::dir_guard::DirTrust::UserOwned).unwrap();
        Self { root, data, state }
    }

    fn snapshot_path(&self) -> PathBuf {
        engine_state_dir(&self.state).join(ENGINE_SNAPSHOT_FILE)
    }

    fn hwm_path(&self) -> PathBuf {
        self.data.join(ENGINE_SNAPSHOT_HWM_FILE)
    }

    fn persist(&self, key: &SigningKeypair, epoch: u64, body: &[u8]) {
        persist_encrypted_engine_snapshot(
            &self.data,
            &self.state,
            key,
            DEVICE_ID,
            epoch,
            crate::dir_guard::DirTrust::UserOwned,
            body,
        )
        .unwrap();
    }

    fn load(&self, key: &SigningKeypair) -> Result<Option<serde_json::Value>, String> {
        load_encrypted_engine_snapshot(
            &self.data,
            &self.state,
            key,
            DEVICE_ID,
            crate::dir_guard::DirTrust::UserOwned,
        )
    }
}

impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn first_run_without_engine_snapshot_or_hwm_loads_nothing() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    assert_eq!(dirs.load(&key).unwrap(), None);
}

#[test]
fn older_engine_snapshot_replayed_after_hwm_deleted_is_refused() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"first"}"#);
    dirs.persist(&key, 1, br#"{"baseline":"old"}"#);
    let old_snapshot = std::fs::read(dirs.snapshot_path()).unwrap();
    dirs.persist(&key, 2, br#"{"baseline":"new"}"#);
    assert_eq!(
        dirs.load(&key).unwrap(),
        Some(serde_json::json!({"baseline": "new"}))
    );

    std::fs::write(dirs.snapshot_path(), &old_snapshot).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let err = dirs.load(&key).unwrap_err();
    assert!(err.starts_with("GRDR-DAEM-0001"), "{err}");
    assert!(err.contains("without its signed HWM"), "{err}");
    assert_eq!(std::fs::read(dirs.snapshot_path()).unwrap(), old_snapshot);
}

#[test]
fn first_engine_snapshot_put_back_after_later_saves_is_not_restored() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"first"}"#);
    let first_snapshot = std::fs::read(dirs.snapshot_path()).unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"second"}"#);

    std::fs::write(dirs.snapshot_path(), &first_snapshot).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    assert_eq!(dirs.load(&key).unwrap(), None);
}

#[test]
fn first_engine_snapshot_whose_hwm_write_was_interrupted_is_rebuilt() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"only"}"#);
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    assert_eq!(dirs.load(&key).unwrap(), None);
    dirs.persist(&key, 2, br#"{"baseline":"next"}"#);
    assert_eq!(
        dirs.load(&key).unwrap(),
        Some(serde_json::json!({"baseline": "next"}))
    );
}

#[test]
fn first_engine_snapshot_without_hwm_must_still_open() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"only"}"#);
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    let other_key = SigningKeypair::generate().unwrap();
    let err = dirs.load(&other_key).unwrap_err();
    assert!(err.contains("decrypt engine.snapshot failed"), "{err}");
}

#[test]
fn engine_snapshot_from_prior_lineage_at_hwm_plus_one_is_refused() {
    let dirs = Dirs::create();
    let key = SigningKeypair::generate().unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"old-1"}"#);
    dirs.persist(&key, 1, br#"{"baseline":"old-2"}"#);
    let old_seq2 = std::fs::read(dirs.snapshot_path()).unwrap();

    std::fs::remove_file(dirs.snapshot_path()).unwrap();
    std::fs::remove_file(dirs.hwm_path()).unwrap();
    dirs.persist(&key, 1, br#"{"baseline":"fresh-1"}"#);

    std::fs::write(dirs.snapshot_path(), &old_seq2).unwrap();
    let err = dirs.load(&key).unwrap_err();
    assert!(err.starts_with("GRDR-DAEM-0001"), "{err}");
    assert!(err.contains("lineage mismatch"), "{err}");
}
