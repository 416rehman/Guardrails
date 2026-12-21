// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A server that starts while its relational store is unreachable runs on the runtime settings
//! revision it saved locally (`20-O-3`), refuses to change them, never writes `signing.key` or
//! `lake.kek` on cluster replicas, and never starts on a snapshot it cannot trust.

use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_ports::ProfileKind;
use grdr_rel_postgres::{CODE_PG_UNREACHABLE, CODE_PG_WIRE};
use grdr_server_config::state_layout::{LAKE_KEK_FILE, ROOT_KEY_FILE, SIGNING_KEY_FILE};

use super::operator_ceiling::OperatorCeiling;
use super::operator_realm::seed::seeded_operator_governance;
use super::operator_realm::{OperatorAuditSpec, RealmSource};
use super::persistence::SnapshotKey;
use super::runtime_snapshot::{RUNTIME_SETTINGS_FILE, RuntimeSnapshots};
use super::surfaces_types::{ConfigRevLifecycle, OperatorGovernanceState};
use super::{AppState, BackendTrust, CODE_OPERATOR_STORE_UNAVAILABLE, SeedMode, StorageBackend};

const SNAPSHOT_MAX_BYTES: u64 = 65_536;
const UNREACHABLE_DSN: &str = "postgres://grdr@127.0.0.1:1/grdr?sslmode=verify-full";
const UNREACHABLE_OPERATOR_DSN: &str =
    "postgres://grdr_operator@127.0.0.1:1/grdr?sslmode=verify-full";

struct Site {
    root: PathBuf,
    backend: StorageBackend,
    root_key: PathBuf,
    keys_config: String,
}

impl Site {
    fn new(name: &str) -> Self {
        let root = crate::boot_config::private_test_base_dir()
            .join(format!("grdr-snapshot-boot-{name}-{}", std::process::id()));
        crate::boot_config::create_private_scratch_dir(&root);
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let root_key = root.join("root.key");
        let keys_config = keys_config_for(&root_key);
        let backend = StorageBackend::Ha {
            postgres_dsn: UNREACHABLE_DSN.to_owned().into(),
            operator_postgres_dsn: UNREACHABLE_OPERATOR_DSN.to_owned().into(),
            lake: grdr_server_config::ClusterLake::Dir(root.join("objects")),
            state_dir,
        };
        Self {
            root,
            backend,
            root_key,
            keys_config,
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    fn snapshot_file(&self) -> PathBuf {
        self.state_dir().join(RUNTIME_SETTINGS_FILE)
    }

    fn save(&self, governance: &OperatorGovernanceState) {
        RuntimeSnapshots::for_backend(
            &self.backend,
            Some(&self.keys_config),
            None,
            SNAPSHOT_MAX_BYTES,
        )
        .record(governance);
    }

    fn trust(&self) -> BackendTrust<'_> {
        BackendTrust {
            keys_config: Some(&self.keys_config),
            ..BackendTrust::default()
        }
    }

    fn start(&self) -> Result<AppState, CodedError> {
        AppState::init_with_boot_trust(
            ProfileKind::Ha,
            self.backend.clone(),
            SeedMode::Empty,
            self.trust(),
        )
    }

    fn assert_no_local_secret_files(&self) {
        let dir = self.state_dir();
        for name in [SIGNING_KEY_FILE, LAKE_KEK_FILE, ROOT_KEY_FILE] {
            assert!(!dir.join(name).exists(), "cluster replica kept {name}");
        }
    }
}

fn keys_config_for(root_key: &Path) -> String {
    serde_json::json!({
        "backend": "local",
        "key_file": root_key.display().to_string(),
    })
    .to_string()
}

/// An applied revision that narrows capture, as an operator would have applied it.
fn narrowed_governance() -> OperatorGovernanceState {
    let defaults = super::defaults_source::default_store_defaults();
    let mut governance =
        seeded_operator_governance(jiff::Timestamp::now(), &defaults.config).unwrap();
    let mut applied = governance.revisions.remove(0);
    applied.revision_id = "cfg-rev-7".to_owned();
    applied.version = 7;
    applied.config.revision_id = "cfg-rev-7".to_owned();
    applied.config.version = 7;
    applied.config.privacy_profile = "works-council".to_owned();
    applied.config.otlp_enabled = false;
    applied.state = ConfigRevLifecycle::Applied;
    governance.current = applied.config.clone();
    governance.revisions = vec![applied];
    governance
}

pub(crate) fn snapshot_only_state_for_tests() -> AppState {
    let site = Site::new(&uuid::Uuid::now_v7().simple().to_string());
    site.save(&narrowed_governance());
    site.start().unwrap()
}

fn remove(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn an_unreachable_store_starts_the_server_on_its_saved_revision() {
    let site = Site::new("saved");
    let governance = narrowed_governance();
    site.save(&governance);

    let state = site.start().expect("starts on the saved revision");

    site.assert_no_local_secret_files();
    assert_eq!(state.snapshot_only_revision(), Some("cfg-rev-7"));
    let (_, running) = state
        .operator_realm
        .snapshot_governance(&state.operator_kv)
        .unwrap();
    assert_eq!(running.current, governance.current);
    assert_eq!(running.revisions.len(), 1);
    let held = state.inner.read().await.held_ceiling.effective();
    assert_eq!(held, OperatorCeiling::from_snapshot(&governance.current));
    assert_eq!(
        state.storage_mode().await.unwrap_err().code,
        CODE_PG_UNREACHABLE,
        "readiness reports the store, not the saved revision"
    );
    remove(&site.root);
}

#[tokio::test]
async fn a_server_on_its_saved_revision_cannot_change_settings() {
    let site = Site::new("frozen");
    site.save(&narrowed_governance());
    let state = site.start().unwrap();
    assert!(matches!(
        state.operator_realm.source(),
        RealmSource::LocalSnapshot { revision_id } if revision_id == "cfg-rev-7"
    ));

    let spec = OperatorAuditSpec {
        actor: "op".into(),
        kind: "operator.test".into(),
        summary: "must not be recorded".into(),
        target: "target".into(),
    };
    let refused = state
        .operator_realm
        .record_audit(&state.operator_kv, &spec)
        .await;
    assert_eq!(refused.unwrap_err().code, CODE_OPERATOR_STORE_UNAVAILABLE);
    remove(&site.root);
}

#[test]
fn an_unreachable_store_without_a_saved_revision_stops_the_start() {
    let site = Site::new("unsaved");
    assert_eq!(
        site.start().err().map(|e| e.code),
        Some(CODE_PG_UNREACHABLE.to_owned())
    );
    assert!(!site.root_key.exists());
    site.assert_no_local_secret_files();
    remove(&site.root);
}

#[test]
fn an_edited_snapshot_is_never_run_on() {
    let site = Site::new("edited");
    site.save(&narrowed_governance());
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(site.snapshot_file()).unwrap()).unwrap();
    let ct = envelope["wrapped"]["ciphertext"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bytes = ct.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    envelope["wrapped"]["ciphertext"] =
        serde_json::Value::String(String::from_utf8(bytes).unwrap());
    std::fs::write(site.snapshot_file(), serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert_eq!(
        site.start().err().map(|e| e.code),
        Some(CODE_STORE_CORRUPT.to_owned())
    );
    site.assert_no_local_secret_files();
    remove(&site.root);
}

#[test]
fn a_snapshot_from_another_server_is_never_run_on() {
    let site = Site::new("foreign");
    let other_key = site.root.join("other-root.key");
    let other_config = keys_config_for(&other_key);
    RuntimeSnapshots::for_backend(&site.backend, Some(&other_config), None, SNAPSHOT_MAX_BYTES)
        .record(&narrowed_governance());
    assert!(site.snapshot_file().exists());
    SnapshotKey::for_backend(&site.state_dir(), Some(&site.keys_config))
        .init_port_for_test()
        .unwrap();
    assert_eq!(
        site.start().err().map(|e| e.code),
        Some(CODE_STORE_CORRUPT.to_owned())
    );
    site.assert_no_local_secret_files();
    remove(&site.root);
}

#[test]
fn a_missing_root_key_stops_the_start_without_creating_one() {
    let site = Site::new("missing-root");
    site.save(&narrowed_governance());
    std::fs::remove_file(&site.root_key).unwrap();
    assert!(site.start().is_err());
    assert!(!site.root_key.exists());
    site.assert_no_local_secret_files();
    remove(&site.root);
}

#[test]
fn retry_skips_snapshot_and_key_port_while_store_is_unreachable() {
    let site = Site::new("retry-skips-keys");
    site.save(&narrowed_governance());
    let degraded = site.start().expect("initial boot falls back to snapshot");
    assert!(degraded.snapshot_only_revision().is_some());
    std::fs::remove_file(&site.root_key).unwrap();
    let err = AppState::retry_init_with_boot_trust(
        ProfileKind::Ha,
        site.backend.clone(),
        SeedMode::Empty,
        site.trust(),
    )
    .err()
    .expect("retry reports unreachable store without touching keys");
    assert_eq!(err.code, CODE_PG_UNREACHABLE);
    assert!(!site.root_key.exists());
    site.assert_no_local_secret_files();
    remove(&site.root);
}

#[test]
fn a_tls_refusal_stops_the_start_instead_of_using_the_snapshot() {
    use std::io::{Read as _, Write as _};
    let site = Site::new("tls-refused");
    site.save(&narrowed_governance());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut req = [0u8; 8];
        sock.read_exact(&mut req).unwrap();
        sock.write_all(b"N").unwrap();
    });
    let backend = StorageBackend::Ha {
        postgres_dsn: format!("postgres://grdr@{addr}/grdr?sslmode=verify-full").into(),
        operator_postgres_dsn: format!("postgres://grdr_operator@{addr}/grdr?sslmode=verify-full")
            .into(),
        lake: grdr_server_config::ClusterLake::Dir(site.root.join("objects")),
        state_dir: site.state_dir(),
    };
    let err =
        AppState::init_with_boot_trust(ProfileKind::Ha, backend, SeedMode::Empty, site.trust())
            .err()
            .expect("TLS refusal stops the start");
    assert_eq!(err.code, CODE_PG_WIRE);
    srv.join().unwrap();
    remove(&site.root);
}

#[test]
fn only_an_unreachable_store_is_covered_by_the_snapshot() {
    let site = Site::new("misconfigured");
    site.save(&narrowed_governance());
    let backend = StorageBackend::Ha {
        postgres_dsn: "not a dsn".to_owned().into(),
        operator_postgres_dsn: UNREACHABLE_OPERATOR_DSN.to_owned().into(),
        lake: grdr_server_config::ClusterLake::Dir(site.root.join("objects")),
        state_dir: site.state_dir(),
    };
    let err =
        AppState::init_with_boot_trust(ProfileKind::Ha, backend, SeedMode::Empty, site.trust())
            .err()
            .expect("a configuration error stops the start");
    assert_ne!(err.code, CODE_PG_WIRE);
    remove(&site.root);
}
