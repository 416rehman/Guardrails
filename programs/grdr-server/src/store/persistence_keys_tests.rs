// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::{open_token, seal_token};
use grdr_jobs::SqliteJobJournal;
use grdr_ports::JobPort;
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::state_layout::{LAKE_KEK_FILE, ROOT_KEY_FILE, SIGNING_KEY_FILE};

use super::super::LeaseConfig;
use super::super::open::ClusterStore;
use super::*;
use crate::store::{BackendTrust, EmbeddedStorage};

const DOMAIN: &str = "lake.kek.v1";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "grdr-cluster-keys-{name}-{}",
            uuid::Uuid::now_v7().simple()
        )))
    }

    fn database(&self) -> PathBuf {
        self.0.join("shared.sqlite3")
    }

    fn replica(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn keys_config(&self, root_key: &str) -> String {
        serde_json::json!({
            "backend": "local",
            "key_file": self.0.join(root_key).display().to_string(),
        })
        .to_string()
    }

    fn jobs(&self) -> Arc<dyn JobPort + Send + Sync> {
        Arc::new(SqliteJobJournal::open(&self.0.join("jobs.sqlite3")).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_replica(
    scratch: &Scratch,
    name: &str,
    org: &OrgId,
    keys_config: &str,
) -> Result<ClusterStore, CodedError> {
    std::fs::create_dir_all(&scratch.0).unwrap();
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    EmbeddedStorage::open_replica_on_shared_database(
        &scratch.replica(name),
        &scratch.0,
        &scratch.database(),
        org,
        scratch.jobs(),
        LeaseConfig::shared(&limits),
        BackendTrust {
            keys_config: Some(keys_config),
            ..BackendTrust::default()
        },
    )
}

fn secrets_of(
    scratch: &Scratch,
    state_dir: &Path,
    org: &OrgId,
    keys_config: &str,
) -> ClusterSecrets {
    let relational = ServerRelational::Sqlite(Arc::new(
        SqliteRelationalStore::open(&scratch.database()).unwrap(),
    ));
    let port = open_back_end(state_dir, Some(keys_config)).unwrap();
    open_secrets(&relational, org, port.as_ref(), DOMAIN).unwrap()
}

#[test]
fn two_replicas_sign_and_unwrap_with_the_same_keys_and_keep_no_key_file() {
    let scratch = Scratch::new("shared");
    let config = scratch.keys_config("root.key");
    let org = OrgId::new("org-cluster-a").unwrap();
    let first = open_replica(&scratch, "a", &org, &config).unwrap();
    let second = open_replica(&scratch, "b", &org, &config).unwrap();
    assert_eq!(first.signing_key.key_id(), second.signing_key.key_id());
    assert_eq!(
        first.signing_key.public_key_b64(),
        second.signing_key.public_key_b64()
    );
    drop((first, second));

    let from_a = secrets_of(&scratch, &scratch.replica("a"), &org, &config);
    let from_b = secrets_of(&scratch, &scratch.replica("b"), &org, &config);
    let sealed = seal_token(&from_a.lake_kek, "lake", b"aad", b"event").unwrap();
    assert_eq!(
        open_token(&from_b.lake_kek, "lake", b"aad", &sealed).unwrap(),
        b"event"
    );

    for replica in ["a", "b"] {
        let dir = scratch.replica(replica);
        for secret_file in [SIGNING_KEY_FILE, LAKE_KEK_FILE, ROOT_KEY_FILE] {
            assert!(
                !dir.join(secret_file).exists(),
                "replica {replica} kept {secret_file}"
            );
        }
    }
    assert!(scratch.0.join("root.key").is_file());
}

#[test]
fn a_replica_on_another_root_key_refuses_to_start() {
    let scratch = Scratch::new("foreign");
    let org = OrgId::new("org-foreign").unwrap();
    let first = open_replica(&scratch, "a", &org, &scratch.keys_config("root.key")).unwrap();
    drop(first);
    let err = open_replica(&scratch, "b", &org, &scratch.keys_config("other-root.key"))
        .err()
        .unwrap();
    assert_eq!(err.code, grdr_ports::CODE_KEYS_CONFIG);
}

#[test]
fn unreadable_keys_settings_refuse_to_start() {
    let scratch = Scratch::new("settings");
    let org = OrgId::new("org-settings").unwrap();
    for bad in ["not json", r#"{"backend":"local","unknown":1}"#] {
        let err = open_replica(&scratch, "a", &org, bad).err().unwrap();
        assert_eq!(err.code, grdr_ports::CODE_KEYS_CONFIG, "{bad}");
    }
}

#[test]
fn destroying_one_organisation_secrets_leaves_another_intact() {
    use grdr_ports::{KvSnapshotRepo, TenantCtx};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct SharedKv(Mutex<BTreeMap<(String, String, String), String>>);

    impl KvSnapshotRepo for SharedKv {
        fn put_kv(
            &self,
            ctx: &SingleCtx,
            ns: &str,
            key: &str,
            val: &str,
        ) -> Result<(), CodedError> {
            self.0.lock().unwrap().insert(
                (
                    ctx.organisation_id().as_str().to_owned(),
                    ns.to_owned(),
                    key.to_owned(),
                ),
                val.to_owned(),
            );
            Ok(())
        }
        fn put_kv_if_unchanged(
            &self,
            ctx: &SingleCtx,
            ns: &str,
            key: &str,
            expected: Option<&str>,
            val: &str,
        ) -> Result<bool, CodedError> {
            let mut rows = self.0.lock().unwrap();
            let slot = (
                ctx.organisation_id().as_str().to_owned(),
                ns.to_owned(),
                key.to_owned(),
            );
            if rows.get(&slot).map(String::as_str) != expected {
                return Ok(false);
            }
            rows.insert(slot, val.to_owned());
            Ok(true)
        }
        fn get_kv(
            &self,
            ctx: &TenantCtx,
            ns: &str,
            key: &str,
        ) -> Result<Option<String>, CodedError> {
            let org = ctx.organisation_ids()[0].as_str().to_owned();
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(org, ns.to_owned(), key.to_owned()))
                .cloned())
        }
        fn list_kv(&self, ctx: &TenantCtx, ns: &str) -> Result<Vec<(String, String)>, CodedError> {
            let org = ctx.organisation_ids()[0].as_str();
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|((o, n, _), _)| o == org && n == ns)
                .map(|((_, _, k), v)| (k.clone(), v.clone()))
                .collect())
        }
        fn delete_kv(&self, ctx: &SingleCtx, ns: &str, key: &str) -> Result<(), CodedError> {
            self.0.lock().unwrap().remove(&(
                ctx.organisation_id().as_str().to_owned(),
                ns.to_owned(),
                key.to_owned(),
            ));
            Ok(())
        }
    }

    let scratch = Scratch::new("destroy");
    let state = scratch.replica("a");
    std::fs::create_dir_all(&state).unwrap();
    let port = open_back_end(&state, Some(&scratch.keys_config("root.key"))).unwrap();
    let kv = SharedKv::default();
    let org_a = OrgId::new("org-destroy-a").unwrap();
    let org_b = OrgId::new("org-destroy-b").unwrap();
    let recs_a = grdr_keys::KvSecretRecords::new(&kv, SingleCtx::new(org_a.clone()));
    let recs_b = grdr_keys::KvSecretRecords::new(&kv, SingleCtx::new(org_b.clone()));
    let sec_a = grdr_keys::ServerSecrets::open_or_create(port.as_ref(), &recs_a).unwrap();
    let sec_b = grdr_keys::ServerSecrets::open_or_create(port.as_ref(), &recs_b).unwrap();
    assert_ne!(sec_a.signing_key().key_id(), sec_b.signing_key().key_id());
    let b_key_id = sec_b.signing_key().key_id().to_owned();

    destroy_secrets(&kv, &org_a).unwrap();
    let ctx_a = TenantCtx::Single(SingleCtx::new(org_a));
    for secret in grdr_keys::ServerSecret::ALL {
        assert_eq!(
            kv.get_kv(
                &ctx_a,
                grdr_keys::SERVER_SECRETS_NAMESPACE,
                secret.record_name()
            )
            .unwrap(),
            None
        );
    }
    let after_b = grdr_keys::ServerSecrets::open_or_create(port.as_ref(), &recs_b).unwrap();
    assert_eq!(after_b.signing_key().key_id(), b_key_id);
}

#[test]
fn without_settings_the_back_end_is_the_local_root_key_in_the_state_directory() {
    let scratch = Scratch::new("default");
    let state = scratch.replica("a");
    std::fs::create_dir_all(&state).unwrap();
    open_back_end(&state, None).unwrap();
    assert!(state.join(ROOT_KEY_FILE).is_file());
}
