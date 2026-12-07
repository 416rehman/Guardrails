// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a server keeps its files. `grdr-server` opens these names and `grdr server
//! migrate` moves them, so both read this one declaration.

use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_model::CodedError;
use grdr_ports::{JobPort, LeaseState};

pub const RELATIONAL_FILE: &str = "relational.sqlite3";
pub const BUS_FILE: &str = "bus.sqlite3";
pub const BLOBS_DIR: &str = "blobs";
pub const SIGNING_KEY_FILE: &str = "signing.key";
pub const LAKE_KEK_FILE: &str = "lake.kek";
pub const DEPLOYMENT_ID_FILE: &str = "deployment.id";
/// The secret enrolment keys are stored as keyed digests under, apart from the fleet key.
pub const ENROLMENT_DIGEST_KEY_FILE: &str = "enrolment-digest.key";
pub const FEDERATION_FILE: &str = "federation.json";
pub const RESPOND_FILE: &str = "respond-ops.json";
pub const LAKE_CATALOGUE_FILE: &str = "lake-catalogue.sqlite3";
pub const JOBS_FILE: &str = "jobs.sqlite3";
pub const OUTBOX_JOBS_FILE: &str = "outbox-jobs.sqlite3";
pub const OUTBOX_SECRETS_DIR: &str = "outbox-secrets";
/// Locked by the running server ([`crate::dir_lock::DirLock`]).
pub const SERVER_LOCK_FILE: &str = "server.lock";
/// Outbox tables holding operator state that a cluster outbox cannot take over yet.
pub const OUTBOX_OPERATOR_TABLES: &[&str] =
    &["outbox_destination", "outbox_dlq", "outbox_org_egress"];
/// Subdirectories of `server.data_dir` when no object-store directory is configured.
pub const CLUSTER_STATE_SUBDIR: &str = "state";
pub const CLUSTER_OBJECTS_SUBDIR: &str = "blobs";

/// The lease held by the one server process that writes the event store: in `jobs.sqlite3`
/// for the embedded profile, in the database lease table for the cluster profiles.
pub const EVENT_STORE_LEASE: &str = "event-store";
/// The deployment-scoped lease `grdr server migrate` holds in the target database until the
/// import completes; a cluster server refuses to start while it is held.
pub const IMPORT_LEASE: &str = "server-migrate-import";
pub const CODE_IMPORT_UNFINISHED: &str = "GRDR-STORE-0004";

/// SQLite files that sit next to a database while it is open or after a crash.
const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// Everything an embedded server keeps in `server.data_dir`.
pub const EMBEDDED_LAYOUT: &[LayoutEntry] = &[
    LayoutEntry {
        name: RELATIONAL_FILE,
        kind: EntryKind::Sqlite,
        migration: Migration::Rows,
    },
    LayoutEntry {
        name: BUS_FILE,
        kind: EntryKind::Sqlite,
        migration: Migration::Bus,
    },
    LayoutEntry {
        name: BLOBS_DIR,
        kind: EntryKind::Dir,
        migration: Migration::Objects,
    },
    LayoutEntry {
        name: SIGNING_KEY_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: LAKE_KEK_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: DEPLOYMENT_ID_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: ENROLMENT_DIGEST_KEY_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: FEDERATION_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: RESPOND_FILE,
        kind: EntryKind::File,
        migration: Migration::Copy(ClusterHome::ObjectStoreDir),
    },
    LayoutEntry {
        name: LAKE_CATALOGUE_FILE,
        kind: EntryKind::Sqlite,
        migration: Migration::Copy(ClusterHome::StateDir),
    },
    LayoutEntry {
        name: JOBS_FILE,
        kind: EntryKind::Sqlite,
        migration: Migration::Jobs,
    },
    LayoutEntry {
        name: OUTBOX_JOBS_FILE,
        kind: EntryKind::Sqlite,
        migration: Migration::Outbox,
    },
    LayoutEntry {
        name: OUTBOX_SECRETS_DIR,
        kind: EntryKind::Dir,
        migration: Migration::HostBound,
    },
    LayoutEntry {
        name: SERVER_LOCK_FILE,
        kind: EntryKind::File,
        migration: Migration::Runtime,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Sqlite,
    Dir,
}

/// Where an `ha` or `distributed` server reads an entry from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterHome {
    StateDir,
    ObjectStoreDir,
}

/// How an embedded entry reaches a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Migration {
    /// Relational rows, copied through the repository ports into PostgreSQL.
    Rows,
    /// Copied unchanged into its cluster home.
    Copy(ClusterHome),
    /// Lake and archive objects, copied under the same keys into the object store.
    Objects,
    /// The log bus: copied into the state directory for `ha`, its unconsumed tail replayed
    /// onto NATS JetStream for `distributed`.
    Bus,
    /// The export outbox; clusters keep it in PostgreSQL, so it must hold no destinations,
    /// dead letters or egress settings to move.
    Outbox,
    /// Secrets sealed to this host's keystore; they cannot be opened on another machine.
    HostBound,
    /// Jobs and their steps, copied through the job port into the cluster database, whose
    /// fence sequence is then raised past every fence the embedded install issued.
    Jobs,
    /// Exists only while a server runs; nothing moves.
    Runtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutEntry {
    pub name: &'static str,
    pub kind: EntryKind,
    pub migration: Migration,
}

/// The object-store and state directories of an `ha` or `distributed` server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterDirs {
    pub object_store_dir: PathBuf,
    pub state_dir: PathBuf,
}

/// The deployment id that devices pin, generated once and kept in `dir` beside the signing key.
/// `grdr server init` creates it to sign the enrolment file and the server reads the same file.
pub fn load_or_create_deployment_id(dir: &Path) -> Result<String, String> {
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let mut random = [0_u8; 16];
    grdr_crypto::fill_random(&mut random).map_err(|e| e.to_string())?;
    let suffix = grdr_crypto::encode_lower_hex(&random);
    let id = format!("dep-{suffix}");
    let staged = dir.join(format!("{DEPLOYMENT_ID_FILE}.{suffix}"));
    fs::write(&staged, id.as_bytes()).map_err(|e| e.to_string())?;
    let linked = fs::hard_link(&staged, &path);
    let _ = fs::remove_file(&staged);
    match linked {
        Ok(()) => Ok(id),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let id = stored.trim().to_owned();
            if is_deployment_id(&id) {
                Ok(id)
            } else {
                Err(format!(
                    "{} holds an unusable deployment id",
                    path.display()
                ))
            }
        }
        Err(err) => Err(err.to_string()),
    }
}

fn is_deployment_id(id: &str) -> bool {
    let Ok(limits) = grdr_schema::limits::embedded_limits() else {
        return false;
    };
    !id.is_empty()
        && id.len() <= limits.server.enrolment.deployment_id_max_chars
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The layout entry a directory entry name belongs to, counting SQLite sidecar files as
/// part of their database.
pub fn embedded_entry_for(name: &str) -> Option<&'static LayoutEntry> {
    EMBEDDED_LAYOUT.iter().find(|e| {
        e.name == name
            || (e.kind == EntryKind::Sqlite
                && SQLITE_SIDECAR_SUFFIXES
                    .iter()
                    .any(|suffix| name.strip_suffix(suffix) == Some(e.name)))
    })
}

/// Refuses to run a cluster on a database an embedded import has not finished writing.
pub fn refuse_unfinished_import<J: JobPort + ?Sized>(
    jobs: &J,
    now_ms: i64,
) -> Result<(), CodedError> {
    match jobs.inspect_lease(IMPORT_LEASE, now_ms)?.state {
        LeaseState::Held { holder, .. } => Err(CodedError::new(
            CODE_IMPORT_UNFINISHED,
            format!("An embedded import into this database has not finished ({holder})."),
            "Finish it with `grdr server migrate --resume` from the same embedded directory before starting the cluster.",
        )),
        LeaseState::Vacant | LeaseState::Expired { .. } => Ok(()),
    }
}

/// Resolves the cluster directories from `server.data_dir` and `storage.object_store.dir`
/// (or their flags): both given keeps both; only the object store puts state in a
/// `<name>-state` sibling; only the data dir splits it into `blobs` and `state`.
pub fn resolve_cluster_dirs(
    data_dir: Option<PathBuf>,
    object_store_dir: Option<PathBuf>,
    profile_label: &str,
    code: &'static str,
) -> Result<ClusterDirs, CodedError> {
    let (object_store_dir, state_dir) = match (object_store_dir, data_dir) {
        (Some(obj), Some(state)) => (obj, state),
        (Some(obj), None) => {
            let state = sibling_state_dir(&obj);
            (obj, state)
        }
        (None, Some(base)) => (
            base.join(CLUSTER_OBJECTS_SUBDIR),
            base.join(CLUSTER_STATE_SUBDIR),
        ),
        (None, None) => {
            return Err(CodedError::new(
                code,
                format!("{profile_label} profile requires --object-store-dir or --data-dir."),
                "Provide an object-store directory or bucket path.",
            ));
        }
    };
    validate_separated_dirs(&object_store_dir, &state_dir, profile_label, code)?;
    Ok(ClusterDirs {
        object_store_dir,
        state_dir,
    })
}

/// Refuses an object-store directory and state directory that are empty or nest.
pub fn validate_separated_dirs(
    object_store_dir: &Path,
    state_dir: &Path,
    profile_label: &str,
    code: &'static str,
) -> Result<(), CodedError> {
    if object_store_dir.as_os_str().is_empty() || state_dir.as_os_str().is_empty() {
        return Err(CodedError::new(
            code,
            format!("{profile_label} profile requires non-empty object_store_dir and state_dir."),
            "Provide --object-store-dir and --data-dir.",
        ));
    }
    if dirs_overlap(object_store_dir, state_dir) {
        return Err(CodedError::new(
            code,
            "State/key directory cannot overlap with object_store_dir.",
            "Keep signing.key and lake.kek in a --data-dir outside --object-store-dir.",
        ));
    }
    Ok(())
}

/// Whether one directory is, or lies inside, the other after resolving `.`, `..` and links.
pub fn dirs_overlap(a: &Path, b: &Path) -> bool {
    let (a, b) = (normalize_path_for_overlap(a), normalize_path_for_overlap(b));
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

/// Compares two directory paths after resolving `.`, `..` and existing links.
pub fn same_dir(a: &Path, b: &Path) -> bool {
    normalize_path_for_overlap(a) == normalize_path_for_overlap(b)
}

fn sibling_state_dir(object_store_dir: &Path) -> PathBuf {
    let name = object_store_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "grdr".into());
    object_store_dir.with_file_name(format!("{name}-state"))
}

fn normalize_path_for_overlap(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let clean: PathBuf = stack.into_iter().collect();
    let mut probe = clean.as_path();
    let mut tail = Vec::new();
    loop {
        if probe.exists()
            && let Ok(canon) = fs::canonicalize(probe)
        {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = probe.file_name() else {
            return clean;
        };
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return clean;
        };
        probe = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "GRDR-TEST-0001";

    #[test]
    fn cluster_dirs_follow_data_dir_and_object_store_dir() {
        let base = std::env::temp_dir().join("grdr-layout-test");
        let both = resolve_cluster_dirs(
            Some(base.join("data")),
            Some(base.join("objects")),
            "HA",
            CODE,
        )
        .unwrap();
        assert_eq!(both.state_dir, base.join("data"));
        let obj_only = resolve_cluster_dirs(None, Some(base.join("objects")), "HA", CODE).unwrap();
        assert_eq!(obj_only.state_dir, base.join("objects-state"));
        let data_only = resolve_cluster_dirs(Some(base.join("data")), None, "HA", CODE).unwrap();
        assert_eq!(data_only.object_store_dir, base.join("data").join("blobs"));
        assert_eq!(data_only.state_dir, base.join("data").join("state"));
        assert!(resolve_cluster_dirs(None, None, "HA", CODE).is_err());
        assert!(
            resolve_cluster_dirs(
                Some(base.join("objects").join("state")),
                Some(base.join("objects")),
                "HA",
                CODE
            )
            .is_err()
        );
    }

    #[test]
    fn layout_recognises_entries_and_sqlite_sidecars_only() {
        assert_eq!(
            embedded_entry_for("jobs.sqlite3-wal").map(|e| e.name),
            Some(JOBS_FILE)
        );
        assert_eq!(
            embedded_entry_for(SIGNING_KEY_FILE).map(|e| e.migration),
            Some(Migration::Copy(ClusterHome::StateDir))
        );
        assert!(embedded_entry_for("signing.key-wal").is_none());
        assert!(embedded_entry_for("federation.json.tmp").is_none());
        assert!(embedded_entry_for("notes.txt").is_none());
    }
}
