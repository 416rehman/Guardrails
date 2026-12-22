// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a server keeps its files. `grdr-server` opens these names and `grdr server
//! migrate` moves them, so both read this one declaration.

use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_model::CodedError;
use grdr_ports::{JobPort, LeaseState};

/// The organisation that owns installation-wide state in the key-value store.
pub const EMBEDDED_ORG_ID: &str = "org-embedded";
pub const RELATIONAL_FILE: &str = "relational.sqlite3";
pub const BUS_FILE: &str = "bus.sqlite3";
pub const BLOBS_DIR: &str = "blobs";
pub const SIGNING_KEY_FILE: &str = "signing.key";
pub const LAKE_KEK_FILE: &str = "lake.kek";
pub const DEPLOYMENT_ID_FILE: &str = "deployment.id";
/// The signed high-water mark of the operator audit ledger, kept apart from the database
/// that holds the ledger so rolling the database back cannot also roll the mark back.
pub const OPERATOR_AUDIT_ANCHOR_FILE: &str = "operator-audit.anchor";
/// The secret enrolment keys are stored as keyed digests under, apart from the fleet key.
pub const ENROLMENT_DIGEST_KEY_FILE: &str = "enrolment-digest.key";
/// The online deployment keys, sealed under a KEK the Keys back end wraps.
pub const DEPLOYMENT_KEYS_FILE: &str = "deployment-keys.json";
/// Locked while placing or rewrapping [`DEPLOYMENT_KEYS_FILE`].
pub const DEPLOYMENT_KEYS_LOCK_FILE: &str = "deployment-keys.lock";
/// The `local` Keys back end's root key file when no other is configured.
pub const ROOT_KEY_FILE: &str = "root.key";
/// Locked by the `local` Keys back end while it rotates [`ROOT_KEY_FILE`].
pub const ROOT_KEY_LOCK_FILE: &str = "root.key.lock";
pub const FEDERATION_FILE: &str = "federation.json";
pub const RESPOND_FILE: &str = "respond-ops.json";
pub const LAKE_CATALOGUE_FILE: &str = "lake-catalogue.sqlite3";
pub const JOBS_FILE: &str = "jobs.sqlite3";
pub const OUTBOX_JOBS_FILE: &str = "outbox-jobs.sqlite3";
pub const OUTBOX_SECRETS_DIR: &str = "outbox-secrets";
pub const ORGANISATION_FILE: &str = "organisation.sqlite3";
pub const OPERATOR_JOBS_FILE: &str = "operator-jobs.sqlite3";
pub const OPERATOR_KEY_FILE: &str = "operator.key";
/// Written once this server has removed a deleted initial organisation's local state, so the
/// deletion sweep does not purge it again.
pub const ORGANISATION_DELETED_FILE: &str = "organisation.deleted";
/// Locked by the running server ([`crate::dir_lock::DirLock`]).
pub const SERVER_LOCK_FILE: &str = "server.lock";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    /// Owner-only key material, read and written only with the key-file permission checks.
    KeyFile,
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
    /// The export outbox: destinations, dead letters and egress settings move into the
    /// cluster's PostgreSQL outbox, sealed under its outbox key. Queued exports and
    /// destinations naming a `keystore` secret refuse the migration.
    Outbox,
    /// A server secret: imported into the cluster's Keys back end, where every replica opens
    /// it, and never written into a cluster directory.
    Keys,
    /// Secrets sealed to this host's keystore; they cannot be opened on another machine.
    HostBound,
    /// The organisation directory; clusters keep it in PostgreSQL behind the operator role.
    Organisations,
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
/// Everything an embedded server keeps in `server.data_dir`.
pub const EMBEDDED_LAYOUT: &[LayoutEntry] = &[
    entry(RELATIONAL_FILE, EntryKind::Sqlite, Migration::Rows),
    entry(BUS_FILE, EntryKind::Sqlite, Migration::Bus),
    entry(BLOBS_DIR, EntryKind::Dir, Migration::Objects),
    entry(SIGNING_KEY_FILE, EntryKind::KeyFile, Migration::Keys),
    entry(LAKE_KEK_FILE, EntryKind::KeyFile, Migration::Keys),
    entry(
        DEPLOYMENT_ID_FILE,
        EntryKind::File,
        state(ClusterHome::StateDir),
    ),
    entry(
        OPERATOR_AUDIT_ANCHOR_FILE,
        EntryKind::KeyFile,
        state(ClusterHome::StateDir),
    ),
    entry(
        ENROLMENT_DIGEST_KEY_FILE,
        EntryKind::File,
        state(ClusterHome::StateDir),
    ),
    entry(
        DEPLOYMENT_KEYS_FILE,
        EntryKind::KeyFile,
        state(ClusterHome::StateDir),
    ),
    entry(
        DEPLOYMENT_KEYS_LOCK_FILE,
        EntryKind::File,
        Migration::Runtime,
    ),
    entry(
        ROOT_KEY_FILE,
        EntryKind::KeyFile,
        state(ClusterHome::StateDir),
    ),
    entry(ROOT_KEY_LOCK_FILE, EntryKind::File, Migration::Runtime),
    entry(
        FEDERATION_FILE,
        EntryKind::File,
        state(ClusterHome::StateDir),
    ),
    entry(
        RESPOND_FILE,
        EntryKind::File,
        state(ClusterHome::ObjectStoreDir),
    ),
    entry(
        LAKE_CATALOGUE_FILE,
        EntryKind::Sqlite,
        state(ClusterHome::StateDir),
    ),
    entry(JOBS_FILE, EntryKind::Sqlite, Migration::Jobs),
    entry(OUTBOX_JOBS_FILE, EntryKind::Sqlite, Migration::Outbox),
    entry(OUTBOX_SECRETS_DIR, EntryKind::Dir, Migration::HostBound),
    entry(
        ORGANISATION_FILE,
        EntryKind::Sqlite,
        Migration::Organisations,
    ),
    entry(
        OPERATOR_JOBS_FILE,
        EntryKind::Sqlite,
        state(ClusterHome::StateDir),
    ),
    entry(
        OPERATOR_KEY_FILE,
        EntryKind::File,
        state(ClusterHome::StateDir),
    ),
    entry(SERVER_LOCK_FILE, EntryKind::File, Migration::Runtime),
    entry(
        ORGANISATION_DELETED_FILE,
        EntryKind::File,
        Migration::Runtime,
    ),
];

const fn entry(name: &'static str, kind: EntryKind, migration: Migration) -> LayoutEntry {
    LayoutEntry {
        name,
        kind,
        migration,
    }
}

const fn state(home: ClusterHome) -> Migration {
    Migration::Copy(home)
}

/// The event-store writer lease of one organisation, so organisations sharing a cluster
/// database never contend for one writer.
pub fn event_store_lease(organisation: &str) -> String {
    format!("{EVENT_STORE_LEASE}/{organisation}")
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
            Some(Migration::Keys)
        );
        assert_eq!(
            embedded_entry_for(LAKE_KEK_FILE).map(|e| e.migration),
            Some(Migration::Keys)
        );
        assert!(embedded_entry_for("signing.key-wal").is_none());
        assert!(embedded_entry_for("federation.json.tmp").is_none());
        assert!(embedded_entry_for("notes.txt").is_none());
    }
}
