// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What an embedded server's data directory holds that a backup carries, read from the
//! state layout so a new kind of state is backed up the day it is declared there.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_model::CodedError;

use super::error::{CODE_BACKUP_SOURCE, io_error};
use super::manifest::{Exclusion, PartKind};
use crate::state_layout::{
    EMBEDDED_LAYOUT, EntryKind, Migration, RELATIONAL_FILE, SIGNING_KEY_FILE, embedded_entry_for,
};

/// Where the blob store writes before it renames; never part of the state.
const TRANSIENT_BLOB_DIR: &str = ".tmp";

pub(super) struct Source {
    pub name: String,
    pub kind: PartKind,
    pub path: PathBuf,
}

/// A layout directory whose files are listed only once the databases have been copied: an
/// object a copied catalogue refers to was written before the copy, so it is listed after it.
pub(super) struct DirSource {
    name: &'static str,
    path: PathBuf,
}

pub(super) struct SourcePlan {
    pub sources: Vec<Source>,
    pub excluded: Vec<Exclusion>,
    dirs: Vec<DirSource>,
    max_entries: usize,
}

impl SourcePlan {
    /// Adds every file of the layout directories, then fixes the order of all sources.
    pub(super) fn list_directories(&mut self) -> Result<(), CodedError> {
        for dir in std::mem::take(&mut self.dirs) {
            walk_dir(&dir.path, dir.name, self)?;
        }
        self.sources.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }
}

pub(super) fn plan_sources(data_dir: &Path, max_entries: usize) -> Result<SourcePlan, CodedError> {
    let mut plan = SourcePlan {
        sources: Vec::new(),
        excluded: unknown_entries(data_dir)?,
        dirs: Vec::new(),
        max_entries,
    };
    for entry in EMBEDDED_LAYOUT {
        let path = data_dir.join(entry.name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(io_error("inspect", &path, &err)),
        };
        if meta.file_type().is_symlink() {
            return Err(source_error(format!(
                "`{}` is a link, which a backup does not follow.",
                path.display()
            )));
        }
        match entry.migration {
            Migration::Runtime => continue,
            Migration::HostBound => {
                plan.excluded.push(Exclusion {
                    name: entry.name.to_owned(),
                    reason: "sealed to this host's keystore, so another host cannot open it"
                        .to_owned(),
                });
                continue;
            }
            _ => {}
        }
        match entry.kind {
            EntryKind::Dir => plan.dirs.push(DirSource {
                name: entry.name,
                path,
            }),
            EntryKind::Sqlite => push(&mut plan, entry.name, PartKind::Sqlite, path)?,
            EntryKind::KeyFile => push(&mut plan, entry.name, PartKind::Key, path)?,
            EntryKind::File => push(&mut plan, entry.name, PartKind::File, path)?,
        }
    }
    for required in [RELATIONAL_FILE, SIGNING_KEY_FILE] {
        if !plan.sources.iter().any(|source| source.name == required) {
            return Err(source_error(format!(
                "`{}` has no {required}, so it is not an embedded server's data directory.",
                data_dir.display()
            )));
        }
    }
    Ok(plan)
}

fn unknown_entries(data_dir: &Path) -> Result<Vec<Exclusion>, CodedError> {
    let listing = fs::read_dir(data_dir).map_err(|err| io_error("list", data_dir, &err))?;
    let mut unknown = Vec::new();
    for item in listing {
        let item = item.map_err(|err| io_error("list", data_dir, &err))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if embedded_entry_for(&name).is_none() {
            unknown.push(Exclusion {
                name,
                reason: "not declared in the server's state layout".to_owned(),
            });
        }
    }
    unknown.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(unknown)
}

fn walk_dir(root: &Path, entry_name: &str, plan: &mut SourcePlan) -> Result<(), CodedError> {
    let mut pending = vec![(root.to_path_buf(), entry_name.to_owned())];
    while let Some((dir, prefix)) = pending.pop() {
        let listing = fs::read_dir(&dir).map_err(|err| io_error("list", &dir, &err))?;
        let mut children = Vec::new();
        for item in listing {
            let item = item.map_err(|err| io_error("list", &dir, &err))?;
            children.push((item.file_name().to_string_lossy().into_owned(), item));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, item) in children {
            let file_type = item
                .file_type()
                .map_err(|err| io_error("inspect", &item.path(), &err))?;
            let relative = format!("{prefix}/{name}");
            if file_type.is_symlink() {
                return Err(source_error(format!(
                    "`{}` is a link, which a backup does not follow.",
                    item.path().display()
                )));
            }
            if file_type.is_dir() && name != TRANSIENT_BLOB_DIR {
                pending.push((item.path(), relative));
            } else if file_type.is_file() {
                push(plan, &relative, PartKind::File, item.path())?;
            }
        }
    }
    Ok(())
}

fn push(
    plan: &mut SourcePlan,
    name: &str,
    kind: PartKind,
    path: PathBuf,
) -> Result<(), CodedError> {
    if plan.sources.len() >= plan.max_entries {
        return Err(source_error(format!(
            "The data directory holds more than {} files; raise server.backup.max_entries.",
            plan.max_entries
        )));
    }
    plan.sources.push(Source {
        name: name.to_owned(),
        kind,
        path,
    });
    Ok(())
}

pub(super) fn source_error(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_BACKUP_SOURCE,
        detail,
        "Point --data-dir at the embedded server's data directory.",
    )
}
