// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moves the embedded lake's objects into a bucket under the keys the lake already uses
//! (`org=<organisation>/<relative path>`), and proves the bucket holds exactly those objects.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, sha256_hex};
use grdr_model::CodedError;
use grdr_ports::{BlobPort, OrgId, SingleCtx, TenantCtx, TenantPath, TenantRelPath};
use grdr_server_config::state_layout::BLOBS_DIR;

use crate::server_migrate::state::{DigestAlgorithm, ParityRecord, planned, push_entry};
use crate::server_migrate::{
    CODE_MIGRATE_BUCKET_NOT_EMPTY, CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_IO,
};

const ORG_DIR_PREFIX: &str = "org=";

struct SourceObject {
    org: OrgId,
    rel: TenantRelPath,
    path: PathBuf,
}

impl SourceObject {
    fn key(&self) -> String {
        self.target_path().scoped_key()
    }

    fn order(&self) -> (&str, &str) {
        (self.org.as_str(), self.rel.as_str())
    }

    fn target_path(&self) -> TenantPath {
        TenantPath::for_org(self.org.clone(), self.rel.clone())
    }
}

/// Copies every lake object under `src_dir` into `bucket` (or only counts and digests them
/// when `bucket` is `None`) and returns the parity record. With `resume`, an object the
/// bucket already holds with the same SHA-256 is not uploaded again.
pub(super) fn copy_into_bucket(
    src_dir: &Path,
    bucket: Option<&dyn BlobPort>,
    resume: bool,
) -> Result<ParityRecord, CodedError> {
    let objects = read_source(src_dir)?;
    let mut source = Sha256Hasher::new();
    let mut already_on_target = BTreeMap::new();
    for object in &objects {
        let bytes = fs::read(&object.path).map_err(|e| source_err(&object.path, &e))?;
        let digest = sha256_hex(&bytes);
        push_entry(&mut source, Path::new(&object.key()), &digest);
        let Some(bucket) = bucket else {
            continue;
        };
        let org = TenantCtx::single(object.org.clone());
        let path = object.target_path();
        if resume && holds_object(bucket, &org, &path, &digest)? {
            already_on_target.insert(object.key(), digest);
            continue;
        }
        bucket
            .put(&SingleCtx::new(object.org.clone()), &path, &bytes)
            .map_err(|e| target_err(&format!("Failed uploading `{path}`"), &e))?;
    }
    let count = u64::try_from(objects.len()).unwrap_or(u64::MAX);
    let source_digest = source.finalize_hex();
    let Some(bucket) = bucket else {
        return Ok(planned(BLOBS_DIR, count, source_digest));
    };
    let orgs: BTreeSet<&OrgId> = objects.iter().map(|object| &object.org).collect();
    let (target_count, target_digest) = read_back(bucket, &orgs, &already_on_target)?;
    Ok(ParityRecord {
        item: BLOBS_DIR.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count: count,
        target_count,
        source_digest,
        target_digest,
    })
}

/// Refuses a bucket that already holds objects of any organisation the source moves.
pub(super) fn ensure_bucket_empty(src_dir: &Path, bucket: &dyn BlobPort) -> Result<(), CodedError> {
    for org in source_orgs(src_dir)? {
        let held = list_org(bucket, &org)?;
        if !held.is_empty() {
            return Err(CodedError::new(
                CODE_MIGRATE_BUCKET_NOT_EMPTY,
                format!(
                    "The lake bucket already holds {} object(s) of organisation `{org}`.",
                    held.len()
                ),
                "Point storage.object_store at an empty bucket or prefix, or pass --resume to finish an earlier run of this migration.",
            ));
        }
    }
    Ok(())
}

fn holds_object(
    bucket: &dyn BlobPort,
    org: &TenantCtx,
    path: &TenantPath,
    digest: &str,
) -> Result<bool, CodedError> {
    let held = bucket
        .get(org, path)
        .map_err(|e| target_err(&format!("Failed reading `{path}`"), &e))?;
    Ok(held.is_some_and(|object| sha256_hex(&object.bytes) == digest))
}

/// Lists the bucket (every page) for the moved organisations and digests what it holds the
/// same way the source was digested, so any missing, extra or altered object shows.
fn read_back(
    bucket: &dyn BlobPort,
    orgs: &BTreeSet<&OrgId>,
    verified: &BTreeMap<String, String>,
) -> Result<(u64, String), CodedError> {
    let mut held = Vec::new();
    for org in orgs {
        held.extend(list_org(bucket, org)?);
    }
    held.sort();
    let mut target = Sha256Hasher::new();
    for path in &held {
        let key = path.scoped_key();
        let digest = match verified.get(&key) {
            Some(digest) => digest.clone(),
            None => {
                let ctx = TenantCtx::single(path.organisation_id().clone());
                let object = bucket
                    .get(&ctx, path)
                    .map_err(|e| target_err(&format!("Failed reading back `{path}`"), &e))?
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_MIGRATE_TARGET_IO,
                            format!("`{path}` is listed in the bucket but cannot be read."),
                            "Retry; if it persists, check the bucket's consistency.",
                        )
                    })?;
                sha256_hex(&object.bytes)
            }
        };
        push_entry(&mut target, Path::new(&key), &digest);
    }
    Ok((
        u64::try_from(held.len()).unwrap_or(u64::MAX),
        target.finalize_hex(),
    ))
}

fn list_org(bucket: &dyn BlobPort, org: &OrgId) -> Result<Vec<TenantPath>, CodedError> {
    let everything = TenantRelPath::parse_prefix("")
        .map_err(|e| target_err("Failed building the listing prefix", &e))?;
    bucket
        .list(&TenantCtx::single(org.clone()), &everything)
        .map(|listed| listed.into_iter().map(|meta| meta.path).collect())
        .map_err(|e| target_err(&format!("Failed listing organisation `{org}`"), &e))
}

fn source_orgs(dir: &Path) -> Result<Vec<OrgId>, CodedError> {
    let mut orgs = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| source_err(dir, &e))? {
        let entry = entry.map_err(|e| source_err(dir, &e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type().map_err(|e| source_err(dir, &e))?;
        let org = name
            .strip_prefix(ORG_DIR_PREFIX)
            .filter(|_| file_type.is_dir() && !file_type.is_symlink())
            .and_then(|id| OrgId::new(id).ok());
        orgs.push(org.ok_or_else(|| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("The embedded lake holds `{name}`, which is not an organisation directory."),
                "Remove it from the embedded blobs directory; the lake keeps objects only under org=<id>.",
            )
        })?);
    }
    orgs.sort();
    Ok(orgs)
}

/// The live objects of each organisation, in key order. Hidden entries are the lake's own
/// scratch and superseded-version areas, which a bucket keeps in its object versions.
fn read_source(dir: &Path) -> Result<Vec<SourceObject>, CodedError> {
    let mut objects = Vec::new();
    for org in source_orgs(dir)? {
        let root = dir.join(format!("{ORG_DIR_PREFIX}{org}"));
        collect(&root, &root, &org, &mut objects)?;
    }
    objects.sort_by(|a, b| a.order().cmp(&b.order()));
    Ok(objects)
}

fn collect(
    root: &Path,
    current: &Path,
    org: &OrgId,
    out: &mut Vec<SourceObject>,
) -> Result<(), CodedError> {
    for entry in fs::read_dir(current).map_err(|e| source_err(current, &e))? {
        let entry = entry.map_err(|e| source_err(current, &e))?;
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let file_type = entry.file_type().map_err(|e| source_err(&path, &e))?;
        if file_type.is_symlink() {
            return Err(CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Refused symlink `{}` in the source.", path.display()),
                "Replace links in the embedded data directory with real files.",
            ));
        }
        if file_type.is_dir() {
            collect(root, &path, org, out)?;
        } else if file_type.is_file() {
            out.push(SourceObject {
                org: org.clone(),
                rel: relative_key(root, &path)?,
                path,
            });
        }
    }
    Ok(())
}

fn relative_key(root: &Path, path: &Path) -> Result<TenantRelPath, CodedError> {
    let unaddressable = |detail: String| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!(
                "The lake object `{}` has a name no bucket key can carry: {detail}",
                path.display()
            ),
            "Move it out of the embedded blobs directory; the lake never writes names like this.",
        )
    };
    let rel = path
        .strip_prefix(root)
        .map_err(|e| unaddressable(e.to_string()))?
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    TenantRelPath::parse(&rel).map_err(|e| unaddressable(e.message))
}

fn source_err(path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("Failed reading source `{}`: {err}", path.display()),
        "Verify permissions on the embedded data directory.",
    )
}

fn target_err(what: &str, err: &CodedError) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_TARGET_IO,
        format!("{what}: {} {}", err.code, err.message),
        "Check the bucket's endpoint, credentials and permissions, then rerun with --resume.",
    )
}
