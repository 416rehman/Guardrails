// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where the target cluster keeps its lake and state, and what the migration needs from each.

use std::fmt;
use std::path::{Path, PathBuf};

use grdr_blob::{S3AddressingStyle, S3BlobConfig, S3BlobStore, S3Credentials};
use grdr_model::CodedError;
use grdr_server_config::S3Lake;
use grdr_server_config::state_layout::resolve_cluster_dirs;
use serde::Serialize;

use crate::server_migrate::objects::LakeBucket;
use crate::server_migrate::{CODE_MIGRATE_INVALID_TARGET, MigrateOptions};
use crate::server_preflight::{
    ObjectStoreDataProbe, PreflightOptions, S3AddressingStyle as PreflightAddressing,
};

/// Where the cluster's lake objects go.
pub(super) enum LakeTarget {
    Directory(PathBuf),
    Bucket(S3Lake),
}

/// The target's lake and state, resolved from `--config` or the directory flags.
pub(super) struct ClusterLayout {
    pub(super) lake: LakeTarget,
    pub(super) state_dir: PathBuf,
}

/// The lake as the migration report names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LakeReport {
    Directory {
        path: String,
    },
    Bucket {
        endpoint: String,
        bucket: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
}

impl fmt::Display for LakeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory { path } => write!(f, "directory {path}"),
            Self::Bucket {
                endpoint,
                bucket,
                prefix,
            } => {
                write!(f, "bucket {bucket} at {endpoint}")?;
                match prefix {
                    Some(prefix) => write!(f, " under {prefix}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl ClusterLayout {
    pub(super) fn resolve(profile: &str, opts: &MigrateOptions<'_>) -> Result<Self, CodedError> {
        match (opts.target_s3_lake, opts.target_object_store_dir) {
            (Some(_), Some(dir)) => Err(CodedError::new(
                CODE_MIGRATE_INVALID_TARGET,
                format!(
                    "The target names both an S3 lake and the object-store directory `{}`.",
                    dir.display()
                ),
                "A cluster's lake is a directory or a bucket: drop --target-object-store-dir or the bucket keys of the boot configuration.",
            )),
            (Some(lake), None) => {
                let data_dir = opts
                    .target_data_dir
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_MIGRATE_INVALID_TARGET,
                            format!(
                                "Migrating to `{profile}` with an S3 lake needs the cluster's server.data_dir."
                            ),
                            "Pass --config with the cluster's boot configuration, or --target-data-dir.",
                        )
                    })?;
                let dirs = resolve_cluster_dirs(
                    Some(data_dir.to_path_buf()),
                    None,
                    profile,
                    CODE_MIGRATE_INVALID_TARGET,
                )?;
                Ok(Self {
                    lake: LakeTarget::Bucket(lake.clone()),
                    state_dir: dirs.state_dir,
                })
            }
            (None, dir) => {
                let dirs = resolve_cluster_dirs(
                    opts.target_data_dir.map(Path::to_path_buf),
                    dir.map(Path::to_path_buf),
                    profile,
                    CODE_MIGRATE_INVALID_TARGET,
                )?;
                Ok(Self {
                    lake: LakeTarget::Directory(dirs.object_store_dir),
                    state_dir: dirs.state_dir,
                })
            }
        }
    }

    /// The directories on this host the migration writes into, with what to call each.
    pub(super) fn local_dirs(&self) -> Vec<(&Path, &'static str)> {
        let mut dirs = Vec::new();
        if let LakeTarget::Directory(dir) = &self.lake {
            dirs.push((dir.as_path(), "object-store directory"));
        }
        dirs.push((self.state_dir.as_path(), "state directory"));
        dirs
    }

    pub(super) fn lake_dir(&self) -> Option<&Path> {
        match &self.lake {
            LakeTarget::Directory(dir) => Some(dir),
            LakeTarget::Bucket(_) => None,
        }
    }

    pub(super) fn report(&self) -> LakeReport {
        match &self.lake {
            LakeTarget::Directory(dir) => LakeReport::Directory {
                path: dir.display().to_string(),
            },
            LakeTarget::Bucket(lake) => LakeReport::Bucket {
                endpoint: lake.endpoint.clone(),
                bucket: lake.bucket.clone(),
                prefix: lake.prefix.clone(),
            },
        }
    }

    /// Points preflight at the lake, so the migration refuses a bucket the cluster server
    /// would refuse.
    pub(super) fn apply_to_preflight<'a>(&'a self, pf: &mut PreflightOptions<'a>) {
        match &self.lake {
            LakeTarget::Directory(dir) => pf.object_store_dir = Some(dir),
            LakeTarget::Bucket(lake) => {
                pf.object_store_endpoint = Some(&lake.endpoint);
                pf.object_store_bucket = Some(&lake.bucket);
                pf.object_store_region = Some(&lake.region);
                pf.object_store_prefix = lake.prefix.as_deref();
                pf.object_store_credentials = Some(&lake.credentials);
                if pf.boot_ca_pem.is_none() {
                    pf.boot_ca_pem = lake.ca_pem.as_deref();
                }
                pf.object_store_addressing = if lake.path_style {
                    PreflightAddressing::PathStyle
                } else {
                    PreflightAddressing::VirtualHosted
                };
                pf.object_store_data_probe = ObjectStoreDataProbe::Run;
            }
        }
    }

    /// Connects to the bucket; `None` when the lake is a directory.
    pub(super) fn open_bucket(&self) -> Result<Option<Box<dyn LakeBucket>>, CodedError> {
        let LakeTarget::Bucket(lake) = &self.lake else {
            return Ok(None);
        };
        let store = S3BlobStore::connect(blob_config(lake))?;
        Ok(Some(Box::new(store)))
    }
}

pub(super) fn blob_config(lake: &S3Lake) -> S3BlobConfig {
    let credentials = &lake.credentials;
    let mut sigv4 = S3Credentials::new(
        credentials.access_key_id.as_str(),
        credentials.secret_access_key.as_str(),
    );
    if let Some(token) = &credentials.session_token {
        sigv4 = sigv4.with_session_token(token.as_str());
    }
    let addressing = if lake.path_style {
        S3AddressingStyle::PathStyle
    } else {
        S3AddressingStyle::VirtualHosted
    };
    let mut config = S3BlobConfig::new(&lake.endpoint, &lake.bucket, &lake.region, sigv4)
        .with_addressing(addressing);
    if let Some(prefix) = &lake.prefix {
        config = config.with_key_prefix(prefix);
    }
    if let Some(pem) = &lake.ca_pem {
        config = config.with_ca_cert_pem(pem);
    }
    config
}
