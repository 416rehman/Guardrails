// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use grdr_crypto::{
    KeyFileScope, MAX_KEY_FILE_BYTES, delete_private_key_file, read_verified_key_bytes, sha256_hex,
    write_private_key_bytes,
};
use grdr_model::error::CODE_STORE_IO;
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::auth::constant_time_eq;
use crate::store::StorageBackend;

use super::Error;

pub(super) const TOKEN_FILE: &str = "operator-bootstrap-token";
pub(super) const CODE_BOOTSTRAP_HOST_UNKNOWN: &str = "GRDR-AUTH-0005";
pub(super) const CODE_BOOTSTRAP_NEEDS_STATE: &str = "GRDR-AUTH-0006";
const HOST_SOURCES: [&str; 2] = ["HOSTNAME", "COMPUTERNAME"];
const LINUX_HOST_FILE: &str = "/proc/sys/kernel/hostname";

pub(super) enum Delivery {
    /// A private file beside a store that only this server uses.
    LocalFile(PathBuf),
    /// A private file on the replica `host`, one of several sharing the store.
    ReplicaFile { path: PathBuf, host: String },
    /// The server's terminal: only a loopback listener without a state directory.
    Terminal,
}

pub(crate) enum Notice {
    File {
        path: PathBuf,
        expires_at: Timestamp,
    },
    Replica {
        host: String,
        path: PathBuf,
        expires_at: Timestamp,
    },
    Terminal {
        token: Zeroizing<String>,
        expires_at: Timestamp,
    },
}

/// Where the live token can still be read, as seen from this server.
pub(super) enum Located {
    Readable(Notice),
    /// This process already printed it to its terminal.
    Shown,
    /// No copy is left that anyone can read, so a new token must be issued.
    Lost,
}

impl Delivery {
    pub(super) fn for_listener(
        backend: &StorageBackend,
        listen: SocketAddr,
        host: Option<String>,
    ) -> Result<Self, Error> {
        match backend {
            StorageBackend::Disk(dir) => Ok(Self::LocalFile(dir.join(TOKEN_FILE))),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => {
                let Some(host) = host else {
                    tracing::error!(
                        code = CODE_BOOTSTRAP_HOST_UNKNOWN,
                        "Set HOSTNAME so replicas can name the one that holds the Operator bootstrap token"
                    );
                    return Err(Error::Invalid);
                };
                Ok(Self::ReplicaFile {
                    path: state_dir.join(TOKEN_FILE),
                    host,
                })
            }
            StorageBackend::Memory if listen.ip().is_loopback() => Ok(Self::Terminal),
            StorageBackend::Memory => {
                tracing::error!(
                    code = CODE_BOOTSTRAP_NEEDS_STATE,
                    "Operator bootstrap off loopback needs --data-dir to keep its token in a private file"
                );
                Err(Error::Invalid)
            }
        }
    }

    /// This replica's name, recorded with the token it holds so the others can name it.
    pub(super) fn host(&self) -> Option<&str> {
        match self {
            Self::ReplicaFile { host, .. } => Some(host),
            Self::LocalFile(_) | Self::Terminal => None,
        }
    }

    /// Where to read a token that the replica `holder` now holds.
    pub(super) fn elsewhere(&self, holder: String, expires_at: Timestamp) -> Option<Notice> {
        match self {
            Self::ReplicaFile { path, .. } => Some(Notice::Replica {
                host: holder,
                path: path.clone(),
                expires_at,
            }),
            Self::LocalFile(_) | Self::Terminal => None,
        }
    }

    /// Removes this server's token file unless it holds the live token `digest`.
    pub(super) fn discard_stale(&self, digest: &str) {
        if let Self::LocalFile(path) | Self::ReplicaFile { path, .. } = self
            && !holds(path, digest)
        {
            self.discard();
        }
    }

    pub(super) fn deliver(
        &self,
        token: Zeroizing<String>,
        expires_at: Timestamp,
    ) -> Result<Notice, Error> {
        match self {
            Self::LocalFile(path) | Self::ReplicaFile { path, .. } => {
                write_private_key_bytes(path, token.as_bytes(), KeyFileScope::User, true).map_err(
                    |error| {
                        tracing::error!(
                            code = CODE_STORE_IO,
                            path = %path.display(),
                            error = %error,
                            "Could not write the Operator bootstrap token file"
                        );
                        Error::Unavailable
                    },
                )?;
                Ok(Notice::File {
                    path: path.clone(),
                    expires_at,
                })
            }
            Self::Terminal => Ok(Notice::Terminal { token, expires_at }),
        }
    }

    pub(super) fn locate(
        &self,
        digest: &str,
        expires_at: Timestamp,
        holder: Option<&str>,
    ) -> Located {
        let (path, host) = match self {
            Self::Terminal => return Located::Shown,
            Self::LocalFile(path) => (path, None),
            Self::ReplicaFile { path, host } => (path, Some(host.as_str())),
        };
        if holds(path, digest) {
            return Located::Readable(Notice::File {
                path: path.clone(),
                expires_at,
            });
        }
        match (holder, host) {
            (Some(holder), Some(host)) if !holder.eq_ignore_ascii_case(host) => {
                self.discard();
                Located::Readable(Notice::Replica {
                    host: holder.to_owned(),
                    path: path.clone(),
                    expires_at,
                })
            }
            _ => Located::Lost,
        }
    }

    pub(super) fn discard(&self) {
        if let Self::LocalFile(path) | Self::ReplicaFile { path, .. } = self
            && let Err(error) = delete_private_key_file(path)
        {
            tracing::warn!(
                code = CODE_STORE_IO,
                path = %path.display(),
                error = %error,
                "Could not remove a spent Operator bootstrap token file"
            );
        }
    }
}

impl Notice {
    pub(crate) fn announce(&self) {
        match self {
            Self::File { path, expires_at } => eprintln!(
                "Register the first Operator passkey before {expires_at} with the one-time token in {}",
                path.display()
            ),
            Self::Replica {
                host,
                path,
                expires_at,
            } => eprintln!(
                "Register the first Operator passkey before {expires_at} with the one-time token in {} on replica {host}",
                path.display()
            ),
            Self::Terminal { token, expires_at } => eprintln!(
                "Register the first Operator passkey before {expires_at} with this one-time token: {}",
                token.as_str()
            ),
        }
    }
}

/// This machine's name: the pod name in Kubernetes, the container ID in Docker.
pub(super) fn host_name() -> Option<String> {
    HOST_SOURCES
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .chain(std::fs::read_to_string(LINUX_HOST_FILE).ok())
        .map(|name| name.trim().to_owned())
        .find(|name| !name.is_empty())
}

fn holds(path: &Path, digest: &str) -> bool {
    match read_verified_key_bytes(path, MAX_KEY_FILE_BYTES, KeyFileScope::User) {
        Ok(Some(token)) => constant_time_eq(digest, &sha256_hex(token.as_slice())),
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(
                code = CODE_STORE_IO,
                path = %path.display(),
                error = %error,
                "Could not read the Operator bootstrap token file"
            );
            false
        }
    }
}
