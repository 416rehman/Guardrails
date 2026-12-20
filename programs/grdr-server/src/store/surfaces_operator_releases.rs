// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The releases an operator may upgrade to: the release manifests an imported offline
//! bundle or the vendor mirror sync left in the state directory (`D-58`, `D-59`).

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::Path;

use grdr_compat::{ReleaseCatalogue, parse_release_manifest};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};

use super::surfaces_operator_ops::PreflightInputs;
use super::{AppState, StorageBackend};

const RELEASES_DIR: &str = "releases";
const MANIFEST_EXTENSION: &str = "json";

impl AppState {
    /// Reads the release catalogue. A server that keeps no state directory knows no releases.
    pub(crate) fn release_catalogue(&self) -> Result<ReleaseCatalogue, CodedError> {
        let Some(state_dir) = release_state_dir(&self.backend) else {
            return Ok(ReleaseCatalogue::default());
        };
        let operator = &self.limits.server.operator;
        read_release_dir(
            &state_dir.join(RELEASES_DIR),
            operator.max_release_manifests,
            operator.max_release_manifest_bytes,
        )
    }

    /// Reads the catalogue, the daemon version each enrolled machine last reported and the live
    /// database schema state.
    pub(crate) async fn preflight_inputs(&self) -> Result<PreflightInputs, CodedError> {
        let catalogue = self.release_catalogue()?;
        let fleet_versions = self
            .inner
            .read()
            .await
            .devices
            .iter()
            .map(|device| device.daemon_version.clone())
            .collect();
        let database_schema = self.schema_health.read().await.clone();
        Ok(PreflightInputs {
            catalogue,
            fleet_versions,
            database_schema,
        })
    }
}

fn release_state_dir(backend: &StorageBackend) -> Option<&Path> {
    match backend {
        StorageBackend::Memory => None,
        StorageBackend::Disk(dir) => Some(dir),
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            Some(state_dir)
        }
    }
}

fn read_release_dir(
    dir: &Path,
    max_manifests: usize,
    max_bytes: u64,
) -> Result<ReleaseCatalogue, CodedError> {
    let mut catalogue = ReleaseCatalogue::default();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(catalogue),
        Err(err) => return Err(store_io(dir, &err)),
    };
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext == MANIFEST_EXTENSION)
        })
        .collect();
    paths.sort();
    paths.truncate(max_manifests);
    for path in paths {
        match read_manifest(&path, max_bytes) {
            Ok(record) => catalogue.insert(record),
            Err(reason) => {
                tracing::warn!(path = %path.display(), %reason, "ignoring unreadable release manifest");
            }
        }
    }
    Ok(catalogue)
}

fn read_manifest(path: &Path, max_bytes: u64) -> Result<grdr_compat::ReleaseRecord, String> {
    let file =
        open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0).map_err(|err| err.to_string())?;
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|err| err.to_string())?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!("larger than {max_bytes} bytes"));
    }
    parse_release_manifest(&raw).map_err(|err| err.to_string())
}

fn store_io(dir: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!(
            "The release catalogue folder {} could not be read: {err}",
            dir.display()
        ),
        "Check the folder exists under the server state directory and the server may read it.",
    )
}
