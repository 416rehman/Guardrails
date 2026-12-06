// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment identity directory and the deployment id kept in it. `grdr-server` adopts
//! the id at start and `grdr server keys` binds the online keys to it, so both resolve the
//! directory and read or create the id here.

use std::io::Read;
use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_ports::ProfileKind;
use grdr_wire::fleet_response::is_valid_rfc9421_token;

use crate::state_layout::{DEPLOYMENT_ID_FILE, resolve_cluster_dirs};

/// The directory that holds the deployment id, the online key set and the default `local`
/// root key: `server.data_dir` for `embedded`, the cluster state directory for `ha` and
/// `distributed` (as [`resolve_cluster_dirs`] places it for the server).
pub fn identity_dir(
    profile: ProfileKind,
    data_dir: Option<PathBuf>,
    object_store_dir: Option<PathBuf>,
    code: &'static str,
) -> Result<PathBuf, CodedError> {
    match profile {
        ProfileKind::Embedded => match (data_dir, object_store_dir) {
            (Some(dir), None) => Ok(dir),
            (_, Some(_)) => Err(CodedError::new(
                code,
                "The embedded profile keeps its state in --data-dir only.",
                "Drop --object-store-dir, or pass --profile ha or --profile distributed.",
            )),
            (None, None) => Err(CodedError::new(
                code,
                "The embedded profile needs --data-dir.",
                "Pass the server data directory (server.data_dir).",
            )),
        },
        ProfileKind::Ha | ProfileKind::Distributed => {
            Ok(resolve_cluster_dirs(data_dir, object_store_dir, profile.as_str(), code)?.state_dir)
        }
    }
}

/// Whether `id` can be pinned by devices and carried in an RFC 9421 signature parameter.
pub fn is_valid_deployment_id(id: &str) -> bool {
    is_valid_rfc9421_token(id)
}

/// A new deployment id, for a deployment that has none yet.
pub fn new_deployment_id() -> Result<String, CodedError> {
    let bytes = grdr_crypto::random_bytes_16().map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("No entropy for a deployment id: {e}"),
            "Retry once the system random source is available.",
        )
    })?;
    Ok(format!("dep-{}", grdr_crypto::encode_lower_hex(&bytes)))
}

/// The deployment id stored in `dir`, if there is one.
pub fn read_deployment_id(dir: &Path, max_bytes: u64) -> Result<Option<String>, CodedError> {
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error(&path, &err.to_string())),
    };
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|e| io_error(&path, &e.to_string()))?;
    let id = raw.trim();
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes || !is_valid_deployment_id(id) {
        return Err(io_error(&path, "the file holds an unusable deployment id"));
    }
    Ok(Some(id.to_owned()))
}

/// Adopts the deployment id stored in `dir`, or stores `candidate` when there is none, and
/// returns the id now in force. The id is staged and hard-linked into place, so a concurrent
/// reader sees no file or a complete one, and of two concurrent writers exactly one wins.
pub fn adopt_or_create_deployment_id(
    dir: &Path,
    candidate: &str,
    max_bytes: u64,
) -> Result<String, CodedError> {
    if !is_valid_deployment_id(candidate)
        || u64::try_from(candidate.len()).unwrap_or(u64::MAX) > max_bytes
    {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!("Deployment id `{candidate}` is not usable."),
            "Use printable ASCII without spaces, quotes or backslashes.",
        ));
    }
    if let Some(stored) = read_deployment_id(dir, max_bytes)? {
        return Ok(stored);
    }
    std::fs::create_dir_all(dir).map_err(|e| io_error(dir, &e.to_string()))?;
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let nonce = grdr_crypto::random_bytes_16().map_err(|e| io_error(dir, &e.to_string()))?;
    let staged = dir.join(format!(
        "{DEPLOYMENT_ID_FILE}.{}",
        grdr_crypto::encode_lower_hex(&nonce)
    ));
    std::fs::write(&staged, candidate.as_bytes()).map_err(|e| io_error(&staged, &e.to_string()))?;
    let linked = std::fs::hard_link(&staged, &path);
    let _ = std::fs::remove_file(&staged);
    match linked {
        Ok(()) => Ok(candidate.to_owned()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            read_deployment_id(dir, max_bytes)?
                .ok_or_else(|| io_error(&path, "the deployment id disappeared while adopting it"))
        }
        Err(err) => Err(io_error(&path, &err.to_string())),
    }
}

fn io_error(path: &Path, detail: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Deployment id `{}`: {detail}", path.display()),
        "Check the state directory's permissions, or restore the deployment.id devices pin.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "GRDR-TEST-0001";
    const MAX: u64 = 256;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!(
            "grdr-identity-{}",
            grdr_crypto::encode_lower_hex(&grdr_crypto::random_bytes_16().unwrap())
        ))
    }

    #[test]
    fn identity_dir_is_the_state_dir_the_server_resolves() {
        let base = temp();
        let data = Some(base.join("data"));
        let objects = Some(base.join("objects"));
        assert_eq!(
            identity_dir(ProfileKind::Embedded, data.clone(), None, CODE).unwrap(),
            base.join("data")
        );
        assert!(identity_dir(ProfileKind::Embedded, data.clone(), objects.clone(), CODE).is_err());
        assert!(identity_dir(ProfileKind::Embedded, None, None, CODE).is_err());
        for profile in [ProfileKind::Ha, ProfileKind::Distributed] {
            for (d, o) in [
                (data.clone(), None),
                (None, objects.clone()),
                (data.clone(), objects.clone()),
            ] {
                let server = resolve_cluster_dirs(d.clone(), o.clone(), "HA", CODE)
                    .unwrap()
                    .state_dir;
                assert_eq!(identity_dir(profile, d, o, CODE).unwrap(), server);
            }
        }
        assert_eq!(
            identity_dir(ProfileKind::Ha, data, None, CODE).unwrap(),
            base.join("data").join("state")
        );
    }

    #[test]
    fn the_first_id_wins_and_later_ones_adopt_it() {
        let dir = temp();
        assert_eq!(read_deployment_id(&dir, MAX).unwrap(), None);
        assert_eq!(
            adopt_or_create_deployment_id(&dir, "dep-a", MAX).unwrap(),
            "dep-a"
        );
        assert_eq!(
            adopt_or_create_deployment_id(&dir, "dep-b", MAX).unwrap(),
            "dep-a"
        );
        assert_eq!(
            read_deployment_id(&dir, MAX).unwrap().as_deref(),
            Some("dep-a")
        );
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "no staged file is left behind");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_creators_agree_on_one_id() {
        let dir = temp();
        let ids: Vec<String> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|n| {
                    let dir = dir.clone();
                    s.spawn(move || {
                        adopt_or_create_deployment_id(&dir, &format!("dep-{n}"), MAX).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unusable_ids_are_refused() {
        let dir = temp();
        for bad in ["", "dep \"x\"", r"dep\x", "déploiement", "dep x"] {
            assert!(
                adopt_or_create_deployment_id(&dir, bad, MAX).is_err(),
                "{bad}"
            );
        }
        assert!(!dir.join(DEPLOYMENT_ID_FILE).exists());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "dep \"x\"").unwrap();
        assert!(read_deployment_id(&dir, MAX).is_err());
        std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "d".repeat(300)).unwrap();
        assert!(read_deployment_id(&dir, MAX).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
