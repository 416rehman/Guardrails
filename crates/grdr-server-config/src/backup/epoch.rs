// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server epoch: a counter every restore raises, signed by the deployment key, so a
//! command issued after a restore is never mistaken for one from before it.

use std::fs;
use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use super::error::{CODE_BACKUP_TAMPERED, io_error, tampered};
use crate::state_layout::SERVER_EPOCH_FILE;

const EPOCH_DOMAIN: &str = "grdr.server-epoch.v1";
const MAX_EPOCH_FILE_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochBody {
    epoch: u64,
    previous_epoch: u64,
    backup_id: String,
    minted_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedEpoch {
    body: EpochBody,
    signature: String,
}

/// The epoch `dir` is on: 0 for a server that has never been restored.
pub fn read_epoch(dir: &Path, keypair: &SigningKeypair) -> Result<u64, CodedError> {
    let path = dir.join(SERVER_EPOCH_FILE);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(io_error("inspect", &path, &err)),
    };
    if meta.len() > MAX_EPOCH_FILE_BYTES {
        return Err(epoch_tampered(&path));
    }
    let bytes = fs::read(&path).map_err(|err| io_error("read", &path, &err))?;
    let signed: SignedEpoch = serde_json::from_slice(&bytes).map_err(|_| epoch_tampered(&path))?;
    let body_bytes = serde_json::to_vec(&signed.body).map_err(|_| epoch_tampered(&path))?;
    grdr_crypto::verify_bytes(
        &keypair.public_key_b64(),
        EPOCH_DOMAIN,
        &body_bytes,
        &signed.signature,
    )
    .map_err(|_| epoch_tampered(&path))?;
    Ok(signed.body.epoch)
}

/// Writes the epoch after `previous` into `dir`, signed by `keypair`.
pub(super) fn mint_epoch(
    dir: &Path,
    keypair: &SigningKeypair,
    previous: u64,
    backup_id: &str,
    now_ms: i64,
) -> Result<u64, CodedError> {
    let epoch = previous.checked_add(1).ok_or_else(|| {
        tampered("The server epoch cannot be raised any further; contact support.")
    })?;
    let body = EpochBody {
        epoch,
        previous_epoch: previous,
        backup_id: backup_id.to_owned(),
        minted_at_ms: now_ms,
    };
    let body_bytes = serde_json::to_vec(&body).map_err(|err| {
        CodedError::new(
            CODE_BACKUP_TAMPERED,
            format!("The epoch record could not be encoded: {err}"),
            "Run the restore again.",
        )
    })?;
    let signed = SignedEpoch {
        signature: keypair.sign_bytes(EPOCH_DOMAIN, &body_bytes),
        body,
    };
    let path = dir.join(SERVER_EPOCH_FILE);
    let bytes = serde_json::to_vec_pretty(&signed).map_err(|err| {
        CodedError::new(
            CODE_BACKUP_TAMPERED,
            format!("The epoch record could not be encoded: {err}"),
            "Run the restore again.",
        )
    })?;
    fs::write(&path, bytes).map_err(|err| io_error("write", &path, &err))?;
    Ok(epoch)
}

fn epoch_tampered(path: &Path) -> CodedError {
    tampered(format!(
        "`{}` is not a server epoch signed by this deployment's key.",
        path.display()
    ))
}
