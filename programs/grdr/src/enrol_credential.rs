// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr join` starts from: the server's signed enrolment file, the enrolment key, and the
//! server certificate fingerprint a person may pin. The key comes from exactly one place: the
//! enrolment file, a key file (`-` for standard input) or `GRDR_ENROL_KEY`; never an argument.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use grdr_model::enrolment::is_spki_pin;
use grdr_model::enrolment_join::{JOIN_KEY_ENV, is_well_formed_enrolment_key};
use grdr_wire::enrolment_file::{EnrolmentFile, FINGERPRINT_PREFIX, ServerIdentity};
use url::Url;
use zeroize::Zeroizing;

use crate::enrol::EnrolCliError;
use crate::enrol_tls::{OriginTrust, https_origin};
use crate::fs_safe::{read_bounded_regular, secure_delete_file};

/// What `--key-file` names to read the key from standard input.
const STDIN_PATH: &str = "-";

/// Where the person said the enrolment material is.
#[derive(Debug, Clone, Default)]
pub struct JoinSources {
    pub enrol_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// `GRDR_ENROL_KEY`, read by the caller.
    pub key_env: Option<Zeroizing<String>>,
    /// `--server-fingerprint sha256:<hex>`.
    pub server_fingerprint: Option<String>,
}

/// The enrolment material, checked.
pub struct JoinMaterial {
    pub origin: Url,
    pub token: Zeroizing<String>,
    /// The server identity from a signed enrolment file.
    pub identity: Option<ServerIdentity>,
    /// SHA-256 SPKI pins (lowercase hex), from the file and `--server-fingerprint`.
    pub spki_pins: Vec<String>,
    /// The enrolment file carried the key, so a completed join removes it.
    pub key_from_file: bool,
}

impl JoinMaterial {
    /// The private roots the enrolment file handed over.
    #[must_use]
    pub fn tls_anchors(&self) -> Option<&str> {
        self.identity
            .as_ref()
            .and_then(|identity| identity.server_tls_anchors.as_deref())
    }

    /// How the origin's TLS is authenticated: a handed-over root or a pin admits a loopback
    /// server; public roots never do.
    #[must_use]
    pub fn origin_trust(&self) -> OriginTrust {
        trust_of(self.tls_anchors(), &self.spki_pins)
    }
}

pub(crate) fn trust_of(anchors: Option<&str>, pins: &[String]) -> OriginTrust {
    if anchors.is_some() || !pins.is_empty() {
        OriginTrust::PinnedRoots
    } else {
        OriginTrust::PublicRoots
    }
}

fn invalid(message: &str) -> EnrolCliError {
    EnrolCliError::Invalid(format!("GRDR-ENROL-0002: {message}"))
}

/// `sha256:<64 hex>` as a person types it, to the lowercase hex a pin holds.
pub fn parse_server_fingerprint(raw: &str) -> Result<String, EnrolCliError> {
    let hex = raw
        .trim()
        .strip_prefix(FINGERPRINT_PREFIX)
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    if !is_spki_pin(&hex) {
        return Err(invalid(
            "--server-fingerprint must be sha256: and the 64 hex digits of the server certificate's public key",
        ));
    }
    Ok(hex)
}

/// Reads and checks the enrolment material for a join to `server`.
pub fn load_join_material(
    server: &str,
    sources: JoinSources,
    max_bytes: u64,
) -> Result<JoinMaterial, EnrolCliError> {
    let mut file = sources
        .enrol_file
        .as_deref()
        .map(|path| read_enrolment_file(path, max_bytes))
        .transpose()?;
    let identity = file
        .as_ref()
        .map(|file| file.verified_identity().cloned())
        .transpose()
        .map_err(|e| {
            invalid(&format!(
                "the enrolment file is damaged or was altered: {e}"
            ))
        })?;
    let mut spki_pins: Vec<String> = identity
        .as_ref()
        .map(|identity| identity.server_spki_pins.clone())
        .unwrap_or_default();
    if let Some(raw) = sources.server_fingerprint.as_deref() {
        spki_pins.push(parse_server_fingerprint(raw)?);
    }
    spki_pins.sort();
    spki_pins.dedup();
    let anchors = identity
        .as_ref()
        .and_then(|identity| identity.server_tls_anchors.as_deref());
    let origin = https_origin(server, trust_of(anchors, &spki_pins))?;
    if let Some(identity) = &identity
        && https_origin(&identity.server_origin, trust_of(anchors, &spki_pins))?.origin()
            != origin.origin()
    {
        return Err(invalid("the enrolment file names a different HTTPS origin"));
    }
    let file_token = file
        .as_mut()
        .map(|file| Zeroizing::new(std::mem::take(&mut file.token)))
        .filter(|token| !token.trim().is_empty());
    let key_from_file = file_token.is_some();
    let mut chosen = [
        file_token,
        sources
            .key_file
            .as_deref()
            .map(|path| read_key_file(path, max_bytes))
            .transpose()?,
        sources.key_env.filter(|key| !key.trim().is_empty()),
    ]
    .into_iter()
    .flatten();
    let token = match (chosen.next(), chosen.next()) {
        (Some(token), None) => token,
        (None, _) => {
            return Err(invalid(&format!(
                "pass the enrolment key in the enrolment file, with --key-file, or in {JOIN_KEY_ENV}"
            )));
        }
        (Some(_), Some(_)) => {
            return Err(invalid(&format!(
                "pass one enrolment key: the enrolment file, --key-file or {JOIN_KEY_ENV}"
            )));
        }
    };
    let limits = crate::brand::cli_limits().map_err(EnrolCliError::Invalid)?;
    let token = Zeroizing::new(token.trim().to_owned());
    if !is_well_formed_enrolment_key(
        &token,
        limits.enrolment_key_min_chars,
        limits.enrolment_key_max_chars,
    ) {
        return Err(invalid("the enrolment key is malformed"));
    }
    Ok(JoinMaterial {
        origin,
        token,
        identity,
        spki_pins,
        key_from_file,
    })
}

fn read_enrolment_file(path: &Path, max_bytes: u64) -> Result<EnrolmentFile, EnrolCliError> {
    let raw = Zeroizing::new(read_bounded_regular(path, max_bytes).map_err(|e| io(path, &e))?);
    let text = std::str::from_utf8(&raw).map_err(|_| invalid("the enrolment file is not UTF-8"))?;
    toml::from_str(text).map_err(|_| {
        invalid("the enrolment file is not a signed enrol.toml; download it again from the console")
    })
}

fn read_key_file(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>, EnrolCliError> {
    let raw = if path == Path::new(STDIN_PATH) {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| io(path, &e))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(invalid("the enrolment key is larger than expected"));
        }
        buf
    } else {
        Zeroizing::new(read_bounded_regular(path, max_bytes).map_err(|e| io(path, &e))?)
    };
    let text = std::str::from_utf8(&raw).map_err(|_| invalid("the key file is not UTF-8"))?;
    Ok(Zeroizing::new(text.trim().to_owned()))
}

fn io<C: crate::fs_safe::IoCause + ?Sized>(path: &Path, err: &C) -> EnrolCliError {
    EnrolCliError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
        denied: err.is_permission_denied(),
    }
}

/// Removes the enrolment file once a join no longer needs the key it carries.
pub fn delete_enrolment_file(path: &Path) -> Result<(), EnrolCliError> {
    secure_delete_file(path).map_err(|e| io(path, &e))
}

#[cfg(test)]
#[path = "enrol_credential_tests.rs"]
pub(crate) mod tests;
