// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ephemeral transport key certificates and outbound credentials (`D-22`).

use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_private_file_for_profile,
};
use grdr_wire::limits::embedded_limits;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::UplinkError;

pub use grdr_wire::device_request::{
    KeyUse, MAX_TRANSPORT_CERT_LIFETIME_S, RequestKind, TransportKeyCertificate,
};

const DEFAULT_CREDENTIAL_FILE_MAX_BYTES: usize = 65_536;

/// Outbound bearer/enroll credentials provisioned securely via IPC or private `0600` file (never CLI argv).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundAuth {
    #[serde(default)]
    pub enroll_token: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
}

impl std::fmt::Debug for OutboundAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundAuth")
            .field(
                "has_enroll_token",
                &self
                    .enroll_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty()),
            )
            .field(
                "has_bearer_token",
                &self
                    .bearer_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty()),
            )
            .finish()
    }
}

impl Drop for OutboundAuth {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.enroll_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.bearer_token {
            tok.zeroize();
        }
    }
}

impl OutboundAuth {
    pub fn clear_enroll_token(&mut self) {
        if let Some(ref mut tok) = self.enroll_token {
            tok.zeroize();
        }
        self.enroll_token = None;
    }

    #[must_use]
    pub fn has_credentials(&self) -> bool {
        self.enroll_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            || self
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    }

    pub fn from_verified_file(path: &Path, protected: bool) -> Result<Self, UplinkError> {
        check_no_ancestor_symlinks(path).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("unsafe uplink auth file path: {e}"),
        })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = open_nofollow_dir(parent).map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("open uplink auth parent directory failed: {e}"),
            })?;
            verify_open_dir_trust(&dir, parent, protected).map_err(|e| {
                UplinkError::InvalidEndpoint {
                    detail: format!("untrusted uplink auth parent directory: {e}"),
                }
            })?;
        }
        let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
            UplinkError::InvalidEndpoint {
                detail: format!("open uplink auth file failed: {e}"),
            }
        })?;
        verify_open_private_file_for_profile(&file, protected).map_err(|e| {
            UplinkError::InvalidEndpoint {
                detail: format!("untrusted uplink auth file: {e}"),
            }
        })?;
        let cap = credential_file_max_bytes();
        let cap_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
        let meta = file.metadata().map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("metadata uplink auth file: {e}"),
        })?;
        if meta.len() > cap_u64 {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("uplink auth file exceeds {cap} byte cap"),
            });
        }
        let mut raw = Zeroizing::new(String::new());
        file.take(cap_u64.saturating_add(1))
            .read_to_string(&mut raw)
            .map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("read uplink auth file: {e}"),
            })?;
        if raw.len() > cap {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("uplink auth file exceeded {cap} byte cap during read"),
            });
        }
        serde_json::from_str::<Self>(&raw).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("invalid uplink auth JSON: {e}"),
        })
    }
}

pub(crate) fn credential_file_max_bytes() -> usize {
    embedded_limits().map_or(DEFAULT_CREDENTIAL_FILE_MAX_BYTES, |l| {
        usize::try_from(l.enrolment_credential_max_bytes)
            .unwrap_or(DEFAULT_CREDENTIAL_FILE_MAX_BYTES)
    })
}
