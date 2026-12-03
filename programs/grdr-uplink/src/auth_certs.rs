// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ephemeral transport key certificates and outbound credentials (`D-22`).

use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::error::UplinkError;

pub use grdr_wire::device_request::{
    KeyUse, MAX_TRANSPORT_CERT_LIFETIME_S, RequestKind, TransportKeyCertificate,
};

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

    pub fn from_verified_file(path: &Path) -> Result<Self, UplinkError> {
        let mut file =
            open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
                UplinkError::InvalidEndpoint {
                    detail: format!("open uplink auth file failed: {e}"),
                }
            })?;
        verify_open_file_trust(&file, false).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("untrusted uplink auth file: {e}"),
        })?;
        let meta = file.metadata().map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("metadata uplink auth file: {e}"),
        })?;
        if meta.len() > 16_384 {
            return Err(UplinkError::InvalidEndpoint {
                detail: "uplink auth file exceeds 16 KiB cap".to_owned(),
            });
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("read uplink auth file: {e}"),
            })?;
        serde_json::from_str::<Self>(&raw).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("invalid uplink auth JSON: {e}"),
        })
    }
}
