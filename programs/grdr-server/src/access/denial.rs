// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::error::CODE_POLICY_DENIED;
use grdr_proto::common::ErrorClass;

use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode};
use crate::rpc::CODE_PERMISSION_DENIED;

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Denial {
    /// The permission is not in the catalogue of this build.
    Unknown,
    /// None of the caller's roles grants the permission.
    Missing,
    /// A base policy forbids it whatever the roles grant; the text comes from that policy.
    Forbidden {
        reason: String,
        message: String,
        fix: String,
    },
    /// The access catalogue or its Cedar could not be loaded.
    Unavailable,
}

impl Denial {
    pub(crate) fn into_api_error(self, permission: &str) -> ApiError {
        let (code, grdr_code, reason, class, message, fix) = match self {
            Self::Unknown => (
                ConnectCode::PermissionDenied,
                CODE_PERMISSION_DENIED,
                "PERMISSION_DENIED".to_owned(),
                ErrorClass::Permission,
                format!("`{permission}` is not a permission this server knows."),
                "Update the client to name a permission from the catalogue.".to_owned(),
            ),
            Self::Missing => (
                ConnectCode::PermissionDenied,
                CODE_PERMISSION_DENIED,
                "PERMISSION_DENIED".to_owned(),
                ErrorClass::Permission,
                format!("None of your roles grants `{permission}`."),
                format!("Ask an owner of your organisation for a role that grants `{permission}`."),
            ),
            Self::Forbidden {
                reason,
                message,
                fix,
            } => (
                ConnectCode::PermissionDenied,
                CODE_POLICY_DENIED,
                reason,
                ErrorClass::Permission,
                message,
                fix,
            ),
            Self::Unavailable => (
                ConnectCode::Internal,
                CODE_API_INTERNAL,
                "ACCESS_CATALOGUE_UNAVAILABLE".to_owned(),
                ErrorClass::Internal,
                "Authorisation is unavailable, so the request was refused.".to_owned(),
                "Check the server log for the access catalogue error and restart.".to_owned(),
            ),
        };
        ApiError::new(ApiErrorInner {
            code,
            grdr_code: grdr_code.into(),
            reason,
            class,
            message,
            fix,
            metadata: BTreeMap::new(),
        })
    }
}
