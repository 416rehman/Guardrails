// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::CodedError;

pub const CODE_ACTIVITY_INVALID_LENS: &str = "GRDR-ACTIVITY-0001";
pub const CODE_ACTIVITY_INVALID_FILTER: &str = "GRDR-ACTIVITY-0002";
pub const CODE_ACTIVITY_PERSON_REFUSED: &str = "GRDR-ACTIVITY-0003";
pub const CODE_ACTIVITY_CONTENT_REFUSED: &str = "GRDR-ACTIVITY-0004";
pub const CODE_ACTIVITY_INVALID_FIELD: &str = "GRDR-ACTIVITY-0005";
pub const CODE_ACTIVITY_TOO_LARGE: &str = "GRDR-ACTIVITY-0006";
pub const CODE_ACTIVITY_BUSY: &str = "GRDR-ACTIVITY-0007";
pub const CODE_ACTIVITY_NOT_FOUND: &str = "GRDR-ACTIVITY-0008";
pub const CODE_ACTIVITY_UNAVAILABLE: &str = "GRDR-ACTIVITY-0009";
pub const CODE_ACTIVITY_CONTENT_GRANT: &str = "GRDR-ACTIVITY-0010";
pub const CODE_ACTIVITY_SOURCE: &str = "GRDR-ACTIVITY-0011";

/// How a caller should treat a refused read; each maps to one Connect code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityErrorKind {
    InvalidArgument,
    NotFound,
    ResourceExhausted,
    PermissionDenied,
    Unavailable,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityError {
    pub kind: ActivityErrorKind,
    pub coded: CodedError,
}

impl ActivityError {
    pub fn new(
        kind: ActivityErrorKind,
        code: &str,
        message: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            coded: CodedError::new(code, message, next_step),
        }
    }

    pub fn invalid(code: &str, message: impl Into<String>, next_step: impl Into<String>) -> Self {
        Self::new(ActivityErrorKind::InvalidArgument, code, message, next_step)
    }

    pub fn not_found(what: &str) -> Self {
        Self::new(
            ActivityErrorKind::NotFound,
            CODE_ACTIVITY_NOT_FOUND,
            format!("No {what} with that identifier is visible to you."),
            "Check the identifier, or widen the range if the event is older.",
        )
    }

    pub fn unavailable(method: &str) -> Self {
        Self::new(
            ActivityErrorKind::Unavailable,
            CODE_ACTIVITY_UNAVAILABLE,
            format!("{method} needs the server; this console reads one device only."),
            "Open the organisation console to run this read.",
        )
    }

    pub fn source(message: impl Into<String>) -> Self {
        Self::new(
            ActivityErrorKind::Internal,
            CODE_ACTIVITY_SOURCE,
            message,
            "Retry the read; if it keeps failing, check the event store's health.",
        )
    }
}

impl std::fmt::Display for ActivityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.coded.fmt(f)
    }
}

impl std::error::Error for ActivityError {}
