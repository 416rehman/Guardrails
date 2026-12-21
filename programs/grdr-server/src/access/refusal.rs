// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The refusals roles and service accounts share, each with its reason, what happened and the
//! next step for the caller.

use std::collections::BTreeMap;

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND, CODE_POLICY_DENIED};
use grdr_proto::common::ErrorClass;

use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode,
};

fn refusal(
    code: ConnectCode,
    grdr_code: &str,
    class: ErrorClass,
    reason: &str,
    message: String,
    fix: &str,
) -> ApiError {
    ApiError::new(ApiErrorInner {
        code,
        grdr_code: grdr_code.into(),
        reason: reason.into(),
        class,
        message,
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

pub(super) fn invalid(reason: &str, message: String, fix: &str) -> ApiError {
    ApiError::invalid_argument(CODE_API_BAD_REQUEST, reason, message, fix)
}

pub(super) fn conflict(reason: &str, message: String, fix: &str) -> ApiError {
    refusal(
        ConnectCode::FailedPrecondition,
        CODE_CONFLICT,
        ErrorClass::Conflict,
        reason,
        message,
        fix,
    )
}

pub(super) fn not_found(reason: &str, message: String, fix: &str) -> ApiError {
    refusal(
        ConnectCode::NotFound,
        CODE_NOT_FOUND,
        ErrorClass::NotFound,
        reason,
        message,
        fix,
    )
}

pub(super) fn denied(reason: &str, message: String, fix: &str) -> ApiError {
    refusal(
        ConnectCode::PermissionDenied,
        CODE_POLICY_DENIED,
        ErrorClass::Permission,
        reason,
        message,
        fix,
    )
}

pub(super) fn internal(reason: &str, message: String, fix: &str) -> ApiError {
    refusal(
        ConnectCode::Internal,
        CODE_API_INTERNAL,
        ErrorClass::Internal,
        reason,
        message,
        fix,
    )
}
