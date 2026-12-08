// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Realm, scope and confirmation checks every Connect call passes before its quota.

use grdr_proto::common::{ConfirmClass, ErrorClass};

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};

use super::{CODE_PERMISSION_DENIED, OPERATOR_PACKAGE_PREFIX};

pub(super) fn authorize_descriptor(
    desc: &grdr_proto::common::MethodDescriptor,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    let operator_service = desc.service.starts_with(OPERATOR_PACKAGE_PREFIX);
    if operator_service && auth.plane != AuthPlane::Operator {
        return Err(permission_denied_err(
            "OperatorService requires the dedicated Operator Plane listener and realm (D-70).",
            "Send operator RPCs to --operator-bind with --operator-token.",
        ));
    }
    if auth.plane == AuthPlane::Operator && !operator_service {
        return Err(permission_denied_err(
            "Operator Plane cannot access tenant content or policy APIs (D-70).",
            "Administer tenant resources on the tenant Console listener.",
        ));
    }
    if (auth.plane == AuthPlane::Device) != crate::device_auth::device_scope(desc.path).is_some() {
        return Err(permission_denied_err(
            "This operation requires the credential of its own realm.",
            "Use a device credential for device requests and a Console credential for administration.",
        ));
    }
    let allowed =
        auth.allows_scope(desc.scope) || desc.alt_scope.is_some_and(|alt| auth.allows_scope(alt));
    if !allowed {
        let expected = match desc.alt_scope {
            Some(alt) => format!("`{}` or `{alt}`", desc.scope),
            None => format!("`{}`", desc.scope),
        };
        return Err(permission_denied_err(
            &format!("Missing required scope {expected} for {}.", desc.method),
            "Authenticate with a principal carrying the required scope.",
        ));
    }
    if !matches!(desc.confirm, ConfirmClass::None | ConfirmClass::Unspecified)
        && !auth.confirmation.is_confirmed()
    {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::FailedPrecondition,
            grdr_code: CODE_API_BAD_REQUEST.into(),
            reason: "CONFIRMATION_REQUIRED".into(),
            class: ErrorClass::Validation,
            message: format!(
                "Explicit confirmation intent required for {} ({:?}).",
                desc.method, desc.confirm
            ),
            fix: "Confirm the action explicitly via X-Grdr-Confirm before submitting.".into(),
            metadata: std::collections::BTreeMap::new(),
        }));
    }
    Ok(())
}

pub(crate) fn permission_denied_err(message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_PERMISSION_DENIED.into(),
        reason: "PERMISSION_DENIED".into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: fix.into(),
        metadata: std::collections::BTreeMap::new(),
    })
}
