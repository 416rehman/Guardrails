// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Realm, scope and confirmation checks every Connect call passes before its quota.

use axum::http::HeaderMap;
use grdr_proto::common::{ErrorClass, MethodDescriptor};

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::{CODE_PERMISSION_DENIED, OPERATOR_PACKAGE_PREFIX};

pub(super) fn authorize_descriptor(
    desc: &MethodDescriptor,
    auth: &AuthContext,
    headers: &HeaderMap,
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
    crate::confirm::precheck_rpc_confirmation(desc, auth, headers)?;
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
