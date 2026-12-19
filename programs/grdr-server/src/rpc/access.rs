// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `audit.access` record of a sensitive read (design/23 rule 9 and section 13), for Connect
//! calls and MCP tool calls alike. What the read named comes from the request message's
//! identifier fields in the field registry; a request without one is recorded by its digest.

use grdr_crypto::sha256_hex;
use grdr_proto::common::MethodDescriptor;
use grdr_schema::DataClass;
use grdr_schema::registry::REGISTERED_FIELDS;
use grdr_strings::sanitize_untrusted_text;
use serde_json::Value;

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::ApiError;
use crate::rpc::RpcState;
use crate::store::access_audit::{AccessChannel, AccessRead};

const TARGET_MAX_CHARS: usize = 160;
const REQUEST_SUFFIX: &str = "Request";

/// Handle to a newly written access record, used to roll it back if a post-audit hook fails.
pub(crate) struct AccessAuditEntry {
    operator: bool,
    key: String,
}

/// Request metadata and customer organisation targeted by one audited read.
pub(crate) struct SensitiveRead<'a> {
    pub organisation: &'a str,
    pub request_id: Option<&'a str>,
    pub channel: AccessChannel,
    pub request: &'a Value,
    pub response: &'a Value,
}

/// Appends the read's access record before its data leaves the server; `Err` refuses the read.
#[cfg(test)]
pub(crate) fn record_sensitive_read(
    state: &impl RpcState,
    desc: &MethodDescriptor,
    auth: &AuthContext,
    request_id: Option<&str>,
    channel: AccessChannel,
    request: &Value,
    response: &Value,
) -> Result<(), ApiError> {
    let _ = record_sensitive_read_for(
        state,
        desc,
        auth,
        SensitiveRead {
            organisation: &auth.tenant_id,
            request_id,
            channel,
            request,
            response,
        },
    )?;
    Ok(())
}

/// Appends the read's access record under an explicit customer organisation identifier while
/// preserving `auth.plane == AuthPlane::Operator` routing to the operator audit stream.
pub(crate) fn record_sensitive_read_for<S: RpcState + ?Sized>(
    state: &S,
    desc: &MethodDescriptor,
    auth: &AuthContext,
    read: SensitiveRead<'_>,
) -> Result<AccessAuditEntry, ApiError> {
    let operator = auth.plane == AuthPlane::Operator;
    let key = state
        .record_access(AccessRead {
            request_id: read.request_id,
            organisation: read.organisation,
            principal: &auth.principal_id,
            channel: read.channel,
            operator,
            method: format!("{}/{}", short_service(desc.service), desc.method),
            target: target(desc, read.request),
            rows: rows(read.response),
        })
        .map_err(ApiError::from_coded)?;
    Ok(AccessAuditEntry { operator, key })
}

/// Removes a just-written access record when post-audit commit fails so neither audit trail
/// retains a record for a refused read.
pub(crate) fn rollback_sensitive_read<S: RpcState + ?Sized>(state: &S, entry: AccessAuditEntry) {
    if let Err(err) = state.delete_access_record(entry.operator, &entry.key) {
        tracing::error!(
            code = %err.code,
            operator = entry.operator,
            key = %entry.key,
            "access record rollback failed"
        );
    }
}

/// The values of the request's identifier fields, or `sha256:<digest>` of a request that names
/// none but carries a query, or the method path.
fn target(desc: &MethodDescriptor, request: &Value) -> String {
    let package = desc
        .service
        .rsplit_once('.')
        .map_or(desc.service, |(package, _)| package);
    let message = format!("{}{REQUEST_SUFFIX}", desc.method);
    let named: Vec<String> = REGISTERED_FIELDS
        .iter()
        .filter(|f| f.package == package && f.message == message)
        .filter(|f| f.data_class == DataClass::Identifier)
        .filter_map(|f| field_value(request, f.field))
        .collect();
    let target = if !named.is_empty() {
        named.join(",")
    } else if request.as_object().is_some_and(|fields| !fields.is_empty()) {
        format!("sha256:{}", sha256_hex(request.to_string().as_bytes()))
    } else {
        desc.path.to_owned()
    };
    target.chars().take(TARGET_MAX_CHARS).collect()
}

/// A field by its proto name, as JSON writes it (`lowerCamelCase`) or as an MCP tool argument
/// names it (`snake_case`).
fn field_value(request: &Value, field: &str) -> Option<String> {
    [lower_camel(field), field.to_owned()]
        .iter()
        .find_map(|name| request.get(name).and_then(Value::as_str))
        .map(|raw| sanitize_untrusted_text(raw.trim()))
        .filter(|value| !value.is_empty())
}

fn lower_camel(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut upper = false;
    for ch in field.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// The records a response held: the items of its lists, or one for a single resource.
fn rows(response: &Value) -> u64 {
    let Some(fields) = response.as_object() else {
        return 0;
    };
    let listed: usize = fields
        .values()
        .filter_map(Value::as_array)
        .map(Vec::len)
        .sum();
    let count = if listed > 0 {
        listed
    } else {
        usize::from(!fields.is_empty())
    };
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn short_service(service: &str) -> &str {
    service.rsplit_once('.').map_or(service, |(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn field_names_match_json_and_tool_arguments() {
        assert_eq!(lower_camel("session_id"), "sessionId");
        assert_eq!(lower_camel("id"), "id");
        assert_eq!(
            field_value(&json!({"sessionId": " s-1 "}), "session_id").as_deref(),
            Some("s-1")
        );
        assert_eq!(
            field_value(&json!({"session_id": "s-2"}), "session_id").as_deref(),
            Some("s-2")
        );
    }

    #[test]
    fn rows_count_list_items_or_one_resource() {
        assert_eq!(rows(&json!({"users": [1, 2, 3], "pageInfo": {}})), 3);
        assert_eq!(rows(&json!({"user": {"id": "u"}})), 1);
        assert_eq!(rows(&json!({})), 0);
    }
}
