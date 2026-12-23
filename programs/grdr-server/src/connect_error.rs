// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64_STD;
use prost::Message as _;
use serde::Serialize;

use grdr_model::CodedError;
use grdr_model::error::{
    CODE_CONFLICT, CODE_DAEMON_UNREACHABLE, CODE_NOT_FOUND, CODE_POLICY_DENIED, CODE_STORE_CORRUPT,
    CODE_STORE_IO, CODE_UNAUTHORIZED,
};
use grdr_proto::common::{ErrorClass, ErrorDetail, ErrorInfo};

use crate::aip::pagination::PaginationError;
use crate::store::device_credentials::{CODE_DEVICE_FORBIDDEN, CODE_DEVICE_PROOF};
use crate::store::{
    CODE_CONNECT_NOT_FOUND, CODE_INGEST_BACKPRESSURE, CODE_OPERATOR_AUDIT_TAMPERED,
    CODE_STORE_WRITER_STANDBY, ingest_retry_after_s,
};
use grdr_wire::device_request::DEVICE_NOT_ENROLLED;

pub const REQUEST_ID_HEADER: &str = "grdr-request-id";
pub const CODE_API_BAD_REQUEST: &str = "GRDR-API-0001";
pub const CODE_API_INVALID_FILTER: &str = "GRDR-API-0010";
pub const CODE_API_PAGE_TOKEN_INVALID: &str = "GRDR-API-0011";
pub const CODE_API_INVALID_ORDER: &str = "GRDR-API-0012";
pub const CODE_API_UNSUPPORTED_MEDIA: &str = "GRDR-API-0015";
pub const CODE_API_RATE_LIMITED: &str = "GRDR-API-0020";
pub const CODE_API_IDEMPOTENCY: &str = "GRDR-API-0021";
pub const CODE_API_PRECONDITION_UNSUPPORTED: &str = "GRDR-API-0022";
pub const CODE_API_INTERNAL: &str = "GRDR-API-0099";
pub const CODE_API_TOKEN_RATE_LIMITED: &str = "GRDR-API-0429";
/// Error metadata key whose value a rate-limit response also sends as `Retry-After` seconds.
const RETRY_AFTER_SECS_KEY: &str = "retry_after_secs";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireEncoding {
    Json,
    Proto,
    ConnectJson,
    ConnectProto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectCode {
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    FailedPrecondition,
    Aborted,
    ResourceExhausted,
    Unimplemented,
    Internal,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct ApiErrorInner {
    pub code: ConnectCode,
    pub grdr_code: String,
    pub reason: String,
    pub class: ErrorClass,
    pub message: String,
    pub fix: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ApiError(Box<ApiErrorInner>);

#[derive(Debug, Serialize)]
struct ConnectErrorJson<'a> {
    code: &'static str,
    message: &'a str,
    details: Vec<ConnectErrorDetailJson>,
}

#[derive(Debug, Serialize)]
struct ConnectErrorDetailJson {
    #[serde(rename = "type")]
    type_url: &'static str,
    value: String,
    debug: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct ConnectEndStreamError<'a> {
    error: ConnectErrorJson<'a>,
}

impl WireEncoding {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Proto => "application/proto",
            Self::ConnectJson => "application/connect+json",
            Self::ConnectProto => "application/connect+proto",
        }
    }

    pub fn is_framed(self) -> bool {
        matches!(self, Self::ConnectJson | Self::ConnectProto)
    }
}

impl ConnectCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::Unauthenticated => "unauthenticated",
            Self::PermissionDenied => "permission_denied",
            Self::NotFound => "not_found",
            Self::FailedPrecondition => "failed_precondition",
            Self::Aborted => "aborted",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Unimplemented => "unimplemented",
            Self::Internal => "internal",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn http_status(self) -> StatusCode {
        match self {
            Self::InvalidArgument => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::PermissionDenied => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::FailedPrecondition => StatusCode::PRECONDITION_FAILED,
            Self::Aborted => StatusCode::CONFLICT,
            Self::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
            Self::Unimplemented => StatusCode::NOT_IMPLEMENTED,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl ApiError {
    pub fn new(inner: ApiErrorInner) -> Self {
        Self(Box::new(inner))
    }

    pub fn reason(&self) -> &str {
        &self.0.reason
    }

    pub fn message(&self) -> &str {
        &self.0.message
    }

    pub fn http_status(&self) -> StatusCode {
        self.0.code.http_status()
    }

    /// A failure on the server's side, which a retry may not repeat.
    pub fn is_server_fault(&self) -> bool {
        matches!(
            self.0.code,
            ConnectCode::Internal | ConnectCode::Unavailable
        )
    }

    /// Pre-execution confirmation, step-up, or `If-Match` precondition rejections must not poison `Idempotency-Key`.
    pub fn is_pre_execution_abort(&self) -> bool {
        matches!(
            self.0.reason.as_str(),
            "CONFIRMATION_REQUIRED"
                | "CONFIRMATION_NONCE_REQUIRED"
                | "TYPED_CONFIRMATION_REQUIRED"
                | "PROPOSE_CONFIRMATION_REQUIRED"
                | "QUORUM_PASSKEY_REQUIRED"
                | "CONFIRMATION_NONCE_INVALID"
                | "TYPED_CONFIRMATION_MISMATCH"
                | "CONFIRM_PREVIEW_NOT_REQUIRED"
                | "TYPED_TARGET_MISSING"
                | "STEP_UP_REQUIRED"
                | "STEP_UP_KEY_NOT_REGISTERED"
                | "STEP_UP_CHALLENGE_REQUIRED"
                | "STEP_UP_PROOF_INVALID"
                | "ETAG_MISMATCH"
                | "PRECONDITION_UNSUPPORTED"
        ) || matches!(
            self.0.grdr_code.as_str(),
            "GRDR-AUTH-0007"
                | "GRDR-AUTH-0008"
                | "GRDR-AUTH-0009"
                | "GRDR-AUTH-0010"
                | "GRDR-AUTH-0011"
                | "GRDR-AUTH-0012"
        )
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.0
            .metadata
            .insert("retry_after_secs".to_owned(), secs.max(1).to_string());
        self
    }

    pub fn invalid_argument(
        grdr_code: impl Into<String>,
        reason: impl Into<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self::new(ApiErrorInner {
            code: ConnectCode::InvalidArgument,
            grdr_code: grdr_code.into(),
            reason: reason.into(),
            class: ErrorClass::Validation,
            message: message.into(),
            fix: fix.into(),
            metadata: BTreeMap::new(),
        })
    }

    pub fn unauthenticated(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(ApiErrorInner {
            code: ConnectCode::Unauthenticated,
            grdr_code: CODE_UNAUTHORIZED.into(),
            reason: "UNAUTHENTICATED".into(),
            class: ErrorClass::Auth,
            message: message.into(),
            fix: fix.into(),
            metadata: BTreeMap::new(),
        })
    }

    pub fn rate_limited(
        message: impl Into<String>,
        fix: impl Into<String>,
        retry_after_secs: i64,
    ) -> Self {
        Self::new(ApiErrorInner {
            code: ConnectCode::ResourceExhausted,
            grdr_code: CODE_API_TOKEN_RATE_LIMITED.into(),
            reason: "RATE_LIMIT_EXCEEDED".into(),
            class: ErrorClass::RateLimit,
            message: message.into(),
            fix: fix.into(),
            metadata: BTreeMap::from([(
                RETRY_AFTER_SECS_KEY.to_owned(),
                retry_after_secs.max(1).to_string(),
            )]),
        })
    }

    pub fn from_coded(err: CodedError) -> Self {
        let (code, reason, class) = if matches!(
            err.code.as_str(),
            CODE_NOT_FOUND | DEVICE_NOT_ENROLLED | CODE_CONNECT_NOT_FOUND
        ) {
            (
                ConnectCode::NotFound,
                "RESOURCE_NOT_FOUND",
                ErrorClass::NotFound,
            )
        } else if err.code == CODE_UNAUTHORIZED
            || err.code == CODE_DEVICE_PROOF
            || err.code == crate::store::policy_ops::CODE_POLICY_SUBJECT_REQUIRED
        {
            (
                ConnectCode::Unauthenticated,
                "UNAUTHENTICATED",
                ErrorClass::Auth,
            )
        } else if err.code == CODE_STORE_WRITER_STANDBY {
            (
                ConnectCode::Unavailable,
                "REPLICA_STANDBY",
                ErrorClass::Internal,
            )
        } else if err.code == CODE_INGEST_BACKPRESSURE {
            (
                ConnectCode::ResourceExhausted,
                "INGEST_BACKPRESSURE",
                ErrorClass::RateLimit,
            )
        } else if err.code == crate::store::CODE_OPERATOR_STORE_UNAVAILABLE {
            (
                ConnectCode::Unavailable,
                "RELATIONAL_STORE_UNAVAILABLE",
                ErrorClass::Internal,
            )
        } else if err.code == CODE_DAEMON_UNREACHABLE {
            (
                ConnectCode::Unavailable,
                "DAEMON_UNREACHABLE",
                ErrorClass::Internal,
            )
        } else if err.code == CODE_STORE_IO {
            (ConnectCode::Internal, "STORE_IO", ErrorClass::Internal)
        } else if err.code == CODE_STORE_CORRUPT {
            (ConnectCode::Internal, "STORE_CORRUPT", ErrorClass::Internal)
        } else if err.code == CODE_OPERATOR_AUDIT_TAMPERED {
            (
                ConnectCode::FailedPrecondition,
                "OPERATOR_AUDIT_TAMPERED",
                ErrorClass::Internal,
            )
        } else if crate::fleet_key::is_missing_fleet_key(&err) {
            (
                ConnectCode::FailedPrecondition,
                "FLEET_KEY_MISSING",
                ErrorClass::Internal,
            )
        } else if err.code == CODE_CONFLICT {
            (
                ConnectCode::FailedPrecondition,
                "PRECONDITION_CONFLICT",
                ErrorClass::Conflict,
            )
        } else if matches!(
            err.code.as_str(),
            CODE_POLICY_DENIED | CODE_DEVICE_FORBIDDEN
        ) {
            (
                ConnectCode::PermissionDenied,
                "POLICY_DENIED",
                ErrorClass::Permission,
            )
        } else {
            (
                ConnectCode::InvalidArgument,
                "INVALID_ARGUMENT",
                ErrorClass::Validation,
            )
        };
        let mut metadata = BTreeMap::new();
        if err.code == CODE_INGEST_BACKPRESSURE
            && let Some(seconds) = ingest_retry_after_s()
        {
            metadata.insert(RETRY_AFTER_SECS_KEY.into(), seconds.to_string());
        }
        Self::new(ApiErrorInner {
            code,
            grdr_code: err.code,
            reason: reason.into(),
            class,
            message: err.message,
            fix: err.next_step,
            metadata,
        })
    }
}

impl From<CodedError> for ApiError {
    fn from(value: CodedError) -> Self {
        Self::from_coded(value)
    }
}

impl From<PaginationError> for ApiError {
    fn from(value: PaginationError) -> Self {
        match value {
            PaginationError::PageTokenInvalid => Self::invalid_argument(
                CODE_API_PAGE_TOKEN_INVALID,
                "PAGE_TOKEN_INVALID",
                "Invalid, mismatched, or expired page_token.",
                "Restart pagination from an empty page_token using the same filter and order_by.",
            ),
            PaginationError::InvalidFilter(err) => Self::invalid_argument(
                CODE_API_INVALID_FILTER,
                "INVALID_FILTER",
                err.to_string(),
                "Provide a bounded AIP-160 filter expression over allowlisted fields.",
            ),
            PaginationError::InvalidOrderBy(msg) => Self::invalid_argument(
                CODE_API_INVALID_ORDER,
                "INVALID_ORDER_BY",
                msg,
                "Order by a sortable field such as '<field> asc' or '<field> desc'.",
            ),
        }
    }
}

pub fn wrap_connect_frame(flags: u8, payload: &[u8]) -> Vec<u8> {
    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5usize.saturating_add(payload.len()));
    out.push(flags);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn apply_common_headers(headers: &mut HeaderMap, request_id: &str, etag: Option<&str>) {
    if let Ok(val) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static(REQUEST_ID_HEADER), val);
    }
    if let Some(tag) = etag {
        if let Ok(val) = HeaderValue::from_str(tag) {
            headers.insert(header::ETAG, val);
        }
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
    }
}

/// An unavailable process is waiting for its next event-store lease renewal, so a client
/// retries after one renewal interval.
fn unavailable_retry_after_secs() -> u64 {
    static SECS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SECS.get_or_init(|| {
        grdr_schema::limits::load_embedded_limits()
            .map(|l| {
                l.server
                    .relational
                    .writer_lease_renew_ms
                    .div_ceil(1_000)
                    .max(1)
            })
            .unwrap_or(1)
    })
}

pub fn encode_connect_error(encoding: WireEncoding, request_id: &str, err: &ApiError) -> Response {
    let err = &err.0;
    let mut info_meta = err.metadata.clone();
    info_meta.insert("code".into(), err.grdr_code.clone());
    info_meta.insert("request_id".into(), request_id.to_string());

    let error_info = ErrorInfo {
        reason: err.reason.clone(),
        domain: "grdr.api".into(),
        metadata: info_meta.clone(),
    };
    let error_detail = ErrorDetail {
        code: err.grdr_code.clone(),
        reason: err.reason.clone(),
        class: err.class as i32,
        message: err.message.clone(),
        message_id: err.grdr_code.clone(),
        fix: err.fix.clone(),
        docs_url: format!("https://guardrails.dev/docs/errors#{}", err.grdr_code),
        request_id: request_id.to_string(),
        metadata: info_meta,
    };

    let envelope = ConnectErrorJson {
        code: err.code.as_str(),
        message: &err.message,
        details: vec![
            ConnectErrorDetailJson {
                type_url: "google.rpc.ErrorInfo",
                value: B64_STD.encode(error_info.encode_to_vec()),
                debug: serde_json::to_value(&error_info).unwrap_or(serde_json::Value::Null),
            },
            ConnectErrorDetailJson {
                type_url: "grdr.common.v1alpha1.ErrorDetail",
                value: B64_STD.encode(error_detail.encode_to_vec()),
                debug: serde_json::to_value(&error_detail).unwrap_or(serde_json::Value::Null),
            },
        ],
    };

    let (status, ct, bytes) = if encoding.is_framed() {
        let end_stream = ConnectEndStreamError { error: envelope };
        let payload = serde_json::to_vec(&end_stream).unwrap_or_else(|_| b"{}".to_vec());
        (
            StatusCode::OK,
            encoding.content_type(),
            wrap_connect_frame(0x02, &payload),
        )
    } else {
        let payload = serde_json::to_vec(&envelope).unwrap_or_else(|_| b"{}".to_vec());
        (err.code.http_status(), "application/json", payload)
    };

    let mut resp = (status, bytes).into_response();
    if let Ok(ct_val) = HeaderValue::from_str(ct) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct_val);
    }
    if err.code == ConnectCode::Unavailable {
        let retry_after = err
            .metadata
            .get("retry_after_secs")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or_else(unavailable_retry_after_secs);
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
    }
    if err.code == ConnectCode::ResourceExhausted
        && let Some(seconds) = err.metadata.get(RETRY_AFTER_SECS_KEY)
        && let Ok(value) = HeaderValue::from_str(seconds)
    {
        resp.headers_mut().insert(header::RETRY_AFTER, value);
    }
    apply_common_headers(resp.headers_mut(), request_id, None);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_coded_attaches_retry_after_only_for_ingest_backpressure() {
        let backpressure =
            ApiError::from_coded(CodedError::new(CODE_INGEST_BACKPRESSURE, "busy", "retry"));
        assert!(backpressure.0.metadata.contains_key(RETRY_AFTER_SECS_KEY));

        let other = ApiError::from_coded(CodedError::new(CODE_CONFLICT, "conflict", "refresh"));
        assert!(!other.0.metadata.contains_key(RETRY_AFTER_SECS_KEY));

        let exhausted_without_meta = ApiError::new(ApiErrorInner {
            code: ConnectCode::ResourceExhausted,
            grdr_code: CODE_CONFLICT.into(),
            reason: "QUOTA_EXCEEDED".into(),
            class: ErrorClass::RateLimit,
            message: "quota".into(),
            fix: "wait".into(),
            metadata: BTreeMap::new(),
        });
        let resp = encode_connect_error(WireEncoding::Json, "req-quota", &exhausted_without_meta);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
    }
}
