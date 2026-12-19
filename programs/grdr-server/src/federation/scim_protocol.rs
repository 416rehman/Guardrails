// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Extension;
use axum::body::to_bytes;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::header::{ALLOW, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use grdr_schema::scim::{
    ScimContract, ScimResourceTypeDef, ScimSchemaDef, ScimServiceProviderConfig,
    scim_contract as load_scim_contract,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth::AuthContext;

use super::runtime::console_caller;
use super::types::{FedError, FederationState};

const JSON_MEDIA_TYPE: &str = "application/json";

pub type ScimMeta = grdr_identity::standards_adapters::ScimResourceMeta;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimListResponse<T> {
    pub schemas: Vec<String>,
    pub total_results: usize,
    pub items_per_page: usize,
    pub start_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_cursor: Option<String>,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ScimType {
    InvalidFilter,
    InvalidSyntax,
    InvalidPath,
    InvalidValue,
    Mutability,
    Uniqueness,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScimErrorBody {
    pub schemas: Vec<String>,
    #[serde(rename = "status")]
    pub http_status: String,
    #[serde(rename = "scimType", skip_serializing_if = "Option::is_none")]
    pub scim_type: Option<ScimType>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ScimError {
    pub http_status: StatusCode,
    pub scim_type: Option<ScimType>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ScimJson<T> {
    pub http_status: StatusCode,
    pub location: Option<String>,
    pub value: T,
}

pub struct ScimJsonBody<T>(pub T);

impl ScimError {
    #[must_use]
    pub fn with_status(
        http_status: StatusCode,
        scim_type: Option<ScimType>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            http_status,
            scim_type,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn invalid_filter(detail: impl Into<String>) -> Self {
        Self::with_status(
            StatusCode::BAD_REQUEST,
            Some(ScimType::InvalidFilter),
            detail,
        )
    }

    #[must_use]
    pub fn invalid_syntax(detail: impl Into<String>) -> Self {
        Self::with_status(
            StatusCode::BAD_REQUEST,
            Some(ScimType::InvalidSyntax),
            detail,
        )
    }

    #[must_use]
    pub fn invalid_path(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::BAD_REQUEST, Some(ScimType::InvalidPath), detail)
    }

    #[must_use]
    pub fn invalid_value(detail: impl Into<String>) -> Self {
        Self::with_status(
            StatusCode::BAD_REQUEST,
            Some(ScimType::InvalidValue),
            detail,
        )
    }

    #[must_use]
    pub fn mutability(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::BAD_REQUEST, Some(ScimType::Mutability), detail)
    }

    #[must_use]
    pub fn uniqueness(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::CONFLICT, Some(ScimType::Uniqueness), detail)
    }

    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::FORBIDDEN, None, detail)
    }

    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::NOT_FOUND, None, detail)
    }

    #[must_use]
    pub fn unsupported_media_type(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::UNSUPPORTED_MEDIA_TYPE, None, detail)
    }

    #[must_use]
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::with_status(StatusCode::INTERNAL_SERVER_ERROR, None, detail)
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let Ok(contract) = load_scim_contract() else {
            return (self.http_status, self.detail).into_response();
        };
        let payload = ScimErrorBody {
            schemas: vec![contract.protocol.schemas.error.clone()],
            http_status: self.http_status.as_u16().to_string(),
            scim_type: self.scim_type,
            detail: self.detail,
        };
        scim_response(contract, self.http_status, &payload, None)
    }
}

impl From<FedError> for ScimError {
    fn from(err: FedError) -> Self {
        Self::with_status(err.0.http_status(), None, err.0.message().to_owned())
    }
}

impl<T> ScimJson<T> {
    #[must_use]
    pub fn ok(value: T) -> Self {
        Self {
            http_status: StatusCode::OK,
            location: None,
            value,
        }
    }

    #[must_use]
    pub fn created(location: impl Into<String>, value: T) -> Self {
        Self {
            http_status: StatusCode::CREATED,
            location: Some(location.into()),
            value,
        }
    }
}

impl<T: Serialize> IntoResponse for ScimJson<T> {
    fn into_response(self) -> Response {
        match load_scim_contract() {
            Ok(contract) => scim_response(
                contract,
                self.http_status,
                &self.value,
                self.location.as_deref(),
            ),
            Err(err) => ScimError::internal(err.to_string()).into_response(),
        }
    }
}

fn scim_response<T: Serialize>(
    contract: &ScimContract,
    status: StatusCode,
    value: &T,
    location: Option<&str>,
) -> Response {
    let bytes = match serde_json::to_vec(value) {
        Ok(bytes) => bytes,
        Err(err) => {
            return (status, format!("failed to encode SCIM response: {err}")).into_response();
        }
    };
    let mut headers = HeaderMap::new();
    if let Ok(media) = HeaderValue::from_str(&contract.protocol.media_type) {
        headers.insert(CONTENT_TYPE, media);
    }
    if let Some(loc) = location.and_then(|loc| HeaderValue::from_str(loc).ok()) {
        headers.insert(LOCATION, loc);
    }
    (status, headers, bytes).into_response()
}

impl<T> FromRequest<FederationState> for ScimJsonBody<T>
where
    T: DeserializeOwned,
{
    type Rejection = ScimError;

    async fn from_request(req: Request, state: &FederationState) -> Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                ScimError::unsupported_media_type(
                    "Content-Type header must be application/scim+json or application/json",
                )
            })?;
        let essence = content_type.split(';').next().map_or("", str::trim);
        let scim_media = scim_contract()?.protocol.media_type.as_str();
        if !essence.eq_ignore_ascii_case(scim_media)
            && !essence.eq_ignore_ascii_case(JSON_MEDIA_TYPE)
        {
            return Err(ScimError::unsupported_media_type(format!(
                "unsupported Content-Type `{essence}`; expected `{scim_media}`"
            )));
        }
        let max_bytes = state.app.limits.server.rest.max_body_bytes;
        let bytes = to_bytes(req.into_body(), max_bytes)
            .await
            .map_err(|_| ScimError::invalid_syntax("request body exceeds limit or unreadable"))?;
        let parsed: T = serde_json::from_slice(&bytes)
            .map_err(|err| ScimError::invalid_syntax(format!("malformed SCIM JSON: {err}")))?;
        Ok(Self(parsed))
    }
}

pub(crate) fn scim_contract() -> Result<&'static ScimContract, ScimError> {
    load_scim_contract().map_err(|err| ScimError::internal(err.to_string()))
}

pub(crate) fn scim_caller(auth: Option<&AuthContext>) -> Result<&AuthContext, ScimError> {
    Ok(console_caller(auth)?)
}

pub(crate) fn build_list_response<T>(
    items: Vec<T>,
    start_index: usize,
    next_cursor: Option<String>,
    previous_cursor: Option<String>,
    total_results: usize,
) -> Result<ScimListResponse<T>, ScimError> {
    let contract = scim_contract()?;
    Ok(ScimListResponse {
        schemas: vec![contract.protocol.schemas.list_response.clone()],
        total_results,
        items_per_page: items.len(),
        start_index,
        next_cursor,
        previous_cursor,
        resources: items,
    })
}

/// Re-expresses any failure on a SCIM path in the SCIM error schema, whichever layer raised it.
pub async fn scim_error_envelope_middleware(req: Request, next: Next) -> Response {
    let on_scim_path = load_scim_contract().is_ok_and(|contract| {
        let base = contract.protocol.base_path.as_str();
        req.uri()
            .path()
            .strip_prefix(base)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    let resp = next.run(req).await;
    let status = resp.status();
    if !on_scim_path || !(status.is_client_error() || status.is_server_error()) {
        return resp;
    }
    let already_scim = load_scim_contract().is_ok_and(|contract| {
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            .is_some_and(|m| m.eq_ignore_ascii_case(&contract.protocol.media_type))
    });
    if already_scim {
        return resp;
    }
    let allow = resp.headers().get(ALLOW).cloned();
    let detail = error_detail(resp).await;
    let mut wrapped = ScimError::with_status(status, None, detail).into_response();
    if let Some(allow_val) = allow {
        wrapped.headers_mut().insert(ALLOW, allow_val);
    }
    wrapped
}

async fn error_detail(resp: Response) -> String {
    let fallback = resp
        .status()
        .canonical_reason()
        .unwrap_or("SCIM request failed")
        .to_owned();
    let Ok(contract) = load_scim_contract() else {
        return fallback;
    };
    let Ok(bytes) = to_bytes(resp.into_body(), contract.protocol.max_error_detail_bytes).await
    else {
        return fallback;
    };
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(json) => json
            .get("detail")
            .or_else(|| json.get("message"))
            .and_then(serde_json::Value::as_str)
            .filter(|msg| !msg.trim().is_empty())
            .map_or(fallback, ToOwned::to_owned),
        Err(_) => std::str::from_utf8(&bytes)
            .ok()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map_or(fallback, ToOwned::to_owned),
    }
}

pub async fn get_service_provider_config(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<ScimJson<&'static ScimServiceProviderConfig>, ScimError> {
    st.ensure_healthy()?;
    scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    Ok(ScimJson::ok(&contract.service_provider_config))
}

pub async fn list_resource_types(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<ScimJson<ScimListResponse<&'static ScimResourceTypeDef>>, ScimError> {
    st.ensure_healthy()?;
    scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    let items: Vec<&'static ScimResourceTypeDef> = contract.resource_types.iter().collect();
    let total = items.len();
    Ok(ScimJson::ok(build_list_response(
        items, 1, None, None, total,
    )?))
}

pub async fn get_resource_type(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<ScimJson<&'static ScimResourceTypeDef>, ScimError> {
    st.ensure_healthy()?;
    scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    let rt = contract
        .find_resource_type(&id)
        .ok_or_else(|| ScimError::not_found("SCIM ResourceType not found"))?;
    Ok(ScimJson::ok(rt))
}

pub async fn list_schemas(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
) -> Result<ScimJson<ScimListResponse<&'static ScimSchemaDef>>, ScimError> {
    st.ensure_healthy()?;
    scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    let items: Vec<&'static ScimSchemaDef> = contract.schemas.iter().collect();
    let total = items.len();
    Ok(ScimJson::ok(build_list_response(
        items, 1, None, None, total,
    )?))
}

pub async fn get_schema(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<ScimJson<&'static ScimSchemaDef>, ScimError> {
    st.ensure_healthy()?;
    scim_caller(auth.as_deref())?;
    let contract = scim_contract()?;
    let schema = contract
        .find_schema(&id)
        .ok_or_else(|| ScimError::not_found("SCIM Schema not found"))?;
    Ok(ScimJson::ok(schema))
}
