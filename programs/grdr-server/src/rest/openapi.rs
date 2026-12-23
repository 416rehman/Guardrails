// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use grdr_crypto::sha256_hex;
use grdr_proto::common::served_methods;
use grdr_proto::descriptor::load_embedded_descriptor_set;
use serde_json::{Map, Value, json};

use crate::aip::pagination::PageBounds;
use crate::store::AppState;

use super::endpoints::{EndpointManifestError, EndpointPlane, EndpointSpec, rest_endpoints};
use super::idempotency::idempotency_error_response;

#[derive(Debug, Clone, Default)]
pub struct BrandInfo {
    pub product_name: String,
    pub short_name: String,
    pub namespace: String,
    pub domain: String,
}

impl BrandInfo {
    pub fn embedded() -> Self {
        grdr_schema::brand::embedded()
            .map(|brand| Self {
                product_name: brand.identity.product_name.clone(),
                short_name: brand.identity.short_name.clone(),
                namespace: brand.identity.namespace.clone(),
                domain: brand.identity.domain.clone(),
            })
            .unwrap_or_default()
    }
}

fn operation_parameters(endpoint: &EndpointSpec, page: PageBounds) -> Vec<Value> {
    let mut params: Vec<Value> = endpoint
        .path_parameters()
        .into_iter()
        .map(|name| json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } }))
        .collect();
    if endpoint.paginated {
        params.extend([
            json!({ "name": "page_size", "in": "query", "schema": { "type": "integer", "minimum": 1, "maximum": page.max, "default": page.default } }),
            json!({ "name": "page_token", "in": "query", "schema": { "type": "string" } }),
            json!({ "name": "filter", "in": "query", "schema": { "type": "string" } }),
            json!({ "name": "order_by", "in": "query", "schema": { "type": "string" } }),
        ]);
    }
    for query in &endpoint.query_params {
        let mut schema = Map::new();
        schema.insert("type".into(), json!("string"));
        if !query.allowed_values.is_empty() {
            schema.insert("enum".into(), json!(query.allowed_values));
        }
        if let Some(max_len) = query.max_length {
            schema.insert("maxLength".into(), json!(max_len));
        }
        let mut param = Map::new();
        param.insert("name".into(), json!(query.name));
        param.insert("in".into(), json!("query"));
        if query.required {
            param.insert("required".into(), json!(true));
        }
        param.insert("schema".into(), Value::Object(schema));
        params.push(Value::Object(param));
    }
    if endpoint.idempotent {
        params.push(json!({ "name": "Idempotency-Key", "in": "header", "required": true, "schema": { "type": "string", "format": "uuid" } }));
    }
    params
}

fn plane_name(plane: EndpointPlane) -> &'static str {
    match plane {
        EndpointPlane::Device => "device",
        EndpointPlane::Public => "public",
        EndpointPlane::Console => "console",
        EndpointPlane::Operator => "operator",
    }
}

fn operation_object(endpoint: &EndpointSpec, page: PageBounds) -> Value {
    let mut op = Map::new();
    op.insert("summary".into(), json!(endpoint.summary));
    op.insert("operationId".into(), json!(endpoint.operation_id));
    let params = operation_parameters(endpoint, page);
    if !params.is_empty() {
        op.insert("parameters".into(), Value::Array(params));
    }
    if let Some(items_field) = &endpoint.items_field {
        op.insert("x-grdr-items-field".into(), json!(items_field));
    }
    if endpoint.paginated {
        op.insert("x-grdr-paginated".into(), json!(true));
    }
    match endpoint.sole_plane() {
        Some(EndpointPlane::Console) => {}
        Some(plane) => {
            op.insert("x-grdr-plane".into(), json!(plane_name(plane)));
        }
        None => {
            let planes: Vec<&str> = endpoint.planes.iter().copied().map(plane_name).collect();
            op.insert("x-grdr-planes".into(), json!(planes));
        }
    }
    if endpoint.has_plane(EndpointPlane::Device) {
        op.insert("security".into(), json!([{ "deviceSignature": [] }]));
    }
    if !endpoint.terraform.is_empty()
        && let Ok(value) = serde_json::to_value(&endpoint.terraform)
    {
        op.insert("x-grdr-terraform".into(), value);
    }
    if endpoint.agent_runtime {
        op.insert("x-grdr-agent-runtime".into(), json!(true));
    }
    if let Some(permission) = &endpoint.permission {
        op.insert("x-grdr-permission".into(), json!(permission));
    }
    let media_type = endpoint
        .response_media_type
        .as_deref()
        .unwrap_or("application/json");
    let success_schema = if media_type == "text/plain" {
        json!({ "type": "string" })
    } else {
        json!({ "type": "object" })
    };
    let mut content = Map::new();
    content.insert(media_type.to_owned(), json!({ "schema": success_schema }));
    op.insert(
        "responses".into(),
        json!({
            "200": { "description": "Success", "content": Value::Object(content) },
            "400": { "$ref": "#/components/responses/ErrorResponse" },
            "401": { "$ref": "#/components/responses/ErrorResponse" },
            "403": { "$ref": "#/components/responses/ErrorResponse" },
            "412": { "$ref": "#/components/responses/ErrorResponse" },
            "429": { "$ref": "#/components/responses/ErrorResponse" }
        }),
    );
    Value::Object(op)
}

pub fn build_openapi_document(page: PageBounds) -> Result<Value, &'static EndpointManifestError> {
    let brand = BrandInfo::embedded();
    let mut paths = Map::new();
    for endpoint in rest_endpoints()? {
        let entry = paths
            .entry(endpoint.path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(obj) = entry {
            obj.insert(
                endpoint.method.as_str().into(),
                operation_object(endpoint, page),
            );
        }
    }

    let mut rpc_methods = Vec::new();
    for spec in served_methods() {
        if spec.service.contains("OperatorService") {
            continue;
        }
        rpc_methods.push(json!({
            "service": spec.service,
            "method": spec.method,
            "connectPath": spec.path,
            "permission": spec.permission,
            "idempotency": format!("{:?}", spec.idempotency),
            "mcpExposed": spec.mcp_exposed,
        }));
    }

    let descriptor_file_count = load_embedded_descriptor_set()
        .map(|d| d.files.len())
        .unwrap_or(0);

    Ok(json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
        "info": {
            "title": format!("{} Control Plane API", brand.product_name),
            "version": env!("CARGO_PKG_VERSION"),
            "description": format!("Versioned REST /v1 and Connect gateway for {}.", brand.short_name),
            "contact": {
                "name": brand.product_name,
                "url": format!("https://{}", brand.domain),
            },
            "license": {
                "name": "Apache-2.0"
            },
            "x-brand-namespace": brand.namespace
        },
        "servers": [
            { "url": "/v1", "description": "Control plane v1 REST base" }
        ],
        "security": [
            { "bearerAuth": [] }
        ],
        "paths": Value::Object(paths),
        "x-grdr-connect-methods": rpc_methods,
        "x-grdr-descriptor-files": descriptor_file_count,
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT"
                },
                "deviceSignature": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Signature",
                    "description": "RFC 9421 device signature with Signature-Input, Content-Digest, Grdr-Device and Grdr-Cert."
                }
            },
            "schemas": {
                "PageInfo": {
                    "type": "object",
                    "properties": {
                        "nextPageToken": { "type": "string" },
                        "prevPageToken": { "type": "string" },
                        "totalSizeEstimate": { "type": "integer" },
                        "hasMore": { "type": "boolean" }
                    }
                },
                "ApiError": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string" },
                        "reason": { "type": "string" },
                        "message": { "type": "string" },
                        "details": { "type": "array", "items": { "type": "object" } }
                    }
                },
                "PolicyChange": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "state": {
                            "type": "string",
                            "enum": ["DRAFT", "CHECKED", "FAILED", "AWAITING_APPROVAL", "ROLLING_OUT", "HALTED", "APPLIED", "DENIED", "SUPERSEDED"]
                        }
                    }
                },
                "WebhookEndpoint": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "url": { "type": "string", "format": "uri" },
                        "signingAlgorithm": { "type": "string", "enum": ["ed25519", "hmac_sha256"] }
                    }
                }
            },
            "responses": {
                "ErrorResponse": {
                    "description": "Structured Connect / RFC 9457 error payload",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/ApiError" }
                        }
                    }
                }
            }
        }
    }))
}

pub async fn get_openapi_json(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let doc = match build_openapi_document(PageBounds::from_limits(&state.limits.server.rest)) {
        Ok(doc) => doc,
        Err(err) => {
            return idempotency_error_response(
                "INTERNAL",
                StatusCode::INTERNAL_SERVER_ERROR,
                &err.to_string(),
            );
        }
    };
    let body = serde_json::to_vec(&doc).unwrap_or_else(|_| b"{}".to_vec());
    let etag = format!(
        "\"openapi-{}\"",
        sha256_hex(&body).get(..16).unwrap_or("v1")
    );
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == etag)
    {
        return (
            StatusCode::NOT_MODIFIED,
            [(
                header::ETAG,
                HeaderValue::from_str(&etag)
                    .unwrap_or_else(|_| HeaderValue::from_static("\"openapi\"")),
            )],
        )
            .into_response();
    }
    let mut resp = (StatusCode::OK, axum::Json(doc)).into_response();
    let hdrs = resp.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&etag) {
        hdrs.insert(header::ETAG, val);
    }
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    resp
}
