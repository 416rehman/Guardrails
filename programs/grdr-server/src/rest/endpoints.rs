// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The REST `/v1` endpoint manifest: the single declaration behind the OpenAPI document, the
//! generated SDKs, idempotency enforcement and traffic classification.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use axum::http::Method;
use grdr_proto::common::{AuditClass, ConfirmClass, MethodDescriptor, find_method};
use grdr_schema::access::{Realm, catalogue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};

use super::endpoints_match::{
    InvalidPathEncoding, decode_segments, segment_param, template_matches, templates_overlap,
};
use super::rate_limit::TrafficClass;

const ENDPOINTS_JSON: &str = include_str!("endpoints.json");
const MANIFEST_SCHEMA_VERSION: u32 = 1;

static MANIFEST: OnceLock<Result<Vec<EndpointSpec>, EndpointManifestError>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerraformRole {
    Create,
    Read,
    Update,
    Delete,
}

/// Declares that an operation backs a Terraform resource lifecycle step or a data source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<TerraformRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_field: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

/// Where a resource's etag comes from when it is not a versioned durable record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtagSource {
    Packs,
    KillSwitch,
    BrowserPolicies,
    Findings,
    Approvals,
    Keys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EndpointPlane {
    Device,
    Public,
    #[default]
    Console,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RestConfirmRule {
    None,
    Consequence,
    Typed,
    Propose,
}

/// What a query parameter carries, for the OpenAPI document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryValueType {
    String,
    Integer,
}

/// A query parameter an operation reads beyond pagination.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryParameter {
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: QueryValueType,
    pub summary: String,
}

/// The catalogue permission an operation needs: one id, any of several ids (when object state or
/// ownership picks which rule decides), or one per plane for an operation served on several planes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EndpointPermission {
    One(String),
    Any(Vec<String>),
    PerPlane(BTreeMap<EndpointPlane, String>),
}

// grdr:allow-s4 deserialized REST endpoint manifest schema flags
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSpec {
    pub operation_id: String,
    pub method: EndpointMethod,
    pub path: String,
    pub summary: String,
    #[serde(default = "console_only")]
    pub planes: Vec<EndpointPlane>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub handler: Option<String>,
    #[serde(default)]
    pub idempotent: bool,
    #[serde(default)]
    pub items_field: Option<String>,
    #[serde(default)]
    pub paginated: bool,
    #[serde(default)]
    pub agent_runtime: bool,
    #[serde(default)]
    pub etag: Option<EtagSource>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub terraform: Vec<TerraformBinding>,
    #[serde(default)]
    pub traffic_class: Option<TrafficClass>,
    /// The catalogue permission a caller needs; every non-public operation names one.
    #[serde(default)]
    pub permission: Option<EndpointPermission>,
    #[serde(default)]
    pub rpc_method: Option<String>,
    #[serde(default)]
    pub confirm: Option<RestConfirmRule>,
    #[serde(default)]
    pub query: Vec<QueryParameter>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointManifest {
    schema_version: u32,
    endpoints: Vec<EndpointSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointManifestError(pub String);

type ManifestResult = Result<Vec<EndpointSpec>, EndpointManifestError>;

impl EndpointPermission {
    pub fn all_for_plane(&self, plane: EndpointPlane) -> Vec<&str> {
        match self {
            Self::One(id) => vec![id.as_str()],
            Self::Any(ids) => ids.iter().map(String::as_str).collect(),
            Self::PerPlane(ids) => ids.get(&plane).map(String::as_str).into_iter().collect(),
        }
    }
}

impl EndpointPlane {
    fn realm(self) -> Option<Realm> {
        match self {
            Self::Public => None,
            Self::Console => Some(Realm::Console),
            Self::Operator => Some(Realm::Operator),
            Self::Device => Some(Realm::Device),
        }
    }
}

impl std::fmt::Display for EndpointManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GRDR-API-0099: endpoint manifest invalid: {}", self.0)
    }
}

impl std::error::Error for EndpointManifestError {}

fn console_only() -> Vec<EndpointPlane> {
    vec![EndpointPlane::Console]
}

impl RestConfirmRule {
    pub const fn to_confirm_class(self) -> ConfirmClass {
        match self {
            Self::None => ConfirmClass::None,
            Self::Consequence => ConfirmClass::Consequence,
            Self::Typed => ConfirmClass::Typed,
            Self::Propose => ConfirmClass::Propose,
        }
    }
}

impl TerraformBinding {
    fn validate(&self, operation_id: &str) -> Result<(), EndpointManifestError> {
        let invalid = |why: &str| {
            Err(EndpointManifestError(format!(
                "terraform binding of `{operation_id}`: {why}"
            )))
        };
        match (&self.resource, &self.data_source) {
            (Some(_), Some(_)) | (None, None) => {
                invalid("name exactly one of resource or data_source")
            }
            (Some(_), None) if self.role.is_none() => invalid("a resource binding needs a role"),
            (None, Some(_)) if self.role.is_some() || self.id_field.is_some() => {
                invalid("a data source binding has no role or id_field")
            }
            (Some(_), None)
                if (self.role == Some(TerraformRole::Create)) != self.id_field.is_some() =>
            {
                invalid("only the create role names an id_field, and it must")
            }
            _ => Ok(()),
        }
    }
}

fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(match OneOrMany::<T>::deserialize(deserializer)? {
        OneOrMany::One(one) => vec![one],
        OneOrMany::Many(many) => many,
    })
}

impl EndpointMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
        }
    }

    fn matches(self, method: &Method) -> bool {
        self.as_str().eq_ignore_ascii_case(method.as_str())
    }
}

impl EndpointSpec {
    pub fn path_parameters(&self) -> Vec<&str> {
        self.path
            .split('/')
            .filter_map(|segment| {
                let (_, rest) = segment.split_once('{')?;
                rest.split_once('}').map(|(name, _)| name)
            })
            .collect()
    }

    pub fn method_descriptor(&self) -> Option<&'static MethodDescriptor> {
        self.rpc_method.as_deref().and_then(find_method)
    }

    pub fn is_no_store(&self) -> bool {
        self.method_descriptor().is_some_and(|desc| desc.no_store)
    }

    pub fn confirm_class(&self) -> ConfirmClass {
        if let Some(rule) = self.confirm {
            return rule.to_confirm_class();
        }
        self.method_descriptor()
            .map(|d| d.confirm)
            .filter(|c| !matches!(c, ConfirmClass::Unspecified))
            .unwrap_or(ConfirmClass::None)
    }

    pub fn path_param_values(&self, request_path: &str) -> Map<String, Value> {
        let Ok(segments) = decode_segments(request_path) else {
            return Map::new();
        };
        let mut out = Map::new();
        for (template, actual) in self.path.split('/').zip(segments.iter()) {
            if let Some((name, value)) = segment_param(template, &actual.decoded) {
                out.insert(name.to_owned(), Value::String(value.to_owned()));
            }
        }
        out
    }

    pub fn route_path(&self) -> &str {
        self.route.as_deref().unwrap_or(&self.path)
    }

    pub fn handler_id(&self) -> &str {
        self.handler.as_deref().unwrap_or(&self.operation_id)
    }

    pub fn has_plane(&self, plane: EndpointPlane) -> bool {
        self.planes.contains(&plane)
    }

    /// The plane an endpoint is served on when it has exactly one.
    pub fn sole_plane(&self) -> Option<EndpointPlane> {
        match self.planes.as_slice() {
            [plane] => Some(*plane),
            _ => None,
        }
    }

    fn validate_planes(&self) -> Result<(), EndpointManifestError> {
        let invalid = |why: &str| {
            Err(EndpointManifestError(format!(
                "endpoint `{}` {why}",
                self.operation_id
            )))
        };
        if self.planes.is_empty() {
            return invalid("declares an empty planes list");
        }
        for (i, plane) in self.planes.iter().enumerate() {
            if self
                .planes
                .iter()
                .skip(i.saturating_add(1))
                .any(|p| p == plane)
            {
                return invalid("lists a plane more than once");
            }
        }
        let shared = self.planes.len() > 1;
        if shared
            && self
                .planes
                .iter()
                .any(|p| matches!(p, EndpointPlane::Public | EndpointPlane::Device))
        {
            return invalid("shares a public or device route with another plane");
        }
        Ok(())
    }

    /// Every permission accepted on `plane` before object-level handler rules decide.
    pub fn permissions_for(&self, plane: EndpointPlane) -> Vec<&str> {
        self.permission
            .as_ref()
            .map(|p| p.all_for_plane(plane))
            .unwrap_or_default()
    }

    fn validate_permission(&self) -> Result<(), EndpointManifestError> {
        let realm_of = |id: &str| catalogue().ok()?.permission(id).map(|p| p.realm);
        let fits = self.planes.iter().all(|plane| {
            let perms = self.permissions_for(*plane);
            match plane.realm() {
                None => perms.is_empty(),
                Some(realm) => {
                    !perms.is_empty() && perms.iter().all(|id| realm_of(id) == Some(realm))
                }
            }
        });
        let extra = match &self.permission {
            Some(EndpointPermission::PerPlane(ids)) => {
                self.planes.len() < 2 || ids.keys().any(|plane| !self.has_plane(*plane))
            }
            Some(EndpointPermission::One(_) | EndpointPermission::Any(_)) => self.planes.len() > 1,
            None => false,
        };
        if fits && !extra {
            return Ok(());
        }
        Err(EndpointManifestError(format!(
            "`{}` must name a catalogue permission of each plane it is served on (one per plane when it has several), and only a non-public operation names one",
            self.operation_id
        )))
    }

    fn validate_rpc_method(&self) -> Result<(), EndpointManifestError> {
        let Some(rpc_path) = self.rpc_method.as_deref() else {
            return Ok(());
        };
        let Some(desc) = find_method(rpc_path) else {
            return Err(EndpointManifestError(format!(
                "endpoint `{}` names unknown rpc_method `{rpc_path}`",
                self.operation_id
            )));
        };
        if desc.audit == AuditClass::SensitiveRead {
            if self.idempotent {
                return Err(EndpointManifestError(format!(
                    "sensitive-read endpoint `{}` cannot enable idempotency replay",
                    self.operation_id
                )));
            }
            if self.has_plane(EndpointPlane::Public) {
                return Err(EndpointManifestError(format!(
                    "sensitive-read endpoint `{}` cannot be mounted on the public plane",
                    self.operation_id
                )));
            }
        }
        if let Some(rule) = self.confirm
            && desc.confirm != ConfirmClass::Unspecified
            && rule.to_confirm_class() != desc.confirm
        {
            return Err(EndpointManifestError(format!(
                "endpoint `{}` confirm {:?} conflicts with rpc_method `{rpc_path}` {:?}",
                self.operation_id,
                rule.to_confirm_class(),
                desc.confirm
            )));
        }
        Ok(())
    }

    fn literal_weight(&self) -> usize {
        self.path
            .split('/')
            .map(|segment| segment.replace(['{', '}'], "").len())
            .sum()
    }
}

pub fn parse_manifest(raw: &str) -> ManifestResult {
    let manifest: EndpointManifest =
        serde_json::from_str(raw).map_err(|e| EndpointManifestError(e.to_string()))?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(EndpointManifestError(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        )));
    }
    for endpoint in &manifest.endpoints {
        endpoint.validate_planes()?;
        endpoint.validate_permission()?;
        endpoint.validate_rpc_method()?;
        for binding in &endpoint.terraform {
            binding.validate(&endpoint.operation_id)?;
        }
    }
    reject_cross_plane_overlap(&manifest.endpoints)?;
    Ok(manifest.endpoints)
}

/// A request path must resolve to one plane's operations: two operations on different planes whose
/// method and template could match the same path are refused.
fn reject_cross_plane_overlap(endpoints: &[EndpointSpec]) -> Result<(), EndpointManifestError> {
    for (i, a) in endpoints.iter().enumerate() {
        let clash = endpoints.iter().skip(i.saturating_add(1)).find(|b| {
            a.method == b.method && a.planes != b.planes && templates_overlap(&a.path, &b.path)
        });
        if let Some(b) = clash {
            return Err(EndpointManifestError(format!(
                "`{}` and `{}` are on different planes but can match the same path",
                a.operation_id, b.operation_id
            )));
        }
    }
    Ok(())
}

pub fn rest_endpoints() -> Result<&'static [EndpointSpec], &'static EndpointManifestError> {
    MANIFEST
        .get_or_init(|| parse_manifest(ENDPOINTS_JSON))
        .as_ref()
        .map(Vec::as_slice)
}

pub(crate) fn validate_path_encoding(request_path: &str) -> Result<(), InvalidPathEncoding> {
    decode_segments(request_path).map(|_| ())
}

pub(crate) fn canonical_idempotency_path(
    request_path: &str,
) -> Result<String, InvalidPathEncoding> {
    let segments = decode_segments(request_path)?;
    let mut out = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('\x1f');
        }
        out.push_str(&seg.decoded);
    }
    Ok(out)
}

pub(crate) fn invalid_path_encoding_err() -> ApiError {
    ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        "INVALID_PATH_ENCODING",
        "Request path contains malformed percent-encoding.",
        "Use valid UTF-8 percent-encoding in the request URI path.",
    )
}

pub(crate) fn try_find_endpoint(
    method: &Method,
    request_path: &str,
) -> Result<Option<&'static EndpointSpec>, InvalidPathEncoding> {
    best_match_on(method, request_path, |_| true)
}

pub fn find_endpoint(method: &Method, request_path: &str) -> Option<&'static EndpointSpec> {
    try_find_endpoint(method, request_path).ok().flatten()
}

/// The operation `plane` serves for this method and path, ignoring other planes' operations.
pub fn find_endpoint_on(
    plane: EndpointPlane,
    method: &Method,
    request_path: &str,
) -> Option<&'static EndpointSpec> {
    best_match_on(method, request_path, |e| e.has_plane(plane))
        .ok()
        .flatten()
}

/// Whether `plane` serves this path under any method, so a request with another method is answered
/// 405 rather than 404.
pub fn path_served_on(plane: EndpointPlane, request_path: &str) -> bool {
    let Ok(segments) = decode_segments(request_path) else {
        return false;
    };
    rest_endpoints().is_ok_and(|all| {
        all.iter()
            .any(|e| e.has_plane(plane) && template_matches(&e.path, &segments))
    })
}

fn best_match_on(
    method: &Method,
    request_path: &str,
    served: impl Fn(&EndpointSpec) -> bool,
) -> Result<Option<&'static EndpointSpec>, InvalidPathEncoding> {
    let segments = decode_segments(request_path)?;
    let Ok(endpoints) = rest_endpoints() else {
        return Ok(None);
    };
    Ok(endpoints
        .iter()
        .filter(|e| served(e) && e.method.matches(method) && template_matches(&e.path, &segments))
        .max_by_key(|e| e.literal_weight()))
}

/// Every mutating request needs a key unless its endpoint is a pure evaluation (guard, check,
/// simulate, replay, send-test), ingest, or sensitive read, which never replays cached data.
pub fn requires_idempotency_key(method: &Method, request_path: &str) -> bool {
    *method != Method::GET
        && *method != Method::HEAD
        && *method != Method::OPTIONS
        && find_endpoint(method, request_path).is_none_or(|endpoint| {
            endpoint.idempotent
                && endpoint
                    .method_descriptor()
                    .is_none_or(|desc| desc.audit != AuditClass::SensitiveRead)
        })
}

pub fn traffic_class(method: &Method, request_path: &str) -> TrafficClass {
    find_endpoint(method, request_path)
        .and_then(|endpoint| endpoint.traffic_class)
        .unwrap_or(if *method == Method::GET {
            TrafficClass::Standard
        } else {
            TrafficClass::Critical
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parses_with_unique_operation_ids_and_routes() {
        let endpoints = rest_endpoints().expect("embedded manifest parses");
        assert!(endpoints.len() > 50);
        let mut ids: Vec<&str> = endpoints.iter().map(|e| e.operation_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), endpoints.len(), "operation ids are unique");
        for ep in endpoints.iter().filter(|e| e.method != EndpointMethod::Get) {
            assert!(
                ep.confirm.is_some()
                    || ep
                        .method_descriptor()
                        .is_some_and(|d| d.confirm != ConfirmClass::Unspecified),
                "mutating endpoint `{}` must declare an explicit confirmation class",
                ep.operation_id
            );
        }
        let mut routes: Vec<(EndpointMethod, &str)> = endpoints
            .iter()
            .map(|e| (e.method, e.path.as_str()))
            .collect();
        routes.sort_by_key(|(m, p)| (m.as_str(), *p));
        routes.dedup();
        assert_eq!(
            routes.len(),
            endpoints.len(),
            "method and path pairs are unique"
        );
    }

    #[test]
    fn unknown_manifest_fields_and_versions_are_rejected() {
        let bad_field = r#"{"schema_version":1,"endpoints":[{"operation_id":"a","method":"get","path":"/a","summary":"s","extra":1}]}"#;
        assert!(parse_manifest(bad_field).is_err());
        assert!(parse_manifest(r#"{"schema_version":2,"endpoints":[]}"#).is_err());
        assert!(parse_manifest("not json").is_err());
    }

    #[test]
    fn every_operation_names_a_permission_of_its_plane() {
        let entry = |plane: &str, permission: &str| {
            format!(
                r#"{{"schema_version":1,"endpoints":[{{"operation_id":"a","method":"get","path":"/a","summary":"s","planes":["{plane}"]{permission}}}]}}"#
            )
        };
        assert!(parse_manifest(&entry("console", r#","permission":"audit.read""#)).is_ok());
        assert!(
            parse_manifest(&entry(
                "console",
                r#","permission":["policy.change.propose","policy.draft.write"]"#
            ))
            .is_ok()
        );
        assert!(parse_manifest(&entry("public", "")).is_ok());
        for bad in [
            entry("console", ""),
            entry("console", r#","permission":[]"#),
            entry("console", r#","permission":["audit.read","setting.write"]"#),
            entry("console", r#","permission":"audit.everything""#),
            entry("console", r#","permission":"setting.write""#),
            entry("operator", r#","permission":"audit.read""#),
            entry("public", r#","permission":"audit.read""#),
            entry("console", r#","permission":{"console":"audit.read"}"#),
        ] {
            assert!(parse_manifest(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn terraform_bindings_are_validated() {
        let wrap = |binding: &str| {
            format!(
                r#"{{"schema_version":1,"endpoints":[{{"operation_id":"a","method":"post","path":"/a","summary":"s","permission":"policy.draft.write","terraform":{binding}}}]}}"#
            )
        };
        assert!(
            parse_manifest(&wrap(
                r#"{"resource":"r","role":"create","id_field":"x.id"}"#
            ))
            .is_ok()
        );
        assert!(parse_manifest(&wrap(r#"{"resource":"r","role":"delete"}"#)).is_ok());
        assert!(parse_manifest(&wrap(r#"{"data_source":"d"}"#)).is_ok());
        assert!(parse_manifest(&wrap(r#"{"resource":"r","role":"create"}"#)).is_err());
        assert!(parse_manifest(&wrap(r#"{"resource":"r"}"#)).is_err());
        assert!(
            parse_manifest(&wrap(r#"{"resource":"r","data_source":"d","role":"read"}"#)).is_err()
        );
        assert!(parse_manifest(&wrap(r#"{"data_source":"d","role":"read"}"#)).is_err());
        assert!(parse_manifest(&wrap(r#"{"role":"read"}"#)).is_err());
        assert!(
            parse_manifest(&wrap(
                r#"[{"resource":"r","role":"read"},{"data_source":"d"}]"#
            ))
            .is_ok()
        );
    }

    #[test]
    fn find_endpoint_matches_templates_and_prefers_the_most_specific() {
        let check = find_endpoint(&Method::POST, "/v1/policy-changes/abc:check");
        assert_eq!(
            check.map(|e| e.operation_id.as_str()),
            Some("check_policy_change")
        );
        let get = find_endpoint(&Method::GET, "/v1/policy-changes/abc");
        assert_eq!(
            get.map(|e| e.operation_id.as_str()),
            Some("get_policy_change")
        );
        assert!(find_endpoint(&Method::GET, "/v1/policy-changes/").is_none());
        assert!(find_endpoint(&Method::GET, "/v1/nope").is_none());
    }

    #[test]
    fn idempotency_and_traffic_rules_follow_the_manifest() {
        assert!(requires_idempotency_key(&Method::POST, "/v1/rules"));
        assert!(requires_idempotency_key(&Method::POST, "/v1/unlisted"));
        assert!(!requires_idempotency_key(&Method::POST, "/v1/guard"));
        assert!(!requires_idempotency_key(
            &Method::POST,
            "/v1/policy-changes/x:check"
        ));
        assert!(requires_idempotency_key(&Method::PUT, "/v1/gitops-binding"));
        assert!(requires_idempotency_key(&Method::DELETE, "/v1/rules/r1"));
        assert!(requires_idempotency_key(&Method::PATCH, "/v1/findings/f1"));
        assert!(!requires_idempotency_key(&Method::GET, "/v1/devices"));
        assert_eq!(
            traffic_class(&Method::POST, "/v1/ingest"),
            TrafficClass::Ingest
        );
        assert_eq!(
            traffic_class(&Method::GET, "/v1/audit-events"),
            TrafficClass::Bulk
        );
        assert_eq!(
            traffic_class(&Method::GET, "/v1/devices"),
            TrafficClass::Standard
        );
        assert_eq!(
            traffic_class(&Method::POST, "/v1/rules"),
            TrafficClass::Critical
        );
    }

    #[test]
    fn path_parameters_are_listed_in_order() {
        let spec = find_endpoint(&Method::POST, "/v1/webhook-endpoints/w1:rotate-key");
        assert_eq!(spec.map(|e| e.path_parameters()), Some(vec!["id"]));
    }

    #[test]
    fn planes_default_to_console_and_must_be_distinct() {
        let with = |planes: &str| {
            format!(
                r#"{{"schema_version":1,"endpoints":[{{"operation_id":"a","method":"get","path":"/a","summary":"s","permission":"audit.read"{planes}}}]}}"#
            )
        };
        let parsed = parse_manifest(&with("")).unwrap();
        assert_eq!(parsed[0].planes, vec![EndpointPlane::Console]);
        assert!(parse_manifest(&with(r#","planes":[]"#)).is_err());
        assert!(parse_manifest(&with(r#","planes":["console","console"]"#)).is_err());
        assert!(parse_manifest(&with(r#","planes":["public","console"]"#)).is_err());
        assert!(parse_manifest(&with(r#","plane":"console""#)).is_err());
    }

    #[test]
    fn a_shared_operation_names_one_permission_per_plane() {
        let shared = |permission: &str| {
            format!(
                r#"{{"schema_version":1,"endpoints":[{{"operation_id":"a","method":"post","path":"/a","summary":"s","planes":["console","operator"],"permission":{permission}}}]}}"#
            )
        };
        let parsed = parse_manifest(&shared(
            r#"{"console":"step_up.request","operator":"operator_step_up.request"}"#,
        ))
        .unwrap();
        assert_eq!(
            parsed[0].permissions_for(EndpointPlane::Operator),
            vec!["operator_step_up.request"]
        );
        assert_eq!(
            parsed[0].permissions_for(EndpointPlane::Console),
            vec!["step_up.request"]
        );
        for bad in [
            r#""step_up.request""#,
            r#"{"console":"step_up.request"}"#,
            r#"{"console":"step_up.request","operator":"step_up.request"}"#,
            r#"{"console":"step_up.request","operator":"operator_step_up.request","device":"device.self.ingest"}"#,
        ] {
            assert!(parse_manifest(&shared(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn operations_on_different_planes_never_match_the_same_path() {
        let pair = |second_path: &str, second_planes: &str| {
            format!(
                r#"{{"schema_version":1,"endpoints":[{{"operation_id":"a","method":"get","path":"/things/{{id}}","summary":"s","permission":"audit.read"}},{{"operation_id":"b","method":"get","path":"{second_path}","summary":"s","planes":{second_planes},"permission":"{perm}"}}]}}"#,
                perm = if second_planes.contains("operator") {
                    "operator_audit.read"
                } else {
                    "audit.read"
                },
            )
        };
        assert!(parse_manifest(&pair("/things/{id}", r#"["console"]"#)).is_ok());
        assert!(parse_manifest(&pair("/things/search", r#"["console"]"#)).is_ok());
        assert!(parse_manifest(&pair("/other/{id}", r#"["operator"]"#)).is_ok());
        for clash in ["/things/search", "/things/{name}", "/{kind}/x"] {
            assert!(
                parse_manifest(&pair(clash, r#"["operator"]"#)).is_err(),
                "{clash}"
            );
        }
    }

    #[test]
    fn a_plane_finds_only_its_own_operations() {
        for endpoint in rest_endpoints().unwrap() {
            let method =
                Method::from_bytes(endpoint.method.as_str().to_uppercase().as_bytes()).unwrap();
            let path = format!(
                "{}{}",
                super::super::endpoints_match::API_PREFIX,
                endpoint.path
            );
            for plane in [EndpointPlane::Console, EndpointPlane::Operator] {
                let found = find_endpoint_on(plane, &method, &path);
                assert!(found.is_none_or(|f| f.has_plane(plane)));
                if endpoint.has_plane(plane) {
                    assert!(found.is_some(), "{}", endpoint.operation_id);
                }
            }
        }
    }

    #[test]
    fn rpc_method_validates_descriptor_links_and_extracts_path_params() {
        let bad_rpc = r#"{"schema_version":1,"endpoints":[{"operation_id":"a","method":"get","path":"/a","summary":"s","permission":"audit.read","rpc_method":"/grdr.api.nope.v1alpha1.NoService/NoMethod"}]}"#;
        assert!(parse_manifest(bad_rpc).is_err());

        let replay_sensitive = r#"{"schema_version":1,"endpoints":[{"operation_id":"a","method":"post","path":"/a","summary":"s","permission":"policy.draft.write","idempotent":true,"rpc_method":"/grdr.api.tenancy.v1alpha1.UserService/ListUsers"}]}"#;
        assert!(parse_manifest(replay_sensitive).is_err());

        let public_sensitive = r#"{"schema_version":1,"endpoints":[{"operation_id":"a","method":"get","path":"/a","summary":"s","planes":["public"],"rpc_method":"/grdr.api.tenancy.v1alpha1.UserService/ListUsers"}]}"#;
        assert!(parse_manifest(public_sensitive).is_err());

        let session = find_endpoint(&Method::GET, "/v1/sessions/sess%2042").unwrap();
        let params = session.path_param_values("/sessions/sess%2042");
        assert_eq!(params.get("id").and_then(Value::as_str), Some("sess 42"));

        let replay = find_endpoint(&Method::POST, "/v1/rules/rule-9%3Areplay").unwrap();
        assert_eq!(replay.operation_id, "replay_rule");
        assert_eq!(
            replay
                .path_param_values("/v1/rules/rule-9%3Areplay")
                .get("id")
                .and_then(Value::as_str),
            Some("rule-9")
        );
        assert!(!requires_idempotency_key(
            &Method::POST,
            "/v1/rules/rule-9%3Areplay"
        ));
        assert!(find_endpoint(&Method::POST, "/v1/rules/rule-9%3areplay").is_some());
        assert!(try_find_endpoint(&Method::POST, "/v1/rules/rule-9%ZZ:replay").is_err());
        assert!(try_find_endpoint(&Method::POST, "/v1/rules/rule-9%FF:replay").is_err());
        assert!(try_find_endpoint(&Method::POST, "/v1/rules/rule-9%00:replay").is_err());
    }
}
