// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Single SCIM 2.0 protocol, schema, resource type, discovery, and endpoint contract loader.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::brand;

pub const EMBEDDED_SCIM_SCHEMA_JSON: &str = include_str!("../../../contracts/scim/schema.json");

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimContract {
    pub version: String,
    pub protocol: ScimProtocolSpec,
    pub service_provider_config: ScimServiceProviderConfig,
    pub resource_types: Vec<ScimResourceTypeDef>,
    pub schemas: Vec<ScimSchemaDef>,
    pub endpoints: Vec<ScimEndpointDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimProtocolSpec {
    pub media_type: String,
    pub base_path: String,
    pub default_count: usize,
    pub max_results: usize,
    pub max_filter_length: usize,
    pub max_filter_terms: usize,
    pub max_filter_depth: usize,
    pub max_patch_operations: usize,
    pub max_error_detail_bytes: usize,
    pub schemas: ScimSchemaUrns,
    pub supported_filter_ops: Vec<String>,
    pub supported_logical_ops: Vec<String>,
    pub supported_patch_ops: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimSchemaUrns {
    pub error: String,
    pub list_response: String,
    pub patch_op: String,
    pub service_provider_config: String,
    pub resource_type: String,
    pub schema: String,
    pub core_user: String,
    pub core_group: String,
    pub agent_extension: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimServiceProviderConfig {
    pub schemas: Vec<String>,
    pub documentation_uri: String,
    pub patch: ScimSupportedFlag,
    pub bulk: ScimBulkConfig,
    pub filter: ScimFilterConfig,
    pub change_password: ScimSupportedFlag,
    pub sort: ScimSupportedFlag,
    pub etag: ScimSupportedFlag,
    pub authentication_schemes: Vec<ScimAuthenticationScheme>,
    pub meta: ScimContractMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimSupportedFlag {
    pub supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimBulkConfig {
    pub supported: bool,
    pub max_operations: u32,
    pub max_payload_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimFilterConfig {
    pub supported: bool,
    pub max_results: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimAuthenticationScheme {
    #[serde(rename = "type")]
    pub auth_type: String,
    pub name: String,
    pub description: String,
    pub spec_uri: String,
    pub documentation_uri: String,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimContractMeta {
    pub location: String,
    pub resource_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimResourceTypeDef {
    pub schemas: Vec<String>,
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub description: String,
    pub schema: String,
    #[serde(default)]
    pub schema_extensions: Vec<ScimSchemaExtensionRef>,
    #[serde(default, skip_serializing)]
    pub filterable_attributes: Vec<String>,
    pub meta: ScimContractMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimSchemaExtensionRef {
    pub schema: String,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimSchemaDef {
    pub schemas: Vec<String>,
    pub id: String,
    pub name: String,
    pub description: String,
    pub attributes: Vec<ScimSchemaAttributeDef>,
    pub meta: ScimContractMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimSchemaAttributeDef {
    pub name: String,
    #[serde(rename = "type")]
    pub attr_type: String,
    pub multi_valued: bool,
    pub description: String,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_exact: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_values: Vec<String>,
    pub mutability: String,
    pub returned: String,
    pub uniqueness: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_attributes: Vec<ScimSchemaAttributeDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScimEndpointDef {
    pub path: String,
    pub methods: Vec<String>,
    pub resource_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFilterAttribute<'a> {
    pub canonical_name: &'a str,
    pub case_exact: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-SCHEMA-0101: SCIM contract is invalid: {0}")]
pub struct ScimContractError(String);

static EMBEDDED: LazyLock<Result<ScimContract, ScimContractError>> =
    LazyLock::new(|| parse_scim_contract(EMBEDDED_SCIM_SCHEMA_JSON));

impl ScimContract {
    #[must_use]
    pub fn find_resource_type(&self, id: &str) -> Option<&ScimResourceTypeDef> {
        self.resource_types
            .iter()
            .find(|rt| rt.id.eq_ignore_ascii_case(id))
    }

    #[must_use]
    pub fn find_schema(&self, id: &str) -> Option<&ScimSchemaDef> {
        self.schemas.iter().find(|s| s.id == id)
    }

    #[must_use]
    pub fn member_canonical_types(&self) -> Vec<String> {
        let Some(group_schema) = self.find_schema(&self.protocol.schemas.core_group) else {
            return Vec::new();
        };
        let Some(members_attr) = group_schema.attributes.iter().find(|a| a.name == "members")
        else {
            return Vec::new();
        };
        members_attr
            .sub_attributes
            .iter()
            .find(|s| s.name == "type")
            .map(|s| s.canonical_values.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn resolve_filterable_attribute<'a>(
        &'a self,
        resource_type_id: &str,
        raw_attr: &str,
    ) -> Option<ResolvedFilterAttribute<'a>> {
        let rt = self.find_resource_type(resource_type_id)?;
        let attr_name = strip_core_schema_prefix(raw_attr, &rt.schema)?;
        let filterable = rt
            .filterable_attributes
            .iter()
            .find(|f| f.eq_ignore_ascii_case(attr_name))?;
        let schema = self.find_schema(&rt.schema)?;
        let def = schema
            .attributes
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(filterable));
        let case_exact = def.and_then(|d| d.case_exact).unwrap_or(false);
        let canonical = def.map_or(filterable.as_str(), |d| d.name.as_str());
        Some(ResolvedFilterAttribute {
            canonical_name: canonical,
            case_exact,
        })
    }
}

pub fn parse_scim_contract(json: &str) -> Result<ScimContract, ScimContractError> {
    let mut contract: ScimContract =
        serde_json::from_str(json).map_err(|e| ScimContractError(e.to_string()))?;
    resolve_brand_docs_uris(&mut contract)?;
    validate_contract(&contract)?;
    Ok(contract)
}

pub fn scim_contract() -> Result<&'static ScimContract, ScimContractError> {
    EMBEDDED.as_ref().map_err(Clone::clone)
}

fn resolve_brand_docs_uris(contract: &mut ScimContract) -> Result<(), ScimContractError> {
    let docs_base = brand::embedded()
        .map_err(|e| ScimContractError(e.to_string()))?
        .links
        .docs
        .trim_end_matches('/')
        .to_owned();
    if docs_base.is_empty() {
        return Err(ScimContractError("brand docs link is empty".into()));
    }
    let config = &mut contract.service_provider_config;
    if config.documentation_uri.starts_with('/') {
        config.documentation_uri = format!("{docs_base}{}", config.documentation_uri);
    }
    for scheme in &mut config.authentication_schemes {
        if scheme.documentation_uri.starts_with('/') {
            scheme.documentation_uri = format!("{docs_base}{}", scheme.documentation_uri);
        }
    }
    Ok(())
}

fn strip_core_schema_prefix<'a>(raw_attr: &'a str, primary_schema: &str) -> Option<&'a str> {
    if !raw_attr.starts_with("urn:") {
        return Some(raw_attr);
    }
    let (prefix, attr) = raw_attr.rsplit_once(':')?;
    if prefix.eq_ignore_ascii_case(primary_schema) {
        Some(attr)
    } else {
        None
    }
}

fn validate_contract(contract: &ScimContract) -> Result<(), ScimContractError> {
    if contract.protocol.media_type.trim().is_empty()
        || !contract.protocol.base_path.starts_with('/')
    {
        return Err(ScimContractError("invalid media_type or base_path".into()));
    }
    let proto = &contract.protocol;
    if proto.default_count == 0
        || proto.max_results < proto.default_count
        || proto.max_filter_length == 0
        || proto.max_filter_terms == 0
        || proto.max_filter_depth == 0
        || proto.max_patch_operations == 0
        || proto.max_error_detail_bytes == 0
    {
        return Err(ScimContractError("protocol bounds must be non-zero".into()));
    }
    if contract.service_provider_config.filter.max_results != proto.max_results {
        return Err(ScimContractError(
            "serviceProviderConfig.filter.maxResults disagrees with protocol.maxResults".into(),
        ));
    }

    let mut schema_ids = BTreeSet::new();
    for schema in &contract.schemas {
        if !schema_ids.insert(schema.id.as_str()) {
            return Err(ScimContractError(format!(
                "duplicate schema id {}",
                schema.id
            )));
        }
    }

    let mut rt_ids = BTreeSet::new();
    for rt in &contract.resource_types {
        if !rt_ids.insert(rt.id.as_str()) {
            return Err(ScimContractError(format!(
                "duplicate resource type {}",
                rt.id
            )));
        }
        if !schema_ids.contains(rt.schema.as_str()) {
            return Err(ScimContractError(format!(
                "resource type {} references unknown schema {}",
                rt.id, rt.schema
            )));
        }
        for ext in &rt.schema_extensions {
            if !schema_ids.contains(ext.schema.as_str()) {
                return Err(ScimContractError(format!(
                    "resource type {} references unknown extension {}",
                    rt.id, ext.schema
                )));
            }
        }
        let primary_schema = contract
            .find_schema(&rt.schema)
            .ok_or_else(|| ScimContractError("missing primary schema".into()))?;
        for attr in &rt.filterable_attributes {
            if !primary_schema.attributes.iter().any(|a| a.name == *attr) {
                return Err(ScimContractError(format!(
                    "resource type {} declares unknown filterable attribute {attr}",
                    rt.id
                )));
            }
        }
    }

    let mut endpoint_paths = BTreeSet::new();
    for ep in &contract.endpoints {
        if !ep.path.starts_with(proto.base_path.as_str()) {
            return Err(ScimContractError(format!(
                "endpoint {} does not begin with {}",
                ep.path, proto.base_path
            )));
        }
        if !endpoint_paths.insert(ep.path.as_str()) {
            return Err(ScimContractError(format!(
                "duplicate endpoint path {}",
                ep.path
            )));
        }
        let is_discovery = matches!(
            ep.resource_type.as_str(),
            "ServiceProviderConfig" | "ResourceType" | "Schema"
        );
        if !is_discovery && !rt_ids.contains(ep.resource_type.as_str()) {
            return Err(ScimContractError(format!(
                "endpoint {} references unknown resource type {}",
                ep.path, ep.resource_type
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_scim_contract_loads_and_validates() {
        let contract = scim_contract().expect("valid SCIM contract");
        assert_eq!(contract.protocol.media_type, "application/scim+json");
        assert_eq!(contract.resource_types.len(), 3);
        assert_eq!(contract.schemas.len(), 3);
        let expected_docs_prefix = format!(
            "{}/",
            brand::embedded()
                .expect("brand")
                .links
                .docs
                .trim_end_matches('/')
        );
        assert!(
            contract
                .service_provider_config
                .documentation_uri
                .starts_with(&expected_docs_prefix)
        );
        assert!(
            contract.service_provider_config.authentication_schemes[0]
                .documentation_uri
                .starts_with(&expected_docs_prefix)
        );

        let user_name = contract
            .resolve_filterable_attribute("User", "username")
            .expect("userName filterable");
        assert_eq!(user_name.canonical_name, "userName");
        assert!(!user_name.case_exact);

        let ext_id = contract
            .resolve_filterable_attribute(
                "User",
                "urn:ietf:params:scim:schemas:core:2.0:User:externalId",
            )
            .expect("externalId filterable");
        assert_eq!(ext_id.canonical_name, "externalId");
        assert!(ext_id.case_exact);

        assert!(
            contract
                .resolve_filterable_attribute(
                    "Agent",
                    "urn:ietf:params:scim:schemas:extension:agent:2.0:Agent:userName",
                )
                .is_none()
        );
        assert!(
            contract
                .resolve_filterable_attribute("User", "emails")
                .is_none()
        );
        assert!(
            contract
                .resolve_filterable_attribute("Group", "displayName")
                .is_some()
        );
        assert!(
            contract
                .resolve_filterable_attribute("Group", "userName")
                .is_none()
        );
    }

    #[test]
    fn schema_serialization_omits_internal_filterable_field() {
        let contract = scim_contract().expect("valid SCIM contract");
        let rt_json = serde_json::to_value(&contract.resource_types[0]).expect("serialize");
        assert!(rt_json.get("filterableAttributes").is_none());
    }
}
