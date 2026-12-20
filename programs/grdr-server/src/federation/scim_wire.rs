// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::pseudonym::{derive_device_pseudonym, re_pseudonymize_for_org};
use grdr_identity::standards_adapters::ScimAgentResource;
use grdr_model::IdentityMode;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::scim_filter::ScimFilterTarget;
use super::scim_patch_common::deserialize_null_default;
use super::scim_patch_group::ScimGroupMemberInput;
use super::scim_patch_user::ScimEmailInput;
use super::scim_protocol::{
    ScimError, ScimListResponse, ScimMeta, build_list_response, scim_contract,
};
use super::types::{
    FederationRuntime, FederationState, ScimEmailValue, ScimGroupMember, ScimGroupRecord,
    ScimNameValue, ScimUserRecord, TenantFederationState,
};

/// What rendering a directory resource needs: the tenant's identity mode and the keys that
/// pseudonymise names when it is pseudonymous.
pub(crate) struct WireView {
    mode: IdentityMode,
    org_hmac_key: Zeroizing<[u8; 32]>,
    device_hmac_key: Zeroizing<[u8; 32]>,
}

#[derive(Debug, Deserialize)]
pub struct ScimListQuery {
    pub filter: Option<String>,
    pub cursor: Option<String>,
    pub count: Option<usize>,
    #[serde(rename = "startIndex")]
    pub start_index: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ScimUserWriteInput {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "externalId", default)]
    pub external_id: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "displayName", default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub name: Option<ScimNameValue>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub emails: Vec<ScimEmailInput>,
    #[serde(default)]
    pub active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ScimGroupWriteInput {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub schemas: Vec<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "externalId", default)]
    pub external_id: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub members: Vec<ScimGroupMemberInput>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserWire {
    pub schemas: Vec<String>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimNameValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmailValue>,
    pub active: bool,
    pub meta: ScimMeta,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupWire {
    pub schemas: Vec<String>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<ScimGroupMember>,
    pub meta: ScimMeta,
}

impl WireView {
    pub(crate) fn new(mode: IdentityMode, rt: &FederationRuntime) -> Self {
        Self {
            mode,
            org_hmac_key: rt.org_hmac_key.clone(),
            device_hmac_key: rt.device_hmac_key.clone(),
        }
    }

    pub(crate) fn mode(&self) -> IdentityMode {
        self.mode
    }

    pub(crate) fn pseudonymize(&self, raw: &str) -> String {
        let dev = derive_device_pseudonym(&self.device_hmac_key, raw);
        re_pseudonymize_for_org(&self.org_hmac_key, 1, &dev)
    }
}

pub(crate) async fn identity_mode(st: &FederationState, tenant_id: &str) -> IdentityMode {
    st.app
        .inner
        .read()
        .await
        .effective_privacy_for(tenant_id)
        .identity_mode
}

impl ScimFilterTarget for ScimUserWire {
    fn scim_filter_attr(&self, canonical_name: &str) -> Option<&str> {
        match canonical_name {
            "userName" => Some(self.user_name.as_str()),
            "externalId" => self.external_id.as_deref(),
            "displayName" => self.display_name.as_deref(),
            _ => None,
        }
    }
}

impl ScimFilterTarget for ScimGroupWire {
    fn scim_filter_attr(&self, canonical_name: &str) -> Option<&str> {
        match canonical_name {
            "displayName" => Some(self.display_name.as_str()),
            "externalId" => self.external_id.as_deref(),
            _ => None,
        }
    }
}

impl ScimFilterTarget for ScimAgentResource {
    fn scim_filter_attr(&self, canonical_name: &str) -> Option<&str> {
        match canonical_name {
            "userName" => Some(self.user_name.as_str()),
            "externalId" => self.external_id.as_deref(),
            _ => None,
        }
    }
}

pub(crate) fn to_scim_user_wire(
    rec: &ScimUserRecord,
    view: &WireView,
) -> Result<ScimUserWire, ScimError> {
    let contract = scim_contract()?;
    let meta = ScimMeta {
        resource_type: "User".to_owned(),
        created: Some(rec.created_at.to_string()),
        last_modified: Some(rec.updated_at.to_string()),
        location: format!("{}/Users/{}", contract.protocol.base_path, rec.id),
    };
    let schemas = vec![contract.protocol.schemas.core_user.clone()];
    if view.mode() == IdentityMode::Pseudonymous {
        let pseudonym = view.pseudonymize(&rec.user_name);
        let emails = if rec.emails.is_empty() {
            Vec::new()
        } else {
            vec![ScimEmailValue {
                value: format!("{pseudonym}@pseudonymous.invalid"),
                email_type: Some("work".to_owned()),
                primary: Some(true),
            }]
        };
        return Ok(ScimUserWire {
            schemas,
            id: rec.id.clone(),
            external_id: rec.external_id.clone(),
            display_name: rec.display_name.as_ref().map(|_| pseudonym.clone()),
            user_name: pseudonym,
            name: None,
            emails,
            active: rec.active,
            meta,
        });
    }
    Ok(ScimUserWire {
        schemas,
        id: rec.id.clone(),
        external_id: rec.external_id.clone(),
        user_name: rec.user_name.clone(),
        name: rec.name.clone(),
        display_name: rec.display_name.clone(),
        emails: rec.emails.clone(),
        active: rec.active,
        meta,
    })
}

pub(crate) fn to_scim_group_wire(
    rec: &ScimGroupRecord,
    tenant: &TenantFederationState,
    view: &WireView,
) -> Result<ScimGroupWire, ScimError> {
    let contract = scim_contract()?;
    let base_path = contract.protocol.base_path.as_str();
    let pseudonymous = view.mode() == IdentityMode::Pseudonymous;
    let members = rec
        .members
        .iter()
        .map(|member| {
            if let Some(user) = tenant.scim_users.get(&member.value) {
                let display = if pseudonymous {
                    view.pseudonymize(&user.user_name)
                } else {
                    user.display_name
                        .as_deref()
                        .unwrap_or(&user.user_name)
                        .to_owned()
                };
                return ScimGroupMember {
                    value: user.id.clone(),
                    ref_uri: Some(format!("{base_path}/Users/{}", user.id)),
                    display: Some(display),
                    member_type: Some("User".to_owned()),
                };
            }
            if let Some(sub_group) = tenant.scim_groups.get(&member.value) {
                return ScimGroupMember {
                    value: sub_group.id.clone(),
                    ref_uri: Some(format!("{base_path}/Groups/{}", sub_group.id)),
                    display: Some(sub_group.display_name.clone()),
                    member_type: Some("Group".to_owned()),
                };
            }
            ScimGroupMember {
                value: member.value.clone(),
                ref_uri: member.ref_uri.clone(),
                display: member.display.clone().filter(|_| !pseudonymous),
                member_type: member.member_type.clone(),
            }
        })
        .collect();
    Ok(ScimGroupWire {
        schemas: vec![contract.protocol.schemas.core_group.clone()],
        id: rec.id.clone(),
        external_id: rec.external_id.clone(),
        display_name: rec.display_name.clone(),
        members,
        meta: ScimMeta {
            resource_type: "Group".to_owned(),
            created: Some(rec.created_at.to_string()),
            last_modified: Some(rec.updated_at.to_string()),
            location: format!("{base_path}/Groups/{}", rec.id),
        },
    })
}

pub(crate) fn paginate_cursor<T>(
    all: Vec<T>,
    q: &ScimListQuery,
) -> Result<ScimListResponse<T>, ScimError> {
    let contract = scim_contract()?;
    let total = all.len();
    let count = q
        .count
        .unwrap_or(contract.protocol.default_count)
        .min(contract.protocol.max_results);
    let offset = if let Some(cur) = q.cursor.as_deref() {
        cur.parse::<usize>()
            .map_err(|_| ScimError::invalid_value("invalid SCIM cursor"))?
    } else if let Some(start_idx) = q.start_index {
        start_idx.saturating_sub(1)
    } else {
        0
    };
    let end = offset.saturating_add(count).min(total);
    let page: Vec<T> = all.into_iter().skip(offset).take(count).collect();
    let next_cursor = (count > 0 && end < total).then(|| end.to_string());
    let previous_cursor =
        (offset > 0 && count > 0).then(|| offset.saturating_sub(count).to_string());
    build_list_response(
        page,
        offset.saturating_add(1),
        next_cursor,
        previous_cursor,
        total,
    )
}
