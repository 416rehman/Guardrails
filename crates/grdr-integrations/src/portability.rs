// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tenant integration portability bundles and SIEM reconciliation helpers.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::IntegrationError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilerObject {
    pub object_id: String,
    pub managed_by: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilePlan {
    pub create_ids: Vec<String>,
    pub update_ids: Vec<String>,
    pub delete_ids: Vec<String>,
    pub untouched_external_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighWaterCursor {
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableIntegrationMember {
    pub instance_id: String,
    pub integration_ref: String,
    pub secret_ref_names: Vec<String>,
    pub capture_ceiling: String,
    pub cursors: Vec<HighWaterCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIntegrationBundle {
    pub organisation_id: String,
    pub exported_at: Timestamp,
    pub members: Vec<PortableIntegrationMember>,
}

#[must_use]
pub fn plan_siem_reconcile(
    brand_namespace: &str,
    desired: &[ReconcilerObject],
    existing: &[ReconcilerObject],
) -> ReconcilePlan {
    let desired_map: BTreeMap<&str, &ReconcilerObject> =
        desired.iter().map(|o| (o.object_id.as_str(), o)).collect();
    let existing_map: BTreeMap<&str, &ReconcilerObject> =
        existing.iter().map(|o| (o.object_id.as_str(), o)).collect();
    let (mut create_ids, mut update_ids, mut delete_ids, mut untouched_external_ids) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    for (id, want) in &desired_map {
        match existing_map.get(id) {
            None => create_ids.push((*id).to_owned()),
            Some(have) if have.content_digest != want.content_digest => {
                update_ids.push((*id).to_owned())
            }
            Some(_) => {}
        }
    }
    for (id, have) in &existing_map {
        if have.managed_by != brand_namespace {
            untouched_external_ids.push((*id).to_owned());
        } else if !desired_map.contains_key(id) {
            delete_ids.push((*id).to_owned());
        }
    }
    ReconcilePlan {
        create_ids,
        update_ids,
        delete_ids,
        untouched_external_ids,
    }
}

pub fn verify_bundle_secret_free(
    bundle: &TenantIntegrationBundle,
    secret_markers: &[String],
) -> Result<(), IntegrationError> {
    let json_text = Zeroizing::new(
        serde_json::to_string(bundle)
            .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?,
    );
    for marker in secret_markers {
        if !marker.is_empty() && json_text.contains(marker.as_str()) {
            return Err(IntegrationError::ForbiddenScope(
                "portability bundle contains forbidden secret material".into(),
            ));
        }
    }
    Ok(())
}

#[must_use]
pub fn filter_post_import_replay<'a>(
    records: &'a [(String, String, u64)],
    cursors: &[HighWaterCursor],
) -> Vec<&'a (String, String, u64)> {
    records
        .iter()
        .filter(|(stream, rec_id, rev)| {
            !cursors
                .iter()
                .any(|c| c.stream == *stream && c.record_id == *rec_id && *rev <= c.revision)
        })
        .collect()
}
