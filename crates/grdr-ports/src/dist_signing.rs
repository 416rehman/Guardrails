// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[signing]` fields of `dist.toml`: release workflow identity, SLSA builder and expected DSSE payload types.

use grdr_model::CodedError;

use crate::dist::{DistSigning, cfg_err};

#[derive(Default)]
pub(crate) struct SigningFields {
    issuer: Option<String>,
    repository: Option<String>,
    workflow_path: Option<String>,
    source_ref: Option<String>,
    slsa_builder_id: Option<String>,
    slsa_build_type: Option<String>,
    dsse_payload_type: Option<String>,
    pack_manifest_payload_type: Option<String>,
    binary_manifest_payload_type: Option<String>,
    airgap_manifest_payload_type: Option<String>,
    tuf_target_payload_type: Option<String>,
}

impl SigningFields {
    pub(crate) fn accepts(field: &str) -> bool {
        matches!(
            field,
            "sigstore_oidc_issuer"
                | "workflow_repository"
                | "workflow_path"
                | "source_ref"
                | "slsa_builder_id"
                | "slsa_build_type"
                | "dsse_payload_type"
                | "pack_manifest_payload_type"
                | "binary_manifest_payload_type"
                | "airgap_manifest_payload_type"
                | "tuf_target_payload_type"
        )
    }

    pub(crate) fn set(&mut self, field: &str, value: String) {
        match field {
            "sigstore_oidc_issuer" => self.issuer = Some(value),
            "workflow_repository" => self.repository = Some(value),
            "workflow_path" => self.workflow_path = Some(value),
            "source_ref" => self.source_ref = Some(value),
            "slsa_builder_id" => self.slsa_builder_id = Some(value),
            "slsa_build_type" => self.slsa_build_type = Some(value),
            "dsse_payload_type" => self.dsse_payload_type = Some(value),
            "pack_manifest_payload_type" => self.pack_manifest_payload_type = Some(value),
            "binary_manifest_payload_type" => self.binary_manifest_payload_type = Some(value),
            "airgap_manifest_payload_type" => self.airgap_manifest_payload_type = Some(value),
            _ => self.tuf_target_payload_type = Some(value),
        }
    }

    pub(crate) fn finish(self) -> Result<DistSigning, CodedError> {
        let need = |value: Option<String>, field: &str| {
            let val = value.ok_or_else(|| {
                cfg_err(format!(
                    "missing required dist.toml field `signing.{field}`"
                ))
            })?;
            if val.trim().is_empty() {
                return Err(cfg_err(format!(
                    "dist.toml field `signing.{field}` must be non-empty"
                )));
            }
            Ok(val)
        };
        Ok(DistSigning {
            oidc_issuer: need(self.issuer, "sigstore_oidc_issuer")?,
            repository: need(self.repository, "workflow_repository")?,
            workflow_path: need(self.workflow_path, "workflow_path")?,
            source_ref: need(self.source_ref, "source_ref")?,
            slsa_builder_id: need(self.slsa_builder_id, "slsa_builder_id")?,
            slsa_build_type: need(self.slsa_build_type, "slsa_build_type")?,
            dsse_payload_type: need(self.dsse_payload_type, "dsse_payload_type")?,
            pack_manifest_payload_type: need(
                self.pack_manifest_payload_type,
                "pack_manifest_payload_type",
            )?,
            binary_manifest_payload_type: need(
                self.binary_manifest_payload_type,
                "binary_manifest_payload_type",
            )?,
            airgap_manifest_payload_type: need(
                self.airgap_manifest_payload_type,
                "airgap_manifest_payload_type",
            )?,
            tuf_target_payload_type: need(self.tuf_target_payload_type, "tuf_target_payload_type")?,
        })
    }
}
