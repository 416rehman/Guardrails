// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[signing]` fields of `dist.toml`: the release workflow identity that artefact checks pin.

use grdr_model::CodedError;

use crate::dist::{DistSigning, cfg_err};

#[derive(Default)]
pub(crate) struct SigningFields {
    issuer: Option<String>,
    repository: Option<String>,
    workflow_path: Option<String>,
    source_ref: Option<String>,
}

impl SigningFields {
    pub(crate) fn accepts(field: &str) -> bool {
        matches!(
            field,
            "sigstore_oidc_issuer" | "workflow_repository" | "workflow_path" | "source_ref"
        )
    }

    pub(crate) fn set(&mut self, field: &str, value: String) {
        match field {
            "sigstore_oidc_issuer" => self.issuer = Some(value),
            "workflow_repository" => self.repository = Some(value),
            "workflow_path" => self.workflow_path = Some(value),
            _ => self.source_ref = Some(value),
        }
    }

    pub(crate) fn finish(self) -> Result<DistSigning, CodedError> {
        let need = |value: Option<String>, field: &str| {
            value.ok_or_else(|| {
                cfg_err(format!(
                    "missing required dist.toml field `signing.{field}`"
                ))
            })
        };
        Ok(DistSigning {
            oidc_issuer: need(self.issuer, "sigstore_oidc_issuer")?,
            repository: need(self.repository, "workflow_repository")?,
            workflow_path: need(self.workflow_path, "workflow_path")?,
            source_ref: need(self.source_ref, "source_ref")?,
        })
    }
}
