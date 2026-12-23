// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The catalogues and pack discovery reads from this build, parsed once per process.

use std::sync::OnceLock;

use grdr_model::CodedError;

use crate::catalogue::{AgentCatalogue, BuildingBlockCatalogue};
use crate::inspection_pack::InspectionPack;

static EMBEDDED_CATALOGUE: OnceLock<Result<AgentCatalogue, CodedError>> = OnceLock::new();
static EMBEDDED_BLOCKS: OnceLock<Result<BuildingBlockCatalogue, CodedError>> = OnceLock::new();

pub(crate) struct EmbeddedPacks {
    pub(crate) catalogue: &'static AgentCatalogue,
    pub(crate) blocks: &'static BuildingBlockCatalogue,
    pub(crate) inspection: &'static InspectionPack,
}

impl EmbeddedPacks {
    /// The error is the warning text a discovery report carries when a pack cannot load.
    pub(crate) fn load() -> Result<Self, String> {
        let catalogue = EMBEDDED_CATALOGUE
            .get_or_init(AgentCatalogue::embedded)
            .as_ref()
            .map_err(|err| format!("Embedded agent catalogue unavailable: {err}"))?;
        let blocks = EMBEDDED_BLOCKS
            .get_or_init(BuildingBlockCatalogue::embedded)
            .as_ref()
            .map_err(|err| format!("Embedded building-block catalogue unavailable: {err}"))?;
        let inspection = InspectionPack::embedded()
            .map_err(|err| format!("Embedded artifact-inspection pack unavailable: {err}"))?;
        Ok(Self {
            catalogue,
            blocks,
            inspection,
        })
    }
}
