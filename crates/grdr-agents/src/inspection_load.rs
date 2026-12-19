// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loads the artifact-inspection pack from a signed directory, such as one delivered through a
//! ring or the air-gap mirror. A pack that fails its signature, or holds a file the signature
//! does not list, is refused whole.

use std::path::Path;

use grdr_core::detect::pack_sig::load_signed_detection_pack_from_dir;
use grdr_model::{CodedError, Mode};

use crate::inspection_pack::{INSPECTION_PACK_ID, InspectionPack};

const CODE_PACK_REFUSED: &str = "GRDR-AGENTS-0011";
const NEXT_STEP: &str =
    "Install a copy of the pack signed by a key in trust-roots.toml, or keep the built-in pack.";

impl InspectionPack {
    /// Verifies `pack_dir` against `trust_roots_path` and reads its rules.
    pub fn load_signed_dir(pack_dir: &Path, trust_roots_path: &Path) -> Result<Self, CodedError> {
        let (content, _verified) = load_signed_detection_pack_from_dir(
            pack_dir,
            trust_roots_path,
            INSPECTION_PACK_ID,
            Mode::Watch,
        )
        .map_err(|e| refused(e.to_string()))?;
        match content.raw_rules_yaml.as_slice() {
            [yaml] => Self::parse(yaml),
            other => Err(refused(format!(
                "the pack must hold exactly one rules file, found {}",
                other.len()
            ))),
        }
    }
}

fn refused(detail: String) -> CodedError {
    CodedError::new(
        CODE_PACK_REFUSED,
        format!("artifact-inspection pack not loaded: {detail}"),
        NEXT_STEP,
    )
}
