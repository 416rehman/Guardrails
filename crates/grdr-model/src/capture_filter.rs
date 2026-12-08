// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Two-stage capture filter driven solely by `grdr_schema::capture` and `grdr_schema::registry`
//! (`docs/design/04` section 11, `D-06`, `D-51`, `P8`, `P9`).

use std::collections::BTreeSet;
use std::fmt;

use grdr_proto::canonical::common_types::Redaction;
use grdr_schema::CommitmentClass;
use grdr_schema::capture::{
    CaptureDisposition, CaptureLevelSpec, PendingReclassificationHold, RECLASSIFICATION_HOLDS,
};
use grdr_schema::registry::REGISTERED_FIELDS;
use serde_json::Value;

use crate::capture_filter_index::{
    effective_class_disposition, effective_disposition_with_holds, inject_redaction_containers,
    registry_index, unclassified,
};
use crate::capture_filter_walk::{Stage1Ctx, Stage2Ctx, run_stage1_message, run_stage2_message};
use crate::error::{CodedError, ErrorKind};
use crate::secret_markers::{
    CODE_SECRET_MARKERS, SecretMarkerError, SecretMarkerPack, default_secret_markers,
};

pub const CODE_CAPTURE_UNCLASSIFIED: &str = "GRDR-MODEL-0003";
pub const CODE_CAPTURE_KEY_REQUIRED: &str = "GRDR-MODEL-0004";

const REASON_CAPTURE_LEVEL: &str = "capture_level";

#[derive(Clone, PartialEq, Eq)]
pub struct CaptureKeys {
    pub pseudonym_key: Vec<u8>,
    pub digest_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureOutcome {
    pub value: Value,
    pub capture_level: String,
    pub withheld_classes: Vec<String>,
    pub withheld_fields: Vec<String>,
    pub redaction_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptureError {
    #[error("GRDR-MODEL-0003: capture filter rejected `{target}`: {detail}")]
    UnclassifiedOrMalformed { target: String, detail: String },
    #[error("GRDR-MODEL-0004: capture filter requires non-empty `{key_kind}` for level `{level}`")]
    MissingKey {
        key_kind: &'static str,
        level: String,
    },
    #[error("GRDR-MODEL-0002: secret marker list rejected: {0}")]
    SecretMarkers(String),
}

impl CaptureKeys {
    #[must_use]
    pub fn new(pseudonym_key: impl Into<Vec<u8>>, digest_key: impl Into<Vec<u8>>) -> Self {
        Self {
            pseudonym_key: pseudonym_key.into(),
            digest_key: digest_key.into(),
        }
    }
}

impl fmt::Debug for CaptureKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureKeys")
            .field("pseudonym_key_len", &self.pseudonym_key.len())
            .field("digest_key_len", &self.digest_key.len())
            .finish()
    }
}

impl Drop for CaptureKeys {
    fn drop(&mut self) {
        self.pseudonym_key.fill(0);
        self.digest_key.fill(0);
    }
}

impl CaptureError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnclassifiedOrMalformed { .. } => CODE_CAPTURE_UNCLASSIFIED,
            Self::MissingKey { .. } => CODE_CAPTURE_KEY_REQUIRED,
            Self::SecretMarkers(_) => CODE_SECRET_MARKERS,
        }
    }
}

impl From<SecretMarkerError> for CaptureError {
    fn from(err: SecretMarkerError) -> Self {
        Self::SecretMarkers(err.0)
    }
}

impl From<CaptureError> for CodedError {
    fn from(err: CaptureError) -> Self {
        Self::new(
            err.code(),
            err.to_string(),
            "Supply valid capture keys and registered schema messages",
        )
    }
}

impl ErrorKind {
    #[must_use]
    pub fn capture_code(err: &CaptureError) -> &'static str {
        err.code()
    }
}

struct LevelHoldRequirements {
    needs_pseudo: bool,
    needs_digest: bool,
    uses_redaction: bool,
}

/// Applies the two-stage capture filter to the ProtoJSON `value` of a registered message:
/// first Stage 1 (pseudonymisation, digesting, and secret-marker redaction), then Stage 2
/// (withholding excluded classes and recording `Redaction` metadata on any redaction container).
pub fn apply_capture(
    message_name: &str,
    value: &Value,
    level: &CaptureLevelSpec,
    keys: &CaptureKeys,
) -> Result<CaptureOutcome, CaptureError> {
    apply_capture_with_holds(
        message_name,
        value,
        level,
        keys,
        None,
        RECLASSIFICATION_HOLDS,
    )
}

/// Variant of [`apply_capture`] taking an explicit [`SecretMarkerPack`] for `Redacted` fields.
pub fn apply_capture_with_pack(
    message_name: &str,
    value: &Value,
    level: &CaptureLevelSpec,
    keys: &CaptureKeys,
    markers: &SecretMarkerPack,
) -> Result<CaptureOutcome, CaptureError> {
    apply_capture_with_holds(
        message_name,
        value,
        level,
        keys,
        Some(markers),
        RECLASSIFICATION_HOLDS,
    )
}

pub(crate) fn apply_capture_with_holds(
    message_name: &str,
    value: &Value,
    level: &CaptureLevelSpec,
    keys: &CaptureKeys,
    explicit_markers: Option<&SecretMarkerPack>,
    holds: &[PendingReclassificationHold],
) -> Result<CaptureOutcome, CaptureError> {
    let reqs = level_hold_requirements(level, holds);
    let markers = match explicit_markers {
        Some(pack) => Some(pack),
        None if reqs.uses_redaction => Some(default_secret_markers()?),
        None => None,
    };
    validate_keys_for_requirements(level, keys, &reqs)?;
    let index = registry_index()?;
    if !index.messages.contains_key(message_name) {
        return Err(unclassified(
            message_name,
            "message is not present in schema field registry",
        ));
    }
    if !value.is_object() {
        return Err(unclassified(
            message_name,
            "ProtoJSON root for registered message must be a JSON object",
        ));
    }

    let mut work = value.clone();
    let mut stage1 = Stage1Ctx {
        index,
        level,
        keys,
        markers,
        holds,
        redaction_count: 0,
    };
    run_stage1_message(message_name, &mut work, &mut stage1, false)?;

    let mut stage2 = Stage2Ctx {
        index,
        level,
        holds,
        withheld_fields: BTreeSet::new(),
        withheld_classes: BTreeSet::new(),
    };
    run_stage2_message(message_name, &mut work, &mut stage2)?;

    let mut withheld_classes = CommitmentClass::ALL
        .into_iter()
        .filter(|&cls| {
            effective_class_disposition(level, cls, holds) == CaptureDisposition::Withheld
        })
        .collect::<BTreeSet<_>>();
    withheld_classes.extend(stage2.withheld_classes);

    let withheld_class_names: Vec<String> = CommitmentClass::ALL
        .into_iter()
        .filter(|cls| withheld_classes.contains(cls))
        .map(|cls| cls.wire_name().to_owned())
        .collect();
    let withheld_fields: Vec<String> = stage2.withheld_fields.into_iter().collect();

    if let Some(ref redaction_msg) = index.redaction_message {
        let reason = if withheld_class_names.is_empty() && withheld_fields.is_empty() {
            String::new()
        } else {
            REASON_CAPTURE_LEVEL.to_owned()
        };
        let mut redaction_val = serde_json::to_value(Redaction {
            withheld_classes: withheld_class_names.clone(),
            withheld_fields: withheld_fields.clone(),
            reason,
            capture_level: level.name.to_owned(),
        })
        .map_err(|e| unclassified(redaction_msg, &format!("failed serializing redaction: {e}")))?;

        let mut redaction_stage1 = Stage1Ctx {
            index,
            level,
            keys,
            markers,
            holds,
            redaction_count: stage1.redaction_count,
        };
        run_stage1_message(
            redaction_msg,
            &mut redaction_val,
            &mut redaction_stage1,
            false,
        )?;
        stage1.redaction_count = redaction_stage1.redaction_count;

        let mut redaction_stage2 = Stage2Ctx {
            index,
            level,
            holds,
            withheld_fields: BTreeSet::new(),
            withheld_classes: BTreeSet::new(),
        };
        run_stage2_message(redaction_msg, &mut redaction_val, &mut redaction_stage2)?;

        inject_redaction_containers(
            index,
            level,
            holds,
            redaction_msg,
            message_name,
            &mut work,
            &redaction_val,
        )?;
    }

    Ok(CaptureOutcome {
        value: work,
        capture_level: level.name.to_owned(),
        withheld_classes: withheld_class_names,
        withheld_fields,
        redaction_count: stage1.redaction_count,
    })
}

fn level_hold_requirements(
    level: &CaptureLevelSpec,
    holds: &[PendingReclassificationHold],
) -> LevelHoldRequirements {
    let mut reqs = LevelHoldRequirements {
        needs_pseudo: false,
        needs_digest: false,
        uses_redaction: false,
    };
    let record = |disp: CaptureDisposition, reqs: &mut LevelHoldRequirements| match disp {
        CaptureDisposition::Pseudonymous => reqs.needs_pseudo = true,
        CaptureDisposition::DigestOnly => reqs.needs_digest = true,
        CaptureDisposition::Redacted => reqs.uses_redaction = true,
        CaptureDisposition::Full | CaptureDisposition::Withheld => {}
    };
    for cls in CommitmentClass::ALL {
        record(effective_class_disposition(level, cls, holds), &mut reqs);
    }
    if !holds.is_empty() {
        for spec in REGISTERED_FIELDS {
            record(
                effective_disposition_with_holds(level, spec, holds),
                &mut reqs,
            );
        }
    }
    reqs
}

fn validate_keys_for_requirements(
    level: &CaptureLevelSpec,
    keys: &CaptureKeys,
    reqs: &LevelHoldRequirements,
) -> Result<(), CaptureError> {
    if reqs.needs_pseudo && keys.pseudonym_key.is_empty() {
        return Err(CaptureError::MissingKey {
            key_kind: "pseudonym_key",
            level: level.name.to_owned(),
        });
    }
    if reqs.needs_digest && keys.digest_key.is_empty() {
        return Err(CaptureError::MissingKey {
            key_kind: "digest_key",
            level: level.name.to_owned(),
        });
    }
    Ok(())
}
