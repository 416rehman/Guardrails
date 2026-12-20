// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Content capture shared by the device before upload and the server on receipt (`FR2`,
//! `docs/design/04` section 11, `P8`). The field registry says which fields are content and the
//! capture level says what happens to them; nothing here names a field.
//!
//! On the device an allowed value stays in the record with its secrets replaced. On the server it
//! leaves the record and comes back as `ContentCapture::content`, keyed by JSON pointer, for the
//! caller to seal, and a value that still holds a secret is withheld. A secret is never stored,
//! even at `full_content` (design/16 section 11). A one-way fingerprint is not content and passes
//! at every level, so a signed receipt that carries its target fingerprint is never rewritten.

use std::collections::BTreeMap;

use grdr_proto::common as pb;
use grdr_schema::CommitmentClass;
use grdr_schema::capture::{
    CaptureDisposition, CaptureLevel, CaptureLevelSpec, RECLASSIFICATION_HOLDS,
};
use grdr_schema::registry::RegistryFieldSpec;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::capture_filter_index::{
    FieldRoute, RegistryIndex, effective_disposition_with_holds, registry_index, resolve_route,
};
use crate::error::CodedError;
use crate::proto_conv::{attempt_to_proto, proto_to_attempt};
use crate::secret_markers::{SecretMarkerPack, SecretSpans, default_secret_markers};
use crate::{ActionAttempt, DecisionReceipt, is_target_fingerprint};

pub const CODE_CONTENT_CAPTURE: &str = "GRDR-MODEL-0005";

const ATTEMPT_MESSAGE: &str = "grdr.common.v1alpha1.ActionAttempt";
const RECEIPT_MESSAGE: &str = "grdr.common.v1alpha1.DecisionReceipt";

type ContentVisitor<'a> =
    dyn FnMut(&'static RegistryFieldSpec, &str, &mut String) -> Result<(), CodedError> + 'a;

/// Where a record is filtered. The device keeps the values its level allows; the server takes
/// them out of the record so they can be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSite {
    Device,
    Server,
}

/// The content a record carried that its level allows, and what the filter refused.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ContentCapture {
    /// Allowed values by JSON pointer into the wire form of the record. Empty on the device.
    pub content: BTreeMap<String, String>,
    /// Values withheld because they still held a secret where only redacted text is allowed.
    pub unredacted: usize,
}

struct Filter<'a> {
    level: &'a CaptureLevelSpec,
    site: CaptureSite,
    /// `None` when the shipped marker list cannot load: no secret can be found, so every value
    /// that would need redacting is withheld.
    markers: Option<&'static SecretMarkerPack>,
    out: ContentCapture,
}

/// Applies `level` to the content fields of a wire attempt.
pub fn capture_wire_attempt(
    attempt: &pb::ActionAttempt,
    level: CaptureLevel,
    site: CaptureSite,
) -> Result<(pb::ActionAttempt, ContentCapture), CodedError> {
    let mut value = to_wire_value(attempt)?;
    let mut filter = Filter {
        level: level.spec(),
        site,
        markers: default_secret_markers().ok(),
        out: ContentCapture::default(),
    };
    walk_content(
        registry_index()?,
        ATTEMPT_MESSAGE,
        &mut value,
        "",
        &mut |spec, pointer, text| filter.apply(spec, pointer, text),
    )?;
    Ok((from_wire_value(value)?, filter.out))
}

/// Disposition of `ActionAttempt.target` under `level`, including reclassification holds.
pub fn attempt_target_disposition(level: CaptureLevel) -> Result<CaptureDisposition, CodedError> {
    let index = registry_index()?;
    let schema = index
        .messages
        .get(ATTEMPT_MESSAGE)
        .ok_or_else(|| rejected(&format!("`{ATTEMPT_MESSAGE}` is not a registered message")))?;
    let spec = *schema.by_json_key.get("target").ok_or_else(|| {
        rejected(&format!(
            "`{ATTEMPT_MESSAGE}.target` is not a registered field"
        ))
    })?;
    Ok(effective_disposition_with_holds(
        level.spec(),
        spec,
        RECLASSIFICATION_HOLDS,
    ))
}

/// True when `text` contains the redaction marker and holds no remaining secret spans.
/// Fails closed (`false`) if the marker pack cannot load.
#[must_use]
pub fn is_scrubbed_content(text: &str) -> bool {
    default_secret_markers().ok().is_some_and(|markers| {
        text.contains(markers.replacement.as_str())
            && markers.find_secret_spans(text) == SecretSpans::None
    })
}

/// Applies `level` to a model attempt through its wire form, which is what the device sends.
pub fn capture_attempt(
    attempt: &ActionAttempt,
    level: CaptureLevel,
    site: CaptureSite,
) -> Result<(ActionAttempt, ContentCapture), CodedError> {
    let (wire, content) = capture_wire_attempt(&attempt_to_proto(attempt), level, site)?;
    let captured = proto_to_attempt(wire).map_err(|detail| rejected(&detail))?;
    Ok((captured, content))
}

/// A receipt signature covers its target, so a receipt is never rewritten: it must carry
/// fingerprints in place of content, at every level.
pub fn require_fingerprinted_receipt(receipt: &DecisionReceipt) -> Result<(), CodedError> {
    check_receipt_value(to_wire_value(receipt)?)
}

/// The same check for a receipt in its wire form.
pub fn require_fingerprinted_wire_receipt(receipt: &pb::DecisionReceipt) -> Result<(), CodedError> {
    check_receipt_value(to_wire_value(receipt)?)
}

fn check_receipt_value(mut value: Value) -> Result<(), CodedError> {
    walk_content(
        registry_index()?,
        RECEIPT_MESSAGE,
        &mut value,
        "",
        &mut |spec, _, text| {
            if text.is_empty() || is_target_fingerprint(text) {
                return Ok(());
            }
            Err(CodedError::new(
                CODE_CONTENT_CAPTURE,
                format!("A signed receipt carries content in `{}`.", spec.field),
                "Send the receipt with fingerprints in place of content.",
            ))
        },
    )
}

impl Filter<'_> {
    fn apply(
        &mut self,
        spec: &'static RegistryFieldSpec,
        pointer: &str,
        text: &mut String,
    ) -> Result<(), CodedError> {
        if text.is_empty() || is_target_fingerprint(text) {
            return Ok(());
        }
        let disposition =
            effective_disposition_with_holds(self.level, spec, RECLASSIFICATION_HOLDS);
        let raw = std::mem::take(text);
        let Some(kept) = self.allowed(disposition, raw) else {
            return Ok(());
        };
        match self.site {
            CaptureSite::Device => *text = kept,
            CaptureSite::Server => {
                self.out.content.insert(pointer.to_owned(), kept);
            }
        }
        Ok(())
    }

    fn allowed(&mut self, disposition: CaptureDisposition, raw: String) -> Option<String> {
        match disposition {
            CaptureDisposition::Full | CaptureDisposition::Redacted => self.without_secrets(raw),
            CaptureDisposition::Withheld
            | CaptureDisposition::DigestOnly
            | CaptureDisposition::Pseudonymous => None,
        }
    }

    fn without_secrets(&mut self, raw: String) -> Option<String> {
        let markers = self.markers?;
        match self.site {
            CaptureSite::Device => Some(markers.scrub(&raw)),
            CaptureSite::Server if markers.find_secret_spans(&raw) == SecretSpans::None => {
                Some(raw)
            }
            CaptureSite::Server => {
                self.out.unredacted = self.out.unredacted.saturating_add(1);
                None
            }
        }
    }
}

fn walk_content(
    index: &RegistryIndex,
    message: &str,
    value: &mut Value,
    pointer: &str,
    visit: &mut ContentVisitor<'_>,
) -> Result<(), CodedError> {
    let schema = index
        .messages
        .get(message)
        .ok_or_else(|| rejected(&format!("`{message}` is not a registered message")))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| rejected(&format!("`{message}` must be a JSON object")))?;
    for (key, field) in object.iter_mut() {
        let spec = *schema
            .by_json_key
            .get(key.as_str())
            .ok_or_else(|| rejected(&format!("`{message}.{key}` is not a registered field")))?;
        if field.is_null() {
            continue;
        }
        let field_pointer = format!("{pointer}/{key}");
        if is_content(spec.commitment_class) {
            visit_strings(field, &field_pointer, spec, visit)?;
            continue;
        }
        if let FieldRoute::RegisteredMessage(nested) = resolve_route(message, spec, index)? {
            walk_nested(index, &nested, field, &field_pointer, spec.repeated, visit)?;
        }
    }
    Ok(())
}

fn walk_nested(
    index: &RegistryIndex,
    message: &str,
    field: &mut Value,
    pointer: &str,
    repeated: bool,
    visit: &mut ContentVisitor<'_>,
) -> Result<(), CodedError> {
    if !repeated {
        return walk_content(index, message, field, pointer, visit);
    }
    let items = field
        .as_array_mut()
        .ok_or_else(|| rejected(&format!("`{pointer}` must be a JSON array")))?;
    for (position, item) in items.iter_mut().enumerate() {
        walk_content(
            index,
            message,
            item,
            &format!("{pointer}/{position}"),
            visit,
        )?;
    }
    Ok(())
}

fn visit_strings(
    field: &mut Value,
    pointer: &str,
    spec: &'static RegistryFieldSpec,
    visit: &mut ContentVisitor<'_>,
) -> Result<(), CodedError> {
    match field {
        Value::String(text) => visit(spec, pointer, text),
        Value::Array(items) => {
            for (position, item) in items.iter_mut().enumerate() {
                let Value::String(text) = item else {
                    return Err(rejected(&format!("`{pointer}` must hold text")));
                };
                visit(spec, &format!("{pointer}/{position}"), text)?;
            }
            Ok(())
        }
        _ => Err(rejected(&format!("`{pointer}` must be text"))),
    }
}

fn is_content(class: CommitmentClass) -> bool {
    matches!(
        class,
        CommitmentClass::ContentArgument | CommitmentClass::ContentBody
    )
}

fn to_wire_value<T: Serialize>(record: &T) -> Result<Value, CodedError> {
    serde_json::to_value(record).map_err(|err| rejected(&err.to_string()))
}

fn from_wire_value<T: DeserializeOwned>(value: Value) -> Result<T, CodedError> {
    serde_json::from_value(value).map_err(|err| rejected(&err.to_string()))
}

fn rejected(detail: &str) -> CodedError {
    CodedError::new(
        CODE_CONTENT_CAPTURE,
        format!("The record does not match the capture schema: {detail}."),
        "Send events that match the supported batch schema.",
    )
}

#[cfg(test)]
#[path = "content_capture_tests.rs"]
mod tests;
