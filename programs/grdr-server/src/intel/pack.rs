// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_intel::pack::{IntelPackManifest, PackKind, Polarity, validate_intel_pack_json};
use grdr_intel::record::IntelRecord;
use grdr_model::CodedError;
use jiff::Timestamp;
use serde::Serialize;

use super::CODE_INTEL_PUBLISH_FAILED;
use super::feeds::FeedDecl;

const PACK_ID_PREFIX: &str = "grdr.mirror.";
const ORG_PACK_ID_PREFIX: &str = "mirror-";
const STANDARD_CHANNEL: &str = "standard";

#[derive(Serialize)]
struct PackWire<'a> {
    #[serde(flatten)]
    manifest: IntelPackManifest,
    records: &'a [IntelRecord],
}

/// The id the pack carries to devices, which is the id the organisation store keeps it under.
pub(super) fn org_pack_id(feed: &FeedDecl) -> String {
    format!("{ORG_PACK_ID_PREFIX}{}", feed.id)
}

/// The intel pack JSON of `records`, checked against the same rules a device applies.
///
/// The manifest `version` is `as_of`, so a device reads the age of what it holds from the pack.
pub(super) fn build(
    feed: &FeedDecl,
    as_of: Timestamp,
    records: &[IntelRecord],
) -> Result<String, CodedError> {
    let wire = PackWire {
        manifest: IntelPackManifest {
            pack_id: format!("{PACK_ID_PREFIX}{}", feed.id),
            kind: PackKind::Intel,
            polarity: Polarity::Protect,
            version: as_of.to_string(),
            channel: STANDARD_CHANNEL.to_owned(),
            publisher: feed.publisher.clone(),
            guard_domains: Vec::new(),
            guard_entries: Vec::new(),
        },
        records,
    };
    let json = serde_json::to_string(&wire).map_err(|_| publish_failed(feed))?;
    validate_intel_pack_json(&json).map_err(|err| {
        CodedError::new(
            CODE_INTEL_PUBLISH_FAILED,
            format!(
                "The pack for intel feed `{}` was refused: {}.",
                feed.id,
                grdr_intel::sanitized_refusal_reason(&err)
            ),
            "Check the feed's normaliser in the intel feed list.",
        )
    })?;
    Ok(json)
}

/// Bytes a pack with no records takes, which records share the rest of the size bound with.
pub(super) fn frame_len(feed: &FeedDecl, as_of: Timestamp) -> usize {
    build(feed, as_of, &[]).map_or(usize::MAX, |json| json.len())
}

fn publish_failed(feed: &FeedDecl) -> CodedError {
    CodedError::new(
        CODE_INTEL_PUBLISH_FAILED,
        format!(
            "The pack for intel feed `{}` could not be written.",
            feed.id
        ),
        "Restart the server and report the failure.",
    )
}
