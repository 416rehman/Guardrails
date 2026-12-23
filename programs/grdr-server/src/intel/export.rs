// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::ErrorKind;
use std::path::Path;

use grdr_intel::publication::{
    EcosystemPartition, PublicationPolicy, exportable_records, partition_by_ecosystem,
};
use grdr_intel::record::IntelRecord;
use grdr_model::CodedError;
use jiff::Timestamp;

use super::CODE_INTEL_PUBLISH_FAILED;
use super::feeds::FeedDecl;
use super::pack;

const STANDARD_SUFFIX: &str = "json";
const PROVISIONAL_SUFFIX: &str = "provisional.json";
const TEMP_SUFFIX: &str = "tmp";

/// The records of `feed` an export may carry, split by whether upstream databases accept them.
pub(super) fn redistributable(
    feed: &FeedDecl,
    records: &[IntelRecord],
    policy: &PublicationPolicy,
) -> Result<EcosystemPartition, CodedError> {
    let allowed = exportable_records(feed.redistribution, records, policy).map_err(|err| {
        CodedError::new(
            CODE_INTEL_PUBLISH_FAILED,
            format!(
                "Intel feed `{}` was not exported: {}.",
                feed.id,
                grdr_intel::sanitized_refusal_reason(&err)
            ),
            "Enable first_party_publication in the operator file once publication is approved.",
        )
    })?;
    Ok(partition_by_ecosystem(allowed, policy))
}

/// Writes the packs `partition` allows into `dir` and removes the files it does not, so a feed
/// whose class stops allowing export leaves nothing behind.
pub(super) async fn write(
    dir: &Path,
    feed: &FeedDecl,
    as_of: Timestamp,
    partition: &EcosystemPartition,
) -> Result<usize, CodedError> {
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|err| io_failed(feed, &err))?;
    let standard = place(dir, feed, as_of, STANDARD_SUFFIX, &partition.standard).await?;
    let provisional = place(dir, feed, as_of, PROVISIONAL_SUFFIX, &partition.provisional).await?;
    Ok(standard.saturating_add(provisional))
}

async fn place(
    dir: &Path,
    feed: &FeedDecl,
    as_of: Timestamp,
    suffix: &str,
    records: &[IntelRecord],
) -> Result<usize, CodedError> {
    let target = dir.join(file_name(feed, suffix));
    if records.is_empty() {
        remove(&target, feed).await?;
        return Ok(0);
    }
    let json = pack::build(feed, as_of, records)?;
    let staged = target.with_extension(TEMP_SUFFIX);
    tokio::fs::write(&staged, json)
        .await
        .map_err(|err| io_failed(feed, &err))?;
    tokio::fs::rename(&staged, &target)
        .await
        .map_err(|err| io_failed(feed, &err))?;
    Ok(records.len())
}

async fn remove(path: &Path, feed: &FeedDecl) -> Result<(), CodedError> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_failed(feed, &err)),
    }
}

fn file_name(feed: &FeedDecl, suffix: &str) -> String {
    format!("{}.{suffix}", feed.id)
}

fn io_failed(feed: &FeedDecl, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_INTEL_PUBLISH_FAILED,
        format!(
            "Intel feed `{}` could not be exported: {}.",
            feed.id,
            err.kind()
        ),
        "Make the export_dir of the operator file a folder the server user can write.",
    )
}
