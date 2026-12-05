// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Removes one organisation's messages from every JetStream stream that holds its subjects.

use grdr_model::CodedError;
use grdr_ports::OrgId;
use serde::Deserialize;

use crate::bus_mem::NatsBusState;
use crate::config::encode_subject_token;
use crate::js_api::JsApiError;
use crate::wire::NatsWireConnection;
use crate::wire_codec::jetstream_stream_purge_subject;

pub(crate) const CODE_NATS_PURGE: &str = "GRDR-NATS-0005";
const STREAM_NAMES_SUBJECT: &str = "$JS.API.STREAM.NAMES";
const MAX_NAME_PAGES: usize = 64;

#[derive(Debug, Default, Deserialize)]
struct StreamNamesReply {
    #[serde(default)]
    error: Option<JsApiError>,
    #[serde(default)]
    streams: Option<Vec<String>>,
    #[serde(default)]
    total: usize,
}

#[derive(Debug, Default, Deserialize)]
struct PurgeReply {
    #[serde(default)]
    error: Option<JsApiError>,
    #[serde(default)]
    success: bool,
    #[serde(default)]
    purged: u64,
}

/// Every subject the organisation writes is under this filter (`subject_for`).
pub(crate) fn organisation_filter(org: &OrgId) -> String {
    format!("grdr.{}.>", encode_subject_token(org.as_str()))
}

pub(crate) fn purge_organisation_wire(
    conn: &mut NatsWireConnection,
    org: &OrgId,
) -> Result<u64, CodedError> {
    let filter = organisation_filter(org);
    let mut purged = 0u64;
    for stream in stream_names(conn, &filter)? {
        let body = serde_json::json!({ "filter": filter }).to_string();
        let reply = conn.request(&jetstream_stream_purge_subject(&stream), body.as_bytes())?;
        let reply: PurgeReply = decode(&reply.payload)?;
        if let Some(err) = reply.error {
            return Err(api_error("purge", &stream, &err));
        }
        if !reply.success {
            return Err(CodedError::new(
                CODE_NATS_PURGE,
                format!("JetStream did not confirm the purge of stream `{stream}`."),
                "Check the stream's deny_purge setting and the account's permissions.",
            ));
        }
        purged = purged.saturating_add(reply.purged);
    }
    Ok(purged)
}

pub(crate) fn purge_organisation_mem(state: &mut NatsBusState, org: &OrgId) -> u64 {
    let prefix = organisation_filter(org);
    let prefix = prefix.trim_end_matches('>');
    let mut purged = 0u64;
    for part in state.partitions.values_mut() {
        let before = part.messages.len();
        part.messages.retain(|m| !m.subject.starts_with(prefix));
        let removed = before.saturating_sub(part.messages.len());
        purged = purged.saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
    }
    for tracker in state.wire_trackers.values_mut() {
        tracker
            .history
            .retain(|(subject, _)| !subject.starts_with(prefix));
    }
    purged
}

fn stream_names(conn: &mut NatsWireConnection, filter: &str) -> Result<Vec<String>, CodedError> {
    let mut names = Vec::new();
    for _ in 0..MAX_NAME_PAGES {
        let body = serde_json::json!({ "subject": filter, "offset": names.len() }).to_string();
        let reply = conn.request(STREAM_NAMES_SUBJECT, body.as_bytes())?;
        let reply: StreamNamesReply = decode(&reply.payload)?;
        if let Some(err) = reply.error {
            return Err(api_error("list", STREAM_NAMES_SUBJECT, &err));
        }
        let page = reply.streams.unwrap_or_default();
        if page.is_empty() {
            return Ok(names);
        }
        names.extend(page);
        if names.len() >= reply.total {
            return Ok(names);
        }
    }
    Err(CodedError::new(
        CODE_NATS_PURGE,
        "JetStream returned more stream pages than the purge reads.",
        "Inspect the JetStream account's stream count.",
    ))
}

fn decode<'a, T: Deserialize<'a>>(payload: &'a [u8]) -> Result<T, CodedError> {
    serde_json::from_slice(payload).map_err(|err| {
        CodedError::new(
            CODE_NATS_PURGE,
            format!("JetStream returned an unreadable reply: {err}"),
            "Inspect NATS server health.",
        )
    })
}

fn api_error(action: &str, target: &str, err: &JsApiError) -> CodedError {
    CodedError::new(
        CODE_NATS_PURGE,
        format!(
            "JetStream could not {action} `{target}` ({}): {}",
            err.code, err.description
        ),
        "Check the JetStream account's permissions and retry the deletion.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_covers_every_stream_and_partition_of_one_organisation() {
        let org = OrgId::new("org_a1").unwrap();
        let filter = organisation_filter(&org);
        let prefix = filter.trim_end_matches('>');
        let own = crate::config::subject_for(&org, "events", 3);
        let other = crate::config::subject_for(&OrgId::new("org_a10").unwrap(), "events", 3);
        assert!(own.starts_with(prefix), "{own} {filter}");
        assert!(!other.starts_with(prefix), "{other} {filter}");
    }

    #[test]
    fn purge_reply_without_success_is_refused() {
        let reply: PurgeReply = decode(br#"{"success":false,"purged":0}"#).unwrap();
        assert!(!reply.success);
        let names: StreamNamesReply =
            decode(br#"{"total":2,"streams":["GRDR_EVENTS_0","GRDR_FINDINGS"]}"#).unwrap();
        assert_eq!(names.streams.unwrap().len(), 2);
    }
}
