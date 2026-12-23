// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Messages of `grdr.api.feed.v1alpha1.FeedService`: the organisation's event feed read from a cursor.

use serde::{Deserialize, Serialize};

use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FeedGapReason {
    Unspecified = 0,
    RetentionExpired = 1,
    Unreadable = 2,
}
proto_enum_codec!(FeedGapReason, feed_gap_reason_serde, [
    FeedGapReason::Unspecified => "FEED_GAP_REASON_UNSPECIFIED",
    FeedGapReason::RetentionExpired => "FEED_GAP_REASON_RETENTION_EXPIRED" | "retention_expired",
    FeedGapReason::Unreadable => "FEED_GAP_REASON_UNREADABLE" | "unreadable",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FeedEntry {
    #[prost(string, tag = "1")]
    pub cursor: String,
    #[prost(string, tag = "2")]
    pub stream: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "record_id")]
    pub record_id: String,
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    #[prost(string, tag = "5")]
    pub envelope: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FeedGap {
    #[prost(enumeration = "FeedGapReason", tag = "1")]
    #[serde(with = "feed_gap_reason_serde")]
    pub reason: i32,
    #[prost(int64, tag = "2")]
    #[serde(alias = "through_ms")]
    pub through_ms: i64,
    #[prost(string, tag = "3")]
    #[serde(alias = "earliest_cursor")]
    pub earliest_cursor: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReadRequest {
    #[prost(string, tag = "1")]
    pub cursor: String,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
    #[prost(string, repeated, tag = "3")]
    pub streams: Vec<String>,
    #[prost(int64, tag = "4")]
    #[serde(alias = "occurred_from_ms")]
    pub occurred_from_ms: i64,
    #[prost(int64, tag = "5")]
    #[serde(alias = "occurred_until_ms")]
    pub occurred_until_ms: i64,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReadResponse {
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<FeedEntry>,
    #[prost(string, tag = "2")]
    #[serde(alias = "next_cursor")]
    pub next_cursor: String,
    #[prost(bool, tag = "3")]
    #[serde(alias = "has_more")]
    pub has_more: bool,
    #[prost(message, repeated, tag = "4")]
    pub gaps: Vec<FeedGap>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FollowRequest {
    #[prost(string, tag = "1")]
    pub cursor: String,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
    #[prost(string, repeated, tag = "3")]
    pub streams: Vec<String>,
    #[prost(uint32, tag = "4")]
    #[serde(alias = "timeout_ms")]
    pub timeout_ms: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FollowResponse {
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<FeedEntry>,
    #[prost(string, tag = "2")]
    #[serde(alias = "next_cursor")]
    pub next_cursor: String,
    #[prost(bool, tag = "3")]
    #[serde(alias = "has_more")]
    pub has_more: bool,
    #[prost(message, repeated, tag = "4")]
    pub gaps: Vec<FeedGap>,
}
