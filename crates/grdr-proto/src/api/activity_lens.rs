// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::common::{
    action_class_serde, control_point_serde, facet_visibility_serde, grouping_serde, mode_serde,
    rollup_grain_serde, schema_data_class_serde, verdict_serde,
};
use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FieldValueType {
    Unspecified = 0,
    Text = 1,
    Enum = 2,
    Bool = 3,
    Number = 4,
    Time = 5,
}
proto_enum_codec!(FieldValueType, field_value_type_serde, [
    FieldValueType::Unspecified => "FIELD_VALUE_TYPE_UNSPECIFIED",
    FieldValueType::Text => "FIELD_VALUE_TYPE_TEXT" | "text",
    FieldValueType::Enum => "FIELD_VALUE_TYPE_ENUM" | "enum",
    FieldValueType::Bool => "FIELD_VALUE_TYPE_BOOL" | "bool",
    FieldValueType::Number => "FIELD_VALUE_TYPE_NUMBER" | "number",
    FieldValueType::Time => "FIELD_VALUE_TYPE_TIME" | "time",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Measure {
    Unspecified = 0,
    Events = 1,
    Sessions = 2,
    Devices = 3,
}
proto_enum_codec!(Measure, measure_serde, [
    Measure::Unspecified => "MEASURE_UNSPECIFIED",
    Measure::Events => "MEASURE_EVENTS" | "events",
    Measure::Sessions => "MEASURE_SESSIONS" | "sessions",
    Measure::Devices => "MEASURE_DEVICES" | "devices",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum PageDirection {
    Unspecified = 0,
    Forward = 1,
    Backward = 2,
}
proto_enum_codec!(PageDirection, page_direction_serde, [
    PageDirection::Unspecified => "PAGE_DIRECTION_UNSPECIFIED",
    PageDirection::Forward => "PAGE_DIRECTION_FORWARD" | "forward",
    PageDirection::Backward => "PAGE_DIRECTION_BACKWARD" | "backward",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SessionMarkerKind {
    Unspecified = 0,
    Block = 1,
    Ask = 2,
    WatchHit = 3,
    Finding = 4,
}
proto_enum_codec!(SessionMarkerKind, session_marker_kind_serde, [
    SessionMarkerKind::Unspecified => "SESSION_MARKER_KIND_UNSPECIFIED",
    SessionMarkerKind::Block => "SESSION_MARKER_KIND_BLOCK" | "block",
    SessionMarkerKind::Ask => "SESSION_MARKER_KIND_ASK" | "ask",
    SessionMarkerKind::WatchHit => "SESSION_MARKER_KIND_WATCH_HIT" | "watch_hit",
    SessionMarkerKind::Finding => "SESSION_MARKER_KIND_FINDING" | "finding",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OrganisationScope {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceScope {
    #[prost(string, tag = "1")]
    #[serde(alias = "device_id")]
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq, prost::Oneof, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActivityScopeKind {
    #[prost(message, tag = "1")]
    Organisation(OrganisationScope),
    #[prost(message, tag = "2")]
    Device(DeviceScope),
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityScope {
    #[prost(oneof = "ActivityScopeKind", tags = "1, 2")]
    pub kind: Option<ActivityScopeKind>,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TimeRange {
    #[prost(string, tag = "1")]
    #[serde(alias = "start_time")]
    pub start_time: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "end_time")]
    pub end_time: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RelativeWindow {
    #[prost(uint64, tag = "1")]
    pub seconds: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Oneof, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LensWindow {
    #[prost(message, tag = "2")]
    TimeRange(TimeRange),
    #[prost(message, tag = "3")]
    RelativeWindow(RelativeWindow),
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Lens {
    #[prost(message, optional, tag = "1")]
    pub scope: Option<ActivityScope>,
    #[prost(oneof = "LensWindow", tags = "2, 3")]
    pub window: Option<LensWindow>,
    #[prost(string, tag = "4")]
    pub filter: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityEvent {
    #[prost(string, tag = "1")]
    #[serde(alias = "event_id")]
    pub event_id: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "observed_time")]
    pub observed_time: String,
    #[prost(enumeration = "crate::common::Verdict", tag = "3")]
    #[serde(with = "verdict_serde")]
    pub verdict: i32,
    #[prost(bool, tag = "4")]
    #[serde(alias = "watch_hit")]
    pub watch_hit: bool,
    #[prost(string, tag = "5")]
    #[serde(alias = "agent_name")]
    pub agent_name: String,
    #[prost(enumeration = "crate::common::ActionClass", tag = "6")]
    #[serde(with = "action_class_serde", alias = "action_class")]
    pub action_class: i32,
    #[prost(enumeration = "crate::common::ControlPoint", tag = "7")]
    #[serde(with = "control_point_serde", alias = "control_point")]
    pub control_point: i32,
    #[prost(enumeration = "crate::common::Mode", tag = "8")]
    #[serde(with = "mode_serde", alias = "mode_applied")]
    pub mode_applied: i32,
    #[prost(string, tag = "9")]
    #[serde(alias = "rule_id")]
    pub rule_id: String,
    #[prost(string, tag = "10")]
    #[serde(alias = "pack_id")]
    pub pack_id: String,
    #[prost(string, tag = "11")]
    #[serde(alias = "target_template")]
    pub target_template: String,
    #[prost(bool, tag = "12")]
    #[serde(alias = "finding_linked")]
    pub finding_linked: bool,
    #[prost(string, tag = "13")]
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[prost(string, tag = "14")]
    #[serde(alias = "session_id")]
    pub session_id: String,
    #[prost(uint32, tag = "15")]
    #[serde(alias = "turn_index")]
    pub turn_index: u32,
    #[prost(string, tag = "16")]
    #[serde(alias = "receipt_id")]
    pub receipt_id: String,
    #[prost(string, tag = "17")]
    #[serde(alias = "user_id")]
    pub user_id: String,
    #[prost(string, tag = "18")]
    #[serde(alias = "user_display")]
    pub user_display: String,
    #[prost(string, tag = "19")]
    pub target: String,
    #[prost(string, tag = "20")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EventCursor {
    #[prost(string, tag = "1")]
    #[serde(alias = "observed_time")]
    pub observed_time: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "event_id")]
    pub event_id: String,
}

// grdr:allow-s4 prost protobuf wire representation of independent ActivityField capability bools
#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityField {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(enumeration = "FieldValueType", tag = "2")]
    #[serde(with = "field_value_type_serde", alias = "value_type")]
    pub value_type: i32,
    #[prost(string, repeated, tag = "3")]
    pub values: Vec<String>,
    #[prost(bool, tag = "4")]
    pub filterable: bool,
    #[prost(bool, tag = "5")]
    pub sortable: bool,
    #[prost(enumeration = "crate::common::Grouping", tag = "6")]
    #[serde(with = "grouping_serde")]
    pub groupable: i32,
    #[prost(enumeration = "crate::common::FacetVisibility", tag = "7")]
    #[serde(with = "facet_visibility_serde")]
    pub facet: i32,
    #[prost(bool, tag = "8")]
    pub bubbleup: bool,
    #[prost(enumeration = "crate::common::RollupGrain", tag = "9")]
    #[serde(with = "rollup_grain_serde")]
    pub rollup: i32,
    #[prost(enumeration = "crate::common::SchemaDataClass", tag = "10")]
    #[serde(with = "schema_data_class_serde", alias = "data_class")]
    pub data_class: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetActivitySchemaRequest {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GetActivitySchemaResponse {
    #[prost(message, repeated, tag = "1")]
    pub fields: Vec<ActivityField>,
    #[prost(uint64, tag = "2")]
    #[serde(alias = "retention_seconds")]
    pub retention_seconds: u64,
}
