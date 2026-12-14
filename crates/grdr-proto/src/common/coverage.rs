// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::proto_enum_codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Grouping {
    Unspecified = 0,
    Open = 1,
    PersonLinked = 2,
}
proto_enum_codec!(Grouping, grouping_serde, [
    Grouping::Unspecified => "GROUPING_UNSPECIFIED",
    Grouping::Open => "GROUPING_OPEN" | "open",
    Grouping::PersonLinked => "GROUPING_PERSON_LINKED" | "person_linked",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FacetVisibility {
    Unspecified = 0,
    Shown = 1,
    Collapsed = 2,
}
proto_enum_codec!(FacetVisibility, facet_visibility_serde, [
    FacetVisibility::Unspecified => "FACET_VISIBILITY_UNSPECIFIED",
    FacetVisibility::Shown => "FACET_VISIBILITY_SHOWN" | "shown",
    FacetVisibility::Collapsed => "FACET_VISIBILITY_COLLAPSED" | "collapsed",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum RollupGrain {
    Unspecified = 0,
    Hour = 1,
    Day = 2,
}
proto_enum_codec!(RollupGrain, rollup_grain_serde, [
    RollupGrain::Unspecified => "ROLLUP_GRAIN_UNSPECIFIED",
    RollupGrain::Hour => "ROLLUP_GRAIN_HOUR" | "hour",
    RollupGrain::Day => "ROLLUP_GRAIN_DAY" | "day",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum CoverageSource {
    Unspecified = 0,
    Raw = 1,
    RollupHour = 2,
    RollupDay = 3,
}
proto_enum_codec!(CoverageSource, coverage_source_serde, [
    CoverageSource::Unspecified => "COVERAGE_SOURCE_UNSPECIFIED",
    CoverageSource::Raw => "COVERAGE_SOURCE_RAW" | "raw",
    CoverageSource::RollupHour => "COVERAGE_SOURCE_ROLLUP_HOUR" | "rollup_hour",
    CoverageSource::RollupDay => "COVERAGE_SOURCE_ROLLUP_DAY" | "rollup_day",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum CouldNotLookReason {
    Unspecified = 0,
    DeviceGap = 1,
    Retention = 2,
    PipelineLag = 3,
}
proto_enum_codec!(CouldNotLookReason, could_not_look_reason_serde, [
    CouldNotLookReason::Unspecified => "COULD_NOT_LOOK_REASON_UNSPECIFIED",
    CouldNotLookReason::DeviceGap => "COULD_NOT_LOOK_REASON_DEVICE_GAP" | "device_gap",
    CouldNotLookReason::Retention => "COULD_NOT_LOOK_REASON_RETENTION" | "retention",
    CouldNotLookReason::PipelineLag => "COULD_NOT_LOOK_REASON_PIPELINE_LAG" | "pipeline_lag",
]);

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoverageComplete {}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoverageLaggingAfter {
    #[prost(string, tag = "1")]
    pub time: String,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoveragePartial {
    #[prost(uint32, tag = "1")]
    pub answered: u32,
    #[prost(uint32, tag = "2")]
    pub total: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoverageSampled {
    #[prost(uint32, tag = "1")]
    pub rate: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoverageCouldNotLook {
    #[prost(enumeration = "CouldNotLookReason", tag = "1")]
    #[serde(with = "could_not_look_reason_serde")]
    pub reason: i32,
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CoverageGap {
    #[prost(string, tag = "1")]
    #[serde(alias = "start_time")]
    pub start_time: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "end_time")]
    pub end_time: String,
    #[prost(enumeration = "CouldNotLookReason", tag = "3")]
    #[serde(with = "could_not_look_reason_serde")]
    pub reason: i32,
    #[prost(uint64, tag = "4")]
    #[serde(alias = "missing_events")]
    pub missing_events: u64,
}

#[derive(Clone, PartialEq, Eq, prost::Oneof, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CoverageState {
    #[prost(message, tag = "1")]
    Complete(CoverageComplete),
    #[prost(message, tag = "2")]
    LaggingAfter(CoverageLaggingAfter),
    #[prost(message, tag = "3")]
    Partial(CoveragePartial),
    #[prost(message, tag = "4")]
    Sampled(CoverageSampled),
    #[prost(message, tag = "5")]
    CouldNotLook(CoverageCouldNotLook),
}

#[derive(Clone, PartialEq, Eq, prost::Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Coverage {
    #[prost(oneof = "CoverageState", tags = "1, 2, 3, 4, 5")]
    pub state: Option<CoverageState>,
    #[prost(enumeration = "CoverageSource", tag = "6")]
    #[serde(with = "coverage_source_serde")]
    pub source: i32,
    #[prost(message, repeated, tag = "7")]
    pub gaps: Vec<CoverageGap>,
}
