// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Temporary prost enum codecs used solely by `src/canonical/` until #938.

pub use super::prost_enums_telemetry::*;
use crate::proto_enum_codec;
use crate::proto_enum_codec_from_table;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum DataClass {
    Unspecified = 0,
    Identifier = 1,
    Structural = 2,
    Derived = 3,
    Content = 4,
}
proto_enum_codec!(DataClass, data_class_serde, [
    DataClass::Unspecified => "DATA_CLASS_UNSPECIFIED",
    DataClass::Identifier => "DATA_CLASS_IDENTIFIER" | "identifier",
    DataClass::Structural => "DATA_CLASS_STRUCTURAL" | "structural",
    DataClass::Derived => "DATA_CLASS_DERIVED" | "derived",
    DataClass::Content => "DATA_CLASS_CONTENT" | "content",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Mode {
    Unspecified = 0,
    Off = 1,
    Watch = 2,
    Ask = 3,
    Block = 4,
}
proto_enum_codec!(Mode, mode_serde, [
    Mode::Unspecified => "MODE_UNSPECIFIED",
    Mode::Off => "MODE_OFF" | "off",
    Mode::Watch => "MODE_WATCH" | "watch",
    Mode::Ask => "MODE_ASK" | "ask",
    Mode::Block => "MODE_BLOCK" | "block",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Verdict {
    Unspecified = 0,
    Allow = 1,
    Modify = 2,
    StepUp = 3,
    Defer = 4,
    Deny = 5,
}
proto_enum_codec!(Verdict, verdict_serde, [
    Verdict::Unspecified => "VERDICT_UNSPECIFIED",
    Verdict::Allow => "VERDICT_ALLOW" | "allow",
    Verdict::Modify => "VERDICT_MODIFY" | "modify",
    Verdict::StepUp => "VERDICT_STEP_UP" | "step_up",
    Verdict::Defer => "VERDICT_DEFER" | "defer",
    Verdict::Deny => "VERDICT_DENY" | "deny",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ActionClass {
    Unspecified = 0,
    Exec = 1,
    FileRead = 2,
    FileWrite = 3,
    FileDelete = 4,
    NetConnect = 5,
    NetRequest = 6,
    LlmRequest = 7,
    McpConnect = 8,
    McpCall = 9,
    CredUse = 10,
    AgentSpawn = 11,
    ConfigChange = 12,
    Elevate = 13,
    UiAct = 14,
    DataFlow = 15,
}
proto_enum_codec_from_table!(
    ActionClass,
    action_class_serde,
    crate::common::enum_tables::ACTION_CLASS_VALUES,
    aliases: [
        "file_read" => ActionClass::FileRead,
        "file_write" => ActionClass::FileWrite,
        "file_delete" => ActionClass::FileDelete,
        "net_connect" => ActionClass::NetConnect,
        "net_request" => ActionClass::NetRequest,
        "llm_request" => ActionClass::LlmRequest,
        "mcp_connect" => ActionClass::McpConnect,
        "mcp_call" => ActionClass::McpCall,
        "cred_use" => ActionClass::CredUse,
        "agent_spawn" => ActionClass::AgentSpawn,
        "config_change" => ActionClass::ConfigChange,
        "ui_act" => ActionClass::UiAct,
        "data_flow" => ActionClass::DataFlow,
    ]
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ControlPoint {
    Unspecified = 0,
    Hook = 1,
    McpBroker = 2,
    Proxy = 3,
    Sandbox = 4,
    Sensor = 5,
    Browser = 6,
    Gateway = 7,
    Connector = 8,
}
proto_enum_codec_from_table!(
    ControlPoint,
    control_point_serde,
    crate::common::enum_tables::CONTROL_POINT_VALUES,
    aliases: ["mcp-broker" => ControlPoint::McpBroker]
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Visibility {
    Unspecified = 0,
    None = 1,
    Claimed = 2,
    Observed = 3,
    CrossChecked = 4,
}
proto_enum_codec!(Visibility, visibility_serde, [
    Visibility::Unspecified => "VISIBILITY_UNSPECIFIED",
    Visibility::None => "VISIBILITY_NONE" | "none",
    Visibility::Claimed => "VISIBILITY_CLAIMED" | "claimed",
    Visibility::Observed => "VISIBILITY_OBSERVED" | "observed",
    Visibility::CrossChecked => "VISIBILITY_CROSS_CHECKED" | "cross_checked",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ControlStrength {
    Unspecified = 0,
    None = 1,
    Request = 2,
    ScopedBoundary = 3,
    MandatoryBoundary = 4,
}
proto_enum_codec!(ControlStrength, control_strength_serde, [
    ControlStrength::Unspecified => "CONTROL_STRENGTH_UNSPECIFIED",
    ControlStrength::None => "CONTROL_STRENGTH_NONE" | "none",
    ControlStrength::Request => "CONTROL_STRENGTH_REQUEST" | "request",
    ControlStrength::ScopedBoundary => "CONTROL_STRENGTH_SCOPED_BOUNDARY" | "scoped-boundary" | "scoped_boundary",
    ControlStrength::MandatoryBoundary => "CONTROL_STRENGTH_MANDATORY_BOUNDARY" | "mandatory-boundary" | "mandatory_boundary",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum OnFailure {
    Unspecified = 0,
    Open = 1,
    Closed = 2,
}
proto_enum_codec!(OnFailure, on_failure_serde, [
    OnFailure::Unspecified => "ON_FAILURE_UNSPECIFIED",
    OnFailure::Open => "ON_FAILURE_OPEN" | "open",
    OnFailure::Closed => "ON_FAILURE_CLOSED" | "closed",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum TamperGrade {
    Unspecified = 0,
    User = 1,
    Admin = 2,
    Platform = 3,
}
proto_enum_codec!(TamperGrade, tamper_grade_serde, [
    TamperGrade::Unspecified => "TAMPER_GRADE_UNSPECIFIED",
    TamperGrade::User => "TAMPER_GRADE_USER" | "user",
    TamperGrade::Admin => "TAMPER_GRADE_ADMIN" | "admin",
    TamperGrade::Platform => "TAMPER_GRADE_PLATFORM" | "platform",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AssuranceLevel {
    Unspecified = 0,
    Al0 = 1,
    Al1 = 2,
    Al2 = 3,
    Al3 = 4,
    Al4 = 5,
}
proto_enum_codec_from_table!(
    AssuranceLevel,
    assurance_level_serde,
    crate::common::enum_tables::ASSURANCE_LEVEL_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum InstallProfile {
    Unspecified = 0,
    User = 1,
    Protected = 2,
}
proto_enum_codec_from_table!(
    InstallProfile,
    install_profile_serde,
    crate::common::enum_tables::INSTALL_PROFILE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ApprovalGrade {
    Unspecified = 0,
    G0 = 1,
    G1 = 2,
    G2 = 3,
    G3 = 4,
}
proto_enum_codec_from_table!(
    ApprovalGrade,
    approval_grade_serde,
    crate::common::enum_tables::APPROVAL_GRADE_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum GrantScope {
    Unspecified = 0,
    Once = 1,
    Session = 2,
    OneHour = 3,
}
proto_enum_codec!(GrantScope, grant_scope_serde, [
    GrantScope::Unspecified => "GRANT_SCOPE_UNSPECIFIED",
    GrantScope::Once => "GRANT_SCOPE_ONCE" | "once",
    GrantScope::Session => "GRANT_SCOPE_SESSION" | "session",
    GrantScope::OneHour => "GRANT_SCOPE_ONE_HOUR" | "one_hour",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KillScope {
    Unspecified = 0,
    Session = 1,
    Device = 2,
    Organisation = 3,
}
proto_enum_codec!(KillScope, kill_scope_serde, [
    KillScope::Unspecified => "KILL_SCOPE_UNSPECIFIED",
    KillScope::Session => "KILL_SCOPE_SESSION" | "session",
    KillScope::Device => "KILL_SCOPE_DEVICE" | "device",
    KillScope::Organisation => "KILL_SCOPE_ORGANISATION" | "organisation",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KillAction {
    Unspecified = 0,
    Freeze = 1,
    Kill = 2,
    Release = 3,
}
proto_enum_codec!(KillAction, kill_action_serde, [
    KillAction::Unspecified => "KILL_ACTION_UNSPECIFIED",
    KillAction::Freeze => "KILL_ACTION_FREEZE" | "freeze",
    KillAction::Kill => "KILL_ACTION_KILL" | "kill",
    KillAction::Release => "KILL_ACTION_RELEASE" | "release",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingClass {
    Unspecified = 0,
    Threat = 1,
    PolicyViolation = 2,
    Overeager = 3,
    Tamper = 4,
    CoverageGap = 5,
    Other = 99,
}
proto_enum_codec_from_table!(
    FindingClass,
    finding_class_serde,
    crate::common::enum_tables::FINDING_CLASS_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingSeverity {
    Unspecified = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}
proto_enum_codec_from_table!(
    FindingSeverity,
    finding_severity_serde,
    crate::common::enum_tables::FINDING_SEVERITY_VALUES
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FindingLifecycle {
    Unspecified = 0,
    Open = 1,
    Acknowledged = 2,
    Contained = 3,
    Resolved = 4,
}
proto_enum_codec_from_table!(
    FindingLifecycle,
    finding_lifecycle_serde,
    crate::common::enum_tables::FINDING_LIFECYCLE_VALUES
);
