// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::proto_enum_codec;
use crate::proto_enum_codec_from_table;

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
    super::enum_tables::ACTION_CLASS_VALUES,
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
    super::enum_tables::CONTROL_POINT_VALUES,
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
    super::enum_tables::ASSURANCE_LEVEL_VALUES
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
    super::enum_tables::INSTALL_PROFILE_VALUES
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
    super::enum_tables::APPROVAL_GRADE_VALUES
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
pub enum ApprovalStatus {
    Unspecified = 0,
    Pending = 1,
    Approved = 2,
    Denied = 3,
    Expired = 4,
}
proto_enum_codec_from_table!(
    ApprovalStatus,
    approval_status_serde,
    super::enum_tables::APPROVAL_STATUS_VALUES
);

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
pub enum ContainmentAction {
    Unspecified = 0,
    Freeze = 1,
    Kill = 2,
}
proto_enum_codec!(ContainmentAction, containment_action_serde, [
    ContainmentAction::Unspecified => "CONTAINMENT_ACTION_UNSPECIFIED",
    ContainmentAction::Freeze => "CONTAINMENT_ACTION_FREEZE" | "freeze",
    ContainmentAction::Kill => "CONTAINMENT_ACTION_KILL" | "kill",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ContainmentOrigin {
    Unspecified = 0,
    Server = 1,
    Local = 2,
}
proto_enum_codec!(ContainmentOrigin, containment_origin_serde, [
    ContainmentOrigin::Unspecified => "CONTAINMENT_ORIGIN_UNSPECIFIED",
    ContainmentOrigin::Server => "CONTAINMENT_ORIGIN_SERVER" | "server",
    ContainmentOrigin::Local => "CONTAINMENT_ORIGIN_LOCAL" | "local",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ContainmentStatus {
    Unspecified = 0,
    Pending = 1,
    InForce = 2,
    Released = 3,
    Expired = 4,
}
proto_enum_codec!(ContainmentStatus, containment_status_serde, [
    ContainmentStatus::Unspecified => "CONTAINMENT_STATUS_UNSPECIFIED",
    ContainmentStatus::Pending => "CONTAINMENT_STATUS_PENDING" | "pending",
    ContainmentStatus::InForce => "CONTAINMENT_STATUS_IN_FORCE" | "in_force",
    ContainmentStatus::Released => "CONTAINMENT_STATUS_RELEASED" | "released",
    ContainmentStatus::Expired => "CONTAINMENT_STATUS_EXPIRED" | "expired",
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum OrgIntelSignerRole {
    Unspecified = 0,
    Deployment = 1,
    Organisation = 2,
}
proto_enum_codec!(OrgIntelSignerRole, org_intel_signer_role_serde, [
    OrgIntelSignerRole::Unspecified => "ORG_INTEL_SIGNER_ROLE_UNSPECIFIED",
    OrgIntelSignerRole::Deployment => "ORG_INTEL_SIGNER_ROLE_DEPLOYMENT" | "deployment",
    OrgIntelSignerRole::Organisation => "ORG_INTEL_SIGNER_ROLE_ORGANISATION" | "organisation",
]);
