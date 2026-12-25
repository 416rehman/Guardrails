// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use buffa::EnumValue;
use grdr_proto::common as pb;

use crate::error::CodedError;
use crate::{
    ActionClass, ApprovalGrade, AssuranceLevel, BrowserDlpClass, ControlPoint, ControlStrength,
    DeploymentKeyStatus, DeviceLifecycle, GrantScope, IdentityMode, InstallProfile,
    IntegrationCategory, IntegrationHealthState, KillAction, KillScope, MdmFormat, Mode, OnFailure,
    OrgIntelSignerRole, ProvenanceSource, RiskTier, SchemaDataClass, ServerHealth, SessionLabel,
    SpanKind, TamperGrade, Verdict, Visibility,
};

pub use super::enums_ops::*;

pub fn proto_to_mode(val: EnumValue<pb::Mode>) -> Option<Mode> {
    match val.as_known()? {
        pb::Mode::MODE_OFF => Some(Mode::Off),
        pb::Mode::MODE_WATCH => Some(Mode::Watch),
        pb::Mode::MODE_ASK => Some(Mode::Ask),
        pb::Mode::MODE_BLOCK => Some(Mode::Block),
        pb::Mode::MODE_UNSPECIFIED => None,
    }
}

pub fn mode_to_proto(val: Mode) -> EnumValue<pb::Mode> {
    EnumValue::Known(match val {
        Mode::Off => pb::Mode::MODE_OFF,
        Mode::Watch => pb::Mode::MODE_WATCH,
        Mode::Ask => pb::Mode::MODE_ASK,
        Mode::Block => pb::Mode::MODE_BLOCK,
    })
}

pub fn verdict_to_proto(val: Verdict) -> EnumValue<pb::Verdict> {
    EnumValue::Known(match val {
        Verdict::Allow => pb::Verdict::VERDICT_ALLOW,
        Verdict::Modify => pb::Verdict::VERDICT_MODIFY,
        Verdict::StepUp => pb::Verdict::VERDICT_STEP_UP,
        Verdict::Defer => pb::Verdict::VERDICT_DEFER,
        Verdict::Deny => pb::Verdict::VERDICT_DENY,
    })
}

pub fn proto_to_verdict(val: EnumValue<pb::Verdict>) -> Option<Verdict> {
    match val.as_known()? {
        pb::Verdict::VERDICT_ALLOW => Some(Verdict::Allow),
        pb::Verdict::VERDICT_MODIFY => Some(Verdict::Modify),
        pb::Verdict::VERDICT_STEP_UP => Some(Verdict::StepUp),
        pb::Verdict::VERDICT_DEFER => Some(Verdict::Defer),
        pb::Verdict::VERDICT_DENY => Some(Verdict::Deny),
        pb::Verdict::VERDICT_UNSPECIFIED => None,
    }
}

pub fn action_class_to_proto(val: ActionClass) -> EnumValue<pb::ActionClass> {
    EnumValue::Known(match val {
        ActionClass::Exec => pb::ActionClass::ACTION_CLASS_EXEC,
        ActionClass::FileRead => pb::ActionClass::ACTION_CLASS_FILE_READ,
        ActionClass::FileWrite => pb::ActionClass::ACTION_CLASS_FILE_WRITE,
        ActionClass::FileDelete => pb::ActionClass::ACTION_CLASS_FILE_DELETE,
        ActionClass::NetConnect => pb::ActionClass::ACTION_CLASS_NET_CONNECT,
        ActionClass::NetRequest => pb::ActionClass::ACTION_CLASS_NET_REQUEST,
        ActionClass::LlmRequest => pb::ActionClass::ACTION_CLASS_LLM_REQUEST,
        ActionClass::McpConnect => pb::ActionClass::ACTION_CLASS_MCP_CONNECT,
        ActionClass::McpCall => pb::ActionClass::ACTION_CLASS_MCP_CALL,
        ActionClass::CredUse => pb::ActionClass::ACTION_CLASS_CRED_USE,
        ActionClass::AgentSpawn => pb::ActionClass::ACTION_CLASS_AGENT_SPAWN,
        ActionClass::ConfigChange => pb::ActionClass::ACTION_CLASS_CONFIG_CHANGE,
        ActionClass::Elevate => pb::ActionClass::ACTION_CLASS_ELEVATE,
        ActionClass::UiAct => pb::ActionClass::ACTION_CLASS_UI_ACT,
        ActionClass::DataFlow => pb::ActionClass::ACTION_CLASS_DATA_FLOW,
    })
}

pub fn proto_to_action_class(val: EnumValue<pb::ActionClass>) -> Option<ActionClass> {
    match val.as_known()? {
        pb::ActionClass::ACTION_CLASS_EXEC => Some(ActionClass::Exec),
        pb::ActionClass::ACTION_CLASS_FILE_READ => Some(ActionClass::FileRead),
        pb::ActionClass::ACTION_CLASS_FILE_WRITE => Some(ActionClass::FileWrite),
        pb::ActionClass::ACTION_CLASS_FILE_DELETE => Some(ActionClass::FileDelete),
        pb::ActionClass::ACTION_CLASS_NET_CONNECT => Some(ActionClass::NetConnect),
        pb::ActionClass::ACTION_CLASS_NET_REQUEST => Some(ActionClass::NetRequest),
        pb::ActionClass::ACTION_CLASS_LLM_REQUEST => Some(ActionClass::LlmRequest),
        pb::ActionClass::ACTION_CLASS_MCP_CONNECT => Some(ActionClass::McpConnect),
        pb::ActionClass::ACTION_CLASS_MCP_CALL => Some(ActionClass::McpCall),
        pb::ActionClass::ACTION_CLASS_CRED_USE => Some(ActionClass::CredUse),
        pb::ActionClass::ACTION_CLASS_AGENT_SPAWN => Some(ActionClass::AgentSpawn),
        pb::ActionClass::ACTION_CLASS_CONFIG_CHANGE => Some(ActionClass::ConfigChange),
        pb::ActionClass::ACTION_CLASS_ELEVATE => Some(ActionClass::Elevate),
        pb::ActionClass::ACTION_CLASS_UI_ACT => Some(ActionClass::UiAct),
        pb::ActionClass::ACTION_CLASS_DATA_FLOW => Some(ActionClass::DataFlow),
        pb::ActionClass::ACTION_CLASS_UNSPECIFIED => None,
    }
}

pub fn control_point_to_proto(val: ControlPoint) -> EnumValue<pb::ControlPoint> {
    EnumValue::Known(match val {
        ControlPoint::Hook => pb::ControlPoint::CONTROL_POINT_HOOK,
        ControlPoint::McpBroker => pb::ControlPoint::CONTROL_POINT_MCP_BROKER,
        ControlPoint::Proxy => pb::ControlPoint::CONTROL_POINT_PROXY,
        ControlPoint::Sandbox => pb::ControlPoint::CONTROL_POINT_SANDBOX,
        ControlPoint::Sensor => pb::ControlPoint::CONTROL_POINT_SENSOR,
        ControlPoint::Browser => pb::ControlPoint::CONTROL_POINT_BROWSER,
        ControlPoint::Gateway => pb::ControlPoint::CONTROL_POINT_GATEWAY,
        ControlPoint::Connector => pb::ControlPoint::CONTROL_POINT_CONNECTOR,
    })
}

pub fn proto_to_control_point(val: EnumValue<pb::ControlPoint>) -> Option<ControlPoint> {
    match val.as_known()? {
        pb::ControlPoint::CONTROL_POINT_HOOK => Some(ControlPoint::Hook),
        pb::ControlPoint::CONTROL_POINT_MCP_BROKER => Some(ControlPoint::McpBroker),
        pb::ControlPoint::CONTROL_POINT_PROXY => Some(ControlPoint::Proxy),
        pb::ControlPoint::CONTROL_POINT_SANDBOX => Some(ControlPoint::Sandbox),
        pb::ControlPoint::CONTROL_POINT_SENSOR => Some(ControlPoint::Sensor),
        pb::ControlPoint::CONTROL_POINT_BROWSER => Some(ControlPoint::Browser),
        pb::ControlPoint::CONTROL_POINT_GATEWAY => Some(ControlPoint::Gateway),
        pb::ControlPoint::CONTROL_POINT_CONNECTOR => Some(ControlPoint::Connector),
        pb::ControlPoint::CONTROL_POINT_UNSPECIFIED => None,
    }
}

pub fn visibility_to_proto(val: Visibility) -> EnumValue<pb::Visibility> {
    EnumValue::Known(match val {
        Visibility::None => pb::Visibility::VISIBILITY_NONE,
        Visibility::Claimed => pb::Visibility::VISIBILITY_CLAIMED,
        Visibility::Observed => pb::Visibility::VISIBILITY_OBSERVED,
        Visibility::CrossChecked => pb::Visibility::VISIBILITY_CROSS_CHECKED,
    })
}

pub fn proto_to_visibility(val: EnumValue<pb::Visibility>) -> Visibility {
    match val.as_known() {
        Some(pb::Visibility::VISIBILITY_CLAIMED) => Visibility::Claimed,
        Some(pb::Visibility::VISIBILITY_OBSERVED) => Visibility::Observed,
        Some(pb::Visibility::VISIBILITY_CROSS_CHECKED) => Visibility::CrossChecked,
        _ => Visibility::None,
    }
}

pub fn control_strength_to_proto(val: ControlStrength) -> EnumValue<pb::ControlStrength> {
    EnumValue::Known(match val {
        ControlStrength::None => pb::ControlStrength::CONTROL_STRENGTH_NONE,
        ControlStrength::Request => pb::ControlStrength::CONTROL_STRENGTH_REQUEST,
        ControlStrength::ScopedBoundary => pb::ControlStrength::CONTROL_STRENGTH_SCOPED_BOUNDARY,
        ControlStrength::MandatoryBoundary => {
            pb::ControlStrength::CONTROL_STRENGTH_MANDATORY_BOUNDARY
        }
    })
}

pub fn proto_to_control_strength(val: EnumValue<pb::ControlStrength>) -> ControlStrength {
    match val.as_known() {
        Some(pb::ControlStrength::CONTROL_STRENGTH_REQUEST) => ControlStrength::Request,
        Some(pb::ControlStrength::CONTROL_STRENGTH_SCOPED_BOUNDARY) => {
            ControlStrength::ScopedBoundary
        }
        Some(pb::ControlStrength::CONTROL_STRENGTH_MANDATORY_BOUNDARY) => {
            ControlStrength::MandatoryBoundary
        }
        _ => ControlStrength::None,
    }
}

pub fn on_failure_to_proto(val: OnFailure) -> EnumValue<pb::OnFailure> {
    EnumValue::Known(match val {
        OnFailure::Open => pb::OnFailure::ON_FAILURE_OPEN,
        OnFailure::Closed => pb::OnFailure::ON_FAILURE_CLOSED,
    })
}

pub fn proto_to_on_failure(val: EnumValue<pb::OnFailure>) -> OnFailure {
    match val.as_known() {
        Some(pb::OnFailure::ON_FAILURE_CLOSED) => OnFailure::Closed,
        _ => OnFailure::Open,
    }
}

pub fn tamper_grade_to_proto(val: TamperGrade) -> EnumValue<pb::TamperGrade> {
    EnumValue::Known(match val {
        TamperGrade::User => pb::TamperGrade::TAMPER_GRADE_USER,
        TamperGrade::Admin => pb::TamperGrade::TAMPER_GRADE_ADMIN,
        TamperGrade::Platform => pb::TamperGrade::TAMPER_GRADE_PLATFORM,
    })
}

pub fn proto_to_tamper_grade(val: EnumValue<pb::TamperGrade>) -> TamperGrade {
    match val.as_known() {
        Some(pb::TamperGrade::TAMPER_GRADE_ADMIN) => TamperGrade::Admin,
        Some(pb::TamperGrade::TAMPER_GRADE_PLATFORM) => TamperGrade::Platform,
        _ => TamperGrade::User,
    }
}

pub fn assurance_to_proto(val: AssuranceLevel) -> EnumValue<pb::AssuranceLevel> {
    EnumValue::Known(match val {
        AssuranceLevel::Al0Inventoried => pb::AssuranceLevel::ASSURANCE_LEVEL_AL0,
        AssuranceLevel::Al1Observed => pb::AssuranceLevel::ASSURANCE_LEVEL_AL1,
        AssuranceLevel::Al2Guided => pb::AssuranceLevel::ASSURANCE_LEVEL_AL2,
        AssuranceLevel::Al3Contained => pb::AssuranceLevel::ASSURANCE_LEVEL_AL3,
        AssuranceLevel::Al4Enforced => pb::AssuranceLevel::ASSURANCE_LEVEL_AL4,
    })
}

pub fn proto_to_assurance(val: EnumValue<pb::AssuranceLevel>) -> AssuranceLevel {
    match val.as_known() {
        Some(pb::AssuranceLevel::ASSURANCE_LEVEL_AL1) => AssuranceLevel::Al1Observed,
        Some(pb::AssuranceLevel::ASSURANCE_LEVEL_AL2) => AssuranceLevel::Al2Guided,
        Some(pb::AssuranceLevel::ASSURANCE_LEVEL_AL3) => AssuranceLevel::Al3Contained,
        Some(pb::AssuranceLevel::ASSURANCE_LEVEL_AL4) => AssuranceLevel::Al4Enforced,
        _ => AssuranceLevel::Al0Inventoried,
    }
}

pub fn install_profile_to_proto(val: InstallProfile) -> EnumValue<pb::InstallProfile> {
    EnumValue::Known(match val {
        InstallProfile::User => pb::InstallProfile::INSTALL_PROFILE_USER,
        InstallProfile::Protected => pb::InstallProfile::INSTALL_PROFILE_PROTECTED,
    })
}

pub fn proto_to_install_profile(val: EnumValue<pb::InstallProfile>) -> InstallProfile {
    match val.as_known() {
        Some(pb::InstallProfile::INSTALL_PROFILE_PROTECTED) => InstallProfile::Protected,
        _ => InstallProfile::User,
    }
}

pub fn device_lifecycle_to_proto(val: DeviceLifecycle) -> EnumValue<pb::DeviceLifecycle> {
    EnumValue::Known(match val {
        DeviceLifecycle::Pending => pb::DeviceLifecycle::DEVICE_LIFECYCLE_PENDING,
        DeviceLifecycle::Active => pb::DeviceLifecycle::DEVICE_LIFECYCLE_ACTIVE,
        DeviceLifecycle::Stale => pb::DeviceLifecycle::DEVICE_LIFECYCLE_STALE,
        DeviceLifecycle::Retired => pb::DeviceLifecycle::DEVICE_LIFECYCLE_RETIRED,
    })
}

/// The profile a request names; `None` when it names none, so the server default applies.
pub fn proto_to_requested_install_profile(
    val: EnumValue<pb::InstallProfile>,
) -> Result<Option<InstallProfile>, CodedError> {
    match val {
        EnumValue::Known(pb::InstallProfile::INSTALL_PROFILE_UNSPECIFIED) => Ok(None),
        EnumValue::Known(pb::InstallProfile::INSTALL_PROFILE_USER) => {
            Ok(Some(InstallProfile::User))
        }
        EnumValue::Known(pb::InstallProfile::INSTALL_PROFILE_PROTECTED) => {
            Ok(Some(InstallProfile::Protected))
        }
        EnumValue::Unknown(raw) => Err(CodedError::new(
            crate::error::CODE_INVALID_INPUT,
            format!("Unknown install profile value {raw}."),
            "Use user or protected.",
        )),
    }
}

pub fn approval_grade_to_proto(val: ApprovalGrade) -> EnumValue<pb::ApprovalGrade> {
    EnumValue::Known(match val {
        ApprovalGrade::G0 => pb::ApprovalGrade::APPROVAL_GRADE_G0,
        ApprovalGrade::G1 => pb::ApprovalGrade::APPROVAL_GRADE_G1,
        ApprovalGrade::G2 => pb::ApprovalGrade::APPROVAL_GRADE_G2,
        ApprovalGrade::G3 => pb::ApprovalGrade::APPROVAL_GRADE_G3,
    })
}

pub fn proto_to_approval_grade(val: EnumValue<pb::ApprovalGrade>) -> Option<ApprovalGrade> {
    match val.as_known()? {
        pb::ApprovalGrade::APPROVAL_GRADE_G0 => Some(ApprovalGrade::G0),
        pb::ApprovalGrade::APPROVAL_GRADE_G1 => Some(ApprovalGrade::G1),
        pb::ApprovalGrade::APPROVAL_GRADE_G2 => Some(ApprovalGrade::G2),
        pb::ApprovalGrade::APPROVAL_GRADE_G3 => Some(ApprovalGrade::G3),
        pb::ApprovalGrade::APPROVAL_GRADE_UNSPECIFIED => None,
    }
}

pub fn grant_scope_to_proto(val: GrantScope) -> EnumValue<pb::GrantScope> {
    EnumValue::Known(match val {
        GrantScope::Once => pb::GrantScope::GRANT_SCOPE_ONCE,
        GrantScope::Session => pb::GrantScope::GRANT_SCOPE_SESSION,
        GrantScope::OneHour => pb::GrantScope::GRANT_SCOPE_ONE_HOUR,
    })
}

pub fn proto_to_grant_scope(val: EnumValue<pb::GrantScope>) -> Option<GrantScope> {
    match val.as_known()? {
        pb::GrantScope::GRANT_SCOPE_ONCE => Some(GrantScope::Once),
        pb::GrantScope::GRANT_SCOPE_SESSION => Some(GrantScope::Session),
        pb::GrantScope::GRANT_SCOPE_ONE_HOUR => Some(GrantScope::OneHour),
        pb::GrantScope::GRANT_SCOPE_UNSPECIFIED => None,
    }
}

pub fn kill_scope_to_proto(val: KillScope) -> EnumValue<pb::KillScope> {
    EnumValue::Known(match val {
        KillScope::Session => pb::KillScope::KILL_SCOPE_SESSION,
        KillScope::Device => pb::KillScope::KILL_SCOPE_DEVICE,
        KillScope::Organisation => pb::KillScope::KILL_SCOPE_ORGANISATION,
    })
}

pub fn proto_to_kill_scope(val: EnumValue<pb::KillScope>) -> Option<KillScope> {
    match val.as_known()? {
        pb::KillScope::KILL_SCOPE_SESSION => Some(KillScope::Session),
        pb::KillScope::KILL_SCOPE_DEVICE => Some(KillScope::Device),
        pb::KillScope::KILL_SCOPE_ORGANISATION => Some(KillScope::Organisation),
        pb::KillScope::KILL_SCOPE_UNSPECIFIED => None,
    }
}

pub fn proto_to_kill_action(val: EnumValue<pb::KillAction>) -> Option<KillAction> {
    match val.as_known()? {
        pb::KillAction::KILL_ACTION_FREEZE => Some(KillAction::Freeze),
        pb::KillAction::KILL_ACTION_KILL => Some(KillAction::Kill),
        pb::KillAction::KILL_ACTION_RELEASE => Some(KillAction::Release),
        pb::KillAction::KILL_ACTION_UNSPECIFIED => None,
    }
}

pub fn span_kind_to_proto(val: SpanKind) -> EnumValue<pb::SpanKind> {
    EnumValue::Known(match val {
        SpanKind::InvokeAgent => pb::SpanKind::SPAN_KIND_INVOKE_AGENT,
        SpanKind::Chat => pb::SpanKind::SPAN_KIND_CHAT,
        SpanKind::ExecuteTool => pb::SpanKind::SPAN_KIND_EXECUTE_TOOL,
        SpanKind::McpCall => pb::SpanKind::SPAN_KIND_MCP_CALL,
        SpanKind::OsEffect => pb::SpanKind::SPAN_KIND_OS_EFFECT,
        SpanKind::SubagentSpawn => pb::SpanKind::SPAN_KIND_SUBAGENT_SPAWN,
        SpanKind::Compaction => pb::SpanKind::SPAN_KIND_COMPACTION,
    })
}

pub fn proto_to_span_kind(val: EnumValue<pb::SpanKind>) -> SpanKind {
    match val.as_known() {
        Some(pb::SpanKind::SPAN_KIND_INVOKE_AGENT) => SpanKind::InvokeAgent,
        Some(pb::SpanKind::SPAN_KIND_CHAT) => SpanKind::Chat,
        Some(pb::SpanKind::SPAN_KIND_MCP_CALL) => SpanKind::McpCall,
        Some(pb::SpanKind::SPAN_KIND_OS_EFFECT) => SpanKind::OsEffect,
        Some(pb::SpanKind::SPAN_KIND_SUBAGENT_SPAWN) => SpanKind::SubagentSpawn,
        Some(pb::SpanKind::SPAN_KIND_COMPACTION) => SpanKind::Compaction,
        _ => SpanKind::ExecuteTool,
    }
}

pub fn provenance_to_proto(val: ProvenanceSource) -> EnumValue<pb::ProvenanceSource> {
    EnumValue::Known(match val {
        ProvenanceSource::Unverified => pb::ProvenanceSource::PROVENANCE_SOURCE_UNSPECIFIED,
        ProvenanceSource::Claimed => pb::ProvenanceSource::PROVENANCE_SOURCE_CLAIMED,
        ProvenanceSource::Observed => pb::ProvenanceSource::PROVENANCE_SOURCE_OBSERVED,
        ProvenanceSource::Mediated => pb::ProvenanceSource::PROVENANCE_SOURCE_MEDIATED,
        ProvenanceSource::Reconciled => pb::ProvenanceSource::PROVENANCE_SOURCE_RECONCILED,
    })
}

pub fn proto_to_provenance(val: EnumValue<pb::ProvenanceSource>) -> ProvenanceSource {
    match val.as_known() {
        Some(pb::ProvenanceSource::PROVENANCE_SOURCE_CLAIMED) => ProvenanceSource::Claimed,
        Some(pb::ProvenanceSource::PROVENANCE_SOURCE_OBSERVED) => ProvenanceSource::Observed,
        Some(pb::ProvenanceSource::PROVENANCE_SOURCE_MEDIATED) => ProvenanceSource::Mediated,
        Some(pb::ProvenanceSource::PROVENANCE_SOURCE_RECONCILED) => ProvenanceSource::Reconciled,
        Some(pb::ProvenanceSource::PROVENANCE_SOURCE_UNSPECIFIED) | None => {
            ProvenanceSource::Unverified
        }
    }
}

pub fn session_label_to_proto(val: SessionLabel) -> EnumValue<pb::SessionLabel> {
    EnumValue::Known(match val {
        SessionLabel::CredentialAccessed => pb::SessionLabel::SESSION_LABEL_CREDENTIAL_ACCESSED,
        SessionLabel::UntrustedWebFetched => pb::SessionLabel::SESSION_LABEL_UNTRUSTED_WEB_FETCHED,
        SessionLabel::RepeatedDenials => pb::SessionLabel::SESSION_LABEL_REPEATED_DENIALS,
        SessionLabel::TaintedExfilRisk => pb::SessionLabel::SESSION_LABEL_TAINTED_EXFIL_RISK,
    })
}

pub fn identity_mode_to_proto(val: IdentityMode) -> EnumValue<pb::IdentityMode> {
    EnumValue::Known(match val {
        IdentityMode::Named => pb::IdentityMode::IDENTITY_MODE_NAMED,
        IdentityMode::Pseudonymous => pb::IdentityMode::IDENTITY_MODE_PSEUDONYMOUS,
    })
}

pub fn proto_to_identity_mode(val: EnumValue<pb::IdentityMode>) -> Option<IdentityMode> {
    match val.as_known()? {
        pb::IdentityMode::IDENTITY_MODE_NAMED => Some(IdentityMode::Named),
        pb::IdentityMode::IDENTITY_MODE_PSEUDONYMOUS => Some(IdentityMode::Pseudonymous),
        pb::IdentityMode::IDENTITY_MODE_UNSPECIFIED => None,
    }
}

pub fn risk_tier_to_proto(val: RiskTier) -> EnumValue<pb::RiskTier> {
    EnumValue::Known(match val {
        RiskTier::Low => pb::RiskTier::RISK_TIER_LOW,
        RiskTier::Elevated => pb::RiskTier::RISK_TIER_ELEVATED,
        RiskTier::High => pb::RiskTier::RISK_TIER_HIGH,
        RiskTier::Critical => pb::RiskTier::RISK_TIER_CRITICAL,
    })
}

pub fn deployment_key_status_to_proto(
    val: DeploymentKeyStatus,
) -> EnumValue<pb::DeploymentKeyStatus> {
    EnumValue::Known(match val {
        DeploymentKeyStatus::Active => pb::DeploymentKeyStatus::DEPLOYMENT_KEY_STATUS_ACTIVE,
        DeploymentKeyStatus::Exhausted => pb::DeploymentKeyStatus::DEPLOYMENT_KEY_STATUS_EXHAUSTED,
        DeploymentKeyStatus::Expired => pb::DeploymentKeyStatus::DEPLOYMENT_KEY_STATUS_EXPIRED,
        DeploymentKeyStatus::Revoked => pb::DeploymentKeyStatus::DEPLOYMENT_KEY_STATUS_REVOKED,
    })
}

pub fn mdm_format_to_proto(val: MdmFormat) -> EnumValue<pb::MdmFormat> {
    EnumValue::Known(match val {
        MdmFormat::IntuneWin32 => pb::MdmFormat::MDM_FORMAT_INTUNE_WIN32,
        MdmFormat::JamfMobileconfig => pb::MdmFormat::MDM_FORMAT_JAMF_MOBILECONFIG,
        MdmFormat::Hexnode => pb::MdmFormat::MDM_FORMAT_HEXNODE,
        MdmFormat::Tanium => pb::MdmFormat::MDM_FORMAT_TANIUM,
        MdmFormat::ChromeEnterprise => pb::MdmFormat::MDM_FORMAT_CHROME_ENTERPRISE,
        MdmFormat::FirefoxGpo => pb::MdmFormat::MDM_FORMAT_FIREFOX_GPO,
        MdmFormat::LinuxRepo => pb::MdmFormat::MDM_FORMAT_LINUX_REPO,
    })
}

pub fn proto_to_mdm_format(val: EnumValue<pb::MdmFormat>) -> Option<MdmFormat> {
    match val.as_known()? {
        pb::MdmFormat::MDM_FORMAT_INTUNE_WIN32 => Some(MdmFormat::IntuneWin32),
        pb::MdmFormat::MDM_FORMAT_JAMF_MOBILECONFIG => Some(MdmFormat::JamfMobileconfig),
        pb::MdmFormat::MDM_FORMAT_HEXNODE => Some(MdmFormat::Hexnode),
        pb::MdmFormat::MDM_FORMAT_TANIUM => Some(MdmFormat::Tanium),
        pb::MdmFormat::MDM_FORMAT_CHROME_ENTERPRISE => Some(MdmFormat::ChromeEnterprise),
        pb::MdmFormat::MDM_FORMAT_FIREFOX_GPO => Some(MdmFormat::FirefoxGpo),
        pb::MdmFormat::MDM_FORMAT_LINUX_REPO => Some(MdmFormat::LinuxRepo),
        pb::MdmFormat::MDM_FORMAT_UNSPECIFIED => None,
    }
}

pub fn integration_category_to_proto(
    val: IntegrationCategory,
) -> EnumValue<pb::IntegrationCategory> {
    EnumValue::Known(match val {
        IntegrationCategory::DirectorySync => {
            pb::IntegrationCategory::INTEGRATION_CATEGORY_DIRECTORY_SYNC
        }
        IntegrationCategory::SaasConnector => {
            pb::IntegrationCategory::INTEGRATION_CATEGORY_SAAS_CONNECTOR
        }
        IntegrationCategory::ExportSink => {
            pb::IntegrationCategory::INTEGRATION_CATEGORY_EXPORT_SINK
        }
    })
}

pub fn integration_health_to_proto(
    val: IntegrationHealthState,
) -> EnumValue<pb::IntegrationHealthState> {
    EnumValue::Known(match val {
        IntegrationHealthState::Connected => {
            pb::IntegrationHealthState::INTEGRATION_HEALTH_STATE_CONNECTED
        }
        IntegrationHealthState::AtRisk => {
            pb::IntegrationHealthState::INTEGRATION_HEALTH_STATE_AT_RISK
        }
        IntegrationHealthState::Degraded => {
            pb::IntegrationHealthState::INTEGRATION_HEALTH_STATE_DEGRADED
        }
        IntegrationHealthState::NotConfigured => {
            pb::IntegrationHealthState::INTEGRATION_HEALTH_STATE_NOT_CONFIGURED
        }
    })
}

pub fn browser_dlp_to_proto(val: BrowserDlpClass) -> EnumValue<pb::BrowserDlpClass> {
    EnumValue::Known(match val {
        BrowserDlpClass::FileUpload => pb::BrowserDlpClass::BROWSER_DLP_CLASS_FILE_UPLOAD,
        BrowserDlpClass::PasteSecret => pb::BrowserDlpClass::BROWSER_DLP_CLASS_PASTE_SECRET,
        BrowserDlpClass::SourceCode => pb::BrowserDlpClass::BROWSER_DLP_CLASS_SOURCE_CODE,
        BrowserDlpClass::CustomerPii => pb::BrowserDlpClass::BROWSER_DLP_CLASS_CUSTOMER_PII,
    })
}

pub fn proto_to_browser_dlp(val: EnumValue<pb::BrowserDlpClass>) -> Option<BrowserDlpClass> {
    match val.as_known()? {
        pb::BrowserDlpClass::BROWSER_DLP_CLASS_FILE_UPLOAD => Some(BrowserDlpClass::FileUpload),
        pb::BrowserDlpClass::BROWSER_DLP_CLASS_PASTE_SECRET => Some(BrowserDlpClass::PasteSecret),
        pb::BrowserDlpClass::BROWSER_DLP_CLASS_SOURCE_CODE => Some(BrowserDlpClass::SourceCode),
        pb::BrowserDlpClass::BROWSER_DLP_CLASS_CUSTOMER_PII => Some(BrowserDlpClass::CustomerPii),
        pb::BrowserDlpClass::BROWSER_DLP_CLASS_UNSPECIFIED => None,
    }
}

pub fn schema_data_class_to_proto(val: SchemaDataClass) -> EnumValue<pb::SchemaDataClass> {
    EnumValue::Known(match val {
        SchemaDataClass::Metadata => pb::SchemaDataClass::SCHEMA_DATA_CLASS_METADATA,
        SchemaDataClass::NamedIdentity => pb::SchemaDataClass::SCHEMA_DATA_CLASS_NAMED_IDENTITY,
        SchemaDataClass::Content => pb::SchemaDataClass::SCHEMA_DATA_CLASS_CONTENT,
        SchemaDataClass::Secret => pb::SchemaDataClass::SCHEMA_DATA_CLASS_SECRET,
    })
}

pub fn server_health_to_proto(val: ServerHealth) -> EnumValue<pb::ServerHealth> {
    EnumValue::Known(match val {
        ServerHealth::Ok => pb::ServerHealth::SERVER_HEALTH_OK,
        ServerHealth::Healthy => pb::ServerHealth::SERVER_HEALTH_HEALTHY,
        ServerHealth::Degraded => pb::ServerHealth::SERVER_HEALTH_DEGRADED,
        ServerHealth::Unavailable => pb::ServerHealth::SERVER_HEALTH_UNAVAILABLE,
    })
}

pub fn org_intel_signer_role_to_proto(
    val: OrgIntelSignerRole,
) -> EnumValue<pb::OrgIntelSignerRole> {
    EnumValue::Known(match val {
        OrgIntelSignerRole::Deployment => pb::OrgIntelSignerRole::ORG_INTEL_SIGNER_ROLE_DEPLOYMENT,
        OrgIntelSignerRole::Organisation => {
            pb::OrgIntelSignerRole::ORG_INTEL_SIGNER_ROLE_ORGANISATION
        }
    })
}

pub fn proto_to_org_intel_signer_role(
    val: EnumValue<pb::OrgIntelSignerRole>,
) -> Option<OrgIntelSignerRole> {
    match val.as_known()? {
        pb::OrgIntelSignerRole::ORG_INTEL_SIGNER_ROLE_DEPLOYMENT => {
            Some(OrgIntelSignerRole::Deployment)
        }
        pb::OrgIntelSignerRole::ORG_INTEL_SIGNER_ROLE_ORGANISATION => {
            Some(OrgIntelSignerRole::Organisation)
        }
        pb::OrgIntelSignerRole::ORG_INTEL_SIGNER_ROLE_UNSPECIFIED => None,
    }
}
