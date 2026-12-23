// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

pub mod adapter;
mod adapter_wasm;
pub mod compile_targets;
pub mod enrichment;
#[cfg(test)]
pub mod extender_sdk;
pub mod grc;
pub mod importers;
pub mod judge;
pub mod mailer;
pub(crate) mod mailer_wire;
pub mod manifest;
pub mod notifications;
pub(crate) mod notifications_ops;
pub mod outbox;
pub mod plugin_binary;
pub mod plugin_creds;
pub mod plugin_grpc;
mod plugin_grpc_codec;
mod plugin_grpc_server;
pub mod plugin_host;
mod plugin_host_adapter;
mod plugin_host_launch;
mod plugin_host_state;
mod plugin_host_supervise;
mod plugin_oauth;
mod plugin_sts;
pub mod pollers;
pub mod portability;
pub mod saas;
pub mod suppression;
pub mod vpa;
pub(crate) mod vpa_auth;
pub mod vpa_callout;
pub mod vpa_jwks;
mod wasm_host;
pub mod wasm_runtime;
mod wasm_verify;
pub mod yaml_manifest;

#[cfg(test)]
mod adversarial_tests;
#[cfg(test)]
mod outbox_probe_tests;
#[cfg(test)]
mod plugin_host_tests;
#[cfg(test)]
mod sdk_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wasm_tests;

pub use adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    AdapterPolledEvent, IntegrationAdapter, ManifestSinkAdapter, WasmComponentAdapter,
};
pub use compile_targets::{CompileTargetKind, CompileTargetOutput, compile_down_to_target};
pub use enrichment::{AssetThreatContext, EnrichedFinding, enrich_finding_context};
#[cfg(test)]
pub use extender_sdk::{
    CassetteInteraction, FaultInjectionKind, FaultVariantReport, HttpCassette,
    ScaffoldedIntegration, SunsetWorkItemAlert, check_cassette_freshness,
    check_vendor_sunset_alerts, record_and_scrub_cassette, run_fault_injection_suite,
    scaffold_integration_template,
};
pub use grc::{
    CisoAssistantEvidencePayload, GrcControlStatus, GrcEvidenceInput, GrcLimits, GrcPushEnvelope,
    GrcPushPayload, GrcTarget, ProboEvidencePayload, build_grc_evidence_push,
    build_grc_evidence_push_with_limits,
};
pub use importers::{
    DeclaredSourceEntity, ForeignHookEntry, ImportExactness, ImportOutcome, ImportedItemReport,
    MAX_IMPORT_BYTES, import_claude_code_settings, import_codex_requirements,
    import_copilot_settings, parse_numbat_ndjson, parse_openshell_yaml,
};
pub use mailer::{
    AddressSuppressionLedger, EmailDeliveryStatus, EmailTemplateArg, EmailTemplateRequest,
    MailDeliveryReceipt, MailMessage, MailerPort, RenderedEmail, SmtpAuthMode, SmtpSmartHostConfig,
    SmtpSmartHostMailer, SmtpTlsMode, TextDirection, compile_email_template,
};
pub use manifest::{
    AuthScheme, CaptureCeiling, CodecKind, ConfigFieldSpec, ConfigFieldType, ConnectorDirection,
    ConnectorHealth, ConnectorKind, ConnectorManifest, IntegrationHost, IntegrationInstance,
    SecretRef, StabilityClass, SupportTier, VendorApiCompat, validate_manifest,
};
pub use notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, NotificationRoute,
    PagingDecision, QuietHoursPolicy, SoarGeneratedArtifacts, SyncOrigin, TicketLinkRecord,
    TicketVendor, apply_ticket_sync, build_alertmanager_payload, build_pagerduty_event_payload,
    build_slack_or_mattermost_payload, build_teams_card_payload, chat_callback_json,
    dispatch_notification, escape_inert_slack_text, escape_inert_teams_text, evaluate_paging_route,
    generate_soar_artifacts, verify_chat_callback_action, verify_chat_callback_signature,
};
pub use outbox::{
    CircuitBreakerConfig, CircuitState, ExportCursor, ExportEnvelope, ExportStream, OutboxItem,
    OutboxItemState, OutboxLimits, OutboxQueue,
};
pub use plugin_creds::{
    HighWaterCursor, MintedShortLivedCredential, PluginCredentialKind, PluginRegistration,
    PluginRootCredential, PortableIntegrationMember, ReconcilePlan, ReconcilerObject,
    TenantIntegrationBundle, exchange_short_lived_plugin_credential, filter_post_import_replay,
    plan_siem_reconcile, verify_bundle_secret_free,
};
pub use plugin_grpc::{GrpcPluginClient, GrpcPluginHandler, serve_plugin_connection};
pub use plugin_host::{
    AsyncReadWrite, GrpcPluginConfig, GrpcPluginHost, PinnedPluginBinary, PlatformAttestationPin,
    PluginBinaryPolicy, PluginLifecycleState, PluginPlatform, PluginProcessHandle,
    SpawnedPluginProcess, verify_plugin_binary_file,
};
pub use plugin_oauth::is_valid_entra_tenant_id;
pub use pollers::{
    CompliancePage, CompliancePollRequest, McpRegistryEntry, McpRegistryPage, TimeWindowSlice,
    parse_defender_agents_info, parse_falcon_guardian_entities, parse_mcp_registry_page,
    plan_falcon_time_windows, poll_anthropic_compliance_live, poll_mcp_registry_all,
    poll_openai_compliance_live,
};
pub use saas::{
    AnthropicActivityEvent, AnthropicActivityPage, AnthropicActor, OpenAiComplianceEvent,
    OpenAiCompliancePage, RateBudgetTracker, SaasParseLimits, connector_assurance,
    parse_anthropic_compliance_page, parse_anthropic_compliance_page_with_limits,
    parse_openai_compliance_page, parse_openai_compliance_page_with_limits, sanitize_inert_text,
};
pub use vpa::{
    AnthropicHookRequest, CalloutDecision, CopilotEnvPolicy, CopilotStudioRequest,
    VerdictProviderAdapter, VpaEvalResult, VpaReplayAndEnvTracker, apply_restrict_only_callout,
    evaluate_stateless_only, handle_anthropic_inference_hook, handle_copilot_studio_webhook,
    verify_anthropic_hook_signature, verify_copilot_bearer,
};
pub use vpa_callout::{
    CalloutBounds, CalloutOutcome, CalloutProvider, call_restrict_only_provider,
};
pub use vpa_jwks::{JwksCache, jwt_key_id};
pub use wasm_runtime::{
    CONNECTOR_WORLD, ComponentLifecycle, EmittedConnectorRecord, WasmComponentArtifact,
    WasmComponentLimits, WasmComponentManifest, WasmComponentRuntime, WasmComponentSignature,
    WasmExportKind, WasmGrant, WasmHostContext, WasmInvocationFailure, WasmInvocationReport,
    detect_manifest_widening,
};
pub use yaml_manifest::parse_integration_yaml_manifest;

pub const CODE_WEBHOOK_SIGNING: &str = "GRDR-INTEG-0001";
pub const CODE_PLUGIN_BINARY_UNTRUSTED: &str = "GRDR-INTEG-0002";
pub const CODE_PLUGIN_TRANSPORT: &str = "GRDR-INTEG-0003";
pub const CODE_PLUGIN_RPC: &str = "GRDR-INTEG-0004";
pub const CODE_PLUGIN_CREDENTIAL_EXCHANGE: &str = "GRDR-INTEG-0005";
pub const CODE_PLUGIN_SUPERVISOR: &str = "GRDR-INTEG-0006";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntegrationError {
    #[error("{code}: invalid Signed webhook signing configuration: {0}", code = CODE_WEBHOOK_SIGNING)]
    WebhookSigning(&'static str),
    #[error("{code}: plugin binary trust verification failed: {0}", code = CODE_PLUGIN_BINARY_UNTRUSTED)]
    PluginBinaryUntrusted(String),
    #[error("{code}: plugin local IPC transport failed: {0}", code = CODE_PLUGIN_TRANSPORT)]
    PluginTransport(String),
    #[error("{code}: plugin gRPC request failed: {0}", code = CODE_PLUGIN_RPC)]
    PluginRpc(String),
    #[error("{code}: plugin short-lived credential exchange failed: {0}", code = CODE_PLUGIN_CREDENTIAL_EXCHANGE)]
    PluginCredentialExchange(String),
    #[error("{code}: plugin supervisor failed: {0}", code = CODE_PLUGIN_SUPERVISOR)]
    PluginSupervisor(String),
    #[error("GRDR-INT-0001: manifest validation failed: {0}")]
    InvalidManifest(String),
    #[error("GRDR-INT-0002: forbidden action scope `{0}` rejected by SR-33")]
    ForbiddenScope(String),
    #[error("GRDR-INT-0003: egress target `{0}` rejected by SSRF guard")]
    EgressDenied(String),
    #[error("GRDR-INT-0004: unknown connector manifest `{0}`")]
    UnknownConnector(String),
    #[error("GRDR-INT-0005: malformed SaaS compliance payload: {0}")]
    MalformedPayload(String),
    #[error("GRDR-INT-0006: shared compliance API rate budget exceeded")]
    RateBudgetExceeded,
    #[error("GRDR-INT-0007: GRC evidence input invalid: {0}")]
    InvalidGrcInput(String),
    #[error("GRDR-INT-0008: outbox circuit is open until {retry_after_at}")]
    CircuitOpen { retry_after_at: String },
    #[error("GRDR-INT-0009: outbox item `{0}` not found or invalid state")]
    OutboxState(String),
    #[error("GRDR-INT-0010: transient transport failure: {0}")]
    Transient(String),
    #[error("GRDR-INT-0011: invalid connector component or declaration")]
    InvalidComponent,
    #[error("GRDR-INT-0012: connector component signature or digest is untrusted")]
    UntrustedComponent,
    #[error("GRDR-INT-0013: connector component has an unsupported or ungranted host import")]
    ComponentImports,
    #[error("GRDR-INT-0014: connector sandbox could not be configured")]
    ComponentSetup,
    #[error("GRDR-INT-0015: connector instance is outside the required lifecycle state")]
    ComponentInactive,
    #[error("GRDR-INT-0016: connector exhausted its computation budget")]
    ComponentFuel,
    #[error("GRDR-INT-0017: connector exceeded its invocation deadline")]
    ComponentDeadline,
    #[error("GRDR-INT-0018: connector execution trapped or exceeded a sandbox resource limit")]
    ComponentTrap,
    #[error("GRDR-INT-0019: connector host effect outside approved scope")]
    ComponentEffectDenied,
    #[error("GRDR-INT-0020: connector host effect could not complete")]
    ComponentEffect,
    #[error("GRDR-INT-0021: connector payload is invalid or exceeded its budget")]
    ComponentPayload,
}

impl From<grdr_egress::EgressError> for IntegrationError {
    fn from(err: grdr_egress::EgressError) -> Self {
        use grdr_egress::EgressError;
        match err {
            EgressError::Transient(_) => Self::Transient(err.to_string()),
            EgressError::Denied(_) => Self::EgressDenied(err.to_string()),
            EgressError::ResponseRejected(_) => Self::MalformedPayload(err.to_string()),
            EgressError::InvalidRequest(_) | EgressError::Settings(_) => {
                Self::InvalidManifest(err.to_string())
            }
        }
    }
}

pub(crate) const fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

pub(crate) fn classify_token_http_error(
    label: &str,
    resp: &grdr_egress::HttpResponse,
) -> IntegrationError {
    let retry_hint = resp
        .retry_after_secs
        .filter(|&secs| secs > 0)
        .map(|secs| format!("; retry_after_secs={secs}"))
        .unwrap_or_default();
    let msg = format!("{label} returned HTTP {}{retry_hint}", resp.http_status);
    if is_retryable_http_status(resp.http_status) {
        IntegrationError::Transient(msg)
    } else {
        IntegrationError::PluginCredentialExchange(msg)
    }
}
