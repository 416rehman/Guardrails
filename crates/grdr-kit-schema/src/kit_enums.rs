// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Closed wire enumerations defined by `grdr.kit.v1alpha1`.

use crate::wire_enum_codec;

/// Discovery mechanism that first observed an agent presence on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AgentDiscoveryKind {
    /// Unspecified discovery kind.
    Unspecified = 0,
    /// Discovered from a live process or binary execution.
    Process = 1,
    /// Discovered from a local harness configuration or installation path.
    Config = 2,
    /// Discovered from an installed harness hook callback.
    Hook = 3,
    /// Discovered from an IDE extension or host plugin manifest.
    Extension = 4,
    /// Registered through a signed vendor `AgentDeclaration`.
    VendorDeclared = 5,
}

wire_enum_codec!(
    closed,
    AgentDiscoveryKind,
    agent_discovery_kind_serde,
    AgentDiscoveryKind::Unspecified => "AGENT_DISCOVERY_KIND_UNSPECIFIED",
    [
        AgentDiscoveryKind::Process => "process" | "AGENT_DISCOVERY_KIND_PROCESS",
        AgentDiscoveryKind::Config => "config" | "AGENT_DISCOVERY_KIND_CONFIG",
        AgentDiscoveryKind::Hook => "hook" | "AGENT_DISCOVERY_KIND_HOOK",
        AgentDiscoveryKind::Extension => "extension" | "AGENT_DISCOVERY_KIND_EXTENSION",
        AgentDiscoveryKind::VendorDeclared => "vendor_declared" | "AGENT_DISCOVERY_KIND_VENDOR_DECLARED",
    ]
);

/// Reason an agent instance left the active inventory on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum AgentRemovalReason {
    /// Unspecified agent removal reason.
    Unspecified = 0,
    /// Agent process exited normally or terminated.
    Exited = 1,
    /// Agent package or installation was removed from disk.
    Uninstalled = 2,
    /// Agent entry was removed from local or vendor configuration.
    ConfigRemoved = 3,
    /// Agent instance expired after exceeding idle retention timeout.
    IdleTimeout = 4,
    /// Telemetry kit shutdown closed tracking for remaining instances.
    KitStopped = 5,
    /// Program identity changed in place; a new instance replaces this one.
    Superseded = 6,
}

wire_enum_codec!(
    closed,
    AgentRemovalReason,
    agent_removal_reason_serde,
    AgentRemovalReason::Unspecified => "AGENT_REMOVAL_REASON_UNSPECIFIED",
    [
        AgentRemovalReason::Exited => "exited" | "AGENT_REMOVAL_REASON_EXITED",
        AgentRemovalReason::Uninstalled => "uninstalled" | "AGENT_REMOVAL_REASON_UNINSTALLED",
        AgentRemovalReason::ConfigRemoved => "config_removed" | "AGENT_REMOVAL_REASON_CONFIG_REMOVED",
        AgentRemovalReason::IdleTimeout => "idle_timeout" | "AGENT_REMOVAL_REASON_IDLE_TIMEOUT",
        AgentRemovalReason::KitStopped => "kit_stopped" | "AGENT_REMOVAL_REASON_KIT_STOPPED",
        AgentRemovalReason::Superseded => "superseded" | "AGENT_REMOVAL_REASON_SUPERSEDED",
    ]
);

/// Reason a new agent execution session began.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SessionStartReason {
    /// Unspecified session start reason.
    Unspecified = 0,
    /// Fresh interactive user-driven agent session.
    Interactive = 1,
    /// Existing session resumed or forked from stored state.
    Resumed = 2,
    /// Child session spawned by a parent agent or subagent delegation.
    Subagent = 3,
    /// Headless or batch non-interactive agent invocation.
    NonInteractive = 4,
}

wire_enum_codec!(
    closed,
    SessionStartReason,
    session_start_reason_serde,
    SessionStartReason::Unspecified => "SESSION_START_REASON_UNSPECIFIED",
    [
        SessionStartReason::Interactive => "interactive" | "SESSION_START_REASON_INTERACTIVE",
        SessionStartReason::Resumed => "resumed" | "SESSION_START_REASON_RESUMED",
        SessionStartReason::Subagent => "subagent" | "SESSION_START_REASON_SUBAGENT",
        SessionStartReason::NonInteractive => "non_interactive" | "SESSION_START_REASON_NON_INTERACTIVE",
    ]
);

/// Reason an agent execution session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SessionEndReason {
    /// Unspecified session end reason.
    Unspecified = 0,
    /// Session completed its turn or exited cleanly.
    Completed = 1,
    /// Session cancelled by user abort or interrupt.
    UserCancelled = 2,
    /// Session terminated due to a fatal harness or model error.
    Error = 3,
    /// Backing agent process exited before emitting a clean session-end signal.
    ProcessExited = 4,
    /// Session closed by inactivity timeout.
    IdleTimeout = 5,
    /// Session terminated by an OS signal.
    Signalled = 6,
}

wire_enum_codec!(
    closed,
    SessionEndReason,
    session_end_reason_serde,
    SessionEndReason::Unspecified => "SESSION_END_REASON_UNSPECIFIED",
    [
        SessionEndReason::Completed => "completed" | "SESSION_END_REASON_COMPLETED",
        SessionEndReason::UserCancelled => "user_cancelled" | "SESSION_END_REASON_USER_CANCELLED",
        SessionEndReason::Error => "error" | "SESSION_END_REASON_ERROR",
        SessionEndReason::ProcessExited => "process_exited" | "SESSION_END_REASON_PROCESS_EXITED",
        SessionEndReason::IdleTimeout => "idle_timeout" | "SESSION_END_REASON_IDLE_TIMEOUT",
        SessionEndReason::Signalled => "signalled" | "SESSION_END_REASON_SIGNALLED",
    ]
);

/// JSON-RPC 2.0 Model Context Protocol method kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum McpMethod {
    /// Unspecified MCP method.
    Unspecified = 0,
    /// Client capability negotiation (`initialize`).
    Initialize = 1,
    /// List available tools (`tools/list`).
    ToolsList = 2,
    /// Invoke a declared tool (`tools/call`).
    ToolsCall = 3,
    /// List available server resources (`resources/list`).
    ResourcesList = 4,
    /// Read a resource payload (`resources/read`).
    ResourcesRead = 5,
    /// Subscribe to resource change notifications (`resources/subscribe`).
    ResourcesSubscribe = 6,
    /// List available prompt templates (`prompts/list`).
    PromptsList = 7,
    /// Render a named prompt template (`prompts/get`).
    PromptsGet = 8,
    /// Request client-assisted model sampling (`sampling/createMessage`).
    SamplingCreateMessage = 9,
    /// Request interactive user elicitation (`elicitation/create`).
    ElicitationCreate = 10,
    /// List workspace roots (`roots/list`).
    RootsList = 11,
}

wire_enum_codec!(
    closed,
    McpMethod,
    mcp_method_serde,
    McpMethod::Unspecified => "MCP_METHOD_UNSPECIFIED",
    [
        McpMethod::Initialize => "initialize" | "MCP_METHOD_INITIALIZE",
        McpMethod::ToolsList => "tools.list" | "MCP_METHOD_TOOLS_LIST",
        McpMethod::ToolsCall => "tools.call" | "MCP_METHOD_TOOLS_CALL",
        McpMethod::ResourcesList => "resources.list" | "MCP_METHOD_RESOURCES_LIST",
        McpMethod::ResourcesRead => "resources.read" | "MCP_METHOD_RESOURCES_READ",
        McpMethod::ResourcesSubscribe => "resources.subscribe" | "MCP_METHOD_RESOURCES_SUBSCRIBE",
        McpMethod::PromptsList => "prompts.list" | "MCP_METHOD_PROMPTS_LIST",
        McpMethod::PromptsGet => "prompts.get" | "MCP_METHOD_PROMPTS_GET",
        McpMethod::SamplingCreateMessage => "sampling.create_message" | "MCP_METHOD_SAMPLING_CREATE_MESSAGE",
        McpMethod::ElicitationCreate => "elicitation.create" | "MCP_METHOD_ELICITATION_CREATE",
        McpMethod::RootsList => "roots.list" | "MCP_METHOD_ROOTS_LIST",
    ]
);

/// Filesystem operation category for `FileAccess` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FileAccessOperation {
    /// Unspecified filesystem operation.
    Unspecified = 0,
    /// Open or read file contents or metadata.
    Read = 1,
    /// Write or truncate existing file data.
    Write = 2,
    /// Delete or unlink a filesystem entry.
    Delete = 3,
    /// Create a new file or directory entry.
    Create = 4,
    /// Move or rename a filesystem entry.
    Rename = 5,
    /// Modify file permissions, ownership, or ACL attributes.
    PermissionChange = 6,
}

wire_enum_codec!(
    closed,
    FileAccessOperation,
    file_access_operation_serde,
    FileAccessOperation::Unspecified => "FILE_ACCESS_OPERATION_UNSPECIFIED",
    [
        FileAccessOperation::Read => "read" | "FILE_ACCESS_OPERATION_READ",
        FileAccessOperation::Write => "write" | "FILE_ACCESS_OPERATION_WRITE",
        FileAccessOperation::Delete => "delete" | "FILE_ACCESS_OPERATION_DELETE",
        FileAccessOperation::Create => "create" | "FILE_ACCESS_OPERATION_CREATE",
        FileAccessOperation::Rename => "rename" | "FILE_ACCESS_OPERATION_RENAME",
        FileAccessOperation::PermissionChange => "permission_change" | "FILE_ACCESS_OPERATION_PERMISSION_CHANGE",
    ]
);

/// Credential sensitivity classification matching locator packs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum CredentialClass {
    /// Unspecified credential class.
    Unspecified = 0,
    /// AI model provider API key or session token.
    Model = 1,
    /// Cloud infrastructure provider credential.
    Cloud = 2,
    /// Source forge or git hosting credential.
    Forge = 3,
    /// SSH private key or agent credential.
    Ssh = 4,
    /// Package registry or signing publish token.
    Publish = 5,
    /// Production runtime secret or database credential.
    Production = 6,
}

wire_enum_codec!(
    closed,
    CredentialClass,
    credential_class_serde,
    CredentialClass::Unspecified => "CREDENTIAL_CLASS_UNSPECIFIED",
    [
        CredentialClass::Model => "model" | "CREDENTIAL_CLASS_MODEL",
        CredentialClass::Cloud => "cloud" | "CREDENTIAL_CLASS_CLOUD",
        CredentialClass::Forge => "forge" | "CREDENTIAL_CLASS_FORGE",
        CredentialClass::Ssh => "ssh" | "CREDENTIAL_CLASS_SSH",
        CredentialClass::Publish => "publish" | "CREDENTIAL_CLASS_PUBLISH",
        CredentialClass::Production => "production" | "CREDENTIAL_CLASS_PRODUCTION",
    ]
);

/// Secret storage mechanism matched by credential locator rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum SecretStoreKind {
    /// Unspecified secret store kind.
    Unspecified = 0,
    /// Dotenv file.
    Dotenv = 1,
    /// Plaintext token or secret file on disk.
    PlaintextFile = 2,
    /// INI profile credential store.
    IniProfile = 3,
    /// JSON OAuth client or refresh credential file.
    JsonOauth = 4,
    /// Cloud service account JSON key file.
    ServiceAccountJson = 5,
    /// JSON token cache file.
    JsonTokenCache = 6,
    /// Container registry configuration file.
    DockerConfig = 7,
    /// Kubernetes cluster authentication configuration.
    Kubeconfig = 8,
    /// INI single-token configuration file.
    IniToken = 9,
    /// Netrc host credential file.
    Netrc = 10,
    /// Keyring directory backed credential store.
    KeyringDir = 11,
    /// Private key file.
    PrivateKeyFile = 12,
    /// YAML hosts configuration store.
    YamlHosts = 13,
    /// Agent-managed local credential store.
    AgentStore = 14,
    /// MCP server process environment credential binding.
    McpEnv = 15,
    /// Shell startup profile storing exported credentials.
    ShellProfile = 16,
    /// Synthetic honeytoken trap secret location.
    Honeytoken = 17,
}

wire_enum_codec!(
    closed,
    SecretStoreKind,
    secret_store_kind_serde,
    SecretStoreKind::Unspecified => "SECRET_STORE_KIND_UNSPECIFIED",
    [
        SecretStoreKind::Dotenv => "dotenv" | "SECRET_STORE_KIND_DOTENV",
        SecretStoreKind::PlaintextFile => "plaintext_file" | "SECRET_STORE_KIND_PLAINTEXT_FILE",
        SecretStoreKind::IniProfile => "ini_profile" | "SECRET_STORE_KIND_INI_PROFILE",
        SecretStoreKind::JsonOauth => "json_oauth" | "SECRET_STORE_KIND_JSON_OAUTH",
        SecretStoreKind::ServiceAccountJson => "service_account_json" | "SECRET_STORE_KIND_SERVICE_ACCOUNT_JSON",
        SecretStoreKind::JsonTokenCache => "json_token_cache" | "SECRET_STORE_KIND_JSON_TOKEN_CACHE",
        SecretStoreKind::DockerConfig => "docker_config" | "SECRET_STORE_KIND_DOCKER_CONFIG",
        SecretStoreKind::Kubeconfig => "kubeconfig" | "SECRET_STORE_KIND_KUBECONFIG",
        SecretStoreKind::IniToken => "ini_token" | "SECRET_STORE_KIND_INI_TOKEN",
        SecretStoreKind::Netrc => "netrc" | "SECRET_STORE_KIND_NETRC",
        SecretStoreKind::KeyringDir => "keyring_dir" | "SECRET_STORE_KIND_KEYRING_DIR",
        SecretStoreKind::PrivateKeyFile => "private_key_file" | "SECRET_STORE_KIND_PRIVATE_KEY_FILE",
        SecretStoreKind::YamlHosts => "yaml_hosts" | "SECRET_STORE_KIND_YAML_HOSTS",
        SecretStoreKind::AgentStore => "agent_store" | "SECRET_STORE_KIND_AGENT_STORE",
        SecretStoreKind::McpEnv => "mcp_env" | "SECRET_STORE_KIND_MCP_ENV",
        SecretStoreKind::ShellProfile => "shell_profile" | "SECRET_STORE_KIND_SHELL_PROFILE",
        SecretStoreKind::Honeytoken => "honeytoken" | "SECRET_STORE_KIND_HONEYTOKEN",
    ]
);

/// Network egress observation category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum NetworkEgressKind {
    /// Unspecified network egress kind.
    Unspecified = 0,
    /// Transport socket connection establishment.
    Connect = 1,
    /// Application HTTP or HTTPS request.
    HttpRequest = 2,
    /// Outbound DNS name resolution lookup.
    DnsLookup = 3,
    /// Observed inference API request to an LLM endpoint.
    LlmApi = 4,
}

wire_enum_codec!(
    closed,
    NetworkEgressKind,
    network_egress_kind_serde,
    NetworkEgressKind::Unspecified => "NETWORK_EGRESS_KIND_UNSPECIFIED",
    [
        NetworkEgressKind::Connect => "connect" | "NETWORK_EGRESS_KIND_CONNECT",
        NetworkEgressKind::HttpRequest => "http_request" | "NETWORK_EGRESS_KIND_HTTP_REQUEST",
        NetworkEgressKind::DnsLookup => "dns_lookup" | "NETWORK_EGRESS_KIND_DNS_LOOKUP",
        NetworkEgressKind::LlmApi => "llm_api" | "NETWORK_EGRESS_KIND_LLM_API",
    ]
);

/// Kit health notification classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KitHealthKind {
    /// Unspecified kit health kind.
    Unspecified = 0,
    /// Periodic source and subscriber liveness heartbeat.
    Heartbeat = 1,
    /// One or more collection sources became unavailable or degraded.
    SourceDegraded = 2,
    /// Previously degraded source recovered normal observation.
    SourceRecovered = 3,
    /// Bounded per-subscriber queue dropped oldest events due to slow consumer.
    QueueOverflow = 4,
}

wire_enum_codec!(
    closed,
    KitHealthKind,
    kit_health_kind_serde,
    KitHealthKind::Unspecified => "KIT_HEALTH_KIND_UNSPECIFIED",
    [
        KitHealthKind::Heartbeat => "heartbeat" | "KIT_HEALTH_KIND_HEARTBEAT",
        KitHealthKind::SourceDegraded => "source_degraded" | "KIT_HEALTH_KIND_SOURCE_DEGRADED",
        KitHealthKind::SourceRecovered => "source_recovered" | "KIT_HEALTH_KIND_SOURCE_RECOVERED",
        KitHealthKind::QueueOverflow => "queue_overflow" | "KIT_HEALTH_KIND_QUEUE_OVERFLOW",
    ]
);

/// Per-source collector availability state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KitSourceStatus {
    /// Unspecified source status.
    Unspecified = 0,
    /// Source collecting events normally.
    Available = 1,
    /// Source operating with partial signals or ring drops.
    Degraded = 2,
    /// Source unavailable on this host.
    Unavailable = 3,
}

wire_enum_codec!(
    closed,
    KitSourceStatus,
    kit_source_status_serde,
    KitSourceStatus::Unspecified => "KIT_SOURCE_STATUS_UNSPECIFIED",
    [
        KitSourceStatus::Available => "available" | "KIT_SOURCE_STATUS_AVAILABLE",
        KitSourceStatus::Degraded => "degraded" | "KIT_SOURCE_STATUS_DEGRADED",
        KitSourceStatus::Unavailable => "unavailable" | "KIT_SOURCE_STATUS_UNAVAILABLE",
    ]
);

/// Structured reason explaining why a telemetry kit source is degraded or unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum KitSourceDegradationReason {
    /// Unspecified source degradation reason.
    Unspecified = 0,
    /// Host process lacks required OS privilege or capability.
    MissingPrivilege = 1,
    /// Host binary lacks vendor entitlement.
    MissingEntitlement = 2,
    /// Platform kernel or OS version lacks required tier support.
    UnsupportedTier = 3,
    /// Kernel or subscriber bounded ring dropped events under back-pressure.
    RingOverflow = 4,
    /// Source disabled explicitly in `KitConfig`.
    DisabledByConfig = 5,
    /// Runtime sensor initialization or poll loop error occurred.
    SensorError = 6,
}

wire_enum_codec!(
    closed,
    KitSourceDegradationReason,
    kit_source_degradation_reason_serde,
    KitSourceDegradationReason::Unspecified => "KIT_SOURCE_DEGRADATION_REASON_UNSPECIFIED",
    [
        KitSourceDegradationReason::MissingPrivilege => "missing_privilege" | "KIT_SOURCE_DEGRADATION_REASON_MISSING_PRIVILEGE",
        KitSourceDegradationReason::MissingEntitlement => "missing_entitlement" | "KIT_SOURCE_DEGRADATION_REASON_MISSING_ENTITLEMENT",
        KitSourceDegradationReason::UnsupportedTier => "unsupported_tier" | "KIT_SOURCE_DEGRADATION_REASON_UNSUPPORTED_TIER",
        KitSourceDegradationReason::RingOverflow => "ring_overflow" | "KIT_SOURCE_DEGRADATION_REASON_RING_OVERFLOW",
        KitSourceDegradationReason::DisabledByConfig => "disabled_by_config" | "KIT_SOURCE_DEGRADATION_REASON_DISABLED_BY_CONFIG",
        KitSourceDegradationReason::SensorError => "sensor_error" | "KIT_SOURCE_DEGRADATION_REASON_SENSOR_ERROR",
    ]
);
