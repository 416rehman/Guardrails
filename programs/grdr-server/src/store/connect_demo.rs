// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_model::{
    IntegrationCategory, IntegrationEntry, IntegrationHealthState, OTLP_DEFAULT_BIND_ADDRESS,
    OTLP_DEFAULT_GRPC_PORT, OTLP_DEFAULT_HTTP_PORT, OtlpFanoutConfig, ReadinessCheck,
};

pub(crate) struct DemoConnectState {
    pub integrations: Vec<IntegrationEntry>,
    pub otlp_config: OtlpFanoutConfig,
}

pub(crate) fn demo_connect_state(now: Timestamp) -> DemoConnectState {
    let recent_sync = Timestamp::from_second(now.as_second().saturating_sub(420))
        .unwrap_or(now)
        .to_string();

    let integrations = vec![
        IntegrationEntry {
            id: "idp-okta".into(),
            name: "Okta Directory Sync".into(),
            provider: "Okta".into(),
            category: IntegrationCategory::DirectorySync,
            state: IntegrationHealthState::Connected,
            synced_users: 12,
            last_sync_at: Some(recent_sync.clone()),
            credential_expires_in_days: Some(90),
            detail: "Read-only SCIM pull resolves users, managers, and org units.".into(),
            readiness_checks: vec![
                ReadinessCheck {
                    name: "Credential validity".into(),
                    passed: true,
                    detail: "API token rotates in 90 days".into(),
                },
                ReadinessCheck {
                    name: "Scope permissions".into(),
                    passed: true,
                    detail: "okta.users.read, okta.groups.read verified".into(),
                },
                ReadinessCheck {
                    name: "Endpoint reachability".into(),
                    passed: true,
                    detail: "TLS 1.3 handshake verified".into(),
                },
            ],
        },
        IntegrationEntry {
            id: "idp-entra".into(),
            name: "Microsoft Entra ID".into(),
            provider: "Entra".into(),
            category: IntegrationCategory::DirectorySync,
            state: IntegrationHealthState::AtRisk,
            synced_users: 28,
            last_sync_at: Some(recent_sync.clone()),
            credential_expires_in_days: Some(9),
            detail: "App registration secret expires within 14 days.".into(),
            readiness_checks: vec![
                ReadinessCheck {
                    name: "Credential validity".into(),
                    passed: true,
                    detail: "Secret expires in 9 days (rotates below 14d threshold)".into(),
                },
                ReadinessCheck {
                    name: "Scope permissions".into(),
                    passed: true,
                    detail: "User.Read.All granted".into(),
                },
                ReadinessCheck {
                    name: "Endpoint reachability".into(),
                    passed: true,
                    detail: "Graph API responsive".into(),
                },
            ],
        },
        IntegrationEntry {
            id: "saas-anthropic".into(),
            name: "Anthropic Compliance API".into(),
            provider: "Anthropic".into(),
            category: IntegrationCategory::SaasConnector,
            state: IntegrationHealthState::Connected,
            synced_users: 18,
            last_sync_at: Some(recent_sync),
            credential_expires_in_days: Some(64),
            detail: "Read-only activity polling over /v1/compliance/activities.".into(),
            readiness_checks: vec![
                ReadinessCheck {
                    name: "Credential validity".into(),
                    passed: true,
                    detail: "Compliance Access Key valid for 64 days".into(),
                },
                ReadinessCheck {
                    name: "Scope permissions".into(),
                    passed: true,
                    detail: "Read-only compliance activity cursor verified".into(),
                },
                ReadinessCheck {
                    name: "Endpoint reachability".into(),
                    passed: true,
                    detail: "Egress allowlist permitted".into(),
                },
            ],
        },
        IntegrationEntry {
            id: "saas-m365-copilot".into(),
            name: "Microsoft 365 Copilot Export".into(),
            provider: "Microsoft 365".into(),
            category: IntegrationCategory::SaasConnector,
            state: IntegrationHealthState::NotConfigured,
            synced_users: 0,
            last_sync_at: None,
            credential_expires_in_days: None,
            detail: "Requires Entra tenant admin consent for Interaction Export API.".into(),
            readiness_checks: vec![
                ReadinessCheck {
                    name: "Credential validity".into(),
                    passed: false,
                    detail: "No Entra client credential configured".into(),
                },
                ReadinessCheck {
                    name: "Scope permissions".into(),
                    passed: false,
                    detail: "AiEnterpriseInteraction.Read.All pending admin consent".into(),
                },
                ReadinessCheck {
                    name: "Endpoint reachability".into(),
                    passed: true,
                    detail: "Graph export endpoint reachable".into(),
                },
            ],
        },
    ];

    let otlp_config = OtlpFanoutConfig {
        enabled: true,
        grpc_port: OTLP_DEFAULT_GRPC_PORT,
        http_port: OTLP_DEFAULT_HTTP_PORT,
        bind_address: OTLP_DEFAULT_BIND_ADDRESS.into(),
        downstream_targets: vec![
            "https://collector.soc.internal:4317".into(),
            "https://splunk-hec.soc.internal:8088".into(),
        ],
        loopback_only: true,
        accepted_spans_24h: 18_420,
    };

    DemoConnectState {
        integrations,
        otlp_config,
    }
}
