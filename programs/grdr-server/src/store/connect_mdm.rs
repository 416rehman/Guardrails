// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_model::{
    CodedError, InstallerSpec, IntegrationCategory, IntegrationEntry, IntegrationHealthState,
    MdmFormat, MdmRenderRequest, MdmRenderResponse, OTLP_DEFAULT_BIND_ADDRESS,
    OTLP_DEFAULT_GRPC_PORT, OTLP_DEFAULT_HTTP_PORT, OtlpFanoutConfig, ReadinessCheck,
};

use super::connect_mdm_scripts::{ScriptMaterial, render_join_script};

pub(crate) const CODE_CONNECT_INVALID: &str = "GRDR-CONNECT-0001";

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

pub(crate) fn default_installers(origin: &str) -> Vec<InstallerSpec> {
    vec![
        InstallerSpec {
            platform: "macos".into(),
            label: "macOS pkg installer".into(),
            version: "0.4.2".into(),
            command: format!(
                "curl -fsSL {origin}/dl/guardrails-0.4.2.pkg -o /tmp/grdr.pkg && sudo installer -pkg /tmp/grdr.pkg -target /"
            ),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            doctor_command: "grdr doctor net".into(),
            notes: "Universal arm64 + x86_64 signed package with system extension preflight."
                .into(),
        },
        InstallerSpec {
            platform: "windows".into(),
            label: "Windows MSI (/MT static)".into(),
            version: "0.4.2".into(),
            command: format!(
                "msiexec /i {origin}/dl/guardrails-0.4.2-x64.msi /qn INSTALL_PROFILE=standard"
            ),
            sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4".into(),
            doctor_command: "grdr.exe doctor net".into(),
            notes: "Statically links MSVC CRT (/MT) with zero VC++ redistributable dependencies."
                .into(),
        },
        InstallerSpec {
            platform: "linux".into(),
            label: "Linux apt / dnf package".into(),
            version: "0.4.2".into(),
            command: format!(
                "curl -fsSL {origin}/dl/linux-install.sh | sudo sh -s -- --profile standard"
            ),
            sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae".into(),
            doctor_command: "grdr doctor net".into(),
            notes:
                "Configures systemd unit and drops signed repository key under /etc/apt/keyrings."
                    .into(),
        },
    ]
}

/// Renders the artifact for `req.format`: an enrolment script for MDMs that run scripts, or the
/// browser extension policy for Chrome and Firefox.
pub(crate) fn render_mdm_artifact(
    req: &MdmRenderRequest,
    material: &ScriptMaterial<'_>,
) -> Result<MdmRenderResponse, CodedError> {
    if req.update_authority != "managed" && req.update_authority != "self" {
        return Err(CodedError::new(
            CODE_CONNECT_INVALID,
            "Update authority must be `managed` or `self`.",
            "Pass `managed` for MDM-controlled upgrades or `self` for automatic agent updates.",
        ));
    }
    if let Some(script) = render_join_script(req.format, material)? {
        return Ok(script);
    }
    let origin = material.origin;
    let response = match req.format {
        MdmFormat::FirefoxGpo => MdmRenderResponse {
            format: MdmFormat::FirefoxGpo,
            filename: "guardrails-firefox-policies.json".into(),
            content_type: "application/json".into(),
            payload: format!(
                "{{
  \"policies\": {{
    \"ExtensionSettings\": {{
      \"adr@guardrails.dev\": {{
        \"installation_mode\": \"force_installed\",
        \"install_url\": \"{origin}/extensions/guardrails-firefox.xpi\"
      }}
    }}
  }}
}}
"
            ),
            deployment_notes: vec![
                "On Windows AD GPO, ensure mozilla.admx is imported prior to applying policy.".into(),
            ],
        },
        _ => MdmRenderResponse {
            format: MdmFormat::ChromeEnterprise,
            filename: "guardrails-chrome-forcelist.json".into(),
            content_type: "application/json".into(),
            payload: format!(
                "{{
  \"ExtensionInstallForcelist\": [
    \"grdrkjhmpfghijklmno;{origin}/extensions/chrome-update.xml\"
  ],
  \"ExtensionSettings\": {{
    \"grdrkjhmpfghijklmno\": {{
      \"installation_mode\": \"force_installed\",
      \"toolbar_pin\": \"force_pinned\"
    }}
  }}
}}
"
            ),
            deployment_notes: vec![
                "Append entry to existing ExtensionInstallForcelist rather than overwriting existing org extensions.".into(),
            ],
        },
    };
    Ok(response)
}
