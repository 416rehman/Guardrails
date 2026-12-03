// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;

pub const WFP_PROVIDER_KEY: &str = "grdr.wfp.provider.v1";
pub const WFP_SUBLAYER_KEY: &str = "grdr.wfp.sublayer.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WfpPrincipalKey {
    SandboxSid { sid: String },
    AppContainerPackageSid { package_sid: String },
    ServiceSid { service_sid: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpFilterAction {
    HardBlock,
    AllowLoopbackProxyOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterRule {
    pub rule_name: String,
    pub layer: WfpLayer,
    pub principal: WfpPrincipalKey,
    pub action: WfpFilterAction,
    pub weight: u64,
    pub persistent: bool,
    pub remote_port: Option<u16>,
    pub loopback_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpSublayerPlan {
    pub provider_key: &'static str,
    pub sublayer_key: &'static str,
    pub sublayer_weight: u16,
    pub rules: Vec<WfpFilterRule>,
}

pub fn plan_session_wfp_filters_from_runtime(
    principal: WfpPrincipalKey,
    console_port: Option<u16>,
) -> Result<WfpSublayerPlan, WindowsSensorError> {
    let proxy_port = crate::brand_config::resolve_runtime_proxy_port(None)?;
    plan_session_wfp_filters(principal, proxy_port, console_port)
}

pub fn plan_session_wfp_filters(
    principal: WfpPrincipalKey,
    proxy_port: u16,
    console_port: Option<u16>,
) -> Result<WfpSublayerPlan, WindowsSensorError> {
    validate_principal(&principal)?;
    let limits = windows_sensor_limits()?;
    if proxy_port == 0 {
        return Err(WindowsSensorError::Wfp(
            "proxy_port cannot be 0 in session WFP plan".into(),
        ));
    }
    if let Some(c_port) = console_port
        && (c_port == 0 || c_port == proxy_port)
    {
        return Err(WindowsSensorError::Wfp(
            "console_port must be non-zero and distinct from proxy_port".into(),
        ));
    }

    let mut rules = Vec::new();
    for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6] {
        rules.push(WfpFilterRule {
            rule_name: format!("session-egress-block-{layer:?}"),
            layer,
            principal: principal.clone(),
            action: WfpFilterAction::HardBlock,
            weight: limits.wfp_weight_block_all,
            persistent: false,
            remote_port: None,
            loopback_only: false,
        });
        rules.push(WfpFilterRule {
            rule_name: format!("session-proxy-permit-{layer:?}"),
            layer,
            principal: principal.clone(),
            action: WfpFilterAction::AllowLoopbackProxyOnly,
            weight: limits.wfp_weight_allow_proxy,
            persistent: false,
            remote_port: Some(proxy_port),
            loopback_only: true,
        });
        if let Some(c_port) = console_port {
            rules.push(WfpFilterRule {
                rule_name: format!("session-console-loopback-block-{layer:?}"),
                layer,
                principal: principal.clone(),
                action: WfpFilterAction::HardBlock,
                weight: limits.wfp_weight_block_console_loopback,
                persistent: false,
                remote_port: Some(c_port),
                loopback_only: true,
            });
        }
    }

    for recv_layer in [WfpLayer::AleAuthRecvAcceptV4, WfpLayer::AleAuthRecvAcceptV6] {
        rules.push(WfpFilterRule {
            rule_name: format!("session-loopback-recv-block-{recv_layer:?}"),
            layer: recv_layer,
            principal: principal.clone(),
            action: WfpFilterAction::HardBlock,
            weight: limits.wfp_weight_block_console_loopback,
            persistent: false,
            remote_port: None,
            loopback_only: true,
        });
    }

    Ok(WfpSublayerPlan {
        provider_key: WFP_PROVIDER_KEY,
        sublayer_key: WFP_SUBLAYER_KEY,
        sublayer_weight: limits.wfp_sublayer_weight,
        rules,
    })
}

pub fn plan_service_wfp_filters(
    service_sids: &[String],
) -> Result<WfpSublayerPlan, WindowsSensorError> {
    let limits = windows_sensor_limits()?;
    let mut rules = Vec::new();
    for sid in service_sids {
        let principal = WfpPrincipalKey::ServiceSid {
            service_sid: sid.clone(),
        };
        validate_principal(&principal)?;
        for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6] {
            rules.push(WfpFilterRule {
                rule_name: format!("service-egress-block-{sid}"),
                layer,
                principal: principal.clone(),
                action: WfpFilterAction::HardBlock,
                weight: limits.wfp_weight_block_all,
                persistent: true,
                remote_port: None,
                loopback_only: false,
            });
        }
    }
    Ok(WfpSublayerPlan {
        provider_key: WFP_PROVIDER_KEY,
        sublayer_key: WFP_SUBLAYER_KEY,
        sublayer_weight: limits.wfp_sublayer_weight,
        rules,
    })
}

pub fn validate_sid_syntax(raw_sid: &str) -> Result<(), WindowsSensorError> {
    grdr_os_service::validate_windows_sid(raw_sid)
        .map(|_| ())
        .map_err(|e| WindowsSensorError::Wfp(e.to_string()))
}

fn validate_principal(principal: &WfpPrincipalKey) -> Result<(), WindowsSensorError> {
    let sid = match principal {
        WfpPrincipalKey::SandboxSid { sid } => sid,
        WfpPrincipalKey::AppContainerPackageSid { package_sid } => package_sid,
        WfpPrincipalKey::ServiceSid { service_sid } => service_sid,
    };
    validate_sid_syntax(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_wfp_plan_keys_on_sid_blocks_console_and_recv_and_permits_only_proxy() {
        let proxy_port = crate::brand_config::resolve_runtime_proxy_port(Some(28_080)).unwrap();
        let console_port = proxy_port.saturating_add(111);
        let plan = plan_session_wfp_filters(
            WfpPrincipalKey::AppContainerPackageSid {
                package_sid: "S-1-15-2-1001".into(),
            },
            proxy_port,
            Some(console_port),
        )
        .unwrap();
        assert!(plan.rules.iter().all(|r| !r.persistent));
        assert!(
            plan.rules
                .iter()
                .any(|r| r.action == WfpFilterAction::AllowLoopbackProxyOnly
                    && r.remote_port == Some(proxy_port)
                    && r.loopback_only)
        );
        assert!(
            plan.rules
                .iter()
                .any(|r| r.layer == WfpLayer::AleAuthRecvAcceptV4
                    && r.action == WfpFilterAction::HardBlock
                    && r.loopback_only)
        );
        assert!(
            plan.rules
                .iter()
                .any(|r| r.action == WfpFilterAction::HardBlock
                    && r.remote_port == Some(console_port)
                    && r.weight > windows_sensor_limits().unwrap().wfp_weight_allow_proxy)
        );
    }

    #[test]
    fn service_wfp_plan_rejects_malformed_sids_and_colliding_console_port() {
        let proxy_port = crate::brand_config::resolve_runtime_proxy_port(Some(28_080)).unwrap();
        assert!(plan_service_wfp_filters(&["".into()]).is_err());
        assert!(plan_service_wfp_filters(&["S-1-".into()]).is_err());
        assert!(plan_service_wfp_filters(&["S-1-5".into()]).is_err());
        assert!(
            plan_session_wfp_filters(
                WfpPrincipalKey::SandboxSid {
                    sid: "S-1-5-80-99".into()
                },
                proxy_port,
                Some(proxy_port),
            )
            .is_err()
        );
        let plan = plan_service_wfp_filters(&["S-1-5-80-99".into()]).unwrap();
        assert_eq!(plan.rules.len(), 2);
        assert!(plan.rules.iter().all(|r| r.persistent));
    }
}
