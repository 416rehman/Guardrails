// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;

pub const WFP_PROVIDER_KEY: &str = "grdr.wfp.provider.v1";
pub const WFP_SUBLAYER_KEY: &str = "grdr.wfp.sublayer.v1";

const APPCONTAINER_PACKAGE_SID_PREFIX: &str = "S-1-15-2-";
const CAPABILITY_SID_PREFIX: &str = "S-1-15-3-";
const SERVICE_SID_PREFIX: &str = "S-1-5-80-";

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

/// Which flows a rule matches by the ALE loopback flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpTraffic {
    Any,
    LoopbackOnly,
}

/// IP protocol a rule is limited to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpProtocol {
    Tcp,
}

/// Exact remote address a rule is limited to. `LoopbackHost` is `127.0.0.1` on IPv4
/// layers and `::1` on IPv6 layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpRemoteAddress {
    LoopbackHost,
}

/// How the Base Filtering Engine recognises a principal's traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "condition", rename_all = "snake_case")]
pub enum WfpPrincipalMatch {
    /// `FWPM_CONDITION_ALE_PACKAGE_ID`: the AppContainer package SID of the process.
    PackageId { package_sid: String },
    /// `FWPM_CONDITION_ALE_USER_ID`: an access check of the socket's token against a
    /// descriptor granting the SID, which passes when the SID is the token user or an
    /// enabled group (a service SID, a dedicated sandbox account).
    TokenUser { sid: String },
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
    pub traffic: WfpTraffic,
    pub protocol: Option<WfpProtocol>,
    pub remote_address: Option<WfpRemoteAddress>,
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

    let names = &grdr_schema::brand::embedded()
        .map_err(|err| WindowsSensorError::Wfp(err.to_string()))?
        .windows_display;
    let block = |rule_name: String, layer: WfpLayer, weight: u64| WfpFilterRule {
        rule_name,
        layer,
        principal: principal.clone(),
        action: WfpFilterAction::HardBlock,
        weight,
        persistent: false,
        remote_port: None,
        traffic: WfpTraffic::Any,
        protocol: None,
        remote_address: None,
    };
    let mut rules = Vec::new();
    for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6] {
        rules.push(block(
            format!("{}-{layer:?}", names.wfp_session_egress_block),
            layer,
            limits.wfp_weight_block_all,
        ));
        rules.push(WfpFilterRule {
            action: WfpFilterAction::AllowLoopbackProxyOnly,
            remote_port: Some(proxy_port),
            protocol: Some(WfpProtocol::Tcp),
            remote_address: Some(WfpRemoteAddress::LoopbackHost),
            ..block(
                format!("{}-{layer:?}", names.wfp_session_proxy_permit),
                layer,
                limits.wfp_weight_allow_proxy,
            )
        });
        if let Some(c_port) = console_port {
            rules.push(WfpFilterRule {
                remote_port: Some(c_port),
                traffic: WfpTraffic::LoopbackOnly,
                ..block(
                    format!("{}-{layer:?}", names.wfp_session_console_loopback_block),
                    layer,
                    limits.wfp_weight_block_console_loopback,
                )
            });
        }
    }

    // Inbound accepts are blocked from loopback receivers and from the network alike.
    for recv_layer in [WfpLayer::AleAuthRecvAcceptV4, WfpLayer::AleAuthRecvAcceptV6] {
        rules.push(block(
            format!("{}-{recv_layer:?}", names.wfp_session_inbound_block),
            recv_layer,
            limits.wfp_weight_block_console_loopback,
        ));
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
    let names = &grdr_schema::brand::embedded()
        .map_err(|err| WindowsSensorError::Wfp(err.to_string()))?
        .windows_display;
    let mut rules = Vec::new();
    for sid in service_sids {
        let principal = WfpPrincipalKey::ServiceSid {
            service_sid: sid.clone(),
        };
        validate_principal(&principal)?;
        for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6] {
            rules.push(WfpFilterRule {
                rule_name: format!("{}-{sid}", names.wfp_service_egress_block),
                layer,
                principal: principal.clone(),
                action: WfpFilterAction::HardBlock,
                weight: limits.wfp_weight_block_all,
                persistent: true,
                remote_port: None,
                traffic: WfpTraffic::Any,
                protocol: None,
                remote_address: None,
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
    principal_match(principal).map(|_| ())
}

/// The WFP condition that matches `principal`'s traffic.
///
/// An AppContainer package SID only ever appears as the package identity of a process, so
/// it is matched with `ALE_PACKAGE_ID` whichever key carries it; a token access check on it
/// would never pass. A service SID must be a real `S-1-5-80-` service SID. A capability SID
/// names a right, not a principal, and is refused.
pub fn principal_match(
    principal: &WfpPrincipalKey,
) -> Result<WfpPrincipalMatch, WindowsSensorError> {
    let (sid, kind) = match principal {
        WfpPrincipalKey::SandboxSid { sid } => (sid, "sandbox"),
        WfpPrincipalKey::AppContainerPackageSid { package_sid } => (package_sid, "AppContainer"),
        WfpPrincipalKey::ServiceSid { service_sid } => (service_sid, "service"),
    };
    validate_sid_syntax(sid)?;
    let is_package = sid.starts_with(APPCONTAINER_PACKAGE_SID_PREFIX);
    let refuse = |why: &str| {
        Err(WindowsSensorError::Wfp(format!(
            "{kind} principal `{sid}` cannot key a WFP filter: {why}"
        )))
    };
    match principal {
        WfpPrincipalKey::AppContainerPackageSid { .. } if !is_package => {
            refuse("not an AppContainer package SID")
        }
        WfpPrincipalKey::ServiceSid { .. } if !sid.starts_with(SERVICE_SID_PREFIX) => {
            refuse("not a service SID")
        }
        _ if sid.starts_with(CAPABILITY_SID_PREFIX) => refuse("capability SIDs are not principals"),
        _ if is_package => Ok(WfpPrincipalMatch::PackageId {
            package_sid: sid.clone(),
        }),
        _ => Ok(WfpPrincipalMatch::TokenUser { sid: sid.clone() }),
    }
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
        let permits: Vec<_> = plan
            .rules
            .iter()
            .filter(|r| r.action == WfpFilterAction::AllowLoopbackProxyOnly)
            .collect();
        assert_eq!(permits.len(), 2, "one proxy permit per connect layer");
        assert!(permits.iter().all(|r| r.remote_port == Some(proxy_port)
            && r.protocol == Some(WfpProtocol::Tcp)
            && r.remote_address == Some(WfpRemoteAddress::LoopbackHost)));
        for recv_layer in [WfpLayer::AleAuthRecvAcceptV4, WfpLayer::AleAuthRecvAcceptV6] {
            let inbound: Vec<_> = plan
                .rules
                .iter()
                .filter(|r| r.layer == recv_layer)
                .collect();
            assert_eq!(inbound.len(), 1);
            assert!(
                inbound
                    .iter()
                    .all(|r| r.action == WfpFilterAction::HardBlock
                        && r.traffic == WfpTraffic::Any
                        && r.remote_port.is_none()
                        && r.remote_address.is_none()),
                "inbound block must cover non-loopback accepts on {recv_layer:?}"
            );
        }
        assert!(
            plan.rules
                .iter()
                .any(|r| r.action == WfpFilterAction::HardBlock
                    && r.remote_port == Some(console_port)
                    && r.weight > windows_sensor_limits().unwrap().wfp_weight_allow_proxy)
        );
    }

    #[test]
    fn principals_map_to_the_condition_that_can_match_them() {
        let pkg = "S-1-15-2-1-2-3-4-5-6-7".to_string();
        assert_eq!(
            principal_match(&WfpPrincipalKey::SandboxSid { sid: pkg.clone() }).unwrap(),
            WfpPrincipalMatch::PackageId {
                package_sid: pkg.clone()
            }
        );
        assert_eq!(
            principal_match(&WfpPrincipalKey::AppContainerPackageSid {
                package_sid: pkg.clone()
            })
            .unwrap(),
            WfpPrincipalMatch::PackageId { package_sid: pkg }
        );
        assert!(matches!(
            principal_match(&WfpPrincipalKey::ServiceSid {
                service_sid: "S-1-5-80-1-2-3".into()
            }),
            Ok(WfpPrincipalMatch::TokenUser { .. })
        ));
        assert!(matches!(
            principal_match(&WfpPrincipalKey::SandboxSid {
                sid: "S-1-5-21-1-2-3-1001".into()
            }),
            Ok(WfpPrincipalMatch::TokenUser { .. })
        ));
        for refused in [
            WfpPrincipalKey::AppContainerPackageSid {
                package_sid: "S-1-5-21-1-2-3-1001".into(),
            },
            WfpPrincipalKey::ServiceSid {
                service_sid: "S-1-5-21-1-2-3-1001".into(),
            },
            WfpPrincipalKey::SandboxSid {
                sid: "S-1-15-3-1024-1".into(),
            },
        ] {
            assert!(principal_match(&refused).is_err(), "{refused:?}");
        }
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

    #[test]
    fn wfp_rule_names_follow_windows_display_brand_manifest() {
        let names = &grdr_schema::brand::embedded()
            .expect("brand manifest")
            .windows_display;
        let session = plan_session_wfp_filters(
            WfpPrincipalKey::AppContainerPackageSid {
                package_sid: "S-1-15-2-1001".into(),
            },
            28_080,
            Some(28_191),
        )
        .expect("session plan");
        assert!(
            session
                .rules
                .iter()
                .any(|r| r.rule_name.starts_with(&names.wfp_session_egress_block))
        );
        assert!(
            session
                .rules
                .iter()
                .any(|r| r.rule_name.starts_with(&names.wfp_session_proxy_permit))
        );
        assert!(session.rules.iter().any(|r| {
            r.rule_name
                .starts_with(&names.wfp_session_console_loopback_block)
        }));
        assert!(
            session
                .rules
                .iter()
                .any(|r| r.rule_name.starts_with(&names.wfp_session_inbound_block))
        );

        let service = plan_service_wfp_filters(&["S-1-5-80-99".into()]).expect("service plan");
        assert!(
            service
                .rules
                .iter()
                .all(|r| r.rule_name.starts_with(&names.wfp_service_egress_block))
        );
    }
}
