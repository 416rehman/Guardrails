// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The filter conditions one planned WFP rule installs, independent of the Win32 encoding.

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::wfp::{
    WfpFilterRule, WfpLayer, WfpPrincipalKey, WfpPrincipalMatch, WfpProtocol, WfpRemoteAddress,
    WfpTraffic, principal_match, validate_wfp_app_path,
};

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// `127.0.0.1` in host byte order, as `FWPM_CONDITION_IP_REMOTE_ADDRESS` takes it.
const LOOPBACK_V4_HOST_ORDER: u32 = 0x7F00_0001;
const LOOPBACK_V6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "field", rename_all = "snake_case")]
pub enum WfpConditionSpec {
    Principal(WfpPrincipalMatch),
    /// `FWPM_CONDITION_ALE_APP_ID` paired strictly with a service SID principal condition.
    AppId {
        app_path: String,
    },
    RemotePort {
        port: u16,
    },
    /// `FWPM_CONDITION_FLAGS` with `FWP_CONDITION_FLAG_IS_LOOPBACK` set.
    LoopbackOnly,
    IpProtocol {
        protocol: u8,
    },
    RemoteAddressV4 {
        host_order: u32,
    },
    RemoteAddressV6 {
        bytes: [u8; 16],
    },
}

/// Conditions of `rule`, principal first, in the order they are installed.
pub fn rule_conditions(rule: &WfpFilterRule) -> Result<Vec<WfpConditionSpec>, WindowsSensorError> {
    let mut out = vec![WfpConditionSpec::Principal(principal_match(
        &rule.principal,
    )?)];
    if let WfpPrincipalKey::ServiceSidAndAppId { app_path, .. } = &rule.principal {
        out.push(WfpConditionSpec::AppId {
            app_path: validate_wfp_app_path(std::path::Path::new(app_path))?,
        });
    }
    if let Some(port) = rule.remote_port {
        out.push(WfpConditionSpec::RemotePort { port });
    }
    match rule.traffic {
        WfpTraffic::Any => {}
        WfpTraffic::LoopbackOnly => out.push(WfpConditionSpec::LoopbackOnly),
    }
    match rule.protocol {
        Some(WfpProtocol::Tcp) => out.push(WfpConditionSpec::IpProtocol {
            protocol: IPPROTO_TCP,
        }),
        Some(WfpProtocol::Udp) => out.push(WfpConditionSpec::IpProtocol {
            protocol: IPPROTO_UDP,
        }),
        None => {}
    }
    if let Some(WfpRemoteAddress::LoopbackHost) = rule.remote_address {
        out.push(if layer_is_v6(rule.layer) {
            WfpConditionSpec::RemoteAddressV6 { bytes: LOOPBACK_V6 }
        } else {
            WfpConditionSpec::RemoteAddressV4 {
                host_order: LOOPBACK_V4_HOST_ORDER,
            }
        });
    }
    Ok(out)
}

const fn layer_is_v6(layer: WfpLayer) -> bool {
    matches!(
        layer,
        WfpLayer::AleAuthConnectV6 | WfpLayer::AleAuthRecvAcceptV6
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wfp::{WfpFilterAction, WfpPrincipalKey, plan_session_wfp_filters};

    #[test]
    fn proxy_permits_are_tcp_to_the_exact_loopback_host_of_their_layer() {
        let plan = plan_session_wfp_filters(
            WfpPrincipalKey::AppContainerPackageSid {
                package_sid: "S-1-15-2-1001".into(),
            },
            28_080,
            Some(28_191),
        )
        .unwrap();
        for rule in plan
            .rules
            .iter()
            .filter(|r| r.action == WfpFilterAction::AllowLoopbackProxyOnly)
        {
            let conditions = rule_conditions(rule).unwrap();
            assert!(conditions.contains(&WfpConditionSpec::IpProtocol { protocol: 6 }));
            assert!(conditions.contains(&WfpConditionSpec::RemotePort { port: 28_080 }));
            let address = if rule.layer == WfpLayer::AleAuthConnectV6 {
                WfpConditionSpec::RemoteAddressV6 { bytes: LOOPBACK_V6 }
            } else {
                WfpConditionSpec::RemoteAddressV4 {
                    host_order: 0x7F00_0001,
                }
            };
            assert!(conditions.contains(&address), "{conditions:?}");
        }
    }

    #[test]
    fn inbound_blocks_carry_no_loopback_restriction_and_console_blocks_do() {
        let plan = plan_session_wfp_filters(
            WfpPrincipalKey::SandboxSid {
                sid: "S-1-5-21-1-2-3-1001".into(),
            },
            28_080,
            Some(28_191),
        )
        .unwrap();
        for rule in &plan.rules {
            let conditions = rule_conditions(rule).unwrap();
            let loopback = conditions
                .iter()
                .any(|c| matches!(c, WfpConditionSpec::LoopbackOnly));
            match rule.layer {
                WfpLayer::AleAuthRecvAcceptV4 | WfpLayer::AleAuthRecvAcceptV6 => {
                    assert_eq!(conditions.len(), 1, "principal only: {conditions:?}");
                }
                _ if rule.remote_port == Some(28_191) => assert!(loopback),
                _ => assert!(!loopback),
            }
            assert!(matches!(
                conditions.first(),
                Some(WfpConditionSpec::Principal(
                    WfpPrincipalMatch::TokenUser { .. }
                ))
            ));
        }
    }
}
