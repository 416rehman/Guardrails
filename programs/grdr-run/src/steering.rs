// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Steering routes (`docs/design/17`) as data: which proxy variables a route sets,
//! whether it leaves UDP/443 open for QUIC, and which could-not-look reasons it leaves behind.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use grdr_discover::discover::CouldNotLookReason;
use grdr_model::InstallProfile;
use serde::{Deserialize, Serialize};

use crate::RunError;
use crate::planner::{ContainmentStrategy, PlatformContainmentPlan};

const EMBEDDED_STEERING_ROUTES_JSON: &str = include_str!("../manifests/steering_routes.json");
const PROXY_URL_PLACEHOLDER: &str = "{proxy_url}";
const SUPPORTED_SCHEMA_VERSION: u32 = 1;

static EMBEDDED_STEERING_ROUTES: LazyLock<Result<SteeringRoutes, String>> =
    LazyLock::new(|| SteeringRoutes::from_json(EMBEDDED_STEERING_ROUTES_JSON));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringRoute {
    Unsteered,
    Configured,
    Contained,
}

/// What a route does with QUIC (HTTP/3 over UDP/443): `Blocked` forces the client back to TCP
/// and so through the proxy, `Open` leaves it a way around the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicHandling {
    Blocked,
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct EnvTemplate {
    name: String,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RouteDeclaration {
    route: SteeringRoute,
    sets_proxy_env: bool,
    udp_443: QuicHandling,
    could_not_look: Vec<CouldNotLookReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SteeringRoutes {
    schema_version: u32,
    proxy_env: Vec<EnvTemplate>,
    routes: Vec<RouteDeclaration>,
}

/// The session's declared network visibility: its route, how it treats QUIC and what the route
/// cannot see. Printed with the launch plan so a blind spot is never reported as full coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SteeringReport {
    pub route: SteeringRoute,
    pub quic: QuicHandling,
    pub could_not_look: Vec<CouldNotLookReason>,
}

/// The network confinement the platform plan already enforces, which decides the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkConfinement {
    ProxyOnly,
    Unconfined,
}

pub(crate) fn is_env_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

impl NetworkConfinement {
    /// The session's whole process tree is left only the proxy when the Protected profile wraps
    /// the agent and the platform has the mechanism: a network namespace on Linux, the Seatbelt
    /// profile on macOS, the sandbox SID's WFP filters on Windows.
    pub(crate) fn of(
        profile: InstallProfile,
        strategy: ContainmentStrategy,
        platform: &PlatformContainmentPlan,
    ) -> Self {
        if profile != InstallProfile::Protected || strategy != ContainmentStrategy::WrapAgent {
            return Self::Unconfined;
        }
        let confined = match platform {
            PlatformContainmentPlan::Linux { plan } => {
                plan.unshare_network_except_proxy
                    && plan.enforcement_possible
                    && plan.bwrap_path.is_some()
            }
            PlatformContainmentPlan::MacOs { launch, .. } => launch.profile_sbpl.is_some(),
            PlatformContainmentPlan::Windows { wfp, .. } => wfp.is_some(),
        };
        if confined {
            Self::ProxyOnly
        } else {
            Self::Unconfined
        }
    }
}

impl SteeringRoutes {
    fn from_json(raw: &str) -> Result<Self, String> {
        let routes: Self = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if routes.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(format!(
                "unsupported steering schema_version {}",
                routes.schema_version
            ));
        }
        if let Some(bad) = routes
            .proxy_env
            .iter()
            .find(|t| !is_env_variable_name(&t.name))
        {
            return Err(format!("invalid proxy variable name `{}`", bad.name));
        }
        for route in [
            SteeringRoute::Unsteered,
            SteeringRoute::Configured,
            SteeringRoute::Contained,
        ] {
            let declared = routes.routes.iter().filter(|r| r.route == route).count();
            if declared != 1 {
                return Err(format!(
                    "steering route {route:?} must be declared exactly once, found {declared}"
                ));
            }
        }
        Ok(routes)
    }

    fn declaration(&self, route: SteeringRoute) -> Result<&RouteDeclaration, RunError> {
        self.routes
            .iter()
            .find(|declared| declared.route == route)
            .ok_or_else(|| RunError::InvalidPlan(format!("steering route {route:?} undeclared")))
    }
}

impl SteeringRoute {
    /// A proxy-only network confinement is `Contained`; otherwise a proxy port steers the
    /// session by variables alone (`Configured`), and no port leaves it `Unsteered`.
    #[must_use]
    pub(crate) const fn select(confinement: NetworkConfinement, proxy_port: u16) -> Self {
        match (confinement, proxy_port) {
            (_, 0) => Self::Unsteered,
            (NetworkConfinement::ProxyOnly, _) => Self::Contained,
            (NetworkConfinement::Unconfined, _) => Self::Configured,
        }
    }
}

/// The variables the route sets for the proxy on `proxy_port`, and the coverage it reports.
pub(crate) fn resolve_steering(
    route: SteeringRoute,
    proxy_port: u16,
) -> Result<(BTreeMap<String, String>, SteeringReport), RunError> {
    let proxy_url = format!("http://{}:{proxy_port}", IpAddr::V4(Ipv4Addr::LOCALHOST));
    let routes = EMBEDDED_STEERING_ROUTES
        .as_ref()
        .map_err(|e| RunError::InvalidPlan(format!("steering routes unavailable: {e}")))?;
    let declared = routes.declaration(route)?;
    let env = if declared.sets_proxy_env {
        routes
            .proxy_env
            .iter()
            .map(|t| {
                (
                    t.name.clone(),
                    t.value.replace(PROXY_URL_PLACEHOLDER, &proxy_url),
                )
            })
            .collect()
    } else {
        BTreeMap::new()
    };
    Ok((
        env,
        SteeringReport {
            route,
            quic: declared.udp_443,
            could_not_look: declared.could_not_look.clone(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_routes_declare_every_route_once() {
        assert!(SteeringRoutes::from_json(EMBEDDED_STEERING_ROUTES_JSON).is_ok());
    }

    #[test]
    fn a_route_declared_twice_or_missing_is_rejected() {
        let missing = r#"{"schema_version":1,"proxy_env":[],"routes":[
            {"route":"unsteered","sets_proxy_env":false,"udp_443":"open","could_not_look":[]}]}"#;
        assert!(SteeringRoutes::from_json(missing).is_err());
        let twice = EMBEDDED_STEERING_ROUTES_JSON.replace("\"contained\"", "\"configured\"");
        assert!(SteeringRoutes::from_json(&twice).is_err());
    }

    #[test]
    fn a_variable_name_that_is_not_an_environment_name_is_rejected() {
        let bad = EMBEDDED_STEERING_ROUTES_JSON.replace("WSS_PROXY", "wss proxy");
        assert!(SteeringRoutes::from_json(&bad).is_err());
    }

    #[test]
    fn route_follows_confinement_and_port() {
        use NetworkConfinement::{ProxyOnly, Unconfined};
        assert_eq!(
            SteeringRoute::select(ProxyOnly, 18080),
            SteeringRoute::Contained
        );
        assert_eq!(
            SteeringRoute::select(Unconfined, 18080),
            SteeringRoute::Configured
        );
        assert_eq!(
            SteeringRoute::select(ProxyOnly, 0),
            SteeringRoute::Unsteered
        );
    }
}
