// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_crypto::{SigningKeypair, load_or_create_keypair, verify_bytes};
use grdr_model::CodedError;
use grdr_proto::canonical::fleet::Route;

use super::CODE_ROUTER_KEY;
use super::directory::OrganisationRoute;

const ROUTE_DOMAIN: &str = "grdr.route.v1";

/// Why a route is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteRefusal {
    /// The signature does not verify under the pinned router key.
    Signature,
    /// The route was signed for another organisation than the one asked about.
    Organisation,
    /// The route is older than its `ttl_s`.
    Expired,
}

/// Signs the routes a router answers with. Held only by the router process.
pub(crate) struct RouteSigner {
    keypair: SigningKeypair,
    ttl_s: u32,
}

impl RouteSigner {
    pub(crate) fn open(key_file: &Path, ttl_s: u32) -> Result<Self, CodedError> {
        let keypair = load_or_create_keypair(key_file).map_err(|err| {
            CodedError::new(
                CODE_ROUTER_KEY,
                format!("The router signing key could not be opened: {err}."),
                "Check that the key file is readable and private to the router.",
            )
        })?;
        Ok(Self { keypair, ttl_s })
    }

    pub(crate) fn sign(&self, route: &OrganisationRoute, issued_at_s: i64) -> Route {
        let mut signed = Route {
            organisation_id: route.organisation_id.clone(),
            cell_id: route.cell_id.clone(),
            cell_origin: route.cell_origin.clone(),
            region: route.region.clone(),
            directory_rev: route.directory_rev,
            ttl_s: self.ttl_s,
            issued_at_s,
            key_id: self.keypair.key_id().to_owned(),
            signature: String::new(),
        };
        signed.signature = self
            .keypair
            .sign_bytes(ROUTE_DOMAIN, &signed_bytes(&signed));
        signed
    }

    pub(crate) fn public_key_b64(&self) -> String {
        self.keypair.public_key_b64()
    }
}

/// Accepts `route` when `public_key_b64` signed it for `organisation_id` and it has not
/// outlived its `ttl_s` at `now_s`.
pub(crate) fn verify_route(
    public_key_b64: &str,
    organisation_id: &str,
    route: &Route,
    now_s: i64,
) -> Result<(), RouteRefusal> {
    if route.organisation_id != organisation_id {
        return Err(RouteRefusal::Organisation);
    }
    verify_bytes(
        public_key_b64,
        ROUTE_DOMAIN,
        &signed_bytes(route),
        &route.signature,
    )
    .map_err(|_| RouteRefusal::Signature)?;
    if now_s > route.issued_at_s.saturating_add(i64::from(route.ttl_s)) {
        return Err(RouteRefusal::Expired);
    }
    Ok(())
}

/// Every signed field, each string length-prefixed so no field can run into the next.
fn signed_bytes(route: &Route) -> Vec<u8> {
    let mut out = Vec::new();
    for text in [
        &route.organisation_id,
        &route.cell_id,
        &route.cell_origin,
        &route.region,
        &route.key_id,
    ] {
        out.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    out.extend_from_slice(&route.directory_rev.to_le_bytes());
    out.extend_from_slice(&route.ttl_s.to_le_bytes());
    out.extend_from_slice(&route.issued_at_s.to_le_bytes());
    out
}
