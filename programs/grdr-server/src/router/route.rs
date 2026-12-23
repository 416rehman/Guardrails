// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_crypto::{SigningKeypair, load_or_create_keypair, verify_bytes};
use grdr_model::CodedError;
use grdr_peer_os::fs_open::{OpenNofollowAccess, is_reparse_or_symlink, open_nofollow_file};
use grdr_proto::canonical::fleet::Route;
use grdr_server_config::BootFileKind;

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
    /// The route's `issued_at_s` is ahead of `now_s + max_skew_s`.
    FutureIssued,
    /// The route's `ttl_s` is zero or exceeds the configured maximum.
    TtlInvalid,
}

/// Signs the routes a router answers with. Held only by the router process.
pub(crate) struct RouteSigner {
    keypair: SigningKeypair,
    ttl_s: u32,
}

impl RouteSigner {
    pub(crate) fn open(key_file: &Path, ttl_s: u32) -> Result<Self, CodedError> {
        let checked = match std::fs::symlink_metadata(key_file) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) || !meta.is_file() {
                    return Err(key_error(
                        "the router key path must be a regular file".to_owned(),
                    ));
                }
                let file = open_nofollow_file(key_file, OpenNofollowAccess::ReadOnly, 0o600)
                    .map_err(|err| key_error(err.to_string()))?;
                crate::boot_config::verify_boot_file_trust(&file, key_file, BootFileKind::Secret)?;
                Some(file)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(key_error(err.to_string())),
        };
        let keypair = load_or_create_keypair(key_file).map_err(|err| key_error(err.to_string()))?;
        if let Some(file) = checked {
            let linked = grdr_peer_os::verify_open_lock_file_linked(&file, key_file)
                .map_err(|err| key_error(err.to_string()))?;
            if !linked {
                return Err(key_error(
                    "the router key file changed while opening".to_owned(),
                ));
            }
        }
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

/// Accepts `route` when `public_key_b64` signed it for `organisation_id`, its `ttl_s` is in
/// `1..=max_ttl_s`, `issued_at_s` is within `max_skew_s` of `now_s`, and it has not expired.
pub(crate) fn verify_route(
    public_key_b64: &str,
    organisation_id: &str,
    route: &Route,
    now_s: i64,
    max_skew_s: i64,
    max_ttl_s: u32,
) -> Result<(), RouteRefusal> {
    if route.organisation_id != organisation_id {
        return Err(RouteRefusal::Organisation);
    }
    if route.ttl_s == 0 || route.ttl_s > max_ttl_s {
        return Err(RouteRefusal::TtlInvalid);
    }
    verify_bytes(
        public_key_b64,
        ROUTE_DOMAIN,
        &signed_bytes(route),
        &route.signature,
    )
    .map_err(|_| RouteRefusal::Signature)?;
    if route.issued_at_s > now_s.saturating_add(max_skew_s.max(0)) {
        return Err(RouteRefusal::FutureIssued);
    }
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

fn key_error(detail: String) -> CodedError {
    CodedError::new(
        CODE_ROUTER_KEY,
        format!("The router signing key could not be opened: {detail}."),
        "Check that the key file is readable and private to the router.",
    )
}

#[cfg(test)]
mod tests {
    use super::RouteSigner;

    #[test]
    fn route_signer_refuses_directory_key_path() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-route-signer-dir-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let res = RouteSigner::open(&dir, 60);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err(), "a directory key path must be refused");
    }

    #[cfg(unix)]
    #[test]
    fn route_signer_refuses_symlink_key_paths() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-route-signer-sym-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let missing = dir.join("missing.key");
        let dangling = dir.join("dangling.key");
        std::os::unix::fs::symlink(&missing, &dangling).expect("create dangling symlink");
        assert!(
            RouteSigner::open(&dangling, 60).is_err(),
            "a dangling symlink key path must be refused"
        );
        assert!(
            !missing.exists(),
            "refusing a dangling symlink must not create its target"
        );

        let real = dir.join("real.key");
        std::fs::write(&real, b"placeholder").expect("create target file");
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");
        assert!(
            RouteSigner::open(&link, 60).is_err(),
            "a symlink to an existing key file must be refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
