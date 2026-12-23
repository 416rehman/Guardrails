// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! The inspection certificate handed to a launched session (`docs/design/17`, "Delivering the
//! CA"). The launcher asks the proxy to write its read-only CA bundle, takes the
//! trust variables from the reply, and the session starts with them set. The proxy owns the
//! bundle and the pack owns the variable names; the launcher holds neither.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_wire::frame::{WireFrame, WirePayload, encode_proto_payload};
use grdr_wire::messages::{EndpointServiceKind, LocalCommandKind, LocalRequestFrame};
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};

use crate::RunError;
use crate::ipc_transport::resolve_proxy_control_address;
use crate::peer_channel::{PeerError, PeerSession, PeerTarget, open_peer_session};
use crate::planner::PlatformContainmentPlan;
use crate::steering::is_env_variable_name;

const TRUST_BUNDLE_DIR_NAME: &str = "trust-bundles";
const CONTROL_REQUEST_ID: &str = "grdr-run-export-trust-bundle";
const CONTROL_CAPABILITY: &str = "local.v1";

/// A bundle the proxy has written and the variables that point a client at it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundleGrant {
    pub path: String,
    pub env: BTreeMap<String, String>,
}

/// How to reach the proxy's control endpoint and how long to wait for it.
#[derive(Debug, Clone)]
pub struct ProxyControl {
    pub profile: Profile,
    pub endpoint: Option<String>,
    pub timeout: Duration,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ControlUpdate<'a> {
    ExportTrustBundle { directory: &'a str },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ControlReply {
    TrustBundle {
        path: String,
        env: BTreeMap<String, String>,
    },
    #[serde(other)]
    Other,
}

impl TrustBundleGrant {
    /// The reply comes from the proxy over an authenticated channel, yet the launcher still
    /// sets only variables that name an environment variable and carry exactly the bundle path.
    pub(crate) fn check_shape(&self) -> Result<(), RunError> {
        if self.env.is_empty() {
            return Err(RunError::TrustBundle(
                "the proxy named no trust variable, so no client could be pointed at the bundle"
                    .into(),
            ));
        }
        for (name, value) in &self.env {
            if !is_env_variable_name(name) {
                return Err(RunError::TrustBundle(format!(
                    "`{name}` is not an environment variable name"
                )));
            }
            if *value != self.path {
                return Err(RunError::TrustBundle(format!(
                    "`{name}` does not point at the exported bundle"
                )));
            }
        }
        Ok(())
    }
}

impl TrustBundleGrant {
    /// A Seatbelt profile reads only what it lists, and `SeatbeltProfileSpec` has no read-only
    /// path yet, so a profiled macOS session could not open the bundle and would silently stop
    /// being inspected. Refuse instead.
    pub(crate) fn check_readable_under(
        &self,
        platform: &PlatformContainmentPlan,
    ) -> Result<(), RunError> {
        match platform {
            PlatformContainmentPlan::MacOs { launch, .. } if launch.profile_sbpl.is_some() => {
                Err(RunError::TrustBundle(
                    "the macOS Seatbelt profile cannot be given read access to the bundle".into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

/// `<state dir>/trust-bundles`, created private to the user when the User profile owns it. The
/// Protected profile's state directory belongs to the service account and is never created here.
pub fn trust_bundle_dir(
    profile: Profile,
    state_dir_root: Option<&Path>,
) -> Result<PathBuf, RunError> {
    let dir = crate::floor_fallback::default_state_dir(profile, state_dir_root)?
        .join(TRUST_BUNDLE_DIR_NAME);
    if profile != Profile::Protected {
        create_private_dir(&dir)?;
    }
    Ok(dir)
}

fn create_private_dir(dir: &Path) -> Result<(), RunError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| RunError::TrustBundle(format!("cannot create `{}`: {e}", dir.display())))
}

/// Asks the proxy to write its CA bundle into `directory` and returns the grant it names. Any
/// failure is an error: the session must not start believing it is inspected when it is not.
pub fn export_trust_bundle(
    control: &ProxyControl,
    directory: &Path,
) -> Result<TrustBundleGrant, RunError> {
    let directory_text = directory.to_str().ok_or_else(|| {
        RunError::TrustBundle(format!("`{}` is not valid UTF-8", directory.display()))
    })?;
    let payload = serde_json::to_vec(&[ControlUpdate::ExportTrustBundle {
        directory: directory_text,
    }])
    .map_err(|e| RunError::TrustBundle(format!("cannot encode the export request: {e}")))?;

    let reply = round_trip(control, payload)?;
    let replies: Vec<ControlReply> = serde_json::from_slice(&reply)
        .map_err(|e| RunError::TrustBundle(format!("the proxy's reply is not readable: {e}")))?;
    let grant = replies
        .into_iter()
        .find_map(|reply| match reply {
            ControlReply::TrustBundle { path, env } => Some(TrustBundleGrant { path, env }),
            ControlReply::Other => None,
        })
        .ok_or_else(|| RunError::TrustBundle("the proxy returned no trust bundle".into()))?;
    grant.check_shape()?;
    Ok(grant)
}

fn round_trip(control: &ProxyControl, payload: Vec<u8>) -> Result<Vec<u8>, RunError> {
    let address = resolve_proxy_control_address(control.profile, control.endpoint.as_deref())
        .map_err(|e| RunError::TrustBundle(format!("proxy control endpoint: {e}")))?;
    let mut session: PeerSession = open_peer_session(
        &PeerTarget {
            address: &address,
            profile: control.profile,
            service: EndpointServiceKind::Local,
            capability: CONTROL_CAPABILITY,
        },
        control.timeout,
    )
    .map_err(|e| match e {
        PeerError::Unavailable(detail) | PeerError::Refused(detail) => {
            RunError::TrustBundle(format!("proxy control channel: {detail}"))
        }
    })?;

    let frame = WireFrame::with_payload(
        1,
        1,
        WirePayload::LocalRequest(LocalRequestFrame {
            request_id: CONTROL_REQUEST_ID.to_owned(),
            kind: LocalCommandKind::Reload as i32,
            argument: String::new(),
            payload,
            limit: 1,
        }),
    );
    encode_proto_payload(&frame, session.frame_cap)
        .map_err(|e| RunError::TrustBundle(format!("export request frame: {e}")))?;
    session
        .channel
        .send_frame(frame)
        .map_err(|e| RunError::TrustBundle(format!("proxy control send: {e}")))?;
    let reply = session
        .channel
        .recv_frame()
        .map_err(|e| RunError::TrustBundle(format!("proxy control receive: {e}")))?;
    match reply.payload {
        Some(WirePayload::LocalResponse(resp)) if resp.ok => Ok(resp.payload),
        Some(WirePayload::LocalResponse(resp)) => Err(RunError::TrustBundle(format!(
            "the proxy refused the export ({}): {}",
            resp.error_code, resp.message
        ))),
        _ => Err(RunError::TrustBundle(
            "unexpected frame from the proxy control endpoint".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(path: &str, env: &[(&str, &str)]) -> TrustBundleGrant {
        TrustBundleGrant {
            path: path.into(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn a_grant_with_no_variable_is_refused() {
        assert!(grant("/b.pem", &[]).check_shape().is_err());
    }

    #[test]
    fn a_variable_that_does_not_carry_the_bundle_path_is_refused() {
        let elsewhere = grant("/b.pem", &[("SSL_CERT_FILE", "/other.pem")]);
        assert!(elsewhere.check_shape().is_err());
        let ok = grant("/b.pem", &[("SSL_CERT_FILE", "/b.pem")]);
        assert!(ok.check_shape().is_ok());
    }

    #[test]
    fn a_name_that_is_not_an_environment_variable_is_refused() {
        assert!(
            grant("/b.pem", &[("ssl cert", "/b.pem")])
                .check_shape()
                .is_err()
        );
        assert!(grant("/b.pem", &[("", "/b.pem")]).check_shape().is_err());
    }

    #[test]
    fn an_unknown_reply_kind_is_skipped_not_fatal() {
        let replies: Vec<ControlReply> =
            serde_json::from_str(r#"[{"kind":"future_reply","x":1}]"#).unwrap();
        assert!(matches!(replies.as_slice(), [ControlReply::Other]));
    }
}
