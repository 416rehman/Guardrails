// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_wire::device_request::{MAX_TRANSPORT_CERT_LIFETIME_S, TransportKeyCertificate};
use grdr_wire::frame::WirePayload;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::UplinkCommandFrame;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::enrolment_record::read_trusted_file;
use crate::receipt_audit::now_wall_checked;
use crate::state::DaemonState;
use crate::supervisor::{SupervisedChild, SupervisorError};

const UPLINK_CONFIG_FILE: &str = "uplink-config.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UplinkOrigin {
    pub(crate) server_url: String,
    pub(crate) deployment_id: String,
}

#[derive(Deserialize)]
struct EnrolmentAuth {
    server_url: Option<String>,
    deployment_id: Option<String>,
    enroll_token: Option<String>,
}

pub(crate) fn refresh_transport(
    child: &mut SupervisedChild,
    state: &DaemonState,
) -> Result<(), SupervisorError> {
    let Some(origin) = child.uplink_origin.clone() else {
        return Ok(());
    };
    let now = now_wall_checked().map_err(transport_error)?.as_second();
    let (epoch, device_id, device_key, data_dir) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| transport_error("device identity is unavailable".into()))?;
        if child
            .transport_lease
            .is_some_and(|(epoch, renew)| epoch == guard.epoch && now < renew)
        {
            return Ok(());
        }
        (
            guard.epoch,
            guard.device_id.clone(),
            guard.signing_key.clone(),
            guard.data_dir.clone(),
        )
    };
    provision_enrolment_auth(child, &data_dir, &origin)?;
    let transport = SigningKeypair::generate().map_err(|e| transport_error(e.to_string()))?;
    let cert = TransportKeyCertificate::issue(
        &device_key,
        device_id,
        &origin.deployment_id,
        &transport,
        now,
        MAX_TRANSPORT_CERT_LIFETIME_S,
    )
    .map_err(|e| transport_error(e.to_string()))?;
    let seed = Zeroizing::new(transport.seed_b64());
    let payload =
        serde_json::to_vec(&(seed.as_str(), cert)).map_err(|e| transport_error(e.to_string()))?;
    configure_uplink(
        child,
        "configure_transport",
        "transport-configured",
        payload,
    )?;
    let renew = now.saturating_add(MAX_TRANSPORT_CERT_LIFETIME_S.saturating_div(2));
    child.transport_lease = Some((epoch, renew));
    Ok(())
}

fn provision_enrolment_auth(
    child: &mut SupervisedChild,
    data_dir: &Path,
    origin: &UplinkOrigin,
) -> Result<(), SupervisorError> {
    let max_bytes = embedded_limits()
        .map_err(|e| transport_error(e.to_string()))?
        .enrolment_credential_max_bytes;
    let raw = read_trusted_file(&data_dir.join(UPLINK_CONFIG_FILE), max_bytes)
        .map_err(transport_error)?
        .map(Zeroizing::new);
    let token = raw
        .as_ref()
        .map(|raw| token_for_origin(raw, origin))
        .transpose()?
        .flatten();
    let payload = serde_json::to_vec(&BTreeMap::from([("enroll_token", token.as_deref())]))
        .map_err(|e| transport_error(e.to_string()))?;
    configure_uplink(child, "configure_auth", "auth-configured", payload)
}

fn token_for_origin(
    raw: &str,
    origin: &UplinkOrigin,
) -> Result<Option<Zeroizing<String>>, SupervisorError> {
    let EnrolmentAuth {
        server_url,
        deployment_id,
        enroll_token,
    } = serde_json::from_str(raw)
        .map_err(|_| transport_error("invalid uplink enrollment configuration".into()))?;
    let token = enroll_token.map(Zeroizing::new);
    Ok(token.filter(|token| {
        server_url.as_deref() == Some(origin.server_url.as_str())
            && deployment_id.as_deref() == Some(origin.deployment_id.as_str())
            && !token.trim().is_empty()
    }))
}

fn configure_uplink(
    child: &mut SupervisedChild,
    action: &str,
    ack_lane: &str,
    payload: Vec<u8>,
) -> Result<(), SupervisorError> {
    let command_id = uuid::Uuid::now_v7().to_string();
    let response = child.link().send_uplink_command(UplinkCommandFrame {
        command_id: command_id.clone(),
        action: action.into(),
        payload,
        ..UplinkCommandFrame::default()
    })?;
    match response.payload {
        Some(WirePayload::UplinkEvent(event))
            if event.command_id == command_id
                && event.ack_lane == ack_lane
                && event.degraded_reason.is_empty() =>
        {
            Ok(())
        }
        _ => Err(transport_error(format!("uplink refused {action}"))),
    }
}

fn transport_error(message: String) -> SupervisorError {
    SupervisorError::ChildError(format!("GRDR-DAEM-0002: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolment_token_is_bound_to_the_selected_fleet() {
        let raw = r#"{"server_url":"https://fleet.example","deployment_id":"dep-a","enroll_token":"test-token"}"#;
        let origin = UplinkOrigin {
            server_url: "https://fleet.example".into(),
            deployment_id: "dep-a".into(),
        };
        assert!(token_for_origin(raw, &origin).unwrap().is_some());
        let other_deployment = UplinkOrigin {
            deployment_id: "dep-b".into(),
            ..origin.clone()
        };
        assert!(token_for_origin(raw, &other_deployment).unwrap().is_none());
        let other_origin = UplinkOrigin {
            server_url: "https://other.example".into(),
            ..origin
        };
        assert!(token_for_origin(raw, &other_origin).unwrap().is_none());
    }
}
