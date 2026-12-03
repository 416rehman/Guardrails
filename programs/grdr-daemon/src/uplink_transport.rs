// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_wire::device_request::{MAX_TRANSPORT_CERT_LIFETIME_S, TransportKeyCertificate};
use grdr_wire::frame::WirePayload;
use grdr_wire::messages::UplinkCommandFrame;
use zeroize::Zeroizing;

use crate::receipt_audit::now_wall_checked;
use crate::state::DaemonState;
use crate::supervisor::{SupervisedChild, SupervisorError};

pub(crate) fn refresh_transport(
    child: &mut SupervisedChild,
    state: &DaemonState,
) -> Result<(), SupervisorError> {
    let Some(deployment_id) = &state.fleet_deployment else {
        return Ok(());
    };
    let error = |message: String| SupervisorError::ChildError(format!("GRDR-DAEM-0002: {message}"));
    let now = now_wall_checked().map_err(error)?.as_second();
    let (epoch, device_id, device_key) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| error("device identity is unavailable".into()))?;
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
        )
    };
    let transport = SigningKeypair::generate().map_err(|e| error(e.to_string()))?;
    let cert = TransportKeyCertificate::issue(
        &device_key,
        device_id,
        deployment_id.as_str(),
        &transport,
        now,
        MAX_TRANSPORT_CERT_LIFETIME_S,
    )
    .map_err(|e| error(e.to_string()))?;
    let seed = Zeroizing::new(transport.seed_b64());
    let payload = serde_json::to_vec(&(seed.as_str(), cert)).map_err(|e| error(e.to_string()))?;
    let response = child.send_uplink_command(UplinkCommandFrame {
        command_id: format!("transport-{}", uuid::Uuid::now_v7().simple()),
        action: "configure_transport".into(),
        payload,
        ..UplinkCommandFrame::default()
    })?;
    if !matches!(response.payload, Some(WirePayload::UplinkEvent(event)) if event.degraded_reason.is_empty())
    {
        return Err(error("uplink refused the transport credential".into()));
    }
    let renew = now.saturating_add(MAX_TRANSPORT_CERT_LIFETIME_S.saturating_div(2));
    child.transport_lease = Some((epoch, renew));
    Ok(())
}
