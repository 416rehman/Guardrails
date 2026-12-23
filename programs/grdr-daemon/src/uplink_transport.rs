// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use grdr_crypto::SigningKeypair;
use grdr_model::enrolment::DeviceLifecycleState;
use grdr_model::enrolment_join::JoinProgress;
use grdr_wire::device_request::{MAX_TRANSPORT_CERT_LIFETIME_S, TransportKeyCertificate};
use grdr_wire::frame::WirePayload;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::UplinkCommandFrame;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::enrol_files::VerifiedRecord;
use crate::enrolment_record::read_trusted_file;
use crate::receipt_audit::now_wall_checked;
use crate::state::DaemonState;
use crate::supervisor::SupervisorError;
use crate::supervisor::child_link::ChildLink;
use crate::types::{ChildSlot, DaemonData};

pub(crate) const UPLINK_CONFIG_FILE: &str = "uplink-config.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UplinkOrigin {
    pub(crate) server_url: String,
    pub(crate) deployment_id: String,
}

#[derive(Debug, Clone, Copy)]
struct IssuedTransport {
    policy_epoch: u64,
    enrolment_auth_epoch: u64,
    renew_at_s: i64,
}

/// The transport key the running uplink holds: the epochs it was issued at and when to renew it.
/// Its mutex also keeps two refreshes from configuring the same uplink at once.
#[derive(Debug, Default)]
pub(crate) struct TransportLease {
    issued: Option<IssuedTransport>,
}

/// What a caller needs to talk to the uplink without holding its supervision slot.
pub(crate) struct UplinkSession {
    link: ChildLink,
    origin: Option<UplinkOrigin>,
    lease: Arc<Mutex<TransportLease>>,
}

/// The one-time enrolment key the uplink presents when the server has not admitted the device,
/// bound to the fleet it was issued for.
#[derive(Deserialize, Serialize)]
pub(crate) struct EnrolmentAuth {
    pub(crate) server_url: Option<String>,
    pub(crate) deployment_id: Option<String>,
    pub(crate) enroll_token: Option<String>,
}

impl Drop for EnrolmentAuth {
    fn drop(&mut self) {
        if let Some(token) = self.enroll_token.as_mut() {
            token.zeroize();
        }
    }
}

impl UplinkSession {
    /// Copies the running uplink's link and lease out of its slot, holding the slot only for that.
    pub(crate) fn from_slot(slot: &Mutex<ChildSlot>) -> Option<Self> {
        let slot = slot.lock().ok()?;
        let child = slot.child.as_ref()?;
        Some(Self {
            link: child.link().clone(),
            origin: child.uplink_origin.clone(),
            lease: Arc::clone(&child.transport_lease),
        })
    }

    /// Makes sure the uplink holds a current transport key, then returns the link to send on.
    pub(crate) fn ready_link(self, state: &DaemonState) -> Result<ChildLink, SupervisorError> {
        if let Some(origin) = &self.origin {
            let mut lease = self.lease.lock().unwrap_or_else(PoisonError::into_inner);
            refresh_transport(&self.link, origin, &mut lease, state)?;
        }
        Ok(self.link)
    }
}

pub(crate) fn bump_enrolment_auth_epoch(state: &DaemonState) {
    invalidate_enrolment_auth(state, false);
}

pub(crate) fn clear_enrolment_auth(state: &DaemonState) {
    invalidate_enrolment_auth(state, true);
}

fn invalidate_enrolment_auth(state: &DaemonState, push_clear: bool) {
    if let Ok(mut guard) = state.inner.lock() {
        guard.enrolment_auth_epoch = guard.enrolment_auth_epoch.saturating_add(1);
    }
    let Some(session) = UplinkSession::from_slot(&state.uplink_child) else {
        return;
    };
    let mut lease = session.lease.lock().unwrap_or_else(PoisonError::into_inner);
    lease.issued = None;
    if push_clear
        && session.origin.is_some()
        && let Err(err) = push_enrolment_token(&session.link, None)
    {
        tracing::debug!(%err, "could not clear in-memory enrolment token on running uplink");
    }
}

fn is_active_join(guard: &DaemonData) -> bool {
    matches!(
        guard.verified_record,
        VerifiedRecord::Held(Some(ref record))
            if matches!(record.as_ref(), DeviceLifecycleState::Enrolling { .. })
    ) && guard
        .join
        .as_ref()
        .is_some_and(|attempt| matches!(attempt.progress, JoinProgress::Joining { .. }))
}

fn refresh_transport(
    link: &ChildLink,
    origin: &UplinkOrigin,
    lease: &mut TransportLease,
    state: &DaemonState,
) -> Result<(), SupervisorError> {
    let now = now_wall_checked().map_err(transport_error)?.as_second();
    let (epoch, auth_epoch, joining, device_id, device_key, data_dir) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| transport_error("device identity is unavailable".into()))?;
        if lease.issued.is_some_and(|issued| {
            issued.policy_epoch == guard.epoch
                && issued.enrolment_auth_epoch == guard.enrolment_auth_epoch
                && now < issued.renew_at_s
        }) {
            return Ok(());
        }
        (
            guard.epoch,
            guard.enrolment_auth_epoch,
            is_active_join(&guard),
            guard.device_id.clone(),
            guard.signing_key.clone(),
            guard.data_dir.clone(),
        )
    };
    provision_enrolment_auth(link, &data_dir, origin, joining)?;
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
    configure_uplink(link, "configure_transport", "transport-configured", payload)?;
    let renew_at_s = now.saturating_add(MAX_TRANSPORT_CERT_LIFETIME_S.saturating_div(2));
    lease.issued = Some(IssuedTransport {
        policy_epoch: epoch,
        enrolment_auth_epoch: auth_epoch,
        renew_at_s,
    });
    Ok(())
}

fn provision_enrolment_auth(
    link: &ChildLink,
    data_dir: &Path,
    origin: &UplinkOrigin,
    joining: bool,
) -> Result<(), SupervisorError> {
    let token = if joining {
        let max_bytes = embedded_limits()
            .map_err(|e| transport_error(e.to_string()))?
            .enrolment_credential_max_bytes;
        let raw = read_trusted_file(&data_dir.join(UPLINK_CONFIG_FILE), max_bytes)
            .map_err(transport_error)?
            .map(Zeroizing::new);
        raw.as_ref()
            .map(|raw| token_for_origin(raw, origin))
            .transpose()?
            .flatten()
    } else {
        None
    };
    push_enrolment_token(link, token.as_deref().map(String::as_str))
}

fn push_enrolment_token(link: &ChildLink, token: Option<&str>) -> Result<(), SupervisorError> {
    let mut payload = Zeroizing::new(
        serde_json::to_vec(&BTreeMap::from([("enroll_token", token)]))
            .map_err(|e| transport_error(e.to_string()))?,
    );
    configure_uplink(
        link,
        "configure_auth",
        "auth-configured",
        std::mem::take(&mut *payload),
    )
}

fn token_for_origin(
    raw: &str,
    origin: &UplinkOrigin,
) -> Result<Option<Zeroizing<String>>, SupervisorError> {
    let mut auth: EnrolmentAuth = serde_json::from_str(raw)
        .map_err(|_| transport_error("invalid uplink enrollment configuration".into()))?;
    let token = auth.enroll_token.take().map(Zeroizing::new);
    Ok(token.filter(|token| {
        auth.server_url.as_deref() == Some(origin.server_url.as_str())
            && auth.deployment_id.as_deref() == Some(origin.deployment_id.as_str())
            && !token.trim().is_empty()
    }))
}

fn configure_uplink(
    link: &ChildLink,
    action: &str,
    ack_lane: &str,
    payload: Vec<u8>,
) -> Result<(), SupervisorError> {
    let command_id = uuid::Uuid::now_v7().to_string();
    let mut frame = UplinkCommandFrame {
        command_id: command_id.clone(),
        action: action.into(),
        payload,
        ..UplinkCommandFrame::default()
    };
    let response = link.send_uplink_command(frame.clone());
    frame.payload.zeroize();
    let response = response?;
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
