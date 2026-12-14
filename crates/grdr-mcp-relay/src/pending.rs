// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared pending client request lifecycle state and per-request abort correlation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use tokio::sync::Mutex;

use grdr_schema::limits::EndpointMcpLimits;

use crate::hook::{McpRelayHook, McpServerIdentity};
use crate::observer::{extract_client_request_id_key, server_frame_resolves_id_key};

static NEXT_REQUEST_TOKEN: AtomicU64 = AtomicU64::new(1);

pub(crate) struct PendingRequestPayload {
    pub(crate) raw_bytes: Bytes,
    pub(crate) id_key: Option<String>,
    pub(crate) request_token: Option<u64>,
}

pub(crate) enum PendingRequestLifecycle {
    Armed(PendingRequestPayload),
    Resolved,
}

impl PendingRequestLifecycle {
    pub(crate) fn armed(
        raw_bytes: Bytes,
        limits: &EndpointMcpLimits,
        request_token: Option<u64>,
    ) -> Self {
        let id_key = extract_client_request_id_key(&raw_bytes, limits);
        Self::Armed(PendingRequestPayload {
            raw_bytes,
            id_key,
            request_token,
        })
    }

    pub(crate) fn from_optional_payload(payload: Option<PendingRequestPayload>) -> Self {
        match payload {
            Some(p) => Self::Armed(p),
            None => Self::Resolved,
        }
    }

    pub(crate) fn take_if_armed(&mut self) -> Option<PendingRequestPayload> {
        match std::mem::replace(self, Self::Resolved) {
            Self::Armed(payload) => Some(payload),
            Self::Resolved => None,
        }
    }

    pub(crate) fn disarm_if_resolved(
        &mut self,
        server_frame: &str,
        limits: &EndpointMcpLimits,
    ) -> bool {
        let resolved = match self {
            Self::Armed(payload) => payload
                .id_key
                .as_deref()
                .is_some_and(|key| server_frame_resolves_id_key(server_frame, key, limits)),
            Self::Resolved => false,
        };
        if resolved {
            *self = Self::Resolved;
        }
        resolved
    }

    pub(crate) fn notify_abort_with_hook<H: McpRelayHook + ?Sized>(
        &mut self,
        hook: &mut H,
        server: &McpServerIdentity,
        limits: &EndpointMcpLimits,
    ) {
        let Some(payload) = self.take_if_armed() else {
            return;
        };
        deliver_abort_notification(hook, server, limits, &payload);
    }

    fn take_armed_utf8(&mut self) -> Option<PendingRequestPayload> {
        let payload = self.take_if_armed()?;
        std::str::from_utf8(&payload.raw_bytes).ok()?;
        Some(payload)
    }

    pub(crate) async fn notify_abort<H: McpRelayHook + 'static>(
        &mut self,
        hook: &Arc<Mutex<H>>,
        server: &McpServerIdentity,
        limits: &EndpointMcpLimits,
    ) {
        let Some(payload) = self.take_armed_utf8() else {
            return;
        };
        let mut guard = hook.lock().await;
        deliver_abort_notification(&mut *guard, server, limits, &payload);
    }

    pub(crate) fn try_notify_abort_in_drop<H: McpRelayHook + 'static>(
        &mut self,
        hook: &Arc<Mutex<H>>,
        server: &McpServerIdentity,
        limits: &EndpointMcpLimits,
    ) {
        let Some(payload) = self.take_armed_utf8() else {
            return;
        };
        if let Ok(mut guard) = hook.try_lock() {
            deliver_abort_notification(&mut *guard, server, limits, &payload);
        }
    }
}

pub(crate) fn next_request_token() -> u64 {
    NEXT_REQUEST_TOKEN.fetch_add(1, Ordering::Relaxed)
}

fn deliver_abort_notification<H: McpRelayHook + ?Sized>(
    hook: &mut H,
    server: &McpServerIdentity,
    limits: &EndpointMcpLimits,
    payload: &PendingRequestPayload,
) {
    let Ok(raw_frame) = std::str::from_utf8(&payload.raw_bytes) else {
        return;
    };
    if let Some(token) = payload.request_token {
        hook.on_client_request_aborted_tracked(server, raw_frame, limits, token);
    } else {
        hook.on_client_request_aborted(server, raw_frame, limits);
    }
}
