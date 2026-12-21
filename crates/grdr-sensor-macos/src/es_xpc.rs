// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Typed Rust seam matching `platform/macos/EndpointSecurityExtension/XpcBridge.swift`
//! (`GrdrSensorXpcProtocol`) and `GrdrEsConcern` raw values in `EsEventAdapter.swift`.
//!
//! No live `NSXPCConnection` transport is shipped in this crate yet; that transport
//! requires macOS Xcode / `objc2` builds and Apple Endpoint Security entitlements.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::MacOsSensorError;
use crate::brand::MacOsLimitsSnapshot;
use crate::ffi_types::GRDR_MACOS_ABI_VERSION;

/// Canonical camelCase raw values from Swift `enum GrdrEsConcern` in `EsEventAdapter.swift`.
pub const REQUIRED_ES_CONCERN_KEYS: [&str; 4] = [
    "recorder",
    "execAuthorizer",
    "protectedPathGuard",
    "selfProtection",
];
/// Matches `GrdrMacTokenLookupOutC.session_id: [u8; 128]`.
pub const MAX_REGISTER_SESSION_ID_BYTES: usize = 128;
/// Matches `GrdrMacTokenLookupOutC.agent_name: [u8; 64]`.
pub const MAX_REGISTER_AGENT_NAME_BYTES: usize = 64;
/// Upper bound on human-readable degraded/error reason strings.
pub const MAX_DEGRADED_REASON_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsAgentRootRegistration {
    pub pid: u32,
    pub pidversion: u32,
    pub uid: u32,
    pub session_id: String,
    pub agent_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EsXpcAttachmentState {
    NotAttached,
    Attached {
        abi_version: u32,
        client_statuses: BTreeMap<String, String>,
    },
    AbiMismatch {
        expected: u32,
        actual: u32,
    },
    Degraded {
        reason: String,
    },
}

/// Rust counterpart to Swift's `@objc protocol GrdrSensorXpcProtocol`.
pub trait EsXpcClient: Send {
    fn ping(&mut self) -> Result<bool, MacOsSensorError>;
    fn fetch_abi_version(&mut self) -> Result<u32, MacOsSensorError>;
    fn fetch_es_client_statuses(&mut self) -> Result<BTreeMap<String, String>, MacOsSensorError>;
    fn push_binary_floor_table(
        &mut self,
        floor_bin: &[u8],
        epoch: u64,
        default_deny: bool,
    ) -> Result<(bool, u64), MacOsSensorError>;
    fn register_agent_root(
        &mut self,
        request: &EsAgentRootRegistration,
    ) -> Result<bool, MacOsSensorError>;
    fn drain_telemetry(&mut self, max_events: u32) -> Result<Vec<Vec<u8>>, MacOsSensorError>;
}

/// Truncates `input` on a UTF-8 character boundary to at most `max_bytes`.
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Shared validator ensuring ABI compatibility and that all four canonical
/// `GrdrEsConcern` keys report `"active"` (with no inactive extra keys).
pub fn validate_es_attachment(
    abi_version: u32,
    client_statuses: &BTreeMap<String, String>,
) -> EsXpcAttachmentState {
    if abi_version != GRDR_MACOS_ABI_VERSION {
        return EsXpcAttachmentState::AbiMismatch {
            expected: GRDR_MACOS_ABI_VERSION,
            actual: abi_version,
        };
    }
    let mut problems = Vec::new();
    for required in REQUIRED_ES_CONCERN_KEYS {
        match client_statuses.get(required).map(String::as_str) {
            Some("active") => {}
            Some(status) => problems.push(format!("{required}={status}")),
            None => problems.push(format!("{required}=missing")),
        }
    }
    for (concern, status) in client_statuses {
        if !REQUIRED_ES_CONCERN_KEYS.contains(&concern.as_str()) && status != "active" {
            problems.push(format!("{concern}={status}"));
        }
    }
    if problems.is_empty() {
        EsXpcAttachmentState::Attached {
            abi_version,
            client_statuses: client_statuses.clone(),
        }
    } else {
        EsXpcAttachmentState::Degraded {
            reason: truncate_utf8_bytes(&problems.join(", "), MAX_DEGRADED_REASON_BYTES),
        }
    }
}

/// Manages attachment verification and enforces ABI, client-health, and frame
/// bounds before forwarding mutations or telemetry drains to the ES extension.
#[derive(Debug)]
pub struct EsXpcBridge<C> {
    client: C,
    state: EsXpcAttachmentState,
}

impl<C: EsXpcClient> EsXpcBridge<C> {
    pub fn new(client: C) -> Self {
        Self {
            client,
            state: EsXpcAttachmentState::NotAttached,
        }
    }

    pub fn state(&self) -> &EsXpcAttachmentState {
        &self.state
    }

    pub fn is_attached(&self) -> bool {
        matches!(self.state, EsXpcAttachmentState::Attached { .. })
    }

    pub fn detach(&mut self) {
        self.state = EsXpcAttachmentState::NotAttached;
    }

    /// Verifies reachability, ABI compatibility, and that all four ES clients are `active`.
    pub fn attach(&mut self) -> Result<EsXpcAttachmentState, MacOsSensorError> {
        let reachable = match self.client.ping() {
            Ok(ok) => ok,
            Err(err) => {
                self.state = EsXpcAttachmentState::NotAttached;
                return Err(err);
            }
        };
        if !reachable {
            self.state = EsXpcAttachmentState::NotAttached;
            return Ok(self.state.clone());
        }

        let actual_abi = match self.client.fetch_abi_version() {
            Ok(abi) => abi,
            Err(err) => {
                self.state = EsXpcAttachmentState::NotAttached;
                return Err(err);
            }
        };
        if actual_abi != GRDR_MACOS_ABI_VERSION {
            self.state = EsXpcAttachmentState::AbiMismatch {
                expected: GRDR_MACOS_ABI_VERSION,
                actual: actual_abi,
            };
            return Ok(self.state.clone());
        }

        let client_statuses = match self.client.fetch_es_client_statuses() {
            Ok(statuses) => statuses,
            Err(err) => {
                self.state = EsXpcAttachmentState::NotAttached;
                return Err(err);
            }
        };
        self.state = validate_es_attachment(actual_abi, &client_statuses);
        Ok(self.state.clone())
    }

    pub fn push_binary_floor_table(
        &mut self,
        floor_bin: &[u8],
        epoch: u64,
        default_deny: bool,
    ) -> Result<(bool, u64), MacOsSensorError> {
        self.require_attached("push_binary_floor_table")?;
        let limits = MacOsLimitsSnapshot::try_embedded()?;
        if floor_bin.len() > limits.ipc_max_frame_bytes {
            return Err(MacOsSensorError::Source(format!(
                "binary floor table {} bytes exceeds IPC cap {}",
                floor_bin.len(),
                limits.ipc_max_frame_bytes
            )));
        }
        self.client
            .push_binary_floor_table(floor_bin, epoch, default_deny)
            .inspect_err(|_| {
                self.state = EsXpcAttachmentState::NotAttached;
            })
    }

    pub fn register_agent_root(
        &mut self,
        request: &EsAgentRootRegistration,
    ) -> Result<bool, MacOsSensorError> {
        self.require_attached("register_agent_root")?;
        if request.pid == 0 {
            return Err(MacOsSensorError::Source(
                "register_agent_root requires non-zero pid".to_string(),
            ));
        }
        validate_registration_field(
            "session_id",
            &request.session_id,
            MAX_REGISTER_SESSION_ID_BYTES,
        )?;
        validate_registration_field(
            "agent_name",
            &request.agent_name,
            MAX_REGISTER_AGENT_NAME_BYTES,
        )?;
        self.client.register_agent_root(request).inspect_err(|_| {
            self.state = EsXpcAttachmentState::NotAttached;
        })
    }

    pub fn drain_telemetry(&mut self, max_events: u32) -> Result<Vec<Vec<u8>>, MacOsSensorError> {
        self.require_attached("drain_telemetry")?;
        if max_events == 0 {
            return Ok(Vec::new());
        }
        let limits = MacOsLimitsSnapshot::try_embedded()?;
        let batch_cap = u32::try_from(limits.max_callback_batch).unwrap_or(u32::MAX);
        let effective_max = max_events.min(batch_cap);
        let records = self
            .client
            .drain_telemetry(effective_max)
            .inspect_err(|_| {
                self.state = EsXpcAttachmentState::NotAttached;
            })?;
        let mut bounded = Vec::with_capacity(records.len().min(effective_max as usize));
        let mut total_bytes = 0_usize;
        for record in records.into_iter().take(effective_max as usize) {
            let Some(next_total) = total_bytes.checked_add(record.len()) else {
                self.state = EsXpcAttachmentState::NotAttached;
                return Err(MacOsSensorError::Source(
                    "drained ES telemetry byte size overflow".to_string(),
                ));
            };
            if next_total > limits.ipc_max_frame_bytes {
                self.state = EsXpcAttachmentState::NotAttached;
                return Err(MacOsSensorError::Source(format!(
                    "drained ES telemetry exceeds IPC cap {}",
                    limits.ipc_max_frame_bytes
                )));
            }
            total_bytes = next_total;
            bounded.push(record);
        }
        Ok(bounded)
    }

    fn require_attached(&self, op: &str) -> Result<(), MacOsSensorError> {
        match &self.state {
            EsXpcAttachmentState::Attached { .. } => Ok(()),
            EsXpcAttachmentState::NotAttached => Err(MacOsSensorError::Source(format!(
                "ES XPC {op} refused while extension is not attached"
            ))),
            EsXpcAttachmentState::AbiMismatch { expected, actual } => {
                Err(MacOsSensorError::Source(format!(
                    "ES XPC {op} refused due to ABI mismatch (expected {expected}, got {actual})"
                )))
            }
            EsXpcAttachmentState::Degraded { reason } => Err(MacOsSensorError::Source(format!(
                "ES XPC {op} refused while extension is degraded: {reason}"
            ))),
        }
    }
}

fn validate_registration_field(
    field: &str,
    value: &str,
    max_bytes: usize,
) -> Result<(), MacOsSensorError> {
    if value.is_empty()
        || value != value.trim()
        || value.len() > max_bytes
        || value.chars().any(char::is_control)
    {
        return Err(MacOsSensorError::Source(format!(
            "register_agent_root field {field} must be trimmed, non-empty, control-free, and <= {max_bytes} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeXpcListener {
        reachable: bool,
        abi_version: u32,
        statuses: BTreeMap<String, String>,
        registered_roots: Vec<EsAgentRootRegistration>,
        floor_epoch: u64,
        last_floor: Vec<u8>,
        last_default_deny: bool,
        telemetry: VecDeque<Vec<u8>>,
        last_max_events: u32,
        fail_next: bool,
    }

    impl FakeXpcListener {
        fn healthy() -> Self {
            let mut statuses = BTreeMap::new();
            for concern in REQUIRED_ES_CONCERN_KEYS {
                statuses.insert(concern.to_string(), "active".to_string());
            }
            Self {
                reachable: true,
                abi_version: GRDR_MACOS_ABI_VERSION,
                statuses,
                registered_roots: Vec::new(),
                floor_epoch: 0,
                last_floor: Vec::new(),
                last_default_deny: true,
                telemetry: VecDeque::new(),
                last_max_events: 0,
                fail_next: false,
            }
        }
    }

    impl EsXpcClient for FakeXpcListener {
        fn ping(&mut self) -> Result<bool, MacOsSensorError> {
            Ok(self.reachable)
        }

        fn fetch_abi_version(&mut self) -> Result<u32, MacOsSensorError> {
            Ok(self.abi_version)
        }

        fn fetch_es_client_statuses(
            &mut self,
        ) -> Result<BTreeMap<String, String>, MacOsSensorError> {
            Ok(self.statuses.clone())
        }

        fn push_binary_floor_table(
            &mut self,
            floor_bin: &[u8],
            epoch: u64,
            default_deny: bool,
        ) -> Result<(bool, u64), MacOsSensorError> {
            if self.fail_next {
                return Err(MacOsSensorError::Source("xpc disconnected".to_string()));
            }
            self.last_floor = floor_bin.to_vec();
            self.floor_epoch = self.floor_epoch.max(epoch);
            self.last_default_deny = default_deny;
            Ok((true, self.floor_epoch))
        }

        fn register_agent_root(
            &mut self,
            request: &EsAgentRootRegistration,
        ) -> Result<bool, MacOsSensorError> {
            if self.fail_next {
                return Err(MacOsSensorError::Source("xpc disconnected".to_string()));
            }
            self.registered_roots.push(request.clone());
            Ok(true)
        }

        fn drain_telemetry(&mut self, max_events: u32) -> Result<Vec<Vec<u8>>, MacOsSensorError> {
            if self.fail_next {
                return Err(MacOsSensorError::Source("xpc disconnected".to_string()));
            }
            self.last_max_events = max_events;
            let mut out = Vec::new();
            for _ in 0..max_events {
                let Some(item) = self.telemetry.pop_front() else {
                    break;
                };
                out.push(item);
            }
            Ok(out)
        }
    }

    fn valid_req() -> EsAgentRootRegistration {
        EsAgentRootRegistration {
            pid: 4242,
            pidversion: 7,
            uid: 501,
            session_id: "sess-1".to_string(),
            agent_name: "claude-code".to_string(),
        }
    }

    #[test]
    fn attach_register_push_floor_and_drain_round_trip() {
        let mut listener = FakeXpcListener::healthy();
        listener.telemetry.push_back(b"ev-1".to_vec());
        listener.telemetry.push_back(b"ev-2".to_vec());
        let mut bridge = EsXpcBridge::new(listener);

        assert!(bridge.drain_telemetry(1).is_err());

        let state = bridge.attach().expect("attach");
        assert!(matches!(
            state,
            EsXpcAttachmentState::Attached { abi_version, .. }
                if abi_version == GRDR_MACOS_ABI_VERSION
        ));
        assert!(bridge.is_attached());

        let req = valid_req();
        assert!(bridge.register_agent_root(&req).expect("register"));
        assert_eq!(
            bridge
                .push_binary_floor_table(b"floor-v1", 9, false)
                .expect("push floor"),
            (true, 9)
        );
        assert_eq!(
            bridge.drain_telemetry(1).expect("drain one"),
            vec![b"ev-1".to_vec()]
        );
        assert_eq!(
            bridge.drain_telemetry(u32::MAX).expect("drain capped"),
            vec![b"ev-2".to_vec()]
        );
        let batch_cap = u32::try_from(
            MacOsLimitsSnapshot::try_embedded()
                .expect("limits")
                .max_callback_batch,
        )
        .expect("u32");
        assert_eq!(bridge.client.last_max_events, batch_cap);
        assert!(bridge.drain_telemetry(0).expect("drain zero").is_empty());

        bridge.detach();
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);
        assert!(bridge.register_agent_root(&req).is_err());
    }

    #[test]
    fn refuses_unreachable_abi_mismatch_missing_snake_case_and_degraded() {
        let mut unreachable = FakeXpcListener::healthy();
        unreachable.reachable = false;
        let mut bridge = EsXpcBridge::new(unreachable);
        assert_eq!(
            bridge.attach().expect("ping false"),
            EsXpcAttachmentState::NotAttached
        );

        let mut bad_abi = FakeXpcListener::healthy();
        bad_abi.abi_version = GRDR_MACOS_ABI_VERSION.saturating_add(1);
        let mut bridge = EsXpcBridge::new(bad_abi);
        assert_eq!(
            bridge.attach().expect("abi mismatch"),
            EsXpcAttachmentState::AbiMismatch {
                expected: GRDR_MACOS_ABI_VERSION,
                actual: GRDR_MACOS_ABI_VERSION.saturating_add(1),
            }
        );

        let mut missing = FakeXpcListener::healthy();
        missing.statuses.remove("selfProtection");
        let mut bridge = EsXpcBridge::new(missing);
        assert!(matches!(
            bridge.attach().expect("missing"),
            EsXpcAttachmentState::Degraded { reason } if reason.contains("selfProtection=missing")
        ));

        let mut snake_case = FakeXpcListener::healthy();
        snake_case.statuses.clear();
        for k in [
            "recorder",
            "exec_authorizer",
            "protected_path_guard",
            "self_protection",
        ] {
            snake_case
                .statuses
                .insert(k.to_string(), "active".to_string());
        }
        let mut bridge = EsXpcBridge::new(snake_case);
        assert!(matches!(
            bridge.attach().expect("snake_case"),
            EsXpcAttachmentState::Degraded { reason } if reason.contains("execAuthorizer=missing")
        ));

        let mut stopped = FakeXpcListener::healthy();
        stopped
            .statuses
            .insert("execAuthorizer".to_string(), "x".repeat(400));
        let mut bridge = EsXpcBridge::new(stopped);
        assert!(matches!(
            bridge.attach().expect("degraded"),
            EsXpcAttachmentState::Degraded { reason }
                if reason.starts_with("execAuthorizer=") && reason.len() <= MAX_DEGRADED_REASON_BYTES
        ));
    }

    #[test]
    fn detaches_on_transport_errors_and_enforces_frame_and_field_bounds() {
        let mut bridge = EsXpcBridge::new(FakeXpcListener::healthy());
        assert!(bridge.attach().is_ok());
        bridge.client.fail_next = true;
        assert!(bridge.push_binary_floor_table(b"x", 1, true).is_err());
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);

        assert!(bridge.attach().is_ok());
        assert!(bridge.register_agent_root(&valid_req()).is_err());
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);

        assert!(bridge.attach().is_ok());
        assert!(bridge.drain_telemetry(1).is_err());
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);

        bridge.client.fail_next = false;
        assert!(bridge.attach().is_ok());
        let cap = MacOsLimitsSnapshot::try_embedded()
            .expect("limits")
            .ipc_max_frame_bytes;
        assert!(
            bridge
                .push_binary_floor_table(&vec![0u8; cap.saturating_add(1)], 1, true)
                .is_err()
        );
        bridge
            .client
            .telemetry
            .push_back(vec![0u8; cap.saturating_add(1)]);
        assert!(bridge.drain_telemetry(1).is_err());
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);
        assert!(bridge.attach().is_ok());

        for bad in [
            EsAgentRootRegistration {
                pid: 0,
                ..valid_req()
            },
            EsAgentRootRegistration {
                session_id: " sess".to_string(),
                ..valid_req()
            },
            EsAgentRootRegistration {
                session_id: "a\nb".to_string(),
                ..valid_req()
            },
            EsAgentRootRegistration {
                session_id: "s".repeat(MAX_REGISTER_SESSION_ID_BYTES.saturating_add(1)),
                ..valid_req()
            },
            EsAgentRootRegistration {
                agent_name: "a".repeat(MAX_REGISTER_AGENT_NAME_BYTES.saturating_add(1)),
                ..valid_req()
            },
        ] {
            assert!(bridge.register_agent_root(&bad).is_err());
        }
    }
}
