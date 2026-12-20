// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Typed Rust seam matching `platform/macos/EndpointSecurityExtension/XpcBridge.swift`
//! (`GrdrSensorXpcProtocol`).
//!
//! No live `NSXPCConnection` transport is shipped in this crate yet; that transport
//! requires macOS Xcode / `objc2` builds and Apple Endpoint Security entitlements.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::MacOsSensorError;
use crate::ffi_types::GRDR_MACOS_ABI_VERSION;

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

/// Manages attachment verification and enforces ABI and client-health checks
/// before forwarding mutations or telemetry drains to the ES extension.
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

    /// Verifies reachability, ABI compatibility, and that every reported ES client is `active`.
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
        self.state = classify_client_statuses(actual_abi, client_statuses);
        Ok(self.state.clone())
    }

    pub fn push_binary_floor_table(
        &mut self,
        floor_bin: &[u8],
        epoch: u64,
        default_deny: bool,
    ) -> Result<(bool, u64), MacOsSensorError> {
        self.require_attached("push_binary_floor_table")?;
        self.client
            .push_binary_floor_table(floor_bin, epoch, default_deny)
    }

    pub fn register_agent_root(
        &mut self,
        request: &EsAgentRootRegistration,
    ) -> Result<bool, MacOsSensorError> {
        self.require_attached("register_agent_root")?;
        if request.pid == 0 || request.session_id.is_empty() || request.agent_name.is_empty() {
            return Err(MacOsSensorError::Source(
                "register_agent_root requires non-zero pid, session_id, and agent_name".to_string(),
            ));
        }
        self.client.register_agent_root(request)
    }

    pub fn drain_telemetry(&mut self, max_events: u32) -> Result<Vec<Vec<u8>>, MacOsSensorError> {
        self.require_attached("drain_telemetry")?;
        if max_events == 0 {
            return Ok(Vec::new());
        }
        let mut records = self.client.drain_telemetry(max_events)?;
        records.truncate(max_events as usize);
        Ok(records)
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

fn classify_client_statuses(
    abi_version: u32,
    client_statuses: BTreeMap<String, String>,
) -> EsXpcAttachmentState {
    if client_statuses.is_empty() {
        return EsXpcAttachmentState::Degraded {
            reason: "endpoint security extension reported no client statuses".to_string(),
        };
    }
    let inactive: Vec<String> = client_statuses
        .iter()
        .filter(|(_, status)| !status.trim().eq_ignore_ascii_case("active"))
        .map(|(concern, status)| format!("{concern}={status}"))
        .collect();
    if inactive.is_empty() {
        EsXpcAttachmentState::Attached {
            abi_version,
            client_statuses,
        }
    } else {
        EsXpcAttachmentState::Degraded {
            reason: inactive.join(", "),
        }
    }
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
    }

    impl FakeXpcListener {
        fn healthy() -> Self {
            let mut statuses = BTreeMap::new();
            for concern in [
                "recorder",
                "exec_authorizer",
                "protected_path_guard",
                "self_protection",
            ] {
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
            self.last_floor = floor_bin.to_vec();
            self.floor_epoch = self.floor_epoch.max(epoch);
            self.last_default_deny = default_deny;
            Ok((true, self.floor_epoch))
        }

        fn register_agent_root(
            &mut self,
            request: &EsAgentRootRegistration,
        ) -> Result<bool, MacOsSensorError> {
            self.registered_roots.push(request.clone());
            Ok(true)
        }

        fn drain_telemetry(&mut self, max_events: u32) -> Result<Vec<Vec<u8>>, MacOsSensorError> {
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
            EsXpcAttachmentState::Attached { abi_version, .. } if abi_version == GRDR_MACOS_ABI_VERSION
        ));
        assert!(bridge.is_attached());

        let req = EsAgentRootRegistration {
            pid: 4242,
            pidversion: 7,
            uid: 501,
            session_id: "sess-1".to_string(),
            agent_name: "claude-code".to_string(),
        };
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
            bridge.drain_telemetry(4).expect("drain rest"),
            vec![b"ev-2".to_vec()]
        );
        assert!(bridge.drain_telemetry(0).expect("drain zero").is_empty());

        bridge.detach();
        assert_eq!(bridge.state(), &EsXpcAttachmentState::NotAttached);
        assert!(bridge.register_agent_root(&req).is_err());
    }

    #[test]
    fn refuses_unreachable_abi_mismatch_and_degraded_listeners() {
        let mut unreachable = FakeXpcListener::healthy();
        unreachable.reachable = false;
        let mut bridge = EsXpcBridge::new(unreachable);
        assert_eq!(
            bridge.attach().expect("ping false"),
            EsXpcAttachmentState::NotAttached
        );
        assert!(bridge.push_binary_floor_table(b"x", 1, true).is_err());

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
        assert!(bridge.drain_telemetry(4).is_err());

        let mut empty_statuses = FakeXpcListener::healthy();
        empty_statuses.statuses.clear();
        let mut bridge = EsXpcBridge::new(empty_statuses);
        assert!(matches!(
            bridge.attach().expect("empty statuses"),
            EsXpcAttachmentState::Degraded { .. }
        ));
        assert!(bridge.push_binary_floor_table(b"x", 1, true).is_err());

        let mut stopped = FakeXpcListener::healthy();
        stopped
            .statuses
            .insert("exec_authorizer".to_string(), "stopped".to_string());
        let mut bridge = EsXpcBridge::new(stopped);
        assert!(matches!(
            bridge.attach().expect("degraded"),
            EsXpcAttachmentState::Degraded { reason } if reason.contains("exec_authorizer=stopped")
        ));
        assert!(!bridge.is_attached());
        assert!(bridge.drain_telemetry(2).is_err());
    }

    #[test]
    fn rejects_invalid_agent_root_registration() {
        let mut bridge = EsXpcBridge::new(FakeXpcListener::healthy());
        assert!(bridge.attach().is_ok());
        let bad = EsAgentRootRegistration {
            pid: 0,
            pidversion: 1,
            uid: 501,
            session_id: "sess".to_string(),
            agent_name: "claude-code".to_string(),
        };
        assert!(bridge.register_agent_root(&bad).is_err());
    }
}
