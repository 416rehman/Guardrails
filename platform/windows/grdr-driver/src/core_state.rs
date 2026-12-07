// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pure `no_std` orchestration of the optional Windows kernel driver: lifecycle state,
//! single LocalSystem client session, tracked agent process keys, in-kernel floor table,
//! daemon message dispatch, hook verdict resolution and clean-uptime boot-loop guard.

use grdr_windows_wire::driver_engine::{
    BootGuardPhase, BootLoadAction, DaemonReplyOutcome, DriverBootGuardState, DriverEngineError,
    FloorEvalOutcome, FloorTableSource, HookAction, HookDecision, IpcFaultPolicy, KernelFloorTable,
    TrackedProcessTable, resolve_hook_verdict,
};
use grdr_windows_wire::driver_wire::{
    DRIVER_ACTION_EXEC, DRIVER_ACTION_FILE_DELETE, DRIVER_ACTION_FILE_WRITE,
    DRIVER_ACTION_NET_CONNECT, DRIVER_MAX_PATH_WCHARS, DRIVER_MAX_PAYLOAD_LEN, DriverFileSetInfoOp,
    DriverMessageKind, DriverProcessKey, DriverProtocolHeader, DriverTrackedPidOp,
    DriverVerdictReply, DriverWireError, DriverWireVerdict, FloorTableSyncMessage,
    TrackedPidSyncMessage, decode_floor_eval_request,
};

use crate::config::{
    BRAND_DATA_DIR, BRAND_PROGRAM_DIR, CLEAN_UPTIME_RESET_S, FLOOR_SEED_PATTERNS,
    MAX_EARLY_BUGCHECKS, REPLY_DEADLINE_MAX_MS, REPLY_DEADLINE_MS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverLifecycleState {
    Uninitialized,
    Active,
    Unloading,
    DisabledByBootLoop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientSessionState {
    Disconnected,
    Connected { daemon_pid: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectReject {
    NotLocalSystem,
    InvalidDaemonPid,
    AlreadyConnected,
    DriverInactive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpActionDecision {
    Permit,
    BlockHard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDispatchError {
    Wire(DriverWireError),
    Engine(DriverEngineError),
}

#[derive(Debug)]
pub struct DriverCoreState {
    lifecycle: DriverLifecycleState,
    boot_guard: DriverBootGuardState,
    client_session: ClientSessionState,
    fault_policy: IpcFaultPolicy,
    tracked: TrackedProcessTable,
    floor: KernelFloorTable,
}

impl Default for DriverCoreState {
    fn default() -> Self {
        Self::new()
    }
}

impl DriverCoreState {
    pub fn new() -> Self {
        let (boot_guard, _) =
            DriverBootGuardState::on_driver_load(0, MAX_EARLY_BUGCHECKS, CLEAN_UPTIME_RESET_S);
        Self {
            lifecycle: DriverLifecycleState::Uninitialized,
            boot_guard,
            client_session: ClientSessionState::Disconnected,
            fault_policy: IpcFaultPolicy::FailOpen,
            tracked: TrackedProcessTable::new(),
            floor: KernelFloorTable::new_seeded(
                FLOOR_SEED_PATTERNS,
                BRAND_DATA_DIR,
                BRAND_PROGRAM_DIR,
            ),
        }
    }

    pub fn start_with_boot_count(&mut self, persisted_count: u32) -> BootLoadAction {
        let (guard, action) = DriverBootGuardState::on_driver_load(
            persisted_count,
            MAX_EARLY_BUGCHECKS,
            CLEAN_UPTIME_RESET_S,
        );
        self.boot_guard = guard;
        match action {
            BootLoadAction::RefuseLoadDisabled => {
                self.lifecycle = DriverLifecycleState::DisabledByBootLoop;
            }
            BootLoadAction::PersistAndArmCleanUptimeTimer { .. } => {
                self.lifecycle = DriverLifecycleState::Active;
            }
        }
        action
    }

    pub fn complete_clean_uptime_work_item(&mut self) -> Option<u32> {
        self.boot_guard.complete_clean_uptime_work_item()
    }

    pub fn begin_unload(&mut self) {
        self.lifecycle = DriverLifecycleState::Unloading;
        self.client_session = ClientSessionState::Disconnected;
    }

    pub const fn lifecycle(&self) -> DriverLifecycleState {
        self.lifecycle
    }

    pub const fn boot_guard_phase(&self) -> BootGuardPhase {
        self.boot_guard.phase()
    }

    pub const fn client_session(&self) -> ClientSessionState {
        self.client_session
    }

    pub const fn fault_policy(&self) -> IpcFaultPolicy {
        self.fault_policy
    }

    pub fn set_fault_policy(&mut self, policy: IpcFaultPolicy) {
        self.fault_policy = policy;
    }

    pub const fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    pub const fn floor_source(&self) -> FloorTableSource {
        self.floor.source()
    }

    pub const fn floor_pattern_count(&self) -> usize {
        self.floor.len()
    }

    pub fn on_client_connect(
        &mut self,
        is_local_system: bool,
        daemon_pid: u32,
    ) -> Result<(), ConnectReject> {
        if self.lifecycle != DriverLifecycleState::Active {
            return Err(ConnectReject::DriverInactive);
        }
        if !is_local_system {
            return Err(ConnectReject::NotLocalSystem);
        }
        if daemon_pid == 0 {
            return Err(ConnectReject::InvalidDaemonPid);
        }
        if !matches!(self.client_session, ClientSessionState::Disconnected) {
            return Err(ConnectReject::AlreadyConnected);
        }
        self.client_session = ClientSessionState::Connected { daemon_pid };
        Ok(())
    }

    pub fn on_client_disconnect(&mut self) {
        self.client_session = ClientSessionState::Disconnected;
    }

    pub fn on_process_exit(&mut self, exiting: DriverProcessKey) -> bool {
        self.tracked.remove(exiting)
    }

    pub fn is_tracked(&self, actor: DriverProcessKey) -> bool {
        self.tracked.contains(actor)
    }

    pub fn should_query_daemon(&self, actor: DriverProcessKey) -> bool {
        if self.lifecycle != DriverLifecycleState::Active {
            return false;
        }
        let ClientSessionState::Connected { daemon_pid } = self.client_session else {
            return false;
        };
        if actor.pid == daemon_pid {
            return false;
        }
        self.tracked.contains(actor)
    }

    pub fn handle_daemon_message(
        &mut self,
        input: &[u8],
    ) -> Result<DriverVerdictReply, MessageDispatchError> {
        let header = DriverProtocolHeader::decode_le(input).map_err(MessageDispatchError::Wire)?;
        let kind = header
            .validate_with_bounds(DRIVER_MAX_PAYLOAD_LEN, REPLY_DEADLINE_MAX_MS)
            .map_err(MessageDispatchError::Wire)?;

        match kind {
            DriverMessageKind::TrackedPidSync => {
                let msg = TrackedPidSyncMessage::decode_le(input, REPLY_DEADLINE_MAX_MS)
                    .map_err(MessageDispatchError::Wire)?;
                let op = DriverTrackedPidOp::from_u32(msg.op).ok_or(MessageDispatchError::Wire(
                    DriverWireError::InvalidTrackedPidOp(msg.op),
                ))?;
                match op {
                    DriverTrackedPidOp::Add => {
                        let _ = self
                            .tracked
                            .insert(msg.process_key)
                            .map_err(MessageDispatchError::Engine)?;
                    }
                    DriverTrackedPidOp::Remove => {
                        let _ = self.tracked.remove(msg.process_key);
                    }
                    DriverTrackedPidOp::ClearAll => {
                        self.tracked.clear();
                    }
                }
                Ok(DriverVerdictReply::new(
                    DriverMessageKind::TrackedPidSync,
                    REPLY_DEADLINE_MS,
                    DriverWireVerdict::Allow,
                    0,
                ))
            }
            DriverMessageKind::FloorTableSync => {
                let msg = FloorTableSyncMessage::decode_le(input, REPLY_DEADLINE_MAX_MS)
                    .map_err(MessageDispatchError::Wire)?;
                let _ = self
                    .floor
                    .replace_from_sync(&msg)
                    .map_err(MessageDispatchError::Engine)?;
                Ok(DriverVerdictReply::new(
                    DriverMessageKind::FloorTableSync,
                    REPLY_DEADLINE_MS,
                    DriverWireVerdict::Allow,
                    0,
                ))
            }
            DriverMessageKind::FloorVerdict => {
                let req = decode_floor_eval_request(input, REPLY_DEADLINE_MAX_MS)
                    .map_err(MessageDispatchError::Wire)?;
                let mut units = [0u16; DRIVER_MAX_PATH_WCHARS];
                let mut len = 0usize;
                for unit in req.target.encode_utf16() {
                    let slot = units.get_mut(len).ok_or(MessageDispatchError::Wire(
                        DriverWireError::InvalidPathBytes(
                            u32::try_from(req.target.len()).unwrap_or(u32::MAX),
                        ),
                    ))?;
                    *slot = unit;
                    len = len.saturating_add(1);
                }
                let path = units.get(..len).unwrap_or(&[]);
                let verdict = self
                    .floor
                    .evaluate_paths_utf16(req.action_mask, path, &[])
                    .unwrap_or(DriverWireVerdict::Allow);
                Ok(DriverVerdictReply::new(
                    DriverMessageKind::FloorVerdict,
                    REPLY_DEADLINE_MS,
                    verdict,
                    0,
                ))
            }
            other => Err(MessageDispatchError::Wire(
                DriverWireError::UnexpectedMessageKind {
                    expected: DriverMessageKind::FloorTableSync.as_u32(),
                    found: other.as_u32(),
                },
            )),
        }
    }

    pub fn evaluate_file_pre_create(
        &self,
        actor: DriverProcessKey,
        action_mask: u32,
        target_utf16: &[u16],
        daemon_reply: Option<DaemonReplyOutcome>,
    ) -> HookDecision {
        if self.lifecycle != DriverLifecycleState::Active {
            return HookDecision::Allow;
        }
        resolve_hook_verdict(
            &self.tracked,
            &self.floor,
            HookAction {
                actor,
                action_mask,
                primary_path: target_utf16,
                secondary_path: &[],
            },
            daemon_reply,
            self.fault_policy,
        )
    }

    pub fn evaluate_file_set_info(
        &self,
        actor: DriverProcessKey,
        op: DriverFileSetInfoOp,
        source_utf16: &[u16],
        dest_utf16: &[u16],
        daemon_reply: Option<DaemonReplyOutcome>,
    ) -> HookDecision {
        if self.lifecycle != DriverLifecycleState::Active || op == DriverFileSetInfoOp::None {
            return HookDecision::Allow;
        }
        let action_mask = match op {
            DriverFileSetInfoOp::Delete => DRIVER_ACTION_FILE_DELETE,
            DriverFileSetInfoOp::Rename => DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE,
            DriverFileSetInfoOp::HardLink => DRIVER_ACTION_FILE_WRITE,
            DriverFileSetInfoOp::None => return HookDecision::Allow,
        };
        resolve_hook_verdict(
            &self.tracked,
            &self.floor,
            HookAction {
                actor,
                action_mask,
                primary_path: source_utf16,
                secondary_path: dest_utf16,
            },
            daemon_reply,
            self.fault_policy,
        )
    }

    pub fn evaluate_process_create(
        &self,
        actor: DriverProcessKey,
        image_utf16: &[u16],
        daemon_reply: Option<DaemonReplyOutcome>,
    ) -> HookDecision {
        if self.lifecycle != DriverLifecycleState::Active {
            return HookDecision::Allow;
        }
        resolve_hook_verdict(
            &self.tracked,
            &self.floor,
            HookAction {
                actor,
                action_mask: DRIVER_ACTION_EXEC,
                primary_path: image_utf16,
                secondary_path: &[],
            },
            daemon_reply,
            self.fault_policy,
        )
    }

    pub fn evaluate_wfp_connect(
        &self,
        actor: DriverProcessKey,
        daemon_reply: Option<DaemonReplyOutcome>,
    ) -> WfpActionDecision {
        if self.lifecycle != DriverLifecycleState::Active {
            return WfpActionDecision::Permit;
        }
        match self.floor.evaluate_for_process(
            &self.tracked,
            actor,
            DRIVER_ACTION_NET_CONNECT,
            &[],
            &[],
        ) {
            FloorEvalOutcome::UntrackedProcessAllow => return WfpActionDecision::Permit,
            FloorEvalOutcome::FloorMatched(DriverWireVerdict::Deny) => {
                return WfpActionDecision::BlockHard;
            }
            FloorEvalOutcome::FloorMatched(_) | FloorEvalOutcome::NoFloorHit => {}
        }
        match daemon_reply {
            Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Deny)) => {
                WfpActionDecision::BlockHard
            }
            Some(DaemonReplyOutcome::TimeoutOrMalformed | DaemonReplyOutcome::Disconnected)
                if self.fault_policy == IpcFaultPolicy::FailClosed =>
            {
                WfpActionDecision::BlockHard
            }
            _ => WfpActionDecision::Permit,
        }
    }
}

#[cfg(test)]
mod tests {
    use grdr_windows_wire::driver_wire::{
        DRIVER_ACTION_ALL_FILES, DRIVER_ACTION_FILE_READ, DRIVER_TRACKED_PID_SYNC_BYTES,
        FloorPatternWire,
    };

    use super::*;

    fn utf16(s: &str) -> std::vec::Vec<u16> {
        s.encode_utf16().collect()
    }

    fn sync_pid(state: &mut DriverCoreState, key: DriverProcessKey, op: DriverTrackedPidOp) {
        let msg = TrackedPidSyncMessage::new(REPLY_DEADLINE_MS, key, op, 0);
        let mut buf = [0u8; DRIVER_TRACKED_PID_SYNC_BYTES];
        let n = msg.encode_le(&mut buf).expect("encode pid sync");
        let reply = state
            .handle_daemon_message(&buf[..n])
            .expect("dispatch pid sync");
        assert_eq!(reply.verdict, DriverWireVerdict::Allow.as_u32());
    }

    #[test]
    fn boot_guard_enforces_clean_uptime_before_reset_and_disables_after_two_loads() {
        let mut drv = DriverCoreState::new();
        assert_eq!(
            drv.start_with_boot_count(0),
            BootLoadAction::PersistAndArmCleanUptimeTimer {
                next_count: 1,
                delay_secs: CLEAN_UPTIME_RESET_S,
            }
        );
        assert_eq!(drv.lifecycle(), DriverLifecycleState::Active);
        assert_eq!(drv.boot_guard_phase(), BootGuardPhase::AwaitingCleanUptime);
        assert_eq!(drv.complete_clean_uptime_work_item(), Some(0));
        assert_eq!(drv.boot_guard_phase(), BootGuardPhase::Healthy);

        let mut tripped = DriverCoreState::new();
        assert_eq!(
            tripped.start_with_boot_count(MAX_EARLY_BUGCHECKS),
            BootLoadAction::RefuseLoadDisabled
        );
        assert_eq!(
            tripped.lifecycle(),
            DriverLifecycleState::DisabledByBootLoop
        );
        assert_eq!(
            tripped.on_client_connect(true, 100),
            Err(ConnectReject::DriverInactive)
        );
    }

    #[test]
    fn single_system_client_session_and_daemon_self_deadlock_exclusion() {
        let mut drv = DriverCoreState::new();
        let _ = drv.start_with_boot_count(0);
        assert_eq!(
            drv.on_client_connect(false, 500),
            Err(ConnectReject::NotLocalSystem)
        );
        assert_eq!(
            drv.on_client_connect(true, 0),
            Err(ConnectReject::InvalidDaemonPid)
        );
        assert_eq!(drv.on_client_connect(true, 500), Ok(()));
        assert_eq!(
            drv.on_client_connect(true, 501),
            Err(ConnectReject::AlreadyConnected)
        );

        let daemon_key = DriverProcessKey::new(500, 133_500_000_000_000_500);
        let agent_key = DriverProcessKey::new(4200, 133_500_000_000_004_200);
        sync_pid(&mut drv, daemon_key, DriverTrackedPidOp::Add);
        sync_pid(&mut drv, agent_key, DriverTrackedPidOp::Add);
        assert!(!drv.should_query_daemon(daemon_key));
        assert!(drv.should_query_daemon(agent_key));

        drv.on_client_disconnect();
        assert_eq!(drv.client_session(), ClientSessionState::Disconnected);
        assert_eq!(drv.tracked_count(), 2);
    }

    #[test]
    fn tracked_agent_hooks_enforce_file_create_set_info_process_and_wfp_while_sparing_host() {
        let mut drv = DriverCoreState::new();
        let _ = drv.start_with_boot_count(0);
        drv.on_client_connect(true, 500).expect("daemon connect");
        drv.set_fault_policy(IpcFaultPolicy::FailClosed);

        let agent = DriverProcessKey::new(4200, 133_500_000_000_004_200);
        let recycled_host = DriverProcessKey::new(4200, 133_500_000_999_999_999);
        sync_pid(&mut drv, agent, DriverTrackedPidOp::Add);

        let ssh_dir = utf16(r"C:\Users\dev\.ssh");
        let benign = utf16(r"C:\Users\dev\repo\README.md");
        let prog_data = utf16(r"C:\ProgramData\grdr");

        assert_eq!(
            drv.evaluate_file_pre_create(agent, DRIVER_ACTION_FILE_READ, &ssh_dir, None),
            HookDecision::Deny
        );
        assert_eq!(
            drv.evaluate_file_pre_create(
                recycled_host,
                DRIVER_ACTION_FILE_READ,
                &ssh_dir,
                Some(DaemonReplyOutcome::Disconnected),
            ),
            HookDecision::Allow
        );

        assert_eq!(
            drv.evaluate_file_set_info(
                agent,
                DriverFileSetInfoOp::Rename,
                &benign,
                &prog_data,
                Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Allow)),
            ),
            HookDecision::Deny
        );
        assert_eq!(
            drv.evaluate_file_set_info(
                agent,
                DriverFileSetInfoOp::Delete,
                &ssh_dir,
                &[],
                Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Allow)),
            ),
            HookDecision::Deny
        );
        assert_eq!(
            drv.evaluate_file_set_info(
                agent,
                DriverFileSetInfoOp::HardLink,
                &benign,
                &ssh_dir,
                Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Allow)),
            ),
            HookDecision::Deny
        );

        assert_eq!(
            drv.evaluate_process_create(
                agent,
                &utf16(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"),
                Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Deny)),
            ),
            HookDecision::Deny
        );

        assert_eq!(
            drv.evaluate_wfp_connect(
                agent,
                Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Deny))
            ),
            WfpActionDecision::BlockHard
        );
        assert_eq!(
            drv.evaluate_wfp_connect(agent, Some(DaemonReplyOutcome::TimeoutOrMalformed)),
            WfpActionDecision::BlockHard
        );
        assert_eq!(
            drv.evaluate_wfp_connect(recycled_host, Some(DaemonReplyOutcome::TimeoutOrMalformed)),
            WfpActionDecision::Permit
        );

        assert!(!drv.on_process_exit(recycled_host));
        assert!(drv.is_tracked(agent));
        assert!(drv.on_process_exit(agent));
        assert!(!drv.is_tracked(agent));
    }

    #[test]
    fn daemon_floor_table_sync_updates_kernel_floor_and_rejects_rollback() {
        let mut drv = DriverCoreState::new();
        let _ = drv.start_with_boot_count(0);
        let agent = DriverProcessKey::new(7100, 133_500_000_000_007_100);
        sync_pid(&mut drv, agent, DriverTrackedPidOp::Add);

        let pat = FloorPatternWire::from_parts(
            DRIVER_ACTION_ALL_FILES,
            DriverWireVerdict::Deny,
            ".env.production",
        )
        .expect("pat");
        let sync3 =
            FloorTableSyncMessage::from_patterns(REPLY_DEADLINE_MS, 3, &[pat]).expect("sync");
        let mut buf = [0u8; 512];
        let n = sync3.encode_le(&mut buf).expect("encode");
        let reply = drv.handle_daemon_message(&buf[..n]).expect("apply sync");
        assert_eq!(reply.verdict, DriverWireVerdict::Allow.as_u32());
        assert_eq!(
            drv.floor_source(),
            FloorTableSource::DaemonSynced { generation: 3 }
        );
        assert_eq!(
            drv.evaluate_file_pre_create(
                agent,
                DRIVER_ACTION_FILE_READ,
                &utf16(r"C:\work\app\.env.production"),
                None,
            ),
            HookDecision::Deny
        );

        let sync2 =
            FloorTableSyncMessage::from_patterns(REPLY_DEADLINE_MS, 2, &[pat]).expect("sync");
        let n2 = sync2.encode_le(&mut buf).expect("encode");
        assert!(matches!(
            drv.handle_daemon_message(&buf[..n2]),
            Err(MessageDispatchError::Engine(
                DriverEngineError::StaleFloorGeneration {
                    current: 3,
                    incoming: 2
                }
            ))
        ));
    }
}
