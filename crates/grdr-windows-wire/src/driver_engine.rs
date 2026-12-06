// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Pure `no_std` kernel driver state machines shared between the optional Windows kernel
//! driver and host tests: tracked agent process keys, in-kernel floor table matching,
//! IPC fault decision resolution and the boot-loop clean-uptime guard.

use core::fmt;

use crate::driver_path::{normalize_pattern_utf16, path_matches_floor_pattern_utf16};
use crate::driver_wire::{
    DRIVER_ACTION_ALL_FILES, DRIVER_ACTION_FILE_DELETE, DRIVER_ACTION_FILE_WRITE,
    DRIVER_FLOOR_PATTERN_MAX_BYTES, DRIVER_FLOOR_PATTERNS_CAP, DRIVER_FLOOR_TABLE_MAGIC,
    DRIVER_FLOOR_TABLE_VERSION, DRIVER_TRACKED_PIDS_CAP, DriverProcessKey, DriverWireVerdict,
    FloorPatternWire, FloorTableSyncMessage,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackInsertOutcome {
    Inserted,
    AlreadyTracked,
    ReplacedStalePid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorTableSource {
    SeededDefaults,
    DaemonSynced { generation: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorEvalOutcome {
    UntrackedProcessAllow,
    NoFloorHit,
    FloorMatched(DriverWireVerdict),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcFaultPolicy {
    FailOpen,
    FailClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonReplyOutcome {
    Verdict(DriverWireVerdict),
    TimeoutOrMalformed,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDecision {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGuardPhase {
    AwaitingCleanUptime,
    Healthy,
    DisabledByBootLoop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootLoadAction {
    RefuseLoadDisabled,
    PersistAndArmCleanUptimeTimer { next_count: u32, delay_secs: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverEngineError {
    InvalidProcessKey,
    TrackedTableFull,
    InvalidFloorTableMagic,
    UnsupportedFloorTableVersion(u32),
    StaleFloorGeneration { current: u32, incoming: u32 },
    TooManyFloorPatterns(u32),
    InvalidFloorPattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedProcessTable {
    slots: [Option<DriverProcessKey>; DRIVER_TRACKED_PIDS_CAP],
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FloorEntry {
    action_mask: u32,
    verdict: DriverWireVerdict,
    pattern_len: usize,
    pattern: [u8; DRIVER_FLOOR_PATTERN_MAX_BYTES],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelFloorTable {
    entries: [Option<FloorEntry>; DRIVER_FLOOR_PATTERNS_CAP],
    len: usize,
    source: FloorTableSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverBootGuardState {
    early_bugchecks: u32,
    max_early_bugchecks: u32,
    clean_uptime_reset_s: u64,
    phase: BootGuardPhase,
}

impl Default for TrackedProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TrackedProcessTable {
    pub const fn new() -> Self {
        Self {
            slots: [None; DRIVER_TRACKED_PIDS_CAP],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn capacity(&self) -> usize {
        DRIVER_TRACKED_PIDS_CAP
    }

    pub fn contains(&self, key: DriverProcessKey) -> bool {
        if !key.is_valid() {
            return false;
        }
        self.slots
            .iter()
            .flatten()
            .any(|slot| slot.pid == key.pid && slot.create_time_100ns == key.create_time_100ns)
    }

    pub fn insert(
        &mut self,
        key: DriverProcessKey,
    ) -> Result<TrackInsertOutcome, DriverEngineError> {
        if !key.is_valid() {
            return Err(DriverEngineError::InvalidProcessKey);
        }
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            match *slot {
                Some(existing)
                    if existing.pid == key.pid
                        && existing.create_time_100ns == key.create_time_100ns =>
                {
                    return Ok(TrackInsertOutcome::AlreadyTracked);
                }
                Some(existing) if existing.pid == key.pid => {
                    *slot = Some(key);
                    return Ok(TrackInsertOutcome::ReplacedStalePid);
                }
                Some(_) => {}
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
            }
        }
        let idx = free_idx.ok_or(DriverEngineError::TrackedTableFull)?;
        if let Some(slot) = self.slots.get_mut(idx) {
            *slot = Some(key);
            self.len = self.len.saturating_add(1);
            return Ok(TrackInsertOutcome::Inserted);
        }
        Err(DriverEngineError::TrackedTableFull)
    }

    pub fn remove(&mut self, key: DriverProcessKey) -> bool {
        if !key.is_valid() {
            return false;
        }
        for slot in &mut self.slots {
            if let Some(existing) = *slot
                && existing.pid == key.pid
                && existing.create_time_100ns == key.create_time_100ns
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    pub fn clear(&mut self) {
        self.slots = [None; DRIVER_TRACKED_PIDS_CAP];
        self.len = 0;
    }
}

impl FloorEntry {
    fn from_wire(wire: &FloorPatternWire) -> Result<Self, DriverEngineError> {
        let verdict = DriverWireVerdict::from_u32(wire.verdict)
            .ok_or(DriverEngineError::InvalidFloorPattern)?;
        let pattern_str = wire
            .pattern_str()
            .map_err(|_| DriverEngineError::InvalidFloorPattern)?;
        if wire.action_mask == 0 || normalize_pattern_utf16(pattern_str).is_none() {
            return Err(DriverEngineError::InvalidFloorPattern);
        }
        let bytes = pattern_str.as_bytes();
        let mut pattern = [0u8; DRIVER_FLOOR_PATTERN_MAX_BYTES];
        if let Some(dst) = pattern.get_mut(..bytes.len()) {
            dst.copy_from_slice(bytes);
        } else {
            return Err(DriverEngineError::InvalidFloorPattern);
        }
        Ok(Self {
            action_mask: wire.action_mask,
            verdict,
            pattern_len: bytes.len(),
            pattern,
        })
    }

    fn pattern_str(&self) -> &str {
        self.pattern
            .get(..self.pattern_len)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }
}

impl KernelFloorTable {
    pub const fn empty() -> Self {
        Self {
            entries: [None; DRIVER_FLOOR_PATTERNS_CAP],
            len: 0,
            source: FloorTableSource::SeededDefaults,
        }
    }

    /// The table a driver starts with before the daemon pushes its own: every `seed_patterns`
    /// entry denies all file access, and the product's data and program directories deny writes
    /// and deletes.
    pub fn new_seeded(
        seed_patterns: &[&str],
        brand_data_dir: &str,
        brand_program_dir: &str,
    ) -> Self {
        let mut table = Self::empty();
        for pattern in seed_patterns {
            let _ = table.push_seeded(DRIVER_ACTION_ALL_FILES, DriverWireVerdict::Deny, pattern);
        }
        let self_protect_mask = DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE;
        let mut data_buf = [0u8; DRIVER_FLOOR_PATTERN_MAX_BYTES];
        if let Some(path) = join_prefix_path(r"\ProgramData\", brand_data_dir, &mut data_buf) {
            let _ = table.push_seeded(self_protect_mask, DriverWireVerdict::Deny, path);
        }
        let mut prog_buf = [0u8; DRIVER_FLOOR_PATTERN_MAX_BYTES];
        if let Some(path) = join_prefix_path(r"\Program Files\", brand_program_dir, &mut prog_buf) {
            let _ = table.push_seeded(self_protect_mask, DriverWireVerdict::Deny, path);
        }
        table
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn source(&self) -> FloorTableSource {
        self.source
    }

    pub fn replace_from_sync(
        &mut self,
        msg: &FloorTableSyncMessage,
    ) -> Result<usize, DriverEngineError> {
        if msg.table_magic != DRIVER_FLOOR_TABLE_MAGIC {
            return Err(DriverEngineError::InvalidFloorTableMagic);
        }
        if msg.table_version != DRIVER_FLOOR_TABLE_VERSION {
            return Err(DriverEngineError::UnsupportedFloorTableVersion(
                msg.table_version,
            ));
        }
        if let FloorTableSource::DaemonSynced { generation } = self.source
            && msg.generation < generation
        {
            return Err(DriverEngineError::StaleFloorGeneration {
                current: generation,
                incoming: msg.generation,
            });
        }
        let count = usize::try_from(msg.pattern_count)
            .map_err(|_| DriverEngineError::TooManyFloorPatterns(msg.pattern_count))?;
        if count > DRIVER_FLOOR_PATTERNS_CAP {
            return Err(DriverEngineError::TooManyFloorPatterns(msg.pattern_count));
        }

        let mut next = [None; DRIVER_FLOOR_PATTERNS_CAP];
        for (dst, wire) in next.iter_mut().zip(msg.patterns.iter().take(count)) {
            *dst = Some(FloorEntry::from_wire(wire)?);
        }
        self.entries = next;
        self.len = count;
        self.source = FloorTableSource::DaemonSynced {
            generation: msg.generation,
        };
        Ok(count)
    }

    pub fn evaluate_paths_utf16(
        &self,
        action_mask: u32,
        primary_path: &[u16],
        secondary_path: &[u16],
    ) -> Option<DriverWireVerdict> {
        let mut best: Option<DriverWireVerdict> = None;
        for entry in self.entries.iter().take(self.len).flatten() {
            if (entry.action_mask & action_mask) == 0 {
                continue;
            }
            let pat = entry.pattern_str();
            let hit = path_matches_floor_pattern_utf16(primary_path, pat)
                || (!secondary_path.is_empty()
                    && path_matches_floor_pattern_utf16(secondary_path, pat));
            if hit {
                match entry.verdict {
                    DriverWireVerdict::Deny => return Some(DriverWireVerdict::Deny),
                    DriverWireVerdict::Ask => best = Some(DriverWireVerdict::Ask),
                    DriverWireVerdict::Allow => {
                        if best.is_none() {
                            best = Some(DriverWireVerdict::Allow);
                        }
                    }
                }
            }
        }
        best
    }

    pub fn evaluate_for_process(
        &self,
        tracked: &TrackedProcessTable,
        actor: DriverProcessKey,
        action_mask: u32,
        primary_path: &[u16],
        secondary_path: &[u16],
    ) -> FloorEvalOutcome {
        if !tracked.contains(actor) {
            return FloorEvalOutcome::UntrackedProcessAllow;
        }
        match self.evaluate_paths_utf16(action_mask, primary_path, secondary_path) {
            Some(verdict) => FloorEvalOutcome::FloorMatched(verdict),
            None => FloorEvalOutcome::NoFloorHit,
        }
    }

    fn push_seeded(
        &mut self,
        action_mask: u32,
        verdict: DriverWireVerdict,
        pattern: &str,
    ) -> Result<(), DriverEngineError> {
        let wire = FloorPatternWire::from_parts(action_mask, verdict, pattern)
            .map_err(|_| DriverEngineError::InvalidFloorPattern)?;
        let entry = FloorEntry::from_wire(&wire)?;
        let slot =
            self.entries
                .get_mut(self.len)
                .ok_or(DriverEngineError::TooManyFloorPatterns(
                    u32::try_from(self.len.saturating_add(1)).unwrap_or(u32::MAX),
                ))?;
        *slot = Some(entry);
        self.len = self.len.saturating_add(1);
        Ok(())
    }
}

impl DriverBootGuardState {
    pub const fn on_driver_load(
        persisted_count: u32,
        max_early_bugchecks: u32,
        clean_uptime_reset_s: u64,
    ) -> (Self, BootLoadAction) {
        if max_early_bugchecks == 0 || persisted_count >= max_early_bugchecks {
            let state = Self {
                early_bugchecks: persisted_count,
                max_early_bugchecks,
                clean_uptime_reset_s,
                phase: BootGuardPhase::DisabledByBootLoop,
            };
            return (state, BootLoadAction::RefuseLoadDisabled);
        }
        let next_count = persisted_count.saturating_add(1);
        let state = Self {
            early_bugchecks: next_count,
            max_early_bugchecks,
            clean_uptime_reset_s,
            phase: BootGuardPhase::AwaitingCleanUptime,
        };
        (
            state,
            BootLoadAction::PersistAndArmCleanUptimeTimer {
                next_count,
                delay_secs: clean_uptime_reset_s,
            },
        )
    }

    pub const fn phase(&self) -> BootGuardPhase {
        self.phase
    }

    pub const fn early_bugchecks(&self) -> u32 {
        self.early_bugchecks
    }

    pub const fn clean_uptime_reset_s(&self) -> u64 {
        self.clean_uptime_reset_s
    }

    pub const fn is_disabled(&self) -> bool {
        matches!(self.phase, BootGuardPhase::DisabledByBootLoop)
    }

    pub fn complete_clean_uptime_work_item(&mut self) -> Option<u32> {
        match self.phase {
            BootGuardPhase::AwaitingCleanUptime => {
                self.early_bugchecks = 0;
                self.phase = BootGuardPhase::Healthy;
                Some(0)
            }
            BootGuardPhase::Healthy | BootGuardPhase::DisabledByBootLoop => None,
        }
    }
}

impl fmt::Display for DriverEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProcessKey => {
                f.write_str("tracked process key requires non-zero pid and create_time_100ns")
            }
            Self::TrackedTableFull => f.write_str("tracked process table reached capacity"),
            Self::InvalidFloorTableMagic => f.write_str("floor table magic mismatch"),
            Self::UnsupportedFloorTableVersion(v) => {
                write!(f, "unsupported floor table version {v}")
            }
            Self::StaleFloorGeneration { current, incoming } => {
                write!(f, "floor generation {incoming} older than active {current}")
            }
            Self::TooManyFloorPatterns(n) => {
                write!(f, "floor table pattern count {n} exceeds capacity")
            }
            Self::InvalidFloorPattern => f.write_str("invalid floor table pattern"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DriverEngineError {}

/// One hooked operation: the acting process, the action bits and the paths it touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookAction<'a> {
    pub actor: DriverProcessKey,
    pub action_mask: u32,
    pub primary_path: &'a [u16],
    pub secondary_path: &'a [u16],
}

pub fn resolve_hook_verdict(
    tracked: &TrackedProcessTable,
    floor: &KernelFloorTable,
    action: HookAction<'_>,
    daemon_reply: Option<DaemonReplyOutcome>,
    fault_policy: IpcFaultPolicy,
) -> HookDecision {
    let floor_hit = match floor.evaluate_for_process(
        tracked,
        action.actor,
        action.action_mask,
        action.primary_path,
        action.secondary_path,
    ) {
        FloorEvalOutcome::UntrackedProcessAllow => return HookDecision::Allow,
        FloorEvalOutcome::FloorMatched(DriverWireVerdict::Deny) => return HookDecision::Deny,
        FloorEvalOutcome::FloorMatched(other) => Some(other),
        FloorEvalOutcome::NoFloorHit => None,
    };

    match daemon_reply {
        Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Deny)) => HookDecision::Deny,
        Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Ask)) => HookDecision::Ask,
        Some(DaemonReplyOutcome::Verdict(DriverWireVerdict::Allow)) => {
            if floor_hit == Some(DriverWireVerdict::Ask) {
                HookDecision::Ask
            } else {
                HookDecision::Allow
            }
        }
        Some(DaemonReplyOutcome::TimeoutOrMalformed | DaemonReplyOutcome::Disconnected) | None => {
            match fault_policy {
                IpcFaultPolicy::FailClosed => HookDecision::Deny,
                IpcFaultPolicy::FailOpen => {
                    if floor_hit == Some(DriverWireVerdict::Ask) {
                        HookDecision::Ask
                    } else {
                        HookDecision::Allow
                    }
                }
            }
        }
    }
}

fn join_prefix_path<'a>(
    prefix: &str,
    segment: &str,
    buf: &'a mut [u8; DRIVER_FLOOR_PATTERN_MAX_BYTES],
) -> Option<&'a str> {
    let seg = segment.trim().trim_matches(|c| c == '\\' || c == '/');
    if seg.is_empty() {
        return None;
    }
    let total = prefix.len().checked_add(seg.len())?;
    if total > DRIVER_FLOOR_PATTERN_MAX_BYTES {
        return None;
    }
    buf.get_mut(..prefix.len())?
        .copy_from_slice(prefix.as_bytes());
    buf.get_mut(prefix.len()..total)?
        .copy_from_slice(seg.as_bytes());
    core::str::from_utf8(buf.get(..total)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver_path::path_matches_floor_pattern_utf8;
    use crate::driver_wire::DRIVER_ACTION_FILE_READ;

    const TEST_SEEDS: &[&str] = &[".ssh/", ".gnupg/", "id_rsa", ".pem"];

    fn utf16(s: &str) -> std::vec::Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn floor_denies_apply_only_to_tracked_process_keys_not_recycled_pids_or_host_processes() {
        let mut tracked = TrackedProcessTable::new();
        let agent = DriverProcessKey::new(4000, 133_500_000_000_000_001);
        let recycled_host = DriverProcessKey::new(4000, 133_500_000_999_999_999);
        let other_host = DriverProcessKey::new(777, 133_500_000_000_000_005);

        assert_eq!(tracked.insert(agent), Ok(TrackInsertOutcome::Inserted));
        let floor = KernelFloorTable::new_seeded(TEST_SEEDS, "grdr", "Guardrails ADR");
        let ssh_key = utf16(r"\Device\HarddiskVolume3\Users\dev\.ssh\id_rsa");

        assert_eq!(
            floor.evaluate_for_process(&tracked, agent, DRIVER_ACTION_FILE_READ, &ssh_key, &[]),
            FloorEvalOutcome::FloorMatched(DriverWireVerdict::Deny)
        );
        assert_eq!(
            floor.evaluate_for_process(
                &tracked,
                recycled_host,
                DRIVER_ACTION_FILE_READ,
                &ssh_key,
                &[]
            ),
            FloorEvalOutcome::UntrackedProcessAllow
        );
        assert_eq!(
            resolve_hook_verdict(
                &tracked,
                &floor,
                HookAction {
                    actor: other_host,
                    action_mask: DRIVER_ACTION_FILE_READ,
                    primary_path: &ssh_key,
                    secondary_path: &[],
                },
                Some(DaemonReplyOutcome::Disconnected),
                IpcFaultPolicy::FailClosed,
            ),
            HookDecision::Allow
        );

        assert!(!tracked.remove(recycled_host));
        assert!(tracked.contains(agent));
        assert!(tracked.remove(agent));
        assert!(!tracked.contains(agent));
    }

    #[test]
    fn protected_directory_pattern_matches_object_itself_descendants_ads_and_rejects_siblings() {
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh",
            ".ssh/"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"\Device\HarddiskVolume3\Users\dev\.SSH\",
            ".ssh/"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh\id_rsa",
            ".ssh/"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh:Zone.Identifier",
            ".ssh/"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh.",
            ".ssh/"
        ));
        assert!(path_matches_floor_pattern_utf8(r"C:.ssh", ".ssh/"));
        assert!(!path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh_backup\id_rsa",
            ".ssh/"
        ));
        assert!(!path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.ssh.bak",
            ".ssh/"
        ));
        assert!(!path_matches_floor_pattern_utf8(
            r"C:\Users\dev\.sshkeys",
            ".ssh/"
        ));
    }

    #[test]
    fn file_patterns_are_case_insensitive_substrings_like_the_daemon_contains_lists() {
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\certs\Server.PEM",
            ".pem"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"C:\Users\dev\keys\id_rsa.pub",
            "id_rsa"
        ));
        assert!(path_matches_floor_pattern_utf8(
            r"C:/Users/dev/.aws/credentials",
            r".aws\credentials"
        ));
        assert!(!path_matches_floor_pattern_utf8(
            r"C:\Users\dev\notes.txt",
            ".pem"
        ));
        assert!(!path_matches_floor_pattern_utf8(r"C:\Users\dev", "/"));
        assert!(!path_matches_floor_pattern_utf8("id_rs", "id_rsa"));
    }

    #[test]
    fn rename_destination_and_self_protection_paths_are_enforced_for_tracked_agents() {
        let mut tracked = TrackedProcessTable::new();
        let agent = DriverProcessKey::new(5050, 133_500_000_000_000_050);
        assert_eq!(tracked.insert(agent), Ok(TrackInsertOutcome::Inserted));
        let floor = KernelFloorTable::new_seeded(TEST_SEEDS, "grdr", "Guardrails ADR");

        let benign_src = utf16(r"C:\Users\dev\work\tmp.txt");
        let protected_dst = utf16(r"C:\ProgramData\grdr");
        assert_eq!(
            floor.evaluate_for_process(
                &tracked,
                agent,
                DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE,
                &benign_src,
                &protected_dst,
            ),
            FloorEvalOutcome::FloorMatched(DriverWireVerdict::Deny)
        );

        let dir_delete_target = utf16(r"C:\Users\dev\.ssh");
        assert_eq!(
            floor.evaluate_for_process(
                &tracked,
                agent,
                DRIVER_ACTION_FILE_DELETE,
                &dir_delete_target,
                &[],
            ),
            FloorEvalOutcome::FloorMatched(DriverWireVerdict::Deny)
        );
    }

    #[test]
    fn boot_guard_does_not_reset_on_load_and_disables_after_two_early_bugchecks() {
        let (mut boot1, act1) = DriverBootGuardState::on_driver_load(0, 2, 600);
        assert_eq!(
            act1,
            BootLoadAction::PersistAndArmCleanUptimeTimer {
                next_count: 1,
                delay_secs: 600
            }
        );
        assert_eq!(boot1.phase(), BootGuardPhase::AwaitingCleanUptime);
        assert_eq!(boot1.early_bugchecks(), 1);

        let (boot2, act2) = DriverBootGuardState::on_driver_load(1, 2, 600);
        assert_eq!(
            act2,
            BootLoadAction::PersistAndArmCleanUptimeTimer {
                next_count: 2,
                delay_secs: 600
            }
        );
        assert_eq!(boot2.early_bugchecks(), 2);

        let (mut boot3, act3) = DriverBootGuardState::on_driver_load(2, 2, 600);
        assert_eq!(act3, BootLoadAction::RefuseLoadDisabled);
        assert!(boot3.is_disabled());
        assert_eq!(boot3.complete_clean_uptime_work_item(), None);

        assert_eq!(boot1.complete_clean_uptime_work_item(), Some(0));
        assert_eq!(boot1.phase(), BootGuardPhase::Healthy);
        assert_eq!(boot1.early_bugchecks(), 0);
        assert_eq!(boot1.complete_clean_uptime_work_item(), None);
    }

    #[test]
    fn floor_table_sync_replaces_rules_and_rejects_generation_rollback() {
        let mut floor = KernelFloorTable::new_seeded(TEST_SEEDS, "grdr", "Guardrails ADR");
        let p = FloorPatternWire::from_parts(
            DRIVER_ACTION_ALL_FILES,
            DriverWireVerdict::Deny,
            ".vault-token",
        )
        .expect("pattern");
        let sync5 = FloorTableSyncMessage::from_patterns(50, 5, &[p]).expect("sync");
        assert_eq!(floor.replace_from_sync(&sync5), Ok(1));
        assert_eq!(
            floor.source(),
            FloorTableSource::DaemonSynced { generation: 5 }
        );

        let sync4 = FloorTableSyncMessage::from_patterns(50, 4, &[p]).expect("sync");
        assert_eq!(
            floor.replace_from_sync(&sync4),
            Err(DriverEngineError::StaleFloorGeneration {
                current: 5,
                incoming: 4
            })
        );
    }
}
