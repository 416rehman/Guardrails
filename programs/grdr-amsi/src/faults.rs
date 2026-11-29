// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use grdr_sensor_windows::{PipeAccess, VerifiedPipeClient};
use grdr_windows_wire::amsi_frame::{
    AMSI_STATE_CRASH_COUNT, AMSI_STATE_CRASH_TIMESTAMPS, AMSI_STATE_LAST_TAMPER,
    AMSI_STATE_SELF_UNREGISTERED, AMSI_VERDICT_ALLOW, encode_fault_header, record_fault,
};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

use crate::config::AmsiConfig;
use crate::registration;
use crate::registry::{read_binary, set_binary, set_dword, set_qword};

static CIRCUIT_OPEN: AtomicBool = AtomicBool::new(false);
static PROCESS_FAULTS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn circuit_is_open() -> bool {
    CIRCUIT_OPEN.load(Ordering::Relaxed)
}

pub(crate) fn close_circuit() {
    CIRCUIT_OPEN.store(false, Ordering::Relaxed);
}

/// Storage for the rolling fault history shared by every process that loads the provider.
pub(crate) trait FaultStore {
    fn now_100ns(&self) -> u64;
    fn load(&self) -> Vec<u64>;
    /// False when the history cannot be persisted, which is the case for unelevated hosts.
    fn save(&self, ring: &[u64], tripped: bool, now_100ns: u64) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultDecision {
    Recorded,
    Tripped,
    NotPersisted,
}

pub(crate) fn apply_fault(
    store: &dyn FaultStore,
    window_100ns: u64,
    trip_count: usize,
) -> FaultDecision {
    let now = store.now_100ns();
    let (ring, tripped) = record_fault(&store.load(), now, window_100ns, trip_count);
    if !store.save(&ring, tripped, now) {
        return FaultDecision::NotPersisted;
    }
    if tripped {
        FaultDecision::Tripped
    } else {
        FaultDecision::Recorded
    }
}

struct RegistryFaultStore {
    state_subkey: String,
}

impl FaultStore for RegistryFaultStore {
    fn now_100ns(&self) -> u64 {
        let mut ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        #[allow(unsafe_code, reason = "Read the system time.")]
        // SAFETY: ft is a valid FILETIME the call fills in.
        unsafe {
            GetSystemTimeAsFileTime(&mut ft);
        }
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    fn load(&self) -> Vec<u64> {
        read_binary(&self.state_subkey, AMSI_STATE_CRASH_TIMESTAMPS)
            .map(|bytes| {
                bytes
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|chunk| u64::from_le_bytes(*chunk))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn save(&self, ring: &[u64], tripped: bool, now_100ns: u64) -> bool {
        let bytes: Vec<u8> = ring.iter().flat_map(|ts| ts.to_le_bytes()).collect();
        let count = u32::try_from(ring.len()).unwrap_or(u32::MAX);
        let mut ok = set_binary(&self.state_subkey, AMSI_STATE_CRASH_TIMESTAMPS, &bytes).is_ok()
            && set_dword(&self.state_subkey, AMSI_STATE_CRASH_COUNT, count).is_ok();
        if ok && tripped {
            ok = set_dword(&self.state_subkey, AMSI_STATE_SELF_UNREGISTERED, 1).is_ok()
                && set_qword(&self.state_subkey, AMSI_STATE_LAST_TAMPER, now_100ns).is_ok();
        }
        ok
    }
}

/// Handles one panic caught inside the provider.
///
/// A host that may write HKLM keeps the persistent history, and the third fault in the
/// window unregisters the provider. A host that cannot write it tells the daemon over the
/// verified pipe instead, so the daemon raises a tamper finding rather than the fault being
/// lost. Pipe timeouts and server checks never reach this path.
pub(crate) fn handle_provider_fault(config: &AmsiConfig) {
    let in_process = PROCESS_FAULTS
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    if in_process >= config.fault_trip_count {
        CIRCUIT_OPEN.store(true, Ordering::Relaxed);
    }
    let store = RegistryFaultStore {
        state_subkey: config.state_subkey(),
    };
    match apply_fault(&store, config.fault_window_100ns, config.fault_trip_count) {
        FaultDecision::Recorded => {}
        FaultDecision::Tripped => {
            CIRCUIT_OPEN.store(true, Ordering::Relaxed);
            if registration::unregister().is_err() {
                report_to_daemon(config);
            }
        }
        FaultDecision::NotPersisted => report_to_daemon(config),
    }
}

fn report_to_daemon(config: &AmsiConfig) {
    let Ok(client) = VerifiedPipeClient::connect(
        &config.pipe_name,
        &config.daemon_service,
        PipeAccess::ReadWrite,
        config.client_timeout_ms,
    ) else {
        return;
    };
    #[allow(
        unsafe_code,
        reason = "Read the id of this process for the fault report."
    )]
    // SAFETY: GetCurrentProcessId has no preconditions.
    let pid = unsafe { GetCurrentProcessId() };
    if client.write_all(&encode_fault_header(pid)) {
        let mut verdict = [0u8; 4];
        let _acknowledged =
            client.read_exact(&mut verdict) && verdict == AMSI_VERDICT_ALLOW.to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct MemoryStore {
        ring: RefCell<Vec<u64>>,
        now: Cell<u64>,
        writable: bool,
        tripped_seen: Cell<bool>,
    }

    impl MemoryStore {
        fn new(writable: bool) -> Self {
            Self {
                ring: RefCell::new(Vec::new()),
                now: Cell::new(100),
                writable,
                tripped_seen: Cell::new(false),
            }
        }
    }

    impl FaultStore for MemoryStore {
        fn now_100ns(&self) -> u64 {
            self.now.get()
        }

        fn load(&self) -> Vec<u64> {
            self.ring.borrow().clone()
        }

        fn save(&self, ring: &[u64], tripped: bool, _now: u64) -> bool {
            if !self.writable {
                return false;
            }
            *self.ring.borrow_mut() = ring.to_vec();
            self.tripped_seen.set(tripped);
            true
        }
    }

    #[test]
    fn third_fault_in_the_window_trips_and_old_faults_age_out() {
        let store = MemoryStore::new(true);
        assert_eq!(apply_fault(&store, 1_000, 3), FaultDecision::Recorded);
        store.now.set(200);
        assert_eq!(apply_fault(&store, 1_000, 3), FaultDecision::Recorded);
        store.now.set(300);
        assert_eq!(apply_fault(&store, 1_000, 3), FaultDecision::Tripped);
        assert!(store.tripped_seen.get());

        let aged = MemoryStore::new(true);
        aged.ring.borrow_mut().extend([10, 20]);
        aged.now.set(5_000);
        assert_eq!(apply_fault(&aged, 1_000, 3), FaultDecision::Recorded);
        assert_eq!(*aged.ring.borrow(), vec![5_000]);
    }

    #[test]
    fn an_unwritable_store_is_reported_not_silently_ignored() {
        let store = MemoryStore::new(false);
        assert_eq!(apply_fault(&store, 1_000, 3), FaultDecision::NotPersisted);
        assert_eq!(apply_fault(&store, 1_000, 3), FaultDecision::NotPersisted);
        assert!(
            store.ring.borrow().is_empty(),
            "nothing persisted, so no unregister"
        );
    }
}
