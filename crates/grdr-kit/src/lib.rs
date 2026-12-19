// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Output-only Guardrails Agent Telemetry Kit (`grdr-kit`).
//!
//! Delivers typed `grdr.kit.v1alpha1` discovery and telemetry events through a single runtime API
//! (`Kit::start`, `Kit::subscribe`, `Kit::stop`, `version`) with P8 privacy defaults enabled and
//! bounded per-subscriber delivery queues.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use grdr_ports::{Clock, LocalFsPort};

pub mod config;
pub mod declaration;
pub mod discovery;
mod discovery_probe;
pub mod error;
pub mod filter;
mod os_fs;
pub mod queue;
mod queue_gaps;
mod runtime;
pub mod source;

pub use config::{
    CatalogueSource, DiscoveryRoots, DiscoverySourceConfig, KitConfig, KitSourceSpec,
};
pub use declaration::{AGENT_DECLARATION_SIGNING_DOMAIN, SignedAgentDeclaration};
pub use error::{
    CODE_ABI_MISMATCH, CODE_CAPTURE_FILTER, CODE_CONFIG_REJECTED, CODE_DECLARATION_INVALID,
    CODE_DISCOVERY, CODE_INTERNAL, CODE_INVALID_ARGUMENT, CODE_INVALID_STATE, CODE_LIMITS,
    CODE_RESOURCE_EXCEEDED, KitError,
};
pub use grdr_discover::abom::AgentDeclaration;
pub use grdr_discover::abom_decl::{AgentDeclarationToml, DeclaredToolSpec};
pub use grdr_kit_schema::{
    AgentDetected, AgentDiscoveryKind, AgentRemovalReason, AgentRemoved, CaptureLevel, ChannelKind,
    ControlPoint, ExecutableRef, KitEvent, KitHealth, KitHealthKind, KitIdentity, KitSourceGap,
    PathClass, PathRef, Redaction, kit_event,
};
pub use queue::KitReceiver;

use os_fs::ReadOnlyOsFs;
use runtime::{RuntimeInstance, SystemKitClock, spawn_runtime};

/// Packed C/FFI ABI version (`(major << 16) | minor`) exported by `grdr-kit` (`docs/spec/telemetry-kit/c-abi.md`).
pub const KIT_ABI_VERSION: u32 = 0x0000_0001;

thread_local! {
    static ACTIVE_CALLBACK_RUNTIMES: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Explicit runtime lifecycle state (`grdr-structure` S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitLifecycle {
    Stopped,
    Running,
    Stopping,
}

/// Handle returned when registering a callback subscriber via [`Kit::subscribe_callback`].
pub struct SubscriptionHandle {
    _marker: (),
}

struct KitInner {
    transition: Mutex<()>,
    lifecycle: Mutex<KitLifecycle>,
    runtime: Mutex<Option<RuntimeInstance>>,
    callbacks: Mutex<Vec<JoinHandle<()>>>,
}

/// Running or stopped Guardrails telemetry kit runtime instance.
pub struct Kit {
    inner: Arc<KitInner>,
}

struct CallbackRuntimeGuard {
    id: u64,
}

impl Drop for CallbackRuntimeGuard {
    fn drop(&mut self) {
        ACTIVE_CALLBACK_RUNTIMES.with(|ids| {
            let mut list = ids.borrow_mut();
            if let Some(pos) = list.iter().rposition(|x| *x == self.id) {
                list.remove(pos);
            }
        });
    }
}

impl Kit {
    /// Starts the telemetry kit runtime using the host OS filesystem and system clock.
    pub fn start(config: KitConfig) -> Result<Self, KitError> {
        let fs: Arc<dyn LocalFsPort> = Arc::new(ReadOnlyOsFs);
        let clock: Arc<dyn Clock> = Arc::new(SystemKitClock {
            origin: Instant::now(),
        });
        Self::start_with_ports(config, fs, clock)
    }

    /// Starts the telemetry kit runtime using injected filesystem and clock ports.
    pub fn start_with_ports(
        config: KitConfig,
        fs: Arc<dyn LocalFsPort>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, KitError> {
        let runtime = spawn_runtime(config, fs, clock)?;
        Ok(Self {
            inner: Arc::new(KitInner {
                transition: Mutex::new(()),
                lifecycle: Mutex::new(KitLifecycle::Running),
                runtime: Mutex::new(Some(runtime)),
                callbacks: Mutex::new(Vec::new()),
            }),
        })
    }

    /// Returns the current lifecycle state of this [`Kit`] instance.
    #[must_use]
    pub fn state(&self) -> KitLifecycle {
        self.inner
            .lifecycle
            .lock()
            .map(|guard| *guard)
            .unwrap_or(KitLifecycle::Stopped)
    }

    /// Subscribes a bounded pulling receiver (`KitReceiver`) while the kit is running.
    pub fn subscribe(&self) -> Result<KitReceiver, KitError> {
        let state = self
            .inner
            .lifecycle
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "lifecycle lock poisoned".to_owned(),
            })?;
        if *state != KitLifecycle::Running {
            return Err(KitError::InvalidState {
                detail: format!("subscribe requires Running state, found {:?}", *state),
            });
        }
        let runtime_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
            detail: "runtime lock poisoned".to_owned(),
        })?;
        let Some(rt) = runtime_guard.as_ref() else {
            return Err(KitError::InvalidState {
                detail: "kit runtime is not active".to_owned(),
            });
        };
        rt.hub.subscribe()
    }

    /// Subscribes a synchronous callback executed sequentially on a kit-owned delivery thread.
    pub fn subscribe_callback<F>(&self, mut callback: F) -> Result<SubscriptionHandle, KitError>
    where
        F: FnMut(&KitEvent) + Send + 'static,
    {
        let state = self
            .inner
            .lifecycle
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "lifecycle lock poisoned".to_owned(),
            })?;
        if *state != KitLifecycle::Running {
            return Err(KitError::InvalidState {
                detail: format!(
                    "subscribe_callback requires Running state, found {:?}",
                    *state
                ),
            });
        }
        let (receiver, runtime_id, stop_signal) = {
            let rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
                detail: "runtime lock poisoned".to_owned(),
            })?;
            let Some(rt) = rt_guard.as_ref() else {
                return Err(KitError::InvalidState {
                    detail: "kit runtime is not active".to_owned(),
                });
            };
            let rx = rt.hub.subscribe()?;
            (rx, rt.id, Arc::clone(&rt.stop_state))
        };

        let handle = thread::Builder::new()
            .name("grdr-kit-callback".to_owned())
            .spawn(move || {
                loop {
                    match receiver.recv() {
                        Ok(Some(event)) => {
                            ACTIVE_CALLBACK_RUNTIMES.with(|ids| ids.borrow_mut().push(runtime_id));
                            let _guard = CallbackRuntimeGuard { id: runtime_id };
                            callback(&event);
                        }
                        Ok(None) => {
                            let is_stopped = stop_signal.0.lock().map(|g| *g).unwrap_or(true);
                            if is_stopped {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|err| KitError::Internal {
                detail: format!("failed spawning callback delivery thread: {err}"),
            })?;

        let mut cbs = self
            .inner
            .callbacks
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "callback thread list lock poisoned".to_owned(),
            })?;
        cbs.push(handle);
        drop(cbs);
        drop(state);
        Ok(SubscriptionHandle { _marker: () })
    }

    /// Stops all active sources and delivery threads, transitioning `Running -> Stopping -> Stopped`.
    pub fn stop(&self) -> Result<(), KitError> {
        {
            let rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
                detail: "runtime lock poisoned".to_owned(),
            })?;
            if let Some(rt) = rt_guard.as_ref() {
                let reentrant = ACTIVE_CALLBACK_RUNTIMES.with(|ids| ids.borrow().contains(&rt.id));
                if reentrant {
                    return Err(KitError::InvalidState {
                        detail: "cannot call stop() from inside subscriber callback".to_owned(),
                    });
                }
            }
        }
        {
            let state = self
                .inner
                .lifecycle
                .lock()
                .map_err(|_| KitError::Internal {
                    detail: "lifecycle lock poisoned".to_owned(),
                })?;
            match *state {
                KitLifecycle::Running => {}
                KitLifecycle::Stopping => {
                    return Err(KitError::InvalidState {
                        detail: "kit is already stopping".to_owned(),
                    });
                }
                KitLifecycle::Stopped => {
                    return Err(KitError::InvalidState {
                        detail: "kit is already stopped".to_owned(),
                    });
                }
            }
        }

        let _transition = self
            .inner
            .transition
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "lifecycle transition lock poisoned".to_owned(),
            })?;

        {
            let mut state = self
                .inner
                .lifecycle
                .lock()
                .map_err(|_| KitError::Internal {
                    detail: "lifecycle lock poisoned".to_owned(),
                })?;
            match *state {
                KitLifecycle::Running => *state = KitLifecycle::Stopping,
                KitLifecycle::Stopping => {
                    return Err(KitError::InvalidState {
                        detail: "kit is already stopping".to_owned(),
                    });
                }
                KitLifecycle::Stopped => {
                    return Err(KitError::InvalidState {
                        detail: "kit is already stopped".to_owned(),
                    });
                }
            }
        }

        let shutdown_result = self.shutdown_runtime();
        if let Ok(mut state) = self.inner.lifecycle.lock() {
            *state = KitLifecycle::Stopped;
        }
        shutdown_result
    }

    /// Restarts a stopped kit instance using the host OS filesystem and system clock.
    pub fn restart(&self, config: KitConfig) -> Result<(), KitError> {
        let fs: Arc<dyn LocalFsPort> = Arc::new(ReadOnlyOsFs);
        let clock: Arc<dyn Clock> = Arc::new(SystemKitClock {
            origin: Instant::now(),
        });
        self.restart_with_ports(config, fs, clock)
    }

    /// Restarts a stopped kit instance with injected filesystem and clock ports.
    pub fn restart_with_ports(
        &self,
        config: KitConfig,
        fs: Arc<dyn LocalFsPort>,
        clock: Arc<dyn Clock>,
    ) -> Result<(), KitError> {
        {
            let state = self
                .inner
                .lifecycle
                .lock()
                .map_err(|_| KitError::Internal {
                    detail: "lifecycle lock poisoned".to_owned(),
                })?;
            if *state != KitLifecycle::Stopped {
                return Err(KitError::InvalidState {
                    detail: format!("restart requires Stopped state, found {:?}", *state),
                });
            }
        }

        let _transition = self
            .inner
            .transition
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "lifecycle transition lock poisoned".to_owned(),
            })?;

        {
            let state = self
                .inner
                .lifecycle
                .lock()
                .map_err(|_| KitError::Internal {
                    detail: "lifecycle lock poisoned".to_owned(),
                })?;
            if *state != KitLifecycle::Stopped {
                return Err(KitError::InvalidState {
                    detail: format!("concurrent state change during restart: {:?}", *state),
                });
            }
        }

        let new_runtime = spawn_runtime(config, fs, clock)?;
        let mut state = self
            .inner
            .lifecycle
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "lifecycle lock poisoned".to_owned(),
            })?;
        if *state != KitLifecycle::Stopped {
            drop(new_runtime);
            return Err(KitError::InvalidState {
                detail: format!("concurrent state change during restart: {:?}", *state),
            });
        }
        let mut rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
            detail: "runtime lock poisoned".to_owned(),
        })?;
        *rt_guard = Some(new_runtime);
        *state = KitLifecycle::Running;
        Ok(())
    }

    fn shutdown_runtime(&self) -> Result<(), KitError> {
        let taken = {
            let mut rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
                detail: "runtime lock poisoned".to_owned(),
            })?;
            rt_guard.take()
        };
        if let Some(mut rt) = taken {
            rt.shutdown();
        }
        let handles = {
            let mut cbs = self
                .inner
                .callbacks
                .lock()
                .map_err(|_| KitError::Internal {
                    detail: "callback thread list lock poisoned".to_owned(),
                })?;
            std::mem::take(&mut *cbs)
        };
        let current = thread::current().id();
        for handle in handles {
            // A callback that drops the last `Kit` handle runs this on its own thread.
            if handle.thread().id() == current {
                continue;
            }
            let _ = handle.join();
        }
        Ok(())
    }
}

impl Drop for Kit {
    fn drop(&mut self) {
        let should_stop = self
            .inner
            .lifecycle
            .lock()
            .map(|mut s| {
                if *s == KitLifecycle::Running {
                    *s = KitLifecycle::Stopping;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if should_stop {
            let _ = self.shutdown_runtime();
            if let Ok(mut s) = self.inner.lifecycle.lock() {
                *s = KitLifecycle::Stopped;
            }
        }
    }
}

/// Returns the semantic version string of `grdr-kit`.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Returns the packed `(major << 16) | minor` ABI version of `grdr-kit`.
#[must_use]
pub const fn abi_version() -> u32 {
    KIT_ABI_VERSION
}

/// Validates a caller's compiled `expected_abi` constant (`0` disables the check).
pub fn check_abi_version(expected_abi: u32) -> Result<(), KitError> {
    if expected_abi == 0 {
        return Ok(());
    }
    let lib_major = KIT_ABI_VERSION >> 16;
    let lib_minor = KIT_ABI_VERSION & 0xFFFF;
    let exp_major = expected_abi >> 16;
    let exp_minor = expected_abi & 0xFFFF;
    if exp_major != lib_major || exp_minor > lib_minor {
        return Err(KitError::AbiMismatch {
            detail: format!(
                "caller expected ABI {exp_major}.{exp_minor} incompatible with runtime ABI {lib_major}.{lib_minor}"
            ),
        });
    }
    Ok(())
}
