// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Output-only Guardrails Agent Telemetry Kit (`grdr-kit`).
//!
//! Delivers typed `grdr.kit.v1alpha1` discovery and telemetry events through a single runtime API
//! (`Kit::start`, `Kit::subscribe`, `Kit::stop`, `version`) with P8 privacy defaults enabled and
//! bounded per-subscriber delivery queues.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use grdr_ports::{Clock, LocalFsPort};

mod callback;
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

pub use callback::SubscriptionHandle;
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

use callback::{CallbackRegistry, CallbackRuntimeGuard, CallbackSlot};
use os_fs::ReadOnlyOsFs;
use runtime::{RuntimeInstance, SystemKitClock, spawn_runtime};

/// Packed C/FFI ABI version (`(major << 16) | minor`) exported by `grdr-kit` (`docs/spec/telemetry-kit/c-abi.md`).
pub const KIT_ABI_VERSION: u32 = 0x0000_0001;

/// Explicit runtime lifecycle state (`grdr-structure` S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitLifecycle {
    Stopped,
    Running,
    Stopping,
}

struct KitInner {
    transition: Mutex<()>,
    lifecycle: Mutex<KitLifecycle>,
    runtime: Mutex<Option<RuntimeInstance>>,
    callbacks: Arc<CallbackRegistry>,
}

/// Running or stopped Guardrails telemetry kit runtime instance.
pub struct Kit {
    inner: Arc<KitInner>,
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
                callbacks: Arc::new(Mutex::new(BTreeMap::new())),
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
        let (receiver, runtime_id) = {
            let rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
                detail: "runtime lock poisoned".to_owned(),
            })?;
            let Some(rt) = rt_guard.as_ref() else {
                return Err(KitError::InvalidState {
                    detail: "kit runtime is not active".to_owned(),
                });
            };
            let rx = rt.hub.subscribe()?;
            (rx, rt.id)
        };
        let sub_id = receiver.id();
        let close_handle = receiver.close_handle();

        let handle = thread::Builder::new()
            .name("grdr-kit-callback".to_owned())
            .spawn(move || {
                while let Ok(Some(event)) = receiver.recv() {
                    let _guard = CallbackRuntimeGuard::enter(runtime_id);
                    callback(&event);
                }
            })
            .map_err(|err| KitError::Internal {
                detail: format!("failed spawning callback delivery thread: {err}"),
            })?;

        let slot = Arc::new(CallbackSlot {
            close_handle,
            join: Mutex::new(Some(handle)),
        });
        let mut cbs = self
            .inner
            .callbacks
            .lock()
            .map_err(|_| KitError::Internal {
                detail: "callback thread list lock poisoned".to_owned(),
            })?;
        cbs.insert(sub_id, Arc::clone(&slot));
        drop(cbs);
        drop(state);
        Ok(SubscriptionHandle::new(
            sub_id,
            slot,
            Arc::downgrade(&self.inner.callbacks),
        ))
    }

    /// Stops all active sources and delivery threads, transitioning `Running -> Stopping -> Stopped`.
    pub fn stop(&self) -> Result<(), KitError> {
        {
            let rt_guard = self.inner.runtime.lock().map_err(|_| KitError::Internal {
                detail: "runtime lock poisoned".to_owned(),
            })?;
            if let Some(rt) = rt_guard.as_ref()
                && CallbackRuntimeGuard::is_active(rt.id)
            {
                return Err(KitError::InvalidState {
                    detail: "cannot call stop() from inside subscriber callback".to_owned(),
                });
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
        let slots = {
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
        for slot in slots.into_values() {
            let handle = slot.join.lock().ok().and_then(|mut g| g.take());
            // A callback that drops the last `Kit` handle runs this on its own thread.
            if let Some(handle) = handle
                && handle.thread().id() != current
            {
                let _ = handle.join();
            }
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
