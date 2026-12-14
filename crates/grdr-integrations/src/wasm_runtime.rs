// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use grdr_model::{AssuranceLevel, ControlPoint, ProvenanceSource, TrustedKeyInfo};
use grdr_schema::limits::load_embedded_limits;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasmtime::component::types::{ComponentItem, Type};
use wasmtime::component::{Component, InstancePre};
use wasmtime::{Config, Engine, Store, StoreLimitsBuilder, Trap};

use crate::IntegrationError;
use crate::wasm_host::{Invocation, link_effects};

pub use crate::wasm_host::WasmHostContext;
pub use crate::wasm_verify::{CONNECTOR_WORLD, WasmComponentArtifact, WasmComponentSignature};
pub use grdr_schema::limits::WasmComponentLimits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmGrant {
    Egress,
    Sign,
    State,
    Emit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmExportKind {
    Deliver,
    Poll,
    Transform,
    Plan,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentLifecycle {
    Active,
    PausedWideningGrant,
    Failing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmComponentManifest {
    pub world: String,
    pub wasm_sha256: String,
    pub grants: BTreeSet<WasmGrant>,
    pub allowed_hosts: Vec<String>,
    pub allowed_secret_refs: BTreeSet<String>,
    pub exported_entry: WasmExportKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmittedConnectorRecord {
    pub record: Value,
    pub provenance: ProvenanceSource,
    pub control_point: ControlPoint,
    pub assurance: AssuranceLevel,
}

pub struct WasmInvocationReport {
    pub output: Vec<u8>,
    pub fuel_consumed: u64,
    pub send_calls_made: u32,
    pub emitted_records: Vec<EmittedConnectorRecord>,
    /// Count of log messages received. Guest text is discarded.
    pub log_count: u32,
}

#[derive(Debug, thiserror::Error)]
#[error("{cause}")]
pub struct WasmInvocationFailure {
    pub cause: IntegrationError,
    pub lifecycle: ComponentLifecycle,
    pub coverage_gap_raised: bool,
}

pub struct WasmComponentRuntime {
    engine: Engine,
    limits: WasmComponentLimits,
    host: Arc<WasmHostContext>,
    active: LoadedComponent,
    status: Status,
    consecutive_aborts: u32,
    kv: BTreeMap<String, Vec<u8>>,
}

struct LoadedComponent {
    manifest: Arc<WasmComponentManifest>,
    pre: InstancePre<Invocation>,
}

enum Status {
    Active,
    Paused(LoadedComponent),
    Failing,
}

struct Deadline {
    // Dropping the sender wakes the watchdog. A fresh store compares its own deadline, so
    // a late epoch tick from a previous invocation cannot interrupt it early.
    _cancel: Sender<()>,
}

impl WasmExportKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Deliver => "deliver",
            Self::Poll => "poll",
            Self::Transform => "transform",
            Self::Plan => "plan",
            Self::Apply => "apply",
        }
    }
}

impl WasmComponentRuntime {
    /// Activates an operator-approved declaration using keys trusted by this integration host.
    /// Callers must scope the keys, credentials and egress policy to the integration instance.
    pub fn load(
        artifact: WasmComponentArtifact<'_>,
        trusted_keys: &[TrustedKeyInfo],
        limits: WasmComponentLimits,
        host: WasmHostContext,
    ) -> Result<Self, IntegrationError> {
        let ceilings = load_embedded_limits()
            .map_err(|_| IntegrationError::ComponentSetup)?
            .server
            .connector_wasm;
        if !limits.within(&ceilings) {
            return Err(IntegrationError::ComponentSetup);
        }
        let mut config = Config::new();
        config
            .wasm_component_model(true)
            .wasm_multi_memory(false)
            .consume_fuel(true)
            .epoch_interruption(true);
        let engine = Engine::new(&config).map_err(|_| IntegrationError::ComponentSetup)?;
        let active = LoadedComponent::load(&engine, artifact, trusted_keys, &limits)?;
        Ok(Self {
            engine,
            limits,
            host: Arc::new(host),
            active,
            status: Status::Active,
            consecutive_aborts: 0,
            kv: BTreeMap::new(),
        })
    }

    pub fn lifecycle(&self) -> ComponentLifecycle {
        match self.status {
            Status::Active => ComponentLifecycle::Active,
            Status::Paused(_) => ComponentLifecycle::PausedWideningGrant,
            Status::Failing => ComponentLifecycle::Failing,
        }
    }

    pub fn manifest(&self) -> &WasmComponentManifest {
        &self.active.manifest
    }

    pub fn pending_manifest(&self) -> Option<&WasmComponentManifest> {
        match &self.status {
            Status::Paused(next) => Some(&next.manifest),
            _ => None,
        }
    }

    pub fn upgrade(
        &mut self,
        artifact: WasmComponentArtifact<'_>,
        trusted_keys: &[TrustedKeyInfo],
    ) -> Result<ComponentLifecycle, IntegrationError> {
        let next = LoadedComponent::load(&self.engine, artifact, trusted_keys, &self.limits)?;
        if detect_manifest_widening(&self.active.manifest, &next.manifest) {
            self.status = Status::Paused(next);
        } else {
            self.activate(next);
        }
        Ok(self.lifecycle())
    }

    /// Activates the exact declaration the operator reviewed.
    pub fn approve_pending_upgrade(
        &mut self,
        approved: &WasmComponentManifest,
    ) -> Result<ComponentLifecycle, IntegrationError> {
        if self.pending_manifest() != Some(approved) {
            return Err(IntegrationError::ComponentInactive);
        }
        if let Status::Paused(next) = std::mem::replace(&mut self.status, Status::Active) {
            self.activate(next);
        }
        Ok(self.lifecycle())
    }

    fn activate(&mut self, next: LoadedComponent) {
        self.active = next;
        self.status = Status::Active;
        self.consecutive_aborts = 0;
    }

    /// Runs the declared entry point in a fresh store. State and emitted records are committed
    /// only on success. A request already sent to an approved remote endpoint is irreversible.
    pub async fn invoke(
        &mut self,
        input: &[u8],
    ) -> Result<WasmInvocationReport, WasmInvocationFailure> {
        if !matches!(self.status, Status::Active) {
            return Err(self.failure(IntegrationError::ComponentInactive, false));
        }
        if input.len() > self.limits.max_payload_bytes {
            return Err(self.failure(IntegrationError::ComponentPayload, false));
        }
        match self.run(input).await {
            Ok((report, kv)) => {
                self.kv = kv;
                self.consecutive_aborts = 0;
                Ok(report)
            }
            Err(cause) => {
                let mut gap = false;
                if cause != IntegrationError::ComponentSetup {
                    self.consecutive_aborts = self.consecutive_aborts.saturating_add(1);
                    if self.consecutive_aborts >= self.limits.abort_threshold {
                        self.status = Status::Failing;
                        gap = true;
                    }
                }
                Err(self.failure(cause, gap))
            }
        }
    }

    fn failure(&self, cause: IntegrationError, coverage_gap_raised: bool) -> WasmInvocationFailure {
        WasmInvocationFailure {
            cause,
            lifecycle: self.lifecycle(),
            coverage_gap_raised,
        }
    }

    async fn run(
        &self,
        input: &[u8],
    ) -> Result<(WasmInvocationReport, BTreeMap<String, Vec<u8>>), IntegrationError> {
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(self.limits.max_wall_time_ms))
            .ok_or(IntegrationError::ComponentSetup)?;
        let mut store = Store::new(
            &self.engine,
            Invocation {
                deadline,
                limits: self.limits,
                store_limits: StoreLimitsBuilder::new()
                    .memory_size(self.limits.max_memory_bytes)
                    .memories(1)
                    .instances(self.limits.max_core_instances)
                    .tables(self.limits.max_core_instances)
                    .table_elements(self.limits.max_table_elements)
                    .trap_on_grow_failure(true)
                    .build(),
                manifest: self.active.manifest.clone(),
                host: self.host.clone(),
                kv: self.kv.clone(),
                send_calls: 0,
                emitted_bytes: 0,
                emitted_records: Vec::new(),
                log_count: 0,
            },
        );
        store.limiter(|state| &mut state.store_limits);
        store
            .set_fuel(self.limits.max_fuel)
            .map_err(|_| IntegrationError::ComponentSetup)?;
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |_| {
            if Instant::now() >= deadline {
                Err(Trap::Interrupt.into())
            } else {
                Ok(wasmtime::UpdateDeadline::Continue(1))
            }
        });
        let _watchdog = Deadline::start(self.engine.clone(), deadline)?;
        let output = tokio::time::timeout_at(deadline.into(), self.active.call(&mut store, input))
            .await
            .map_err(|_| IntegrationError::ComponentDeadline)??;
        store.data().check_deadline()?;
        let remaining = store
            .get_fuel()
            .map_err(|_| IntegrationError::ComponentSetup)?;
        let state = store.into_data();
        let report = WasmInvocationReport {
            output,
            fuel_consumed: self.limits.max_fuel.saturating_sub(remaining),
            send_calls_made: state.send_calls,
            emitted_records: state.emitted_records,
            log_count: state.log_count,
        };
        Ok((report, state.kv))
    }
}

impl LoadedComponent {
    fn load(
        engine: &Engine,
        artifact: WasmComponentArtifact<'_>,
        keys: &[TrustedKeyInfo],
        limits: &WasmComponentLimits,
    ) -> Result<Self, IntegrationError> {
        artifact.verify(limits, keys)?;
        let component = Component::from_binary(engine, artifact.bytes)
            .map_err(|_| IntegrationError::InvalidComponent)?;
        let manifest = artifact.manifest;
        validate_export(engine, &component, manifest.exported_entry)?;
        // Wasmtime can resolve an empty interface without a linker definition.
        if component
            .component_type()
            .imports(engine)
            .any(|(_, import)| !matches!(import.ty, ComponentItem::ComponentFunc(_)))
        {
            return Err(IntegrationError::ComponentImports);
        }
        let pre = link_effects(engine, &manifest.grants)?
            .instantiate_pre(&component)
            .map_err(|_| IntegrationError::ComponentImports)?;
        Ok(Self {
            manifest: Arc::new(manifest.clone()),
            pre,
        })
    }

    async fn call(
        &self,
        store: &mut Store<Invocation>,
        input: &[u8],
    ) -> Result<Vec<u8>, IntegrationError> {
        let instance = self
            .pre
            .instantiate_async(&mut *store)
            .await
            .map_err(trap)?;
        let entry = self.manifest.exported_entry;
        let func = instance
            .get_typed_func::<(&[u8],), (Vec<u8>,)>(&mut *store, entry.name())
            .map_err(trap)?;
        let (output,) = func.call_async(&mut *store, (input,)).await.map_err(trap)?;
        if output.len() > store.data().limits.max_payload_bytes {
            return Err(IntegrationError::ComponentPayload);
        }
        Ok(output)
    }
}

impl Deadline {
    fn start(engine: Engine, deadline: Instant) -> Result<Self, IntegrationError> {
        let (cancel, stop) = mpsc::channel();
        thread::Builder::new()
            .name("connector-wasm-deadline".into())
            .spawn(move || {
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        engine.increment_epoch();
                        break;
                    }
                    match stop.recv_timeout(remaining) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                }
            })
            .map_err(|_| IntegrationError::ComponentSetup)?;
        Ok(Self { _cancel: cancel })
    }
}

fn byte_list(ty: Type) -> bool {
    matches!(ty, Type::List(list) if list.ty() == Type::U8)
}

fn validate_export(
    engine: &Engine,
    component: &Component,
    entry: WasmExportKind,
) -> Result<(), IntegrationError> {
    let ty = component.component_type();
    let mut exports = ty.exports(engine);
    let Some((name, export)) = exports.next() else {
        return Err(IntegrationError::InvalidComponent);
    };
    let ComponentItem::ComponentFunc(func) = export.ty else {
        return Err(IntegrationError::InvalidComponent);
    };
    let mut params = func.params();
    let mut results = func.results();
    if name != entry.name()
        || func.async_()
        || !params.next().is_some_and(|(_, ty)| byte_list(ty))
        || params.next().is_some()
        || !results.next().is_some_and(byte_list)
        || results.next().is_some()
        || exports.next().is_some()
    {
        return Err(IntegrationError::InvalidComponent);
    }
    Ok(())
}

fn trap(error: wasmtime::Error) -> IntegrationError {
    if let Some(cause) = error.downcast_ref::<IntegrationError>() {
        return cause.clone();
    }
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => IntegrationError::ComponentFuel,
        Some(Trap::Interrupt) => IntegrationError::ComponentDeadline,
        _ => IntegrationError::ComponentTrap,
    }
}

#[must_use]
pub fn detect_manifest_widening(old: &WasmComponentManifest, next: &WasmComponentManifest) -> bool {
    !next.grants.is_subset(&old.grants)
        || !next.allowed_secret_refs.is_subset(&old.allowed_secret_refs)
        || next.allowed_hosts.iter().any(|host| {
            let host = host.trim().trim_start_matches('.').to_ascii_lowercase();
            !old.allowed_hosts
                .iter()
                .any(|approved| grdr_egress::matches_dns_suffix(&host, approved))
        })
}
