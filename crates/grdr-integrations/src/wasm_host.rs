// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use grdr_crypto::{SigningKeypair, fill_random, hmac_sha256};
use grdr_egress::{EgressPolicy, HttpRequest, is_valid_dns_suffix, matches_dns_suffix, send};
use grdr_model::{AssuranceLevel, ControlPoint, ProvenanceSource};
use grdr_ports::Clock;
use wasmtime::component::{Linker, WasmList, WasmStr};
use wasmtime::{Engine, StoreContextMut, StoreLimits};
use zeroize::Zeroizing;

use crate::{
    EmittedConnectorRecord, IntegrationError, WasmComponentLimits, WasmComponentManifest, WasmGrant,
};

/// Capabilities the operator supplies to one connector instance.
pub struct WasmHostContext {
    egress: EgressPolicy,
    secrets: BTreeMap<String, Zeroizing<String>>,
    clock: Arc<dyn Clock>,
}

pub(crate) struct Invocation {
    pub deadline: Instant,
    pub limits: WasmComponentLimits,
    pub store_limits: StoreLimits,
    pub manifest: Arc<WasmComponentManifest>,
    pub host: Arc<WasmHostContext>,
    pub kv: BTreeMap<String, Vec<u8>>,
    pub send_calls: u32,
    pub emitted_bytes: usize,
    pub emitted_records: Vec<EmittedConnectorRecord>,
    pub log_count: u32,
}

impl WasmHostContext {
    pub fn new(
        egress: EgressPolicy,
        secrets: BTreeMap<String, Zeroizing<String>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            egress,
            secrets,
            clock,
        }
    }
}

impl Invocation {
    pub fn check_deadline(&self) -> Result<(), IntegrationError> {
        if Instant::now() >= self.deadline {
            return Err(IntegrationError::ComponentDeadline);
        }
        Ok(())
    }

    fn check_payload(&self, len: usize) -> Result<(), IntegrationError> {
        self.check_deadline()?;
        if len > self.limits.max_payload_bytes {
            return Err(IntegrationError::ComponentPayload);
        }
        Ok(())
    }

    fn secret(&self, reference: &str) -> Result<&str, IntegrationError> {
        if !self.manifest.allowed_secret_refs.contains(reference) {
            return Err(IntegrationError::ComponentEffectDenied);
        }
        self.host
            .secrets
            .get(reference)
            .map(|secret| secret.as_str())
            .filter(|secret| !secret.is_empty())
            .ok_or(IntegrationError::ComponentEffectDenied)
    }

    fn scoped_egress(&self) -> Result<EgressPolicy, IntegrationError> {
        let declared = &self.manifest.allowed_hosts;
        let configured = self.host.egress.host_constraints();
        let hosts = if configured.is_empty() {
            declared.clone()
        } else {
            intersect_hosts(declared, configured)
        };
        if hosts.is_empty() {
            return Err(IntegrationError::ComponentEffectDenied);
        }
        Ok(self
            .host
            .egress
            .clone()
            .with_host_constraints(hosts)
            .with_request_timeout_cap(self.deadline.saturating_duration_since(Instant::now()))
            .with_max_response_bytes_cap(self.limits.max_payload_bytes))
    }
}

pub(crate) fn link_effects(
    engine: &Engine,
    grants: &BTreeSet<WasmGrant>,
) -> Result<Linker<Invocation>, IntegrationError> {
    let mut linker = Linker::new(engine);
    let mut root = linker.root();
    root.func_wrap("now", now).map_err(setup)?;
    root.func_wrap("random", random).map_err(setup)?;
    root.func_wrap("log", log).map_err(setup)?;
    for grant in grants {
        match grant {
            WasmGrant::Egress => {
                root.func_wrap_async("send", |store, args| Box::new(host_send(store, args)))
            }
            WasmGrant::Sign => root.func_wrap("sign", sign),
            WasmGrant::State => {
                root.func_wrap("kv-get", kv_get).map_err(setup)?;
                root.func_wrap("kv-put", kv_put)
            }
            WasmGrant::Emit => root.func_wrap("emit", emit),
        }
        .map_err(setup)?;
    }
    Ok(linker)
}

fn setup(_: wasmtime::Error) -> IntegrationError {
    IntegrationError::ComponentSetup
}

fn now(store: StoreContextMut<'_, Invocation>, (): ()) -> wasmtime::Result<(i64,)> {
    store.data().check_deadline()?;
    Ok((store.data().host.clock.now_timestamp().as_millisecond(),))
}

fn random(store: StoreContextMut<'_, Invocation>, (): ()) -> wasmtime::Result<(u64,)> {
    store.data().check_deadline()?;
    let mut bytes = [0; 8];
    fill_random(&mut bytes).map_err(|_| IntegrationError::ComponentEffect)?;
    Ok((u64::from_le_bytes(bytes),))
}

fn log(
    mut store: StoreContextMut<'_, Invocation>,
    (_message,): (WasmStr,),
) -> wasmtime::Result<()> {
    let state = store.data_mut();
    state.check_deadline()?;
    state.log_count = state.log_count.saturating_add(1);
    Ok(())
}

async fn host_send(
    mut store: StoreContextMut<'_, Invocation>,
    (request, reference): (WasmList<u8>, Option<WasmStr>),
) -> wasmtime::Result<((u16, Vec<u8>),)> {
    let state = store.data();
    state.check_payload(request.len())?;
    if state.send_calls >= state.limits.max_send_calls {
        return Err(IntegrationError::ComponentEffectDenied.into());
    }
    let mut request: HttpRequest = serde_json::from_slice(request.as_le_slice(&store))
        .map_err(|_| IntegrationError::ComponentPayload)?;
    request.headers.retain(|key, _| {
        !key.eq_ignore_ascii_case("host")
            && !key.eq_ignore_ascii_case("authorization")
            && !key.eq_ignore_ascii_case("proxy-authorization")
    });
    let policy = state.scoped_egress()?;
    let auth = reference
        .map(|reference| {
            let reference = reference
                .to_str(&store)
                .map_err(|_| IntegrationError::ComponentPayload)?;
            state
                .secret(reference.as_ref())
                .map(str::to_owned)
                .map(Zeroizing::new)
        })
        .transpose()?;
    if let Some(secret) = &auth {
        request.headers.insert(
            "authorization".to_owned(),
            format!("Bearer {}", secret.as_str()),
        );
    }
    let state = store.data_mut();
    state.check_deadline()?;
    state.send_calls = state.send_calls.saturating_add(1);
    let response = send(&request, &policy).await.map_err(|error| match error {
        grdr_egress::EgressError::Denied(_) => IntegrationError::ComponentEffectDenied,
        _ => IntegrationError::ComponentEffect,
    })?;
    // Do not pass a credential back if an endpoint echoed it verbatim.
    if auth.as_ref().is_some_and(|secret| {
        response
            .body
            .windows(secret.len())
            .any(|bytes| bytes == secret.as_bytes())
    }) {
        return Err(IntegrationError::ComponentEffectDenied.into());
    }
    Ok(((response.http_status, response.body),))
}

fn sign(
    store: StoreContextMut<'_, Invocation>,
    (reference, algorithm, message): (WasmStr, WasmStr, WasmList<u8>),
) -> wasmtime::Result<(Vec<u8>,)> {
    let state = store.data();
    state.check_payload(message.len())?;
    let reference = reference
        .to_str(&store)
        .map_err(|_| IntegrationError::ComponentPayload)?;
    let secret = state.secret(reference.as_ref())?;
    let message = message.as_le_slice(&store);
    let algorithm = algorithm
        .to_str(&store)
        .map_err(|_| IntegrationError::ComponentPayload)?;
    let signature = match algorithm.as_ref() {
        "hmac-sha256" => hmac_sha256(secret.as_bytes(), message).to_vec(),
        "ed25519" => SigningKeypair::from_seed_b64(secret)
            .map_err(|_| IntegrationError::ComponentEffect)?
            .sign_ed25519_raw(message)
            .to_vec(),
        _ => return Err(IntegrationError::ComponentEffectDenied.into()),
    };
    Ok((signature,))
}

fn kv_get(
    store: StoreContextMut<'_, Invocation>,
    (key,): (WasmStr,),
) -> wasmtime::Result<(Option<Vec<u8>>,)> {
    store.data().check_deadline()?;
    let key = key
        .to_str(&store)
        .map_err(|_| IntegrationError::ComponentPayload)?;
    Ok((store.data().kv.get(key.as_ref()).cloned(),))
}

fn kv_put(
    mut store: StoreContextMut<'_, Invocation>,
    (key, value): (WasmStr, WasmList<u8>),
) -> wasmtime::Result<()> {
    let state = store.data();
    state.check_deadline()?;
    let key = key
        .to_str(&store)
        .map_err(|_| IntegrationError::ComponentPayload)?;
    // A per-entry charge accounts for map storage even for empty or very short values.
    let entry_size = |key: &str, len: usize| {
        key.len()
            .saturating_add(len)
            .saturating_add(size_of::<(String, Vec<u8>)>())
    };
    let bytes = state
        .kv
        .iter()
        .filter(|(k, _)| k.as_str() != key.as_ref())
        .fold(entry_size(&key, value.len()), |sum, (key, value)| {
            sum.saturating_add(entry_size(key, value.len()))
        });
    if bytes > state.limits.max_kv_bytes {
        return Err(IntegrationError::ComponentPayload.into());
    }
    let key = key.into_owned();
    let value = value.as_le_slice(&store).to_vec();
    store.data_mut().kv.insert(key, value);
    Ok(())
}

fn emit(
    mut store: StoreContextMut<'_, Invocation>,
    (record,): (WasmList<u8>,),
) -> wasmtime::Result<()> {
    let state = store.data();
    let bytes = state.emitted_bytes.saturating_add(record.len());
    state.check_payload(bytes)?;
    if state.emitted_records.len() >= state.limits.max_emitted_records {
        return Err(IntegrationError::ComponentPayload.into());
    }
    let record = serde_json::from_slice(record.as_le_slice(&store))
        .map_err(|_| IntegrationError::ComponentPayload)?;
    let state = store.data_mut();
    state.emitted_bytes = bytes;
    state.emitted_records.push(EmittedConnectorRecord {
        record,
        provenance: ProvenanceSource::Claimed,
        control_point: ControlPoint::Connector,
        assurance: AssuranceLevel::Al1Observed,
    });
    Ok(())
}

fn intersect_hosts(declared: &[String], configured: &[String]) -> Vec<String> {
    let normalize = |host: &str| host.trim().trim_start_matches('.').to_ascii_lowercase();
    let mut hosts = BTreeSet::new();
    for declared in declared {
        let declared = normalize(declared);
        for configured in configured.iter().filter(|host| is_valid_dns_suffix(host)) {
            let configured = normalize(configured);
            if matches_dns_suffix(&declared, &configured) {
                hosts.insert(declared.clone());
            } else if matches_dns_suffix(&configured, &declared) {
                hosts.insert(configured);
            }
        }
    }
    hosts.into_iter().collect()
}
