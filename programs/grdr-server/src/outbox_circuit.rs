// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::IntegrationError;
use grdr_integrations::outbox::{Admission, CircuitState};
use grdr_model::CodedError;
use grdr_ports::{FencingToken, JobRecord, JobState, SingleCtx};
use grdr_rel_postgres::OutboxCircuitRow;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::OutboxWorker;
use super::engine::map_int_err;
use super::tuning::tuning;

#[derive(Serialize, Deserialize)]
struct SharedCircuit {
    state: CircuitState,
    generation: u64,
    probe: Option<Probe>,
}

#[derive(Serialize, Deserialize)]
struct Probe {
    fence: FencingToken,
    expires_at_ms: i64,
}

pub(super) enum SharedAdmission {
    Dispatch { generation: u64, now: Timestamp },
    DeferForMs(i64),
}

pub(super) enum CircuitOutcome {
    Delivered,
    Retry,
    Release,
}

impl Default for SharedCircuit {
    fn default() -> Self {
        Self {
            state: CircuitState::Closed {
                consecutive_failures: 0,
            },
            generation: 0,
            probe: None,
        }
    }
}

impl OutboxWorker {
    pub(super) fn admit_shared_delivery(
        &self,
        ctx: &SingleCtx,
        dest: &str,
        job: &JobRecord,
    ) -> Result<SharedAdmission, CodedError> {
        let pg = self
            .store
            .postgres()
            .ok_or_else(super::bootstrap::missing_postgres)?;
        let (fence, expires_at_ms) = claim(job)?;
        loop {
            let (now, version, mut circuit) = read_circuit(pg.outbox_circuit(ctx, dest)?)?;
            if now.as_millisecond() >= expires_at_ms {
                return Err(expired_claim());
            }
            if matches!(circuit.state, CircuitState::Closed { .. }) {
                return Ok(SharedAdmission::Dispatch {
                    generation: circuit.generation,
                    now,
                });
            }
            if let Some(probe) = circuit.probe.take() {
                if probe.expires_at_ms > now.as_millisecond() {
                    return Ok(SharedAdmission::DeferForMs(
                        probe
                            .expires_at_ms
                            .saturating_sub(now.as_millisecond())
                            .min(tuning()?.worker_interval_ms_i64()),
                    ));
                }
                circuit.state.release_probe();
            }
            match circuit.state.admit(now) {
                Ok(Admission::Dispatch) => {
                    circuit.generation = circuit.generation.saturating_add(1);
                    circuit.probe = Some(Probe {
                        fence,
                        expires_at_ms,
                    });
                }
                Ok(Admission::Defer) => return Err(invalid_circuit()),
                Err(IntegrationError::CircuitOpen { .. }) => {
                    let CircuitState::Open { retry_after_at, .. } = circuit.state else {
                        return Err(invalid_circuit());
                    };
                    return Ok(SharedAdmission::DeferForMs(
                        retry_after_at
                            .as_millisecond()
                            .saturating_sub(now.as_millisecond()),
                    ));
                }
                Err(err) => return Err(map_int_err(err)),
            }
            if pg.update_outbox_circuit(ctx, dest, &job.id, fence, version, &encode(&circuit)?)? {
                return Ok(SharedAdmission::Dispatch {
                    generation: circuit.generation,
                    now,
                });
            }
        }
    }

    pub(super) fn record_shared_circuit(
        &self,
        ctx: &SingleCtx,
        dest: &str,
        job: &JobRecord,
        generation: u64,
        outcome: CircuitOutcome,
    ) -> Result<(), CodedError> {
        let pg = self
            .store
            .postgres()
            .ok_or_else(super::bootstrap::missing_postgres)?;
        let (fence, expires_at_ms) = claim(job)?;
        loop {
            let (now, version, mut circuit) = read_circuit(pg.outbox_circuit(ctx, dest)?)?;
            if now.as_millisecond() >= expires_at_ms {
                return Err(expired_claim());
            }
            if circuit.generation != generation {
                return Ok(());
            }
            let probe = circuit
                .probe
                .take()
                .is_some_and(|probe| probe.fence == fence);
            let closed = matches!(circuit.state, CircuitState::Closed { .. });
            if !closed && !probe {
                return Ok(());
            }
            let previous = circuit.state.clone();
            match outcome {
                CircuitOutcome::Delivered => circuit.state.record_success(tuning()?.breaker()),
                CircuitOutcome::Retry => circuit.state.record_failure(now, tuning()?.breaker()),
                CircuitOutcome::Release => circuit.state.release_probe(),
            }
            if !probe && circuit.state == previous {
                return Ok(());
            }
            if probe || matches!(circuit.state, CircuitState::Open { .. }) {
                circuit.generation = circuit.generation.saturating_add(1);
            }
            if pg.update_outbox_circuit(ctx, dest, &job.id, fence, version, &encode(&circuit)?)? {
                return Ok(());
            }
        }
    }

    pub(super) fn shared_circuit_state(
        &self,
        ctx: &SingleCtx,
        dest: &str,
    ) -> Result<CircuitState, CodedError> {
        let pg = self
            .store
            .postgres()
            .ok_or_else(super::bootstrap::missing_postgres)?;
        let (now, _, mut circuit) = read_circuit(pg.outbox_circuit(ctx, dest)?)?;
        if circuit
            .probe
            .is_some_and(|probe| probe.expires_at_ms <= now.as_millisecond())
        {
            circuit.state.release_probe();
        }
        Ok(circuit.state)
    }
}

fn read_circuit(row: OutboxCircuitRow) -> Result<(Timestamp, i64, SharedCircuit), CodedError> {
    let now = Timestamp::from_millisecond(row.now_ms).map_err(|_| invalid_circuit())?;
    let circuit = row
        .circuit
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid_circuit())?
        .unwrap_or_default();
    Ok((now, row.version, circuit))
}

fn encode(circuit: &SharedCircuit) -> Result<String, CodedError> {
    serde_json::to_string(circuit).map_err(|_| invalid_circuit())
}

fn claim(job: &JobRecord) -> Result<(FencingToken, i64), CodedError> {
    match job.state {
        JobState::Running {
            fence,
            lease_expires_at_ms,
            ..
        } => Ok((fence, lease_expires_at_ms)),
        _ => Err(expired_claim()),
    }
}

fn expired_claim() -> CodedError {
    CodedError::new(
        grdr_ports::CODE_JOBS_STALE_FENCE,
        "The outbox delivery lease expired.",
        "Wait for the next claim.",
    )
}

fn invalid_circuit() -> CodedError {
    CodedError::new(
        grdr_ports::CODE_JOBS_IO,
        "The stored delivery circuit is invalid.",
        "Check the shared outbox schema and state.",
    )
}
